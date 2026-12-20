import { readSync, writeSync } from "node:fs";
import type { Socket } from "node:net";
import { finiteProfile, type FiniteProfile, type FiniteRole } from "./finite-profile";

const MAX_FRAME = 32 * 1024;
const MAX_WAIT_MS = 1_000;
const ROLE_FD = 4;
export const HEARTBEAT_MS = 250;
export const HEALTH_LIMIT_MS = 2_000;
export type FiniteBinding = { readonly worker: number; readonly generation: string; readonly role: FiniteRole; readonly profile: FiniteProfile };
export type AuthorityWire = { call(input: unknown): unknown; fatal(): never };

function frame(seq: number, value: unknown): Buffer {
  if (!Number.isSafeInteger(seq) || seq < 0 || value === undefined) throw new Error("Invalid authority message");
  const payload = JSON.stringify([seq, value]);
  const n = Buffer.byteLength(payload);
  if (n > MAX_FRAME) throw new Error("Invalid authority message");
  const b = Buffer.allocUnsafe(4 + n);
  b.writeUInt32BE(n);
  if (b.write(payload, 4) !== n) throw new Error("Invalid authority encoding");
  return b;
}

function parse(seq: number, data: Buffer): unknown {
  const msg = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data)) as unknown;
  if (!Array.isArray(msg) || msg.length !== 2 || msg[0] !== seq) throw new Error("Invalid authority sequence");
  return msg[1];
}

/**
 * This pipe is separate from the asynchronous event channel. The authority has a different PID.
 * A missing reply never becomes a local decision. An independent process also watches the worker
 * heartbeat, so a stuck read or a stalled owner terminates the cohort even if our loop cannot run.
 */
export function connectAuthority(role: FiniteRole): { binding: FiniteBinding; transport: AuthorityWire } {
  if (process.platform !== "linux" || !process.send || !process.connected) throw new Error("Finite role requires its private supervisor");
  const fatal = (): never => process.exit(78);
  let next = 0;
  let inCall = false;
  const header = Buffer.alloc(4);
  const idle = new Int32Array(new SharedArrayBuffer(4));
  function read(buffer: Buffer, start: number) {
    for (let off = 0; off < buffer.length;) {
      // I/O threads own the child ends. Their peer descriptors are nonblocking on Linux.
      // Wait only for the remaining bytes of this reply. No command is ever resubmitted.
      let n: number;
      try { n = readSync(ROLE_FD, buffer, off, buffer.length - off, null); }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EAGAIN" || performance.now() - start > MAX_WAIT_MS) return fatal();
        Atomics.wait(idle, 0, 0, 0.20);
        continue;
      }
      if (n <= 0) fatal();
      off += n;
    }
  }
  function call(input: unknown): unknown {
    if (inCall || !process.connected) fatal();
    inCall = true;
    const start = performance.now();
    try {
      const seq = next++;
      const data = frame(seq, input);
      for (let off = 0; off < data.length;) {
        const n = writeSync(ROLE_FD, data, off, data.length - off);
        if (n <= 0) fatal();
        off += n;
      }
      read(header, start);
      const n = header.readUInt32BE(0);
      if (!n || n > MAX_FRAME) fatal();
      const reply = Buffer.allocUnsafe(n);
      read(reply, start);
      const result = parse(seq, reply);
      if (performance.now() - start > MAX_WAIT_MS || !process.connected) fatal();
      inCall = false;
      return result;
    } catch { return fatal(); }
  }
  const init = call(role) as FiniteBinding;
  if (!init || init.role !== role || typeof init.generation !== "string" || !/^[a-f0-9]{32}$/.test(init.generation)
    || !Number.isSafeInteger(init.worker) || init.worker < 0) fatal();
  const profile = finiteProfile(init.profile);
  if (init.worker >= profile.groups) fatal();
  process.send({ type: "finite_bound", role, generation: init.generation, worker: init.worker, profile },
    (error: Error | null) => { if (error) fatal(); });
  setInterval(() => {
    if (!process.connected) fatal();
    process.send!({ type: "finite_alive" }, (error: Error | null) => { if (error) fatal(); });
  }, HEARTBEAT_MS).unref();
  return {
    binding: Object.freeze({ ...init, profile }),
    transport: Object.freeze({ call, fatal }),
  };
}

export type WireCounters = { hello: boolean; requests: number; responses: number; pending: number; closed: boolean };

/** One immutable role and worker on one inherited stream. No reconnect, caller-selected routing or timeout retry. */
export function serveAuthority(
  socket: Socket,
  binding: FiniteBinding,
  handle: (input: unknown) => unknown,
  disconnect: (fault: boolean) => void,
  failed: () => void,
): () => WireCounters {
  let buffered = Buffer.alloc(0);
  let next = 0;
  let responses = 0;
  let closed = false;
  function close(fault: boolean) {
    if (closed) return;
    closed = true;
    const uncertain = Boolean(fault || !next || buffered.length || next !== responses);
    try { disconnect(uncertain); } catch { return failed(); }
    if (uncertain) failed();
    socket.destroy();
  }
  socket.on("error", () => close(true));
  socket.once("close", () => close(false));
  socket.once("end", () => close(false));
  socket.on("data", async (chunk: Buffer) => {
    if (closed) return;
    try {
      if (next !== responses || chunk.length + buffered.length > MAX_FRAME + 4) return close(true);
      const bytes = buffered.length ? Buffer.concat([buffered, chunk]) : chunk;
      if (bytes.length < 4) { buffered = Buffer.from(bytes); return; }
      const n = bytes.readUInt32BE(0);
      if (!n || n > MAX_FRAME || bytes.length > n + 4) return close(true);
      if (bytes.length < n + 4) { buffered = Buffer.from(bytes); return; }
      buffered = Buffer.alloc(0);
      const seq = next++;
      const request = parse(seq, bytes.subarray(4));
      if (!seq && request !== binding.role) return close(true);
      const reply = seq === 0 ? binding : handle(request);
      const result = reply instanceof Promise ? await reply : reply;
      if (closed || result instanceof Promise) return close(true);
      const answer = frame(seq, result);
      socket.write(answer, (err) => {
        if (err || responses !== seq) return close(true);
        responses++;
      });
    } catch { close(true); }
  });
  socket.resume();
  return () => ({ hello: next > 0, requests: next, responses, pending: next - responses + Number(buffered.length > 0), closed });
}
