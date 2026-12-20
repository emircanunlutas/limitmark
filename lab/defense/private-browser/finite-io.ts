/** Optional I/O threads for the replay owners. The only mutable replay store stays on the owner's main thread. */
import { Socket } from "node:net";
import { join } from "node:path";
import { Worker, isMainThread, parentPort, workerData } from "node:worker_threads";
import { REPOSITORY_ROOT } from "../../evidence/manifest";
import { serveAuthority, type FiniteBinding, type WireCounters } from "./finite-wire";

type Binding = Omit<FiniteBinding, "worker">;
type Work = Binding & { workers: readonly number[] };
type Command = { worker: number; serial: number; input: unknown };
type Response = { worker: number; serial: number; result: unknown };
type Message = { kind: "ready" } | { kind: "closed"; worker: number; counters: WireCounters } | ({ kind: "operation" } & Command);

function check(test: unknown): asserts test {
  if (!test) throw new Error("Invalid finite I/O binding");
}

function serve({ workers, generation, role, profile }: Work) {
  const port = parentPort;
  check(port && role !== "plane");
  const pending = new Map<number, { serial: number; resolve(result: unknown): void }>();
  port.on("message", ({ worker, serial, result }: Response) => {
    const waiter = pending.get(worker);
    check(waiter && serial === waiter.serial);
    pending.delete(worker);
    waiter.resolve(result);
  });
  const post = (message: Message) => port.postMessage(message);
  for (const worker of workers) {
    const socket = new Socket({ fd: 4 + worker, readable: true, writable: true });
    let serial = 0;
    const report = serveAuthority(socket, { worker, role, generation, profile }, input => {
      check(!pending.has(worker) && Number.isSafeInteger(++serial));
      return new Promise(resolve => {
        pending.set(worker, { serial, resolve });
        post({ kind: "operation", worker, serial, input });
      });
    }, fault => {
      check(!fault && !pending.has(worker));
      post({ kind: "closed", worker, counters: report() });
    }, () => { throw new Error("Finite I/O lost"); });
  }
  post({ kind: "ready" });
}
if (!isMainThread) serve(workerData as Work);

/** One fixed set of worker descriptors per thread. A reply is always specific to its original pipe and serial. */
export function startReplayIo(
  binding: Binding,
  operation: (worker: number, input: unknown) => unknown,
  closed: (worker: number, counters: WireCounters) => void,
  ready: () => void, fatal: () => never,
) {
  const { groups, tiers: { replayIoThreads: count } } = binding.profile;
  check(isMainThread && count > 0 && binding.role !== "plane");
  let online = 0;
  for (let index = 0; index < count; index++) {
    const workers: number[] = [];
    for (let k = index; k < groups; k += count) workers.push(k);
    const last = new Map(workers.map(worker => [worker, 0]));
    const thread = new Worker(join(REPOSITORY_ROOT, "lab/defense/private-browser/finite-io.ts"), {
      execArgv: ["--require", "tsx/cjs"], workerData: { ...binding, workers } satisfies Work,
      env: { NODE_ENV: "production", NEXT_TELEMETRY_DISABLED: "1" },
    });
    let active = false;
    thread.once("error", fatal);
    thread.once("exit", fatal);
    thread.on("message", (message: Message) => {
      try {
        if (message.kind === "ready" && !active) {
          active = true;
          if (++online === count) ready();
        } else if (message.kind === "operation" && active) {
          const { worker, serial, input } = message;
          const previous = last.get(worker);
          check(previous !== undefined && Number.isSafeInteger(serial) && serial === previous + 1);
          last.set(worker, serial);
          const result = operation(worker, input);
          thread.postMessage({ worker, serial, result } satisfies Response);
        } else if (message.kind === "closed" && active) {
          const { worker, counters } = message;
          const previous = last.get(worker);
          check(previous !== undefined && counters.requests === previous + 1 && last.delete(worker));
          closed(worker, counters);
        } else fatal();
      } catch { fatal(); }
    });
  }
}
