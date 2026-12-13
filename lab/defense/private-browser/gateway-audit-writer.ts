import { channel } from "node:diagnostics_channel";
import { closeSync, fsync, openSync, write } from "node:fs";
import { performance } from "node:perf_hooks";
import { assertEvidenceSafe } from "../../evidence/redact";
import type { AuditEvent } from "./staging-gateway";

const auditWriterState = channel("limitmark.gateway.audit.writer");

const ACK_DEADLINE_MS = 10_000;
const MAX_RECORDS = 88;
const MAX_BYTES = 32 * 1024;

type Failure = "write" | "short-write" | "fsync" | "deadline" | "closed" | "encode" | "bound" | "close";
type Callbacks = {
  write: (fd: number, bytes: Buffer, done: (error: Error | null, written: number) => void) => void;
  fsync: (fd: number, done: (error: Error | null) => void) => void;
  close: (fd: number) => void;
};
type Pending = {
  data: Buffer;
  enqueuedAt: number;
  deadline: number;
  resolve: () => void;
  reject: (error: Error) => void;
};

const file: Callbacks = {
  write: (fd, bytes, done) => write(fd, bytes, 0, bytes.length, null, done),
  fsync,
  close: closeSync,
};

export function encodeReadAudit(event: AuditEvent, at: string) {
  return JSON.stringify({ at, ...event }) + "\n";
}

export function encodeInquiryAudit({ id, receipt, ...event }: AuditEvent, at: string) {
  const row = { ...event, gateRef: "gate." + id, receipt: receipt ?? null, at };
  assertEvidenceSafe(row);
  return JSON.stringify(row) + "\n";
}

export function openGatewayAudit<Event>(path: string, encode: (event: Event, at: string) => string, options: {
  io?: Callbacks;
  deadlineMs?: number;
  onFailure?: (reason: Failure) => void;
} = {}) {
  const { io = file, deadlineMs = ACK_DEADLINE_MS, onFailure } = options;
  const fd = openSync(path, "wx", 0o600);
  const queue: Pending[] = [];
  let bytes = 0;
  let lastAt = 0;
  let busy = false;
  let failure: Failure | undefined;
  let closeRequested = false;
  let closed = false;
  let timer: NodeJS.Timeout | undefined;
  let resolveClose!: () => void;
  let rejectClose!: (error: unknown) => void;
  const drained = new Promise<void>((resolve, reject) => { resolveClose = resolve; rejectClose = reject; });

  function report(ackMs?: number) {
    if (auditWriterState.hasSubscribers) auditWriterState.publish({ records: queue.length, bytes, busy, ackMs });
  }

  function fail(reason: Failure) {
    if (failure) return;
    failure = reason;
    clearTimeout(timer);
    const error = new Error("Gateway audit failed: " + reason);
    for (const pending of queue.splice(0)) pending.reject(error);
    bytes = 0;
    report();
    onFailure?.(reason);
  }

  function closeIfDrained() {
    if (!closeRequested || busy || queue.length || closed) return;
    closed = true;
    try {
      io.close(fd);
      resolveClose();
    } catch (error) {
      fail("close");
      rejectClose(error);
    }
  }

  function pump() {
    if (busy) return;
    const head = queue[0];
    if (!head) return closeIfDrained();
    const remaining = head.deadline - performance.now();
    if (remaining <= 0) {
      fail("deadline");
      return closeIfDrained();
    }
    busy = true;
    timer = setTimeout(() => fail("deadline"), Math.ceil(remaining));

    function done(reason?: Failure) {
      clearTimeout(timer);
      busy = false;
      if (!failure) {
        if (reason || performance.now() >= head.deadline) fail(reason ?? "deadline");
        else {
          queue.shift();
          bytes -= head.data.length;
          report(performance.now() - head.enqueuedAt);
          head.resolve();
        }
      }
      // Let the acknowledged HTTP state transition run before beginning another record.
      queueMicrotask(pump);
    }

    io.write(fd, head.data, (error, written) => {
      if (failure) return done();
      if (error) return done("write");
      if (written !== head.data.length) return done("short-write");
      if (performance.now() >= head.deadline) return done("deadline");
      io.fsync(fd, syncError => done(syncError ? "fsync" : undefined));
    });
  }

  return {
    append(event: Event): Promise<void> {
      if (closeRequested) fail("closed");
      if (!failure) {
        const enqueuedAt = performance.now();
        const deadline = enqueuedAt + deadlineMs;
        let data: Buffer | undefined;
        try {
          lastAt = Math.max(lastAt, Date.now());
          data = Buffer.from(encode(event, new Date(lastAt).toISOString()));
        } catch {
          fail("encode");
        }
        if (data) {
          if (queue.length >= MAX_RECORDS || bytes + data.length > MAX_BYTES) fail("bound");
          else return new Promise((resolve, reject) => {
            queue.push({ data, enqueuedAt, deadline, resolve, reject });
            bytes += data.length;
            report();
            pump();
          });
        }
      }
      return Promise.reject(new Error("Gateway audit failed: " + failure));
    },
    close(): Promise<void> {
      closeRequested = true;
      closeIfDrained();
      return drained;
    },
    get status() {
      return { records: queue.length, bytes, failure };
    },
  };
}
