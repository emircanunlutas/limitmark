import { channel } from "node:diagnostics_channel";
import { closeSync, fsync, openSync, write } from "node:fs";
import { performance } from "node:perf_hooks";
import { assertEvidenceSafe } from "../../evidence/redact";
import type { AuditEvent } from "./staging-gateway";
import { finiteConcurrency, type FiniteConcurrencyInput } from "./finite-concurrency";

const auditWriterState = channel("limitmark.gateway.audit.writer");

const ACK_DEADLINE_MS = 10_000;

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
  concurrency?: FiniteConcurrencyInput;
  io?: Callbacks;
  groupCommit?: boolean;
  deadlineMs?: number;
  onFailure?: (reason: Failure) => void;
} = {}) {
  const { io = file, deadlineMs = ACK_DEADLINE_MS, onFailure } = options;
  const limits = finiteConcurrency(options.concurrency);
  if (options.concurrency !== undefined && (!Number.isSafeInteger(deadlineMs) || deadlineMs < 1 || deadlineMs > ACK_DEADLINE_MS)) {
    throw new Error("Invalid finite audit deadline");
  }
  const groupLimit = options.groupCommit ? limits.auditGroup : 1;
  const fd = openSync(path, "wx", 0o600);
  const queue: Pending[] = [];
  let bytes = 0;
  let lastAt = 0;
  let busy = false;
  let failure: Failure | undefined;
  let closeRequested = false;
  let closed = false;
  let deadlineTimer: NodeJS.Timeout | undefined;
  let flushTimer: NodeJS.Timeout | undefined;
  let flushAt = 0;
  let resolveClose!: () => void;
  let rejectClose!: (error: unknown) => void;
  const drained = new Promise<void>((resolve, reject) => { resolveClose = resolve; rejectClose = reject; });

  function report(ackMs?: number) {
    if (auditWriterState.hasSubscribers) auditWriterState.publish({ records: queue.length, bytes, busy, ackMs });
  }

  function fail(reason: Failure) {
    if (failure) return;
    failure = reason;
    clearTimeout(deadlineTimer);
    clearTimeout(flushTimer);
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

  function pump(windowElapsed = false) {
    if (busy) return;
    const head = queue[0];
    if (!head) return closeIfDrained();
    const now = performance.now();
    const remaining = head.deadline - now;
    if (remaining <= 0) {
      fail("deadline");
      return closeIfDrained();
    }
    // One non-sliding window when the descriptor becomes available. Rows that
    // arrived during I/O retain their original deadlines, including that wait.
    const wait = limits.auditFlushMs;
    if (!windowElapsed && !closeRequested && queue.length < groupLimit && wait > 0 && wait < remaining) {
      if (!flushTimer) {
        flushAt = now + wait;
        flushTimer = setTimeout(() => pump(true), wait);
      }
      if (now < flushAt) return;
    }
    let outstanding = Math.min(groupLimit, queue.length);
    if (flushTimer) {
      clearTimeout(flushTimer);
      flushTimer = undefined;
      // An append can run after the cutoff but before the timer callback.
      // Leave those rows charged for the next write, even at the group cap.
      while (outstanding > 1 && queue[outstanding - 1].enqueuedAt >= flushAt) outstanding--;
    }
    busy = true;
    deadlineTimer = setTimeout(() => fail("deadline"), Math.ceil(remaining));

    // Snapshot only the prefix already waiting. Keep it charged to both bounds
    // through fsync. Later arrivals can never share this acknowledgement.
    const data = outstanding === 1 ? head.data : Buffer.concat(queue.slice(0, outstanding).map(row => row.data));

    function acknowledge(reason?: Failure) {
      const pending = queue[0];
      const now = performance.now();
      if (failure || reason || now >= pending.deadline) {
        busy = false;
        if (!failure) fail(reason ?? "deadline");
        return queueMicrotask(pump);
      }
      queue.shift();
      bytes -= pending.data.length;
      outstanding--;
      busy = outstanding > 0;
      pending.resolve();
      report(now - pending.enqueuedAt);
      // Let each HTTP continuation run first. It may enqueue more evidence
      // or latch a failure before the next acknowledgement in this group.
      queueMicrotask(outstanding ? acknowledge : pump);
    }

    function done(reason?: Failure) {
      clearTimeout(deadlineTimer);
      acknowledge(reason);
    }

    function afterWrite(error: Error | null, written: number) {
      if (failure) return done();
      if (error) return done("write");
      if (written !== data.length) return done("short-write");
      if (performance.now() >= head.deadline) return done("deadline");
      try {
        io.fsync(fd, syncError => done(syncError ? "fsync" : undefined));
      } catch {
        done("fsync");
      }
    }

    try {
      io.write(fd, data, afterWrite);
    } catch {
      done("write");
    }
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
          if (queue.length >= limits.auditRecords || bytes + data.length > limits.auditBytes) fail("bound");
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
      pump();
      return drained;
    },
    get status() {
      return { records: queue.length, bytes, failure };
    },
  };
}
