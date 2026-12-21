import assert from "node:assert/strict";
import { fork, spawnSync } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { closeSync, fstatSync, fsyncSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync, writeSync } from "node:fs";
import { get } from "node:https";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { performance } from "node:perf_hooks";
import { test, type TestContext } from "node:test";
import { setImmediate } from "node:timers/promises";
import { encodeInquiryAudit, encodeReadAudit, openGatewayAudit } from "../lab/defense/private-browser/gateway-audit-writer";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const ID = "00000000-0000-0000-0000-000000000001";
const RECEIPT = "00000000-0000-0000-0000-000000000002.r1";
const AT = "2026-12-13T12:00:00.000Z";

function auditPath(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), "cr1-gateway-audit-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  return join(directory, "gateway.jsonl");
}

type PendingIo =
  | { kind: "write"; fd: number; data: Buffer; done: (error: Error | null, bytes: number) => void }
  | { kind: "fsync"; fd: number; done: (error: Error | null) => void };

function controlledIo() {
  let pending: PendingIo | undefined;
  const calls: string[] = [];
  const closed: number[] = [];
  const io = {
    write(fd: number, data: Buffer, done: (error: Error | null, bytes: number) => void) {
      assert.equal(pending, undefined, "filesystem operations overlapped");
      calls.push("write");
      pending = { kind: "write", fd, data, done };
    },
    fsync(fd: number, done: (error: Error | null) => void) {
      assert.equal(pending, undefined, "filesystem operations overlapped");
      calls.push("fsync");
      pending = { kind: "fsync", fd, done };
    },
    close(fd: number) {
      assert.equal(pending, undefined, "closed while filesystem operation was outstanding");
      calls.push("close");
      closed.push(fd);
      closeSync(fd);
    },
  };

  return {
    io, calls, closed,
    async write() {
      if (!pending) await setImmediate();
      assert(pending?.kind === "write", "expected one pending write");
      const { fd, data, done } = pending;
      return {
        data,
        complete(error: Error | null = null, bytes = data.length) {
          pending = undefined;
          assert(fstatSync(fd).isFile());
          done(error, error ? 0 : writeSync(fd, data, 0, bytes));
        },
      };
    },
    async sync() {
      if (!pending) await setImmediate();
      assert(pending?.kind === "fsync", "expected one pending fsync");
      const { fd, done } = pending;
      return {
        fd,
        complete(error: Error | null = null) {
          pending = undefined;
          assert(fstatSync(fd).isFile());
          done(error);
        },
      };
    },
  };
}

function encodeLine(line: string) {
  return JSON.stringify(line) + "\n";
}

function auditClock(t: TestContext) {
  let elapsed = 0;
  t.mock.method(performance, "now", () => elapsed);
  t.mock.timers.enable({ apis: ["setTimeout"] });
  return (ms: number, serviceTimers = true) => {
    elapsed += ms;
    if (serviceTimers) t.mock.timers.tick(ms);
  };
}

test("CR1 audit sinks preserve field order, nulls, newlines and exclusive private files", async t => {
  const readPath = auditPath(t);
  const inquiryPath = auditPath(t);
  const auth = { id: ID, kind: "visitor_authorized", visitor: "reviewer" } as const;
  const response = { id: ID, kind: "ingress_response", status: 200, receipt: RECEIPT } as const;

  assert.equal(encodeReadAudit(auth, AT), '{"at":"2026-12-13T12:00:00.000Z","id":"00000000-0000-0000-0000-000000000001","kind":"visitor_authorized","visitor":"reviewer"}\n');
  assert.equal(encodeInquiryAudit(auth, AT), '{"kind":"visitor_authorized","visitor":"reviewer","gateRef":"gate.00000000-0000-0000-0000-000000000001","receipt":null,"at":"2026-12-13T12:00:00.000Z"}\n');
  assert.equal(encodeInquiryAudit(response, AT), '{"kind":"ingress_response","status":200,"gateRef":"gate.00000000-0000-0000-0000-000000000001","receipt":"00000000-0000-0000-0000-000000000002.r1","at":"2026-12-13T12:00:00.000Z"}\n');

  const read = openGatewayAudit(readPath, encodeReadAudit);
  await Promise.all([read.append(auth), read.append(response)]);
  await read.close();
  const inquiry = openGatewayAudit(inquiryPath, encodeInquiryAudit);
  await Promise.all([inquiry.append(auth), inquiry.append(response)]);
  await inquiry.close();

  for (const [path, encode] of [[readPath, encodeReadAudit], [inquiryPath, encodeInquiryAudit]] as const) {
    if (process.platform !== "win32") assert.equal(statSync(path).mode & 0o777, 0o600);
    const original = readFileSync(path, "utf8");
    const [first, second, end] = original.split("\n");
    assert.equal(end, "");
    const firstAt = JSON.parse(first).at;
    const secondAt = JSON.parse(second).at;
    assert.equal(new Date(firstAt).toISOString(), firstAt);
    assert.equal(new Date(secondAt).toISOString(), secondAt);
    assert(firstAt <= secondAt);
    assert.equal(original, encode(auth, firstAt) + encode(response, secondAt));
    assert.throws(() => openGatewayAudit(path, encode), { code: "EEXIST" });
    assert.equal(readFileSync(path, "utf8"), original);
  }
});

test("CR1 audit holds FIFO acknowledgements behind fsync and drains before closing the descriptor", async t => {
  const path = auditPath(t);
  const trace = controlledIo();
  const writer = openGatewayAudit(path, encodeLine, { io: trace.io });
  const acknowledged: string[] = [];
  const first = writer.append("first").then(() => { acknowledged.push("first"); });
  const second = writer.append("second").then(() => { acknowledged.push("second"); });
  const closing = writer.close();
  assert.equal(writer.status.records, 2);
  assert.equal(writer.status.bytes, Buffer.byteLength('"first"\n"second"\n'));
  const closingAgain = writer.close();

  const firstWrite = await trace.write();
  assert.equal(firstWrite.data.toString(), '"first"\n');
  firstWrite.complete();
  const firstSync = await trace.sync();
  assert.deepEqual(acknowledged, []);
  assert.deepEqual(trace.calls, ["write", "fsync"]);
  firstSync.complete();
  await first;

  const secondWrite = await trace.write();
  assert.equal(secondWrite.data.toString(), '"second"\n');
  secondWrite.complete();
  const secondSync = await trace.sync();
  assert.deepEqual(acknowledged, ["first"]);
  assert.equal(secondSync.fd, firstSync.fd);
  assert.deepEqual(trace.closed, []);
  secondSync.complete();
  await Promise.all([second, closing, closingAgain]);
  assert.deepEqual(acknowledged, ["first", "second"]);
  assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "close"]);
  assert.throws(() => fstatSync(firstSync.fd), { code: "EBADF" });
  assert.equal(readFileSync(path, "utf8"), '"first"\n"second"\n');
  assert.equal(writer.status.records, 0);
  assert.equal(writer.status.bytes, 0);
});

test("group commit snapshots a bounded FIFO prefix and charges it until its own fsync", async t => {
  const path = auditPath(t);
  const trace = controlledIo();
  const writer = openGatewayAudit(path, encodeLine, { io: trace.io, groupCommit: true });
  const acked: string[] = [];
  const append = (s: string) => writer.append(s).then(() => { acked.push(s); });
  const rows = Array.from({ length: 18 }, (_, i) => "row-" + i);
  const pending = rows.map(append);
  const first = await trace.write();
  assert.equal(first.data.toString(), encodeLine(rows[0]));
  first.complete();
  (await trace.sync()).complete();
  await pending[0];
  const group = await trace.write();
  assert.equal(group.data.toString(), rows.slice(1, 17).map(encodeLine).join(""));
  group.complete();
  const barrier = await trace.sync();
  rows.push("late");
  pending.push(append("late"));
  const closing = writer.close();
  await setImmediate();
  assert.deepEqual(acked, rows.slice(0, 1));
  assert.equal(writer.status.records, 18);
  assert.equal(writer.status.bytes, Buffer.byteLength(rows.slice(1).map(encodeLine).join("")));
  barrier.complete();
  const tail = await trace.write();
  assert.deepEqual(acked, rows.slice(0, 17));
  assert.equal(tail.data.toString(), rows.slice(17).map(encodeLine).join(""));
  tail.complete();
  (await trace.sync()).complete();
  await Promise.all([...pending, closing]);
  assert.deepEqual(acked, rows);
  assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "write", "fsync", "close"]);
  assert.equal(readFileSync(path, "utf8"), rows.map(encodeLine).join(""));
  assert.deepEqual(writer.status, { records: 0, bytes: 0, failure: undefined });
});

test("each available batch gets one fixed window and acknowledges only the synced prefix", async t => {
  const tick = auditClock(t);
  const path = auditPath(t);
  const trace = controlledIo();
  const concurrency = { auditFlushMs: 2 };
  const writer = openGatewayAudit(path, encodeLine, { groupCommit: true, concurrency, io: trace.io });
  concurrency.auditFlushMs = 0;
  const acked: string[] = [];
  const append = (line: string) => writer.append(line).then(() => { acked.push(line); });
  const a = append("a");
  tick(1);
  const b = append("b");
  assert.deepEqual(trace.calls, []);
  assert.equal(writer.status.bytes, 8);
  tick(1);
  const first = await trace.write();
  assert.equal(first.data.toString(), '"a"\n"b"\n');
  first.complete();
  const sync = await trace.sync();
  const c = append("c");
  tick(6);
  assert.equal(writer.status.records, 3);
  assert.deepEqual(acked, []);
  sync.complete();
  await Promise.all([a, b]);
  // The tail waited behind the first sync. Its own window can now include
  // another row, without sliding the timer or reusing the first sync.
  await setImmediate();
  tick(1);
  const d = append("d");
  assert.deepEqual(trace.calls, ["write", "fsync"]);
  tick(1);
  const tail = await trace.write();
  assert.equal(tail.data.toString(), '"c"\n"d"\n');
  assert.deepEqual(acked, ["a", "b"]);
  tail.complete();
  const closing = writer.close();
  assert.deepEqual(trace.closed, []);
  (await trace.sync()).complete();
  await Promise.all([c, d, closing]);
  assert.deepEqual(acked, ["a", "b", "c", "d"]);
  assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "close"]);
  assert.equal(readFileSync(path, "utf8"), '"a"\n"b"\n"c"\n"d"\n');
});

for (const [auditFlushMs, auditGroup, arrival] of [[5, 16, 6], [2, 3, 2]] as const) {
  test(`an expired ${auditFlushMs} ms window excludes an arrival at ${arrival} ms before the timer runs`, async t => {
    const tick = auditClock(t);
    const trace = controlledIo();
    const writer = openGatewayAudit(auditPath(t), encodeLine, {
      groupCommit: true, concurrency: { auditFlushMs, auditGroup }, io: trace.io,
    });
    const first = writer.append("a");
    tick(auditFlushMs - 1);
    const inside = writer.append("b");
    tick(arrival - (auditFlushMs - 1), false); // Same turn, monotonic clock advanced.
    const late = writer.append("c");
    assert.deepEqual(trace.calls, ["write"]);
    const batch = await trace.write();
    assert.equal(batch.data.toString(), '"a"\n"b"\n');
    batch.complete();
    const closing = writer.close();
    (await trace.sync()).complete();
    await Promise.all([first, inside]);
    assert.equal(writer.status.records, 1);
    const tail = await trace.write();
    assert.equal(tail.data.toString(), '"c"\n');
    tail.complete();
    (await trace.sync()).complete();
    await Promise.all([late, closing]);
    assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "close"]);
  });
}

test("a full group or close flushes immediately and a cancelled timer cannot flush the next group", async t => {
  const tick = auditClock(t);
  const trace = controlledIo();
  const writer = openGatewayAudit(auditPath(t), encodeLine, {
    groupCommit: true, concurrency: { auditFlushMs: 5, auditGroup: 2 }, io: trace.io,
  });
  const a = writer.append("a");
  tick(2);
  const b = writer.append("b");
  const first = await trace.write();
  assert.equal(first.data.toString(), '"a"\n"b"\n');
  first.complete();
  (await trace.sync()).complete();
  await Promise.all([a, b]);
  const c = writer.append("c");
  tick(3);
  assert.deepEqual(trace.calls, ["write", "fsync"]);
  const closing = writer.close();
  const tail = await trace.write();
  assert.equal(tail.data.toString(), '"c"\n');
  tail.complete();
  (await trace.sync()).complete();
  await Promise.all([c, closing, writer.close()]);
  tick(10_000);
  assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "close"]);
  assert.equal(writer.status.failure, undefined);
});

test("the writer skips a window that would exhaust a queued record's original ACK deadline", async t => {
  const tick = auditClock(t);
  const trace = controlledIo();
  const writer = openGatewayAudit(auditPath(t), encodeLine, {
    groupCommit: true, concurrency: { auditFlushMs: 5, auditGroup: 2 }, io: trace.io, deadlineMs: 10,
  });
  const a = Promise.all([writer.append("a"), writer.append("a2")]);
  (await trace.write()).complete();
  const b = assert.rejects(writer.append("b"), /deadline/);
  tick(5);
  (await trace.sync()).complete();
  await a;
  (await trace.write()).complete();
  const late = await trace.sync();
  tick(5);
  await b;
  const closing = writer.close();
  assert.deepEqual(trace.closed, []);
  late.complete();
  await closing;
  assert.equal(writer.status.failure, "deadline");
});

test("a delayed flush cannot restart the original ACK deadline or revive a failed queue", async t => {
  for (const fault of ["deadline", "bound"] as const) {
    await t.test(fault, async t => {
      const tick = auditClock(t);
      const trace = controlledIo();
      const failures: string[] = [];
      const writer = openGatewayAudit(auditPath(t), encodeLine, {
        groupCommit: true, concurrency: { auditFlushMs: 5 }, io: trace.io,
        onFailure: reason => failures.push(reason),
      });
      const rejected = ["a", "b"].map(row => assert.rejects(writer.append(row), new RegExp(fault)));
      if (fault === "bound") rejected.push(assert.rejects(writer.append("x".repeat(32768)), /bound/));
      tick(10_000);
      await Promise.all(rejected);
      await assert.rejects(writer.append("retry"), new RegExp(fault));
      await writer.close();
      assert.deepEqual(failures, [fault]);
      assert.deepEqual(trace.calls, ["close"]);
      assert.deepEqual(writer.status, { records: 0, bytes: 0, failure: fault });
    });
  }
});

test("without group commit, queued rows keep one write and one fsync each, and only the inquiry launcher opts in", async t => {
  const path = auditPath(t);
  const trace = controlledIo();
  const writer = openGatewayAudit(path, encodeLine, { io: trace.io });
  const rows = ["a", "b", "c"];
  const pending = rows.map(s => writer.append(s));
  for (const row of rows) {
    const next = await trace.write();
    assert.equal(next.data.toString(), encodeLine(row));
    next.complete();
    (await trace.sync()).complete();
  }
  await Promise.all([...pending, writer.close()]);
  assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "write", "fsync", "close"]);
  const source = (file: string) => readFileSync(join(__dirname, "../lab/defense/private-browser", file), "utf8");
  const sinks = (file: string) => source(file).match(/openGatewayAudit\([^;]*?\{[\s\S]*?\}\);/g) ?? [];
  assert.deepEqual(sinks("staging-gateway.ts").map(call => call.includes("groupCommit")), [false], "the read-only CLI keeps per-row syncs");
  assert.deepEqual(sinks("run-customer-journey.ts").map(call => /groupCommit: true/.test(call)), [true], "the finite inquiry launcher opts in");
});

for (const fault of ["write", "short-write", "fsync", "deadline", "bound"] as const) {
  test("group " + fault + " rejects every unacknowledged row and preserves the prior file on restart", async t => {
    const path = auditPath(t);
    const trace = controlledIo();
    const failures: string[] = [];
    const writer = openGatewayAudit(path, encodeLine, {
      io: trace.io, groupCommit: true, deadlineMs: fault === "deadline" ? 500 : undefined,
      onFailure: reason => failures.push(reason),
    });
    const prior = writer.append("prior");
    const rejected = ["second", "third"].map(s => assert.rejects(writer.append(s), new RegExp(fault)));
    (await trace.write()).complete();
    const prefix = await trace.sync();
    fsyncSync(prefix.fd);
    prefix.complete();
    await prior;
    const group = await trace.write();
    assert.equal(group.data.toString(), '"second"\n"third"\n');
    rejected.push(assert.rejects(writer.append("later"), new RegExp(fault)));
    let tail = group.data.toString();
    if (fault === "write") {
      group.complete(Object.assign(new Error("disk full"), { code: "ENOSPC" }));
      tail = "";
    } else if (fault === "short-write") {
      tail = '"second"\n"th';
      group.complete(null, tail.length);
    } else {
      group.complete();
      const sync = await trace.sync();
      if (fault === "fsync") sync.complete(Object.assign(new Error("sync error"), { code: "EIO" }));
      else {
        if (fault === "bound") rejected.push(assert.rejects(writer.append("x".repeat(32768 - 3)), /bound/));
        await Promise.all(rejected);
        const closing = writer.close();
        assert.deepEqual(trace.closed, []);
        sync.complete();
        await closing;
      }
    }
    await Promise.all(rejected);
    await assert.rejects(writer.append("retry"), new RegExp(fault));
    await writer.close();
    assert.deepEqual(failures, [fault]);
    assert.deepEqual(writer.status, { records: 0, bytes: 0, failure: fault });
    assert.deepEqual(trace.calls, ["write", "fsync", "write", ...(["write", "short-write"].includes(fault) ? [] : ["fsync"]), "close"]);
    // Even a complete line in a failed group is not an acknowledgement.
    assert.throws(() => openGatewayAudit(path, encodeLine, { groupCommit: true }), { code: "EEXIST" });
    assert.equal(readFileSync(path, "utf8"), encodeLine("prior") + tail);
    const next = auditPath(t);
    const recovered = openGatewayAudit(next, encodeLine, { groupCommit: true });
    await Promise.all(["a", "b", "c"].map(s => recovered.append(s)));
    await recovered.close();
    assert.equal(readFileSync(next, "utf8"), '"a"\n"b"\n"c"\n');
  });
}

for (const phase of ["write", "fsync"] as const) {
  test("a synchronous " + phase + " exception latches the writer and releases the descriptor", async t => {
    const trace = controlledIo();
    const writer = openGatewayAudit(auditPath(t), encodeLine, {
      groupCommit: true,
      io: { ...trace.io, [phase]() { throw new Error("injected " + phase); } },
    });
    const failed = assert.rejects(writer.append("failed"), new RegExp(phase));
    if (phase === "fsync") (await trace.write()).complete();
    await failed;
    await assert.rejects(writer.append("later"), new RegExp(phase));
    await writer.close();
    assert.equal(trace.closed.length, 1);
  });
}

test("a failed enqueue from an acknowledgement continuation stops the rest of a synced group", async t => {
  const trace = controlledIo();
  const writer = openGatewayAudit(auditPath(t), encodeLine, { io: trace.io, groupCommit: true });
  const first = writer.append("first");
  const second = writer.append("second").then(() => assert.rejects(writer.append("x".repeat(32768)), /bound/));
  const third = assert.rejects(writer.append("third"), /bound/);
  (await trace.write()).complete();
  (await trace.sync()).complete();
  await first;
  (await trace.write()).complete();
  (await trace.sync()).complete();
  await Promise.all([second, third]);
  await writer.close();
  assert.deepEqual(trace.calls, ["write", "fsync", "write", "fsync", "close"]);
});

for (const [failure, errorCode] of [["write", "ENOSPC"], ["write", "EFBIG"], ["short-write"], ["fsync", "EIO"]] as const) {
  test("CR1 audit fails the current and queued records after " + (errorCode ?? failure), async t => {
    const path = auditPath(t);
    const trace = controlledIo();
    const failures: string[] = [];
    const writer = openGatewayAudit(path, encodeLine, { io: trace.io, onFailure: reason => failures.push(reason) });
    const first = assert.rejects(writer.append("first"));
    const second = assert.rejects(writer.append("second"));
    const error = Object.assign(new Error("test filesystem fault"), { code: errorCode });
    const write = await trace.write();
    if (failure === "write") {
      write.complete(error);
    } else if (failure === "short-write") {
      write.complete(null, 3);
    } else {
      write.complete();
      (await trace.sync()).complete(error);
    }
    await Promise.all([first, second]);
    await assert.rejects(writer.append("later"));
    await writer.close();
    assert.equal(writer.status.failure, failure);
    assert.deepEqual(failures, [failure]);
    assert.equal(writer.status.records, 0);
    assert.equal(writer.status.bytes, 0);
    assert.deepEqual(trace.calls, failure === "fsync" ? ["write", "fsync", "close"] : ["write", "close"]);
    const bytes = readFileSync(path, "utf8");
    assert.equal(bytes, failure === "write" ? "" : failure === "short-write" ? '"fi' : '"first"\n');
  });
}

for (const phase of ["write", "fsync"] as const) {
  test("CR1 audit rejects late " + phase + " completion after the acknowledgement deadline", async t => {
    const trace = controlledIo();
    const failures: string[] = [];
    const writer = openGatewayAudit(auditPath(t), encodeLine, {
      io: trace.io, deadlineMs: 250, onFailure: reason => failures.push(reason),
    });
    const first = assert.rejects(writer.append("first"));
    const second = assert.rejects(writer.append("second"));
    const write = await trace.write();
    if (phase === "fsync") write.complete();
    const pinned = phase === "write" ? write : await trace.sync();
    await Promise.all([first, second]);
    assert.deepEqual(failures, ["deadline"]);
    assert.equal(writer.status.failure, "deadline");

    const closing = writer.close();
    let closed = false;
    void closing.then(() => { closed = true; });
    await setImmediate();
    assert.equal(closed, false);
    assert.deepEqual(trace.closed, []);
    await assert.rejects(writer.append("later"));

    // The physical operation can still complete. Closing or starting another operation had to wait.
    pinned.complete();
    await closing;
    assert.equal(writer.status.failure, "deadline");
    assert.deepEqual(failures, ["deadline"]);
    assert.deepEqual(trace.calls, phase === "write" ? ["write", "close"] : ["write", "fsync", "close"]);
  });
}

test("CR1 inquiry redaction runs at enqueue and fails the pending acknowledgements without appending the rejected row", async t => {
  const path = auditPath(t);
  const trace = controlledIo();
  const writer = openGatewayAudit(path, encodeInquiryAudit, { io: trace.io });
  const first = assert.rejects(writer.append({ id: ID, kind: "visitor_denied", status: 401 }));
  const write = await trace.write();
  write.complete();
  const sync = await trace.sync();

  const violation = writer.append({ id: ID, kind: "visitor_authorized", visitor: "redaction-fixture@example.invalid" });
  assert.equal(writer.status.failure, "encode", "scanner must run before the active sync completes");
  await Promise.all([first, assert.rejects(violation)]);
  await assert.rejects(writer.append({ id: ID, kind: "visitor_denied", status: 401 }));
  const closing = writer.close();
  sync.complete();
  await closing;
  assert.deepEqual(trace.calls, ["write", "fsync", "close"]);
  assert.equal(readFileSync(path, "utf8"), write.data.toString());
  assert(!readFileSync(path, "utf8").includes("example.invalid"));
});

test("CR1 audit rejects and latches append after close without reopening", async t => {
  const path = auditPath(t);
  const trace = controlledIo();
  const failures: string[] = [];
  const writer = openGatewayAudit(path, encodeLine, { io: trace.io, onFailure: reason => failures.push(reason) });
  await writer.close();
  await assert.rejects(writer.append("late"));
  await assert.rejects(writer.append("later"));
  assert.equal(writer.status.failure, "closed");
  assert.deepEqual(failures, ["closed"]);
  assert.deepEqual(trace.calls, ["close"]);
  assert.equal(readFileSync(path, "utf8"), "");
});

test("CR1 audit timestamps reflect enqueue order when wall time steps backwards", async t => {
  const parseAt = Date.parse(AT);
  t.mock.timers.enable({ apis: ["Date"], now: parseAt });
  const trace = controlledIo();
  const path = auditPath(t);
  const writer = openGatewayAudit(path, encodeReadAudit, { io: trace.io });
  const first = writer.append({ id: ID, kind: "visitor_authorized", visitor: "reviewer" });
  t.mock.timers.setTime(parseAt - 1000);
  const second = writer.append({ id: ID, kind: "ingress_response", status: 200, receipt: RECEIPT });

  t.mock.timers.setTime(parseAt + 1000);
  const firstWrite = await trace.write();
  firstWrite.complete();
  (await trace.sync()).complete();
  await first;
  (await trace.write()).complete();
  (await trace.sync()).complete();
  await second;
  await writer.close();
  const rows = readFileSync(path, "utf8").trimEnd().split("\n").map(line => JSON.parse(line));
  assert.deepEqual(rows.map(row => row.at), [AT, AT]);
});

for (const [dimension, count, payload] of [["count", 88, "row"], ["bytes", 1, "a".repeat(32 * 1024 - 3)]] as const) {
  test("CR1 writer latches if its " + dimension + " bound is exceeded", async t => {
    const trace = controlledIo();
    const writer = openGatewayAudit(auditPath(t), encodeLine, { io: trace.io });
    const earlier = [];
    for (let index = 0; index < count; index++) earlier.push(assert.rejects(writer.append(payload)));
    assert.equal(writer.status.records, count);
    assert(writer.status.bytes <= 32 * 1024);

    const overflow = assert.rejects(writer.append("overflow"));
    await Promise.all([...earlier, overflow]);
    assert.equal(writer.status.failure, "bound");
    const closing = writer.close();
    (await trace.write()).complete();
    await closing;
    assert.deepEqual(trace.calls, ["write", "close"]);
  });
}

async function openPort() {
  const socket = createTcpServer();
  socket.listen(0, "127.0.0.1");
  await once(socket, "listening");
  const address = socket.address();
  assert(address && typeof address !== "string");
  await new Promise<void>((resolve, reject) => socket.close(error => error ? reject(error) : resolve()));
  return address.port;
}

test("CR1 gateway CLI drains under SIGTERM, closes the audit descriptor, and refuses to restart on the same file", { timeout: 15_000 }, async t => {
  const path = auditPath(t);
  const directory = dirname(path);
  const tls = syntheticTlsCertificate();
  for (const name of ["browser", "gateway"]) {
    writeFileSync(join(directory, name + ".crt"), tls.cert);
    writeFileSync(join(directory, name + ".key"), tls.key, { mode: 0o600 });
  }
  writeFileSync(join(directory, "ingress-ca.crt"), tls.cert);
  const visitors = join(directory, "visitors.json");
  writeFileSync(visitors, JSON.stringify({ reviewer: "0".repeat(64) }));
  const gate = join(directory, "defer-fsync.cjs");
  writeFileSync(gate, [
    'const fs = require("node:fs");',
    'const { syncBuiltinESMExports } = require("node:module");',
    'const { fsync, closeSync } = fs;',
    'let auditFd;',
    'process.prependListener("SIGTERM", () => process.send("signal"));',
    'fs.fsync = (fd, callback) => {',
    '  auditFd = fd;',
    '  process.send("pending");',
    '  function receive(message) {',
    '    if (message === "emit-signal") process.emit("SIGTERM", "SIGTERM");',
    '    if (message !== "release") return;',
    '    process.off("message", receive);',
    '    fsync(fd, error => { process.send("synced"); callback(error); });',
    '  }',
    '  process.on("message", receive);',
    '};',
    'fs.closeSync = fd => { closeSync(fd); if (fd === auditFd) process.send("closed"); };',
    'syncBuiltinESMExports();',
  ].join("\n"));

  const port = await openPort();
  const ingressPort = port === 65535 ? 65534 : port + 1;
  const cli = "lab/defense/private-browser/staging-gateway.ts";
  const args = [String(port), String(ingressPort), directory, visitors, path];
  const child = fork(cli, args, { execArgv: ["--import", "tsx", "--require", gate], stdio: ["ignore", "pipe", "pipe", "ipc"] });
  t.after(() => { if (child.exitCode === null) child.kill("SIGKILL"); });
  const exit = once(child, "exit");
  child.stderr!.setEncoding("utf8").resume();
  let stderr = "";
  child.stderr!.on("data", chunk => { stderr += chunk; });
  const messages: unknown[] = [];
  const inbox = new EventEmitter();
  child.on("message", message => { messages.push(message); inbox.emit("updated"); });
  async function seen(message: string) {
    while (!messages.includes(message)) await Promise.race([
      once(inbox, "updated"),
      exit.then(() => { throw new Error("gateway exited before " + message + ": " + stderr); }),
    ]);
  }

  child.stdout!.setEncoding("utf8");
  const ready = new Promise<void>(resolve => {
    let output = "";
    child.stdout!.on("data", chunk => {
      output += chunk;
      if (output.includes("Staging gateway ready")) resolve();
    });
  });
  await Promise.race([ready, exit.then(() => { throw new Error("gateway failed to listen: " + stderr); })]);

  const request = get({ hostname: "127.0.0.1", port, ca: tls.cert, agent: false });
  t.after(() => { request.destroy(); });
  let responseStarted = false;
  request.on("response", () => { responseStarted = true; });
  const response = once(request, "response").then(async ([value]) => {
    value.resume();
    await once(value, "end");
    return value.statusCode;
  });
  await seen("pending");
  if (process.platform === "win32") child.send("emit-signal");
  else assert(child.kill("SIGTERM"));
  await seen("signal");
  assert.equal(responseStarted, false);
  assert.equal(child.exitCode, null);

  child.send("release");
  assert.equal(await response, 401);
  assert.deepEqual(await exit, [0, null]);
  assert.deepEqual(messages, ["pending", "signal", "synced", "closed"]);
  const contents = readFileSync(path, "utf8");
  const [line, end] = contents.split("\n");
  assert.equal(end, "");
  const row = JSON.parse(line);
  assert.equal(contents, encodeReadAudit({ id: row.id, kind: "visitor_denied", status: 401 }, row.at));

  const restart = fork(cli, args, { execArgv: ["--import", "tsx"], stdio: ["ignore", "ignore", "pipe", "ipc"] });
  t.after(() => { if (restart.exitCode === null) restart.kill("SIGKILL"); });
  let restartError = "";
  restart.stderr!.setEncoding("utf8").on("data", chunk => { restartError += chunk; });
  const [exitCode, signal] = await once(restart, "close");
  assert.equal(signal, null);
  assert.equal(exitCode, 1);
  assert.match(restartError, /EEXIST/);
  assert.equal(readFileSync(path, "utf8"), contents);
});

test("CR1 audit bytes pass unchanged closeout readers and a short-write tail remains rejected", async t => {
  const python = ["python3", "python", "py"].find(command => {
    const version = spawnSync(command, ["--version"], { encoding: "utf8" });
    return version.status === 0 && /^Python 3\./.test(version.stdout);
  });
  if (!python) return t.skip("Python 3 unavailable for the existing closeout readers");

  const completePath = auditPath(t);
  const tornPath = auditPath(t);
  const complete = openGatewayAudit(completePath, encodeReadAudit);
  await Promise.all([
    complete.append({ id: ID, kind: "visitor_authorized", visitor: "reviewer" }),
    complete.append({ id: ID, kind: "gateway_queued" }),
    complete.append({ id: ID, kind: "ingress_response", status: 200, receipt: RECEIPT }),
    complete.append({ id: ID, kind: "delivery_finished" }),
  ]);
  await complete.close();

  const trace = controlledIo();
  const torn = openGatewayAudit(tornPath, encodeReadAudit, { io: trace.io });
  const rejected = assert.rejects(torn.append({ id: ID, kind: "visitor_denied", status: 401 }));
  const write = await trace.write();
  write.complete(null, write.data.length - 1);
  await rejected;
  await torn.close();

  const checked = spawnSync(python, ["-B", "-c", [
    "from pathlib import Path",
    "from runpy import run_path",
    "from sys import argv",
    "good, torn = map(Path, argv[1:])",
    'convert = run_path("lab/qualification/p32r/observability/convert.py")',
    'reconcile = run_path("lab/qualification/p32r/tools/reconcile.py")',
    'metrics = convert["Metrics"]("fixture", "historical", "closeout")',
    'gateway = lambda target, file: convert["gateway_window"](target, file, {})',
    'assert convert["collect"](metrics, "gateway", lambda target: gateway(target, good))',
    'assert "source_ok" in "".join(metrics.exposition())',
    'receipts, counts = reconcile["gateway"](good, {})',
    'assert list(receipts.values()) == [200]',
    'assert counts["eventCounts"]["delivery_finished"] == 1',
    'metrics = convert["Metrics"]("fixture", "historical", "closeout")',
    'assert not convert["collect"](metrics, "gateway", lambda target: gateway(target, torn))',
    'assert "p32r_gateway_events" not in "".join(metrics.exposition())',
    'try:',
    '    reconcile["gateway"](torn, {})',
    'except ValueError as error:',
    '    assert "incomplete line" in str(error)',
    'else:',
    '    raise AssertionError("reconciler accepted a torn line")',
  ].join("\n"), completePath, tornPath], { encoding: "utf8" });
  assert.equal(checked.status, 0, checked.stderr || String(checked.error));
});
