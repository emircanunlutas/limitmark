// CR1 acceptance test for the writer acknowledgement deadline (contract C-5).
// Kills W10b: an I/O completion that runs after the acknowledgement deadline but before the deadline timer
// (both due in one stalled loop turn) must not produce a positive acknowledgement (C-5).
import assert from "node:assert/strict";
import { closeSync, mkdtempSync, rmSync, writeSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { openGatewayAudit } from "../lab/defense/private-browser/gateway-audit-writer";

for (const phase of ["write", "fsync"] as const) {
  test("CR1 acceptance W1: a " + phase + " completion delivered after the deadline in a stalled loop turn is not acknowledged", async t => {
    const directory = mkdtempSync(join(tmpdir(), "cr1-r2-writer-"));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    let pendingWrite: (() => void) | undefined;
    let pendingSync: (() => void) | undefined;
    const failures: string[] = [];
    const writer = openGatewayAudit(join(directory, "gateway.jsonl"), (line: string) => line + "\n", {
      // Wide enough that scheduling delay between enqueue and submission cannot already exhaust it.
      deadlineMs: 250,
      onFailure: reason => failures.push(reason),
      io: {
        write(fd, data, done) { pendingWrite = () => done(null, writeSync(fd, data)); },
        fsync(fd, done) { pendingSync = () => done(null); },
        close: closeSync,
      },
    });
    let outcome = "pending";
    void writer.append("row").then(() => { outcome = "acknowledged"; }, () => { outcome = "rejected"; });
    await setImmediate();
    if (phase === "fsync") {
      pendingWrite!();
      await setImmediate();
    }
    // The loop is blocked past the deadline; the completion then runs before the deadline timer can.
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
    if (phase === "write") pendingWrite!();
    else pendingSync!();
    await setImmediate();
    await setImmediate();
    assert.equal(outcome, "rejected");
    assert.deepEqual(failures, ["deadline"]);
    await writer.close();
  });
}
