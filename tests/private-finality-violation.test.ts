import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { recordFinalityViolation, VIOLATION_MARKER } from "../lab/defense/private-browser/finality-violation";

test("a bounded violation latch survives pruned segments and runtime replacement without overwriting provenance", () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-finality-latch-"));
  const firstRuntime = "12345678-0000-4000-8000-000000000000";
  const laterRuntime = "87654321-0000-4000-8000-000000000000";
  const first = { seq: 1, name: "20261201T000000Z-12345678-000001", runId: "11111111-0000-4000-8000-000000000000" };
  try {
    mkdirSync(path.join(root, "segments"));
    // A finality violation of a segment already pruned must still remain observable after fail-stop/restart.
    assert.equal(recordFinalityViolation(root, firstRuntime, first), true);
    const bytes = readFileSync(path.join(root, VIOLATION_MARKER));
    assert.equal(JSON.parse(bytes.toString()).runtime.runId, firstRuntime);
    const later = { seq: 2, name: "20261201T000000Z-87654321-000002", runId: "22222222-0000-4000-8000-000000000000" };
    const directory = path.join(root, "segments", later.name);
    mkdirSync(directory);
    assert.equal(recordFinalityViolation(root, laterRuntime, later), true);
    assert.deepEqual(readFileSync(path.join(root, VIOLATION_MARKER)), bytes);
    assert.equal(JSON.parse(readFileSync(path.join(directory, VIOLATION_MARKER), "utf8")).runtime.runId, laterRuntime);
    // Operational status replacement never clears the root latch.
    writeFileSync(path.join(root, "status.json"), JSON.stringify({ state: "running", runtime: { runId: laterRuntime } }));
    assert.deepEqual(readFileSync(path.join(root, VIOLATION_MARKER)), bytes);
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("latch write failure does not throw through the runtime fail-stop callback", () => {
  assert.equal(recordFinalityViolation(path.join(tmpdir(), "lm-finality-parent-does-not-exist", "child"),
    "12345678-0000-4000-8000-000000000000", { seq: 1, name: "", runId: "" }), false);
});

test("producer-only violation counters latch an incident without inventing an affected segment", () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-finality-counter-latch-"));
  try {
    assert.equal(recordFinalityViolation(root, "12345678-0000-4000-8000-000000000000", null), true);
    const marker = JSON.parse(readFileSync(path.join(root, VIOLATION_MARKER), "utf8"));
    assert.equal(marker.segment, null);
    assert.equal(marker.runId, "");
    assert.equal(marker.source, "producer-counter");
  } finally { rmSync(root, { recursive: true, force: true }); }
});
