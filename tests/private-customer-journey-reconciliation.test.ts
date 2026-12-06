import assert from "node:assert/strict";
import test from "node:test";
import { reconcileInquiries } from "../lab/defense/private-browser/inquiry-reconciliation";

const A = "6d4b1f0e-3f5a-4c1e-9a7b-0d2c4e6f8a01";
const B = "7e5c2a1f-4a6b-4d2f-8b8c-1e3d5f7a9b02";
const C = "8f6d3b2a-5b7c-4e3a-9c9d-2f4e6a8bac03";
const set = (...ids: string[]) => new Set(ids);

test("each inquiry created during the run is matched to exactly one APP_MUTATED event", () => {
  assert.deepEqual(reconcileInquiries(set(A), set(A, B, C), [C, B]), {
    status: "reconciled", baseline: 1, created: 2, evidenced: 2, unattributed: [], unpersisted: [], repeated: [], unidentified: 0, removed: 0,
  });
  // An identical retry confirms the existing inquiry without a new row or a second APP_MUTATED event.
  assert.equal(reconcileInquiries(set(A), set(A), []).status, "reconciled");
});

test("a commit without APP_MUTATED evidence is reported, not silently counted as complete", () => {
  // The lost COMMIT acknowledgement and the app crash after COMMIT both leave this state.
  const result = reconcileInquiries(set(), set(B), []);
  assert.equal(result.status, "mismatch");
  assert.equal(result.created, 1);
  assert.equal(result.evidenced, 0);
  assert.deepEqual(result.unattributed, ["inquiry." + B]);
  assert.deepEqual(reconcileInquiries(set(A), set(A, B, C), [B]).unattributed, ["inquiry." + C]);
});

test("evidence that names no inquiry created during the run is a mismatch", () => {
  assert.deepEqual(reconcileInquiries(set(), set(), [B]).unpersisted, ["inquiry." + B]);
  const preExisting = reconcileInquiries(set(A), set(A), [A]);
  assert.equal(preExisting.status, "mismatch");
  assert.deepEqual(preExisting.unpersisted, ["inquiry." + A]);
});

test("repeated, unidentified and removed evidence each fail reconciliation", () => {
  const repeated = reconcileInquiries(set(), set(B), [B, B]);
  assert.equal(repeated.status, "mismatch");
  assert.deepEqual(repeated.repeated, ["inquiry." + B]);
  assert.equal(repeated.evidenced, 2);
  const unidentified = reconcileInquiries(set(), set(B), [B, undefined]);
  assert.equal(unidentified.status, "mismatch");
  assert.equal(unidentified.unidentified, 1);
  const removed = reconcileInquiries(set(A, B), set(B), []);
  assert.equal(removed.status, "mismatch");
  assert.equal(removed.removed, 1);
});

test("an unreadable final database state is unavailable, never reconciled", () => {
  assert.deepEqual(reconcileInquiries(set(A), null, [B]), {
    status: "unavailable", baseline: 1, created: null, evidenced: 1, unattributed: [], unpersisted: [], repeated: [], unidentified: 0, removed: 0,
  });
});
