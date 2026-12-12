import assert from "node:assert/strict";
import test from "node:test";
import { reconcileInquiryAttribution } from "../lab/defense/private-browser/inquiry-recovery";

const runId = "00000000-0000-4000-8000-000000000001";
const inquiryRef = "inquiry.00000000-0000-4000-8000-000000000002";
const boundaryTag = "BA_hop-prooftag1";
const commit = { runId, inquiryRef, boundaryTag, auditEventRef: "inquiry-event.00000000-0000-4000-8000-000000000003" };
const event = { src: "a", k: "APP_MUTATED", rid: "r1", inquiryRef, ba: boundaryTag };

test("matches the original inquiry and hop tag and retains duplicate and unmatched observations", () => {
  const journal = Buffer.from([
    event, event, { ...event, rid: "r2", ba: "BA_hop-prooftag2" }, { ...event, rid: "r3", k: "APP_EXECUTED" },
  ].map(row => JSON.stringify(row) + "\n").join(""));
  const recovered = reconcileInquiryAttribution([commit], runId, journal);
  assert.deepEqual(recovered.commits, [{ ...commit, observedMutationRows: ["r1", "r1"] }]);
  assert.deepEqual(recovered.unmatchedMutationRows, [{ inquiryRef, boundaryTag: "BA_hop-prooftag2", rid: "r2" }]);
  assert.deepEqual(reconcileInquiryAttribution([commit], runId, journal), recovered);
});

test("an incomplete last line supplies no observation even when it parses as JSON", () => {
  const recovered = reconcileInquiryAttribution([commit], runId, Buffer.from(JSON.stringify(event)));
  assert.equal(recovered.partialTail, true);
  assert.deepEqual(recovered.commits, [{ ...commit, observedMutationRows: [] }]);
  assert.deepEqual(recovered.unmatchedMutationRows, []);
});

test("refuses malformed complete rows and commits outside the selected run", () => {
  assert.throws(() => reconcileInquiryAttribution([commit], runId, Buffer.from(JSON.stringify({ ...event, ba: null }) + "\n")),
    /Invalid inquiry mutation journal row/);
  assert.throws(() => reconcileInquiryAttribution([commit], "00000000-0000-4000-8000-000000000004", Buffer.alloc(0)),
    /outside the selected run/);
});
