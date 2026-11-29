import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { reconcilePrivateBrowser } from "../lab/defense/private-browser/reconcile";

const runId = "6924111b-0e3f-42da-b5c1-0ffbbb517462";
const fixture = [
  { src: "h", rid: "r1", k: "SENT", scn: "document" },
  { src: "p", rid: "r1", k: "L2_DECIDED", out: "admitted" },
  { src: "b", rid: "r1", k: "BOUNDARY_ADMITTED" },
  { src: "h", rid: "r2", k: "SENT", scn: "other-read" },
  { src: "a", rid: "r1", k: "APP_ADMITTED" },
  { src: "a", rid: "r1", k: "APP_EXECUTED" },
  { src: "p", rid: "r2", k: "L1_REJECTED", reason: "a7.path_not_allowed" },
  { src: "p", rid: "r2", k: "INGRESS_RESPONDED", status: 404 },
  { src: "h", rid: "r1", k: "CLIENT_COMPLETED", result: "response", status: 200, outcome: "proxied" },
  { src: "a", rid: "r1", k: "APP_COMPLETED", status: 200 },
  { src: "p", rid: "r1", k: "INGRESS_RESPONDED", status: 200 },
  { src: "h", rid: "r2", k: "CLIENT_COMPLETED", result: "response", status: 404, outcome: "rejected" },
];
const journal = Buffer.from(fixture.map(row => JSON.stringify(row) + "\n").join(""));
const summary = {
  schema: "private-browser-v1", runId, gitSha: "a".repeat(40),
  complete: true, drained: true, mutations: 0, requests: 2, anomalyTotal: 0,
  journal: { lines: fixture.length, bytes: journal.length, sha256: createHash("sha256").update(journal).digest("hex"), overflow: false },
};
const observations = [{ receipt: runId + ".r1", status: 200 }, { receipt: runId + ".r2", status: 404 }];

test("joins independent client receipts across out-of-order defensive streams", () => {
  assert.deepEqual(reconcilePrivateBrowser(summary, journal, observations).matches, [
    { rid: "r1", scenario: "document", status: 200, decision: "application-response" },
    { rid: "r2", scenario: "other-read", status: 404, decision: "plane-l1-refusal", reason: "a7.path_not_allowed" },
  ]);
});

test("refuses incomplete or changed journals and repeated, unknown, or mismatched observations", () => {
  const changed = Buffer.from(journal);
  changed[0] = 0x20;
  assert.throws(() => reconcilePrivateBrowser(summary, changed, observations), /checksum/);
  assert.throws(() => reconcilePrivateBrowser({ ...summary, complete: false }, journal, observations));
  assert.throws(() => reconcilePrivateBrowser(summary, journal, [observations[0], observations[0]]), /repeated/);
  assert.throws(() => reconcilePrivateBrowser(summary, journal, [{ receipt: runId + ".r3", status: 200 }]), /no matching/);
  assert.throws(() => reconcilePrivateBrowser(summary, journal, [{ ...observations[0], status: 404 }]), /no matching/);
  assert.throws(() => reconcilePrivateBrowser(summary, journal, [{ receipt: "another-run.r1", status: 200 }]), /another run/);
});
