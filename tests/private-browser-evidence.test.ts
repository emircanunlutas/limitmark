import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { reconcilePrivateBrowser } from "../lab/defense/private-browser/reconcile";

const runId = "6924111b-0e3f-42da-b5c1-0ffbbb517462";
type Row = Record<string, unknown>;
// The complete lifecycles of a proxied read (r1) and an L1 route refusal (r2), with the sources interleaved as they arrive.
const fixture: Row[] = [
  { src: "h", rid: "r1", k: "SENT", scn: "document" },
  { src: "p", rid: "r1", seq: 1, k: "INGRESS_ACCEPTED" },
  { src: "p", rid: "r1", seq: 2, k: "L1_ENTERED" },
  { src: "p", rid: "r1", seq: 3, k: "L1_PASSED" },
  { src: "p", rid: "r1", seq: 4, k: "L2_ENTERED" },
  { src: "p", rid: "r1", seq: 5, k: "L2_DECIDED", out: "admitted" },
  { src: "p", rid: "r1", seq: 6, k: "EGRESS_ATTEMPTED" },
  { src: "h", rid: "r2", k: "SENT", scn: "other-read" },
  { src: "p", rid: "r1", seq: 7, k: "PROOF_ISSUED" },
  { src: "b", rid: "r1", seq: 1, k: "BOUNDARY_ARRIVED" },
  { src: "b", rid: "r1", seq: 2, k: "BOUNDARY_ADMITTED" },
  { src: "b", rid: "r1", seq: 3, k: "APP_PROOF_ISSUED" },
  { src: "b", rid: "r1", seq: 4, k: "BOUNDARY_FORWARDED" },
  { src: "a", rid: "r1", seq: 1, k: "APP_ADMITTED" },
  { src: "h", rid: "r2", k: "CLIENT_COMPLETED", result: "response", status: 404, outcome: "rejected" },
  { src: "a", rid: "r1", seq: 2, k: "APP_EXECUTED" },
  { src: "p", rid: "r2", seq: 8, k: "INGRESS_ACCEPTED" },
  { src: "p", rid: "r2", seq: 9, k: "L1_ENTERED" },
  { src: "p", rid: "r2", seq: 10, k: "L1_REJECTED", reason: "a7.path_not_allowed" },
  { src: "p", rid: "r2", seq: 11, k: "INGRESS_RESPONDED", status: 404 },
  { src: "b", rid: "r1", seq: 5, k: "BOUNDARY_FORWARD_RESPONDED", status: 200 },
  { src: "b", rid: "r1", seq: 6, k: "BOUNDARY_RESPONDED", status: 200 },
  { src: "h", rid: "r1", k: "CLIENT_COMPLETED", result: "response", status: 200, outcome: "proxied" },
  { src: "a", rid: "r1", seq: 3, k: "APP_COMPLETED", status: 200 },
  { src: "p", rid: "r1", seq: 12, k: "EGRESS_RESPONDED", status: 200 },
  { src: "p", rid: "r1", seq: 13, k: "INGRESS_RESPONDED", status: 200 },
];
const encode = (rows: Row[]) => Buffer.from(rows.map(row => JSON.stringify(row) + "\n").join(""));
// A summary written for exactly these journal bytes, as the runner writes it.
const sealed = (journal: Buffer) => ({
  schema: "private-browser-v1", runId, gitSha: "a".repeat(40),
  complete: true, drained: true, mutations: 0, requests: 2, anomalyTotal: 0,
  journal: { lines: journal.toString().split("\n").length - 1, bytes: journal.length, sha256: createHash("sha256").update(journal).digest("hex"), overflow: false },
});
const journal = encode(fixture);
const summary = sealed(journal);
const observations = [{ receipt: runId + ".r1", status: 200 }, { receipt: runId + ".r2", status: 404 }];

for (const [status, reason, decision] of [[403, "ob.read_scope_denied", "boundary-read-scope-refusal"],
  [503, "ob.read_pool_full", "boundary-read-pool-full"]] as const) test(`classifies ${reason} only with matching proof and no downstream activity`, () => {
  const tag = "c".repeat(16);
  const rows = fixture.filter(row => row.rid !== "r1" || row.src === "p" || row.src === "h").map(row => {
    if (row.rid !== "r1") return row;
    if (row.k === "PROOF_ISSUED") return { ...row, pb: tag };
    return row.status === 200 ? { ...row, status } : row;
  }).concat([
    { src: "b", rid: "r1", seq: 1, k: "BOUNDARY_ARRIVED" },
    { src: "b", rid: "r1", seq: 2, k: "BOUNDARY_REJECTED", hop: 6, pb: tag, reason },
    { src: "b", rid: "r1", seq: 3, k: "BOUNDARY_RESPONDED", status },
  ]);
  const decisionFor = (input: Row[]) => {
    const bytes = encode(input);
    return reconcilePrivateBrowser(sealed(bytes), bytes, [{ receipt: observations[0].receipt, status }]).matches[0].decision;
  };
  assert.equal(decisionFor(rows), decision);
  for (const changed of [
    rows.filter(row => row.k !== "PROOF_ISSUED"),
    rows.map(row => row.k === "BOUNDARY_REJECTED" ? { ...row, ba: tag } : row),
    rows.map(row => row.k === "BOUNDARY_RESPONDED" ? { ...row, seq: 1 } : row),
    rows.map(row => row.k === "BOUNDARY_RESPONDED" ? { ...row, status: 502 } : row),
    rows.map(row => row.k === "BOUNDARY_REJECTED" ? { ...row, hop: 7 } : row),
    rows.map(row => row.k === "BOUNDARY_REJECTED" ? { ...row, reason: "ob.proof_malformed" } : row),
    rows.map(row => row.k === "BOUNDARY_REJECTED" ? { ...row, pb: "d".repeat(16) } : row),
    rows.concat({ src: "a", rid: "r1", seq: 1, k: "APP_ADMITTED" }),
    rows.concat({ src: "b", rid: "r1", seq: 4, k: "APP_PROOF_ISSUED" }),
  ]) assert.equal(decisionFor(changed), "other-plane-response");
});

test("a Plane pool refusal is post-proof, pre-dispatch and cannot mask signing failure", () => {
  const rows: Row[] = fixture.filter(row => row.rid !== "r1" || row.src === "p" || row.src === "h").map(row => {
    if (row.rid !== "r1") return row;
    if (row.k === "PROOF_ISSUED") return { ...row, pb: "c".repeat(16) };
    if (row.k === "EGRESS_RESPONDED") return { ...row, k: "EGRESS_FAILED", egress: "busy", status: null };
    return row.status === 200 ? { ...row, status: 503, outcome: "egress_failed" } : row;
  });
  const classify = (input: Row[]) => {
    const bytes = encode(input);
    return reconcilePrivateBrowser(sealed(bytes), bytes, [{ receipt: observations[0].receipt, status: 503 }]).matches[0].decision;
  };
  assert.equal(classify(rows), "plane-read-pool-full");
  for (const broken of [
    rows.filter(row => row.k !== "PROOF_ISSUED"),
    rows.map(row => row.k === "EGRESS_FAILED" ? { ...row, fstage: "sign" } : row),
    rows.map(row => row.k === "EGRESS_FAILED" ? { ...row, egress: "error" } : row),
    rows.concat({ src: "b", rid: "r1", seq: 1, k: "BOUNDARY_ARRIVED" }),
  ]) assert.equal(classify(broken), "other-plane-response");
});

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

test("names a decision only for a complete lifecycle with no event of another outcome", () => {
  const without = (rid: string, kind: string) => fixture.filter(row => !(row.rid === rid && row.k === kind));
  const plus = (row: Row) => [...fixture, row];
  const decisionFor = (rows: Row[], rid: "r1" | "r2") => {
    const changed = encode(rows);
    return reconcilePrivateBrowser(sealed(changed), changed, observations.filter(({ receipt }) => receipt.endsWith("." + rid))).matches[0].decision;
  };
  const contradictedReads: Row[][] = [
    without("r1", "EGRESS_RESPONDED"), without("r1", "BOUNDARY_RESPONDED"), without("r1", "BOUNDARY_FORWARD_RESPONDED"),
    without("r1", "APP_EXECUTED"), without("r1", "L1_PASSED"),
    plus({ src: "a", rid: "r1", seq: 4, k: "APP_MUTATED" }), plus({ src: "a", rid: "r1", seq: 4, k: "APP_ABORTED" }),
    plus({ src: "a", rid: "r1", seq: 4, k: "APP_EXECUTED" }), plus({ src: "p", rid: "r1", seq: 14, k: "L1_REJECTED", reason: "a7.path_not_allowed" }),
    plus({ src: "b", rid: "r1", seq: 7, k: "BOUNDARY_ABORTED" }), plus({ src: "o", rid: "r1", k: "ORIGIN_RECEIVED" }),
    fixture.map(row => (row.rid === "r1" && row.k === "BOUNDARY_RESPONDED" ? { ...row, status: 502 } : row)),
  ];
  for (const rows of contradictedReads) assert.equal(decisionFor(rows, "r1"), "other-plane-response");
  const contradictedRefusals: Row[][] = [
    plus({ src: "p", rid: "r2", seq: 14, k: "L1_PASSED" }), plus({ src: "p", rid: "r2", seq: 14, k: "EGRESS_ATTEMPTED" }),
    plus({ src: "p", rid: "r2", seq: 14, k: "L2_DECIDED", out: "admitted" }), plus({ src: "o", rid: "r2", k: "ORIGIN_RECEIVED" }),
    plus({ src: "b", rid: "r2", seq: 7, k: "BOUNDARY_ARRIVED" }), without("r2", "L1_ENTERED"),
  ];
  for (const rows of contradictedRefusals) assert.equal(decisionFor(rows, "r2"), "other-plane-response");
  assert.equal(decisionFor(fixture, "r1"), "application-response");
  assert.equal(decisionFor(fixture, "r2"), "plane-l1-refusal");
});
