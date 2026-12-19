import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { Collector } from "../lab/defense/collector";
import { verifyDocumentEvidence } from "../lab/defense/private-browser/document-evidence";
import { encodeInquiryAudit } from "../lab/defense/private-browser/gateway-audit-writer";
import { reconcileInquiries } from "../lab/defense/private-browser/inquiry-reconciliation";
import type { AuditEvent } from "../lab/defense/private-browser/staging-gateway";

type Row = Record<string, unknown>;
const sha = (buf: Buffer) => createHash("sha256").update(buf).digest("hex");
const encode = (rows: Row[]) => Buffer.from(rows.map(row => JSON.stringify(row) + "\n").join(""));
const runId = "11111111-1111-4111-8111-111111111111";
const visitor = "synthetic";
const body = Buffer.from("<!doctype html><title>Resilience testing</title>".padEnd(1024, " "));
const bytes = body.length;
const sha256 = sha(body);

function fixture(count = 2) {
  const operations = Array.from({ length: count }, (_, i) => "22222222-2222-4222-8222-" + String(i).padStart(12, "0"));
  // Reservation order differs from plan order. Client delivery can also be out of order.
  const observations = operations.map((operationId, i) => ({
    operationId, receipt: runId + ".r" + (count - i), bytes, sha256, status: 200,
  })).reverse();
  const gatewayRows: Row[] = [];
  function audit(event: AuditEvent) {
    const at = new Date(Date.UTC(2026, 11, 20) + Math.floor(gatewayRows.length / 2)).toISOString();
    gatewayRows.push(JSON.parse(encodeInquiryAudit(event, at)));
  }
  for (const id of operations) audit({ id, kind: "visitor_authorized", visitor });
  if (count > 1) audit({ id: operations[1], kind: "gateway_queued" });
  for (const { operationId: id, receipt } of observations) audit({ id, kind: "ingress_response", status: 200, receipt });
  for (const id of operations) audit({ id, kind: "delivery_finished" });

  // Exercise the real collector projections with a test-local memory sink. No
  // sockets, temporary files, database or child processes are used here.
  const journalRows: Row[] = [];
  const c = new Collector(null);
  Object.defineProperty(c, "journal", { value: { append: (row: Row) => journalRows.push(row) } });
  const reads = observations.map((_, i) => {
    const nonce = String(i).padStart(22, "n");
    assert(c.sent(nonce, { lane: "protected", phase: "private-browser", cls: "canary", scenario: "document", journey: 1, step: count - i, method: "GET" }));
    return { nonce, hop: count * 5 + i + 1, pbTag: String(i).padStart(16, "p"), baTag: String(i).padStart(16, "a") };
  });
  for (const { nonce } of reads) c.clientCompleted(nonce, { result: "response", status: 200, outcomeHeader: "proxied", latencyMs: 12.345 });
  let p = 0, b = 0, a = 0;
  // Independent producer streams can arrive after harness completion and in
  // different orders. Interleave visits inside each producer's sequence too.
  for (const read of reads) c.acceptAppEvent({ ...read, seq: ++a, t: 0, kind: "APP_ADMITTED", spoofed: 0 });
  for (const read of reads) {
    c.acceptAppEvent({ ...read, seq: ++a, t: 0, kind: "APP_EXECUTED" });
    c.acceptAppEvent({ ...read, seq: ++a, t: 0, kind: "APP_COMPLETED", status: 200 });
  }
  for (const { nonce } of reads) c.acceptBoundaryEvent({ nonce, seq: ++b, t: 0, kind: "BOUNDARY_ARRIVED" });
  for (const read of reads) {
    const { nonce, hop, pbTag } = read;
    c.acceptBoundaryEvent({ nonce, hop, pbTag, seq: ++b, t: 0, kind: "BOUNDARY_ADMITTED" });
    c.acceptBoundaryEvent({ ...read, seq: ++b, t: 0, kind: "APP_PROOF_ISSUED" });
    c.acceptBoundaryEvent({ ...read, seq: ++b, t: 0, kind: "BOUNDARY_FORWARDED" });
    c.acceptBoundaryEvent({ nonce, seq: ++b, t: 0, kind: "BOUNDARY_FORWARD_RESPONDED", status: 200 });
    c.acceptBoundaryEvent({ nonce, seq: ++b, t: 0, kind: "BOUNDARY_RESPONDED", status: 200 });
  }
  for (const { nonce } of reads) {
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "INGRESS_ACCEPTED", stripped: 0 });
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "L1_ENTERED" });
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "L1_PASSED" });
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "L2_ENTERED" });
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "L2_DECIDED", class: "open", lane: "open", outcome: "admitted" });
  }
  for (const { nonce } of reads) c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "EGRESS_ATTEMPTED" });
  for (const { nonce, pbTag } of reads) {
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "PROOF_ISSUED", pbTag });
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "EGRESS_RESPONDED", status: 200 });
    c.acceptPlaneEvent({ nonce, seq: ++p, t: 0, kind: "INGRESS_RESPONDED", status: 200 });
  }
  function seal(journal = encode(journalRows), gateway = encode(gatewayRows)) {
    const summary = {
      schema: "private-customer-journey-v2", runId, reason: "window-complete", complete: true, drained: true,
      mutations: 0, requests: count, anomalyTotal: 0,
      ingress: { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: count },
      journal: { lines: journalRows.length, bytes: journal.length, sha256: sha(journal), overflow: false },
      inquiries: reconcileInquiries(new Set(), new Set(), []),
    };
    return {
      runId, visitor, operations, observations, expectedBody: { bytes, sha256 }, summary, journal, gateway,
      gatewaySha256: sha(gateway), writer: { acknowledged: gatewayRows.length, healthy: true, closed: true },
    };
  }
  return { journalRows, gatewayRows, seal };
}

type Input = ReturnType<ReturnType<typeof fixture>["seal"]>;
const reject = (input: Input) => assert.throws(() => verifyDocumentEvidence(input), /^Error: Document evidence rejected at /);

test("clean finite read receipts join by operation through interleaved gates and independent producer sequences", () => {
  for (const count of [1, 2, 512]) {
    const evidence = fixture(count).seal();
    assert.deepEqual(verifyDocumentEvidence(evidence), {
      requests: count, receipts: Array.from({ length: count }, (_, i) => runId + ".r" + (count - i)),
    });
  }
});

test("bind SENT to the trusted plan ordinal despite reservation order, client order and freshly hashed substitutions", () => {
  const f = fixture(3);
  const sent = f.journalRows.filter(row => row.k === "SENT");
  assert.deepEqual(sent.map(row => [row.rid, row.j, row.st]), [["r1", 1, 3], ["r2", 1, 2], ["r3", 1, 1]]);
  const before = f.seal();
  before.observations.push(before.observations.shift()!);
  assert.deepEqual(verifyDocumentEvidence(before).receipts, [runId + ".r3", runId + ".r2", runId + ".r1"]);
  [sent[0].st, sent[1].st] = [sent[1].st, sent[0].st];
  const switched = f.seal();
  assert.notEqual(switched.summary.journal.sha256, before.summary.journal.sha256);
  assert.throws(() => verifyDocumentEvidence(switched), /rejected at summary and journal/);

  // Client and gateway can agree on a swapped pair but this disagrees with
  // the operation recorded by the collector at reservation.
  const pair = fixture();
  const [a, b] = pair.gatewayRows.filter(row => row.kind === "ingress_response");
  [a.receipt, b.receipt] = [b.receipt, a.receipt];
  const relabeled = pair.seal();
  const [x, y] = relabeled.observations;
  [x.receipt, y.receipt] = [y.receipt, x.receipt];
  assert.throws(() => verifyDocumentEvidence(relabeled), /rejected at summary and journal/);
});

test("reject empty, over-limit, duplicate, missing, foreign and substituted client evidence, including wrong 200 bodies", () => {
  const oversized = fixture(513).seal();
  reject(oversized);
  reject(fixture(0).seal());
  const mutations: ((i: Input) => void)[] = [
    i => { i.operations[0] = i.operations[1]; }, i => { i.operations[0] = runId; },
    i => { i.operations[0] = i.observations[1].operationId = "bad"; },
    i => { i.observations.pop(); }, i => { i.observations.push(i.observations[0]); },
    i => { i.observations[0].operationId = i.observations[1].operationId; },
    i => { i.observations[0].receipt = i.observations[1].receipt; },
    i => { i.observations[0].receipt = i.operations[0] + ".r1"; },
    i => { i.observations[0].receipt = i.runId + ".r3"; },
    i => { i.observations[0].receipt = i.runId + ".r01"; },
    i => { [i.observations[0].receipt, i.observations[1].receipt] = [i.observations[1].receipt, i.observations[0].receipt]; },
    i => { i.observations[0].status = 302; }, i => { i.observations[0].bytes--; },
    i => { i.observations[0].sha256 = "d".repeat(64); }, i => { i.expectedBody.sha256 = "x".repeat(64); },
    i => { i.expectedBody.bytes = 262145; }, i => { i.expectedBody.bytes = 0; },
  ];
  for (const mutate of mutations) {
    const input = fixture().seal();
    mutate(input);
    reject(input);
  }
});

test("matching client observations cannot legitimize an invalid manifest or a non-v4 gate identity", () => {
  for (const length of [0, 255, 256.5, 262_145]) {
    const input = fixture().seal();
    input.expectedBody.bytes = length;
    for (const observed of input.observations) observed.bytes = length;
    reject(input);
  }
  const invalidDigest = fixture().seal();
  invalidDigest.expectedBody.sha256 = "x".repeat(64);
  for (const observed of invalidDigest.observations) observed.sha256 = invalidDigest.expectedBody.sha256;
  reject(invalidDigest);
  const f = fixture();
  const original = f.seal().operations[0];
  const nonV4 = original.replace("-4222-", "-5222-");
  for (const row of f.gatewayRows) if (row.gateRef === "gate." + original) row.gateRef = "gate." + nonV4;
  const input = f.seal();
  input.operations[0] = input.observations[1].operationId = nonV4;
  reject(input);
});

test("accept only matching finite closeout, complete delivery counts, durable acknowledgements and empty PG reconciliation", () => {
  const mutations: ((i: Input) => void)[] = [
    i => { i.writer.acknowledged--; }, i => { i.writer.healthy = false; }, i => { i.writer.closed = false; },
    i => { i.gatewaySha256 = "0".repeat(64); }, i => { i.summary.journal.sha256 = "f".repeat(64); },
    i => { i.summary.journal.lines--; }, i => { i.summary.journal.bytes++; }, i => { i.summary.journal.overflow = true; },
    i => { i.summary.schema = "private-browser-v1"; }, i => { i.summary.reason = "service-exited"; },
    i => { i.summary.reason = "operator"; }, i => { i.summary.reason = "window-ended"; },
    i => { i.summary.runId = i.operations[1]; }, i => { i.summary.drained = false; }, i => { i.summary.complete = false; },
    i => { i.summary.anomalyTotal++; }, i => { i.summary.requests++; }, i => { i.summary.mutations++; },
    i => { i.summary.ingress.admitted--; }, i => { i.summary.ingress.evidenceRefusals++; }, i => { i.summary.ingress.tlsErrors++; },
    i => { i.summary.inquiries.status = "unavailable"; }, i => { i.summary.inquiries.created = 1; },
    i => { i.summary.inquiries.repeated.push("inquiry.unknown"); }, i => { i.summary.inquiries.unidentified++; },
    i => { i.summary.inquiries.baseline++; }, i => { i.summary.inquiries.removed++; },
    i => { Object.assign(i.summary, { continuous: {} }); },
  ];
  for (const mutate of mutations) {
    const input = fixture().seal();
    mutate(input);
    reject(input);
  }
});

test("fresh gateway hashes and matching writer counts cannot hide swapped joins, abandoned delivery or extra admissions", () => {
  const mutations: ((rows: Row[]) => void)[] = [
    r => { r[0].visitor = "another"; }, r => { r[0].kind = "visitor_denied"; },
    r => { r[0].gateRef = r[1].gateRef; }, r => { r[2].gateRef = "gate." + runId; },
    r => { r[3].status = 503; }, r => { r[3].receipt = r[4].receipt; },
    r => { [r[3].gateRef, r[4].gateRef] = [r[4].gateRef, r[3].gateRef]; },
    r => { r[5].kind = "delivery_reset"; }, r => { r[6].receipt = r[3].receipt; },
    r => { r[6].at = r[0].at; }, r => { r[6].at = "2026-02-30T12:00:00.000Z"; },
    r => { r.pop(); }, r => { r.push(r[6]); }, r => { r.splice(2, 0, r[2]); },
    r => { [r[2], r[3]] = [r[3], r[2]]; }, r => { r[2].unknown = true; },
  ];
  for (const mutate of mutations) {
    const f = fixture();
    mutate(f.gatewayRows);
    reject(f.seal());
  }
});

test("rehashing cannot hide incomplete, reordered, simulated, degraded or mutating records", () => {
  for (const [kind, patch] of [
    ["SENT", { rid: "r2" }], ["SENT", { scn: "static-asset" }], ["SENT", { m: "POST" }], ["SENT", { lane: "control" }],
    ["SENT", { j: null, st: null }], ["SENT", { j: 2 }], ["SENT", { st: 0 }], ["SENT", { st: 1 }], ["SENT", { st: 3 }],
    ["CLIENT_COMPLETED", { ms: -1 }], ["CLIENT_COMPLETED", { ms: 1e20 }], ["CLIENT_COMPLETED", { ms: 0.001 }],
    ["CLIENT_COMPLETED", { result: "timeout" }], ["CLIENT_COMPLETED", { status: 503 }],
    ["INGRESS_ACCEPTED", { stripped: 1 }], ["L1_PASSED", { basis: "simulated" }], ["L1_ENTERED", { k: "L1_PASSED" }],
    ["L2_DECIDED", { out: "degraded" }], ["L2_DECIDED", { lane: "credited" }], ["EGRESS_RESPONDED", { status: 503 }],
    ["INGRESS_RESPONDED", { seq: 1 }], ["BOUNDARY_ARRIVED", { seq: 2 }], ["APP_ADMITTED", { seq: 3 }],
    ["BOUNDARY_FORWARD_RESPONDED", { status: 502 }], ["APP_ADMITTED", { spoofed: 1 }],
    ["APP_EXECUTED", { k: "APP_MUTATED" }], ["APP_COMPLETED", { status: 403 }], ["APP_COMPLETED", { rid: "r2" }],
  ] as const) {
    const f = fixture();
    Object.assign(f.journalRows.find(row => row.k === kind)!, patch);
    reject(f.seal());
  }
  const extra = fixture();
  extra.journalRows.push({ src: "o", k: "ORIGIN_RECEIVED", rid: "r1" });
  reject(extra.seal());
  const missing = fixture();
  missing.journalRows.pop();
  reject(missing.seal());
  const reordered = fixture();
  const enter = reordered.journalRows.find(row => row.k === "L1_ENTERED")!;
  const pass = reordered.journalRows.find(row => row.k === "L1_PASSED")!;
  [enter.k, pass.k] = [pass.k, enter.k]; // All seq values are still gapless.
  reject(reordered.seal());
});

test("bind every hop and both proof tags through completion and reject even internally consistent tag reuse", () => {
  const base = fixture().journalRows;
  for (const [index, row] of base.entries()) {
    for (const field of ["hop", "pb", "ba"]) {
      if (row[field] == null) continue;
      const f = fixture();
      f.journalRows[index][field] = field === "hop" ? 123 : "X".repeat(16);
      reject(f.seal());
    }
  }
  for (const field of ["pb", "ba"]) {
    for (const tag of ["", "bad", "X".repeat(16)]) {
      const f = fixture();
      for (const row of f.journalRows) if (row[field] != null) row[field] = tag;
      reject(f.seal());
    }
  }
  const shared = fixture(1);
  const pb = shared.journalRows.find(row => row.k === "PROOF_ISSUED")!.pb;
  for (const row of shared.journalRows) if (row.ba != null) row.ba = pb;
  reject(shared.seal());
});

test("reject noncanonical, oversized and corrupt input without returning raw parser fragments", () => {
  const f = fixture();
  const { journal, gateway } = f.seal();
  const malformed = Buffer.from('{"synthetic_private_fragment": ???}\n');
  const duplicate = Buffer.from(journal.toString().replace('"src":"h"', '"src":"p","src":"h"'));
  for (const buf of [malformed, duplicate, journal.subarray(0, -1), Buffer.alloc(21_000), Buffer.from("\n"),
    Buffer.concat([Buffer.alloc(513, 32), journal]), Buffer.concat([Buffer.from([0xff]), journal])]) {
    assert.throws(() => verifyDocumentEvidence(f.seal(buf)), { message: /^Document evidence rejected at (summary and journal|file bounds)$/ });
  }
  for (const buf of [malformed, gateway.subarray(0, -1), Buffer.alloc(4097), Buffer.concat([gateway, Buffer.from("\n")])]) {
    assert.throws(() => verifyDocumentEvidence(f.seal(journal, buf)), { message: /^Document evidence rejected at (gateway and writer|file bounds)$/ });
  }
});
