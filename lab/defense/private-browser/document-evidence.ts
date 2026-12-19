import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { assertEvidenceSafe } from "../../evidence/redact";
import type { InquiryReconciliation } from "./inquiry-reconciliation";

type Body = { bytes: number; sha256: string };
type DocumentEvidence = {
  runId: string;
  visitor: string;
  operations: readonly string[];
  expectedBody: Body;
  summary: unknown;
  journal: Buffer;
  gateway: Buffer;
  gatewaySha256: string;
  writer: { acknowledged: number; healthy: boolean; closed: boolean };
  observations: readonly (Body & { operationId: string; receipt: string; status: number })[];
};

type Row = Record<string, unknown>;
type Read = { h: Row[]; p: Row[]; b: Row[]; a: Row[]; hop?: number };
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const TAG = /^[A-Za-z0-9_-]{16}$/;
const ROW_BYTES = 512;
const PER_READ = { h: 2, p: 9, b: 6, a: 3 };
const READ_ROWS = PER_READ.h + PER_READ.p + PER_READ.b + PER_READ.a;
const digest = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

function check(valid: unknown): asserts valid {
  if (!valid) throw new Error("Incomplete document evidence");
}

// Both producers write compact JSON followed by LF. Bound the row before decoding it.
// The round trip also rejects duplicate JSON keys and ambiguous number spellings.
function* rows(bytes: Buffer, limit: number): Generator<Row> {
  let count = 0;
  for (let start = 0; start < bytes.length;) {
    const end = bytes.indexOf(10, start);
    check(++count <= limit && end > start && end - start < ROW_BYTES);
    const line = bytes.toString("utf8", start, end);
    check(/^[\x20-\x7e]+$/.test(line));
    const row: unknown = JSON.parse(line);
    check(row !== null && typeof row === "object" && !Array.isArray(row) && JSON.stringify(row) === line);
    yield row as Row;
    start = end + 1;
  }
}

function observations(input: DocumentEvidence) {
  const { runId, operations, visitor, expectedBody, observations } = input;
  check(typeof runId === "string" && UUID.test(runId));
  check(typeof visitor === "string" && /^[a-zA-Z0-9_-]{1,48}$/.test(visitor));
  check(Array.isArray(operations) && operations.length >= 1 && operations.length <= 512);
  check(Array.isArray(observations) && observations.length === operations.length);
  const { bytes, sha256 } = expectedBody;
  check(Number.isInteger(bytes) && bytes >= 256 && bytes <= 262_144 && typeof sha256 === "string" && /^[a-f0-9]{64}$/.test(sha256));
  check(isDeepStrictEqual(expectedBody, { bytes, sha256 }));
  const expected = new Set<string>();
  const remaining = new Set<string>();
  for (const operation of operations) {
    check(typeof operation === "string" && UUID.test(operation) && operation !== runId && !expected.has(operation));
    expected.add(operation);
    remaining.add(runId + ".r" + expected.size);
  }
  const receipts = new Map<string, string>();
  for (const observation of observations) {
    const { operationId, receipt } = observation;
    check(typeof operationId === "string" && operationId.length === runId.length);
    check(typeof receipt === "string" && receipt.length <= runId.length + 5); // .r512
    check(expected.delete(operationId) && remaining.delete(receipt));
    check(isDeepStrictEqual(observation, { operationId, receipt, status: 200, bytes, sha256 }));
    receipts.set(operationId, receipt);
  }
  check(!expected.size && !remaining.size);
  return receipts;
}

function verifyGateway(input: DocumentEvidence, receipts: ReadonlyMap<string, string>) {
  const { gateway, visitor, writer } = input;
  check(input.gatewaySha256 === digest(gateway));
  const gates = new Map<string, Row[]>();
  for (const id of receipts.keys()) gates.set("gate." + id, []);
  let lastAt = 0;
  let count = 0;
  for (const row of rows(gateway, 4 * receipts.size)) {
    const { gateRef, at, ...event } = row;
    check(typeof gateRef === "string" && typeof at === "string");
    const events = gates.get(gateRef);
    check(events && events.length < 4);
    const time = Date.parse(at);
    check(time >= lastAt && new Date(time).toISOString() === at);
    lastAt = time;
    assertEvidenceSafe(row);
    events.push(event);
    count++;
  }
  check(isDeepStrictEqual(writer, { acknowledged: count, healthy: true, closed: true }));
  for (const [id, receipt] of receipts) {
    const events = gates.get("gate." + id)!;
    check(isDeepStrictEqual(events, [
      { kind: "visitor_authorized", visitor, receipt: null },
      ...(events.length === 4 ? [{ kind: "gateway_queued", receipt: null }] : []),
      { kind: "ingress_response", status: 200, receipt },
      { kind: "delivery_finished", receipt: null },
    ]));
  }
}

// A redacted v2 journal lacks the collector's private nonces. Match the exact
// successful projection it emits, retaining the original hop and BOTH proof
// tags through forwarding, execution and completion. Tags are lineage links.
function verifyRead({ h, p, b, a, hop }: Read, ordinal: number, tags: Set<string>) {
  const ms = h[1]?.ms;
  check(typeof ms === "number" && ms >= 0 && Number.isSafeInteger(Math.round(ms * 100)) && Math.round(ms * 100) / 100 === ms);
  check(isDeepStrictEqual(h, [
    { k: "SENT", lane: "protected", phase: "private-browser", cls: "canary", scn: "document", j: 1, st: ordinal, m: "GET" },
    { k: "CLIENT_COMPLETED", result: "response", status: 200, outcome: "proxied", ms },
  ]));
  const pb = p.find(row => row.k === "PROOF_ISSUED")?.pb;
  const ba = b.find(row => row.k === "APP_PROOF_ISSUED")?.ba;
  check(hop !== undefined);
  for (const tag of [pb, ba]) {
    check(typeof tag === "string" && TAG.test(tag) && !tags.has(tag));
    tags.add(tag);
  }
  const plane = { reason: null, stage: null, err: null, status: null, egress: null, stripped: null, uncorr: null };
  check(isDeepStrictEqual(p, [
    { ...plane, k: "INGRESS_ACCEPTED", stripped: 0 },
    { ...plane, k: "L1_ENTERED" },
    { ...plane, k: "L1_PASSED" },
    { ...plane, k: "L2_ENTERED" },
    { ...plane, k: "L2_DECIDED", cls2: "open", lane: "open", out: "admitted" },
    { ...plane, k: "EGRESS_ATTEMPTED" },
    { ...plane, k: "PROOF_ISSUED", pb },
    { ...plane, k: "EGRESS_RESPONDED", status: 200 },
    { ...plane, k: "INGRESS_RESPONDED", status: 200 },
  ]));
  const boundary = { reason: null, hop: null, pb: null, ba: null, status: null, fwd: null };
  check(isDeepStrictEqual(b, [
    { ...boundary, k: "BOUNDARY_ARRIVED" },
    { ...boundary, k: "BOUNDARY_ADMITTED", hop, pb },
    { ...boundary, k: "APP_PROOF_ISSUED", hop, pb, ba },
    { ...boundary, k: "BOUNDARY_FORWARDED", hop, pb, ba },
    { ...boundary, k: "BOUNDARY_FORWARD_RESPONDED", status: 200 },
    { ...boundary, k: "BOUNDARY_RESPONDED", status: 200 },
  ]));
  const app = { reason: null, hop, pb, ba, status: null, spoofed: null };
  check(isDeepStrictEqual(a, [
    { ...app, k: "APP_ADMITTED", spoofed: 0 },
    { ...app, k: "APP_EXECUTED" },
    { ...app, k: "APP_COMPLETED", status: 200 },
  ]));
}

function verifyJournal(input: DocumentEvidence, orderedReceipts: readonly string[]) {
  const { runId, journal } = input;
  const requests = orderedReceipts.length;
  const lines = READ_ROWS * requests;
  check(isDeepStrictEqual(input.summary, {
    schema: "private-customer-journey-v2", runId, reason: "window-complete", complete: true, drained: true,
    mutations: 0, requests, anomalyTotal: 0,
    ingress: { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: requests },
    journal: { lines, bytes: journal.length, sha256: digest(journal), overflow: false },
    inquiries: {
      status: "reconciled", baseline: 0, created: 0, evidenced: 0, unattributed: [], unpersisted: [], repeated: [], unidentified: 0, removed: 0,
    } satisfies InquiryReconciliation,
  }));

  // Separate IPC streams may arrive in any relative order, even after client
  // completion. Each producer's seq is global, each lifecycle is per receipt.
  const reads = new Map<string, Read>();
  const seq = { p: 0, b: 0, a: 0 };
  for (const row of rows(journal, lines)) {
    const { src, rid, seq: sequence, ...event } = row;
    check(typeof rid === "string");
    const receipt = runId + "." + rid;
    if (src === "h" && event.k === "SENT") {
      check(reads.size < requests && rid === "r" + (reads.size + 1));
      reads.set(receipt, { h: [], p: [], b: [], a: [] });
    }
    const read = reads.get(receipt);
    check(read);
    if (src === "h") check(sequence === undefined);
    else {
      check(src === "p" || src === "b" || src === "a");
      check(sequence === ++seq[src]);
      if (src === "p" && event.k === "EGRESS_ATTEMPTED") read.hop = sequence;
    }
    check(read[src].length < PER_READ[src]);
    read[src].push(event);
  }
  check(reads.size === requests);
  const tags = new Set<string>();
  // A rid follows reservation order. SENT.st is the operation's immutable
  // one-based position in the trusted plan, independent of arrival order.
  for (const [index, receipt] of orderedReceipts.entries()) {
    const read = reads.get(receipt);
    check(read);
    verifyRead(read, index + 1, tags);
  }
}

/**
 * Clean finite GET / runs only. The caller supplies an independent manifest,
 * client observations, writer closeout and archived digests. The root-only
 * ingress enforces the URL; the journal records the document class and verb.
 */
export function verifyDocumentEvidence(input: DocumentEvidence): { requests: number; receipts: string[] } {
  let stage = "plan and client";
  try {
    const receipts = observations(input);
    const requests = receipts.size;
    stage = "file bounds";
    check(Buffer.isBuffer(input.gateway) && input.gateway.length <= requests * 4 * ROW_BYTES);
    check(Buffer.isBuffer(input.journal) && input.journal.length <= requests * READ_ROWS * ROW_BYTES);
    stage = "gateway and writer";
    verifyGateway(input, receipts);
    stage = "summary and journal";
    const orderedReceipts = input.operations.map(id => receipts.get(id)!);
    verifyJournal(input, orderedReceipts);
    return { requests, receipts: orderedReceipts };
  } catch {
    // JSON parser errors can include a fragment of raw input.
    throw new Error("Document evidence rejected at " + stage);
  }
}
