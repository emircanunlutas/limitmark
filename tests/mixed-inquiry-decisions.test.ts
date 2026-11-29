import assert from "node:assert/strict";
import test from "node:test";
import type { RelayExchange } from "../lab/defense/browser-relay";
import type { LedgerRecord } from "../lab/defense/collector";
import { attributeInquiryDecision, overlapMs, reconcileExchange } from "../lab/defense/inquiry-decisions";

const exchange: RelayExchange = {
  rid: "r1", phase: "1-mixed", scenario: "browser", method: "GET", target: "/admin", result: "response",
  status: 404, outcome: "rejected", headers: {}, bytes: 0, sha256: null, startedMs: 100, latencyMs: 10,
};
const record: LedgerRecord = {
  rid: "r1", nonce: "fixture", meta: { lane: "protected", phase: "1-mixed", cls: "canary",
    scenario: "browser", journey: null, step: null, method: "GET" },
  harness: [{ kind: "SENT" }, { kind: "CLIENT_COMPLETED", status: 404, outcomeHeader: "rejected", result: "response" }],
  plane: [
    { kind: "L1_REJECTED", seq: 1, t: 0, nonce: "fixture", reason: "a7.path_not_allowed" },
    { kind: "INGRESS_RESPONDED", seq: 2, t: 0, nonce: "fixture", status: 404 },
  ],
  origin: [], boundary: [], app: [], latencyMs: 10,
};

test("requires correlated layer decisions for a route refusal", () => {
  assert.equal(attributeInquiryDecision(exchange, record), "plane-route-refusal");
  assert.equal(attributeInquiryDecision(exchange, { ...record, plane: record.plane.slice(1) }), null);
  assert.equal(attributeInquiryDecision(exchange, {
    ...record, app: [{ kind: "APP_EXECUTED", seq: 1, t: 0, nonce: "fixture" }],
  }), null);
});

test("rejects a missing record and mismatched relay metadata or outcome", () => {
  assert.equal(reconcileExchange(exchange, undefined), false);
  assert.equal(reconcileExchange({ ...exchange, phase: "2-mixed" }, record), false);
  assert.equal(reconcileExchange({ ...exchange, method: "POST" }, record), false);
  assert.equal(reconcileExchange({ ...exchange, outcome: "proxied" }, record), false);
});

test("measures partial overlap, containment and distinct intervals on the relay clock", () => {
  assert.equal(overlapMs(exchange, { ...exchange, startedMs: 105 }), 5);
  assert.equal(overlapMs(exchange, { ...exchange, startedMs: 102, latencyMs: 4 }), 4);
  assert.equal(overlapMs(exchange, { ...exchange, startedMs: 110 }), 0);
  assert.equal(overlapMs(exchange, { ...exchange, startedMs: 120 }), 0);
});
