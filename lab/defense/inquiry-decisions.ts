import { terminalOutcomeL2 } from "../../defense/core/ledger";
import { protectedLineageComplete } from "../../defense/core/lineage";
import type { RelayExchange } from "./browser-relay";
import type { LedgerRecord } from "./collector";

export function reconcileExchange(exchange: RelayExchange, record: LedgerRecord | undefined) {
  const completion = record?.harness.find(event => event.kind === "CLIENT_COMPLETED");
  return !!record && record.rid === exchange.rid && record.meta.phase === exchange.phase
    && record.meta.scenario === exchange.scenario && record.meta.method === exchange.method
    && !!completion && completion.result === exchange.result && (completion.status ?? null) === exchange.status
    && (completion.outcomeHeader ?? null) === exchange.outcome;
}

export function attributeInquiryDecision(exchange: RelayExchange, record: LedgerRecord | undefined) {
  if (!record || exchange.result !== "response" || !reconcileExchange(exchange, record)) return null;
  const terminal = terminalOutcomeL2(record.plane);
  const status = record.plane.find(event => event.kind === "INGRESS_RESPONDED")?.status;
  if (status !== exchange.status) return null;
  const l1 = record.plane.find(event => event.kind === "L1_REJECTED");
  const l2 = record.plane.find(event => event.kind === "L2_DECIDED");
  if (terminal === "rejected" && status === 404 && l1?.reason === "a7.path_not_allowed"
      && !l2 && record.boundary.length === 0 && record.app.length === 0) return "plane-route-refusal";

  const lineage = protectedLineageComplete({ ...record, expected: "protected" });
  const executed = record.app.some(event => event.kind === "APP_EXECUTED");
  const completed = record.app.find(event => event.kind === "APP_COMPLETED");
  const mutations = record.app.filter(event => event.kind === "APP_MUTATED").length;
  if (terminal !== "proxied" || !lineage || !executed || completed?.status !== status
      || l2?.outcome !== "admitted" || l2.basis !== undefined) return null;
  if (status === 200 && mutations === 1) return "persisted";
  if (status === 403 && mutations === 0) return "application-refusal";
  return null;
}

export function overlapMs(first: RelayExchange, second: RelayExchange) {
  return Math.max(0, Math.min(first.startedMs + first.latencyMs, second.startedMs + second.latencyMs)
    - Math.max(first.startedMs, second.startedMs));
}
