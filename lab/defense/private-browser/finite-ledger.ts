import { createHash } from "node:crypto";
import { join } from "node:path";
import type { PlaneEvent } from "../../../defense/core/ledger";
import { DEFAULT_COLLECTOR_LIMITS } from "../collector";
import { FiniteDocumentCollector } from "./finite-document-collector";
import { encodeInquiryAudit, openGatewayAudit } from "./gateway-audit-writer";
import type { AuditEvent } from "./staging-gateway";
import type { FiniteDocuments } from "./finite-documents";
import { runLedger } from "./ingress";
import { requireFinite, type MemberBoot } from "./finite-plan";
import type { claimFiniteDirectory } from "./document-storage";

type Pending = { receipt: string; ready: boolean; release?: () => void };
type Decision = { stage: "authorized" | "queued" | "response" | "finished"; receipt?: string };
type Directory = ReturnType<typeof claimFiniteDirectory>;

/** Evidence queues are local. Only the authority decides whether a delivered form enrolled. */
class MemberCollector extends FiniteDocumentCollector {
  readonly byNonce = new Map<string, Pending>();
  readonly byReceipt = new Map<string, Pending>();

  bind(nonce: string, receipt: string) {
    requireFinite(!this.byNonce.has(nonce) && !this.byReceipt.has(receipt));
    const pending = { receipt, ready: false };
    this.byNonce.set(nonce, pending);
    this.byReceipt.set(receipt, pending);
  }

  override acceptPlaneEvent(event: PlaneEvent) {
    super.acceptPlaneEvent(event);
    if (event.kind !== "L2_ENROLLED" && event.kind !== "L2_ENROLL_SKIPPED") return;
    const pending = event.nonce && this.byNonce.get(event.nonce);
    requireFinite(pending && !pending.ready && event.policySeq && (event.kind === "L2_ENROLLED" || event.skipReason === "already_enrolled"));
    pending.ready = true;
    this.byNonce.delete(event.nonce!);
    pending.release?.();
  }

  async release(receipt: string) {
    const pending = this.byReceipt.get(receipt);
    requireFinite(pending && pending.receipt === receipt && !pending.release);
    this.byReceipt.delete(receipt);
    if (!pending.ready) await new Promise<void>(resolve => { pending.release = resolve; });
  }
}

/**
 * A document step is one-use. Its receipt is bound in strict r1..rN order at ingress.
 * Keep a byte per step through close so a second authorization or delivery never counts.
 */
export function documentGatewayAudit(documents: FiniteDocuments) {
  const stage = new Uint8Array(documents.total);
  let responses = 0, deliveries = 0;
  return {
    observe({ id, kind, visitor, status, receipt }: AuditEvent) {
      const step = documents.step(id);
      requireFinite(step);
      const i = step - 1;
      if (kind === "visitor_authorized") {
        requireFinite(stage[i] === 0 && visitor === documents.visitor);
        stage[i] = 1;
      } else if (kind === "gateway_queued") {
        requireFinite(stage[i] === 1);
        stage[i] = 2;
      } else if (kind === "ingress_response") {
        requireFinite((stage[i] === 1 || stage[i] === 2) && status === 200 && receipt && receipt === documents.receipt(id));
        stage[i] = 3;
        responses++;
      } else {
        requireFinite(kind === "delivery_finished" && stage[i] === 3);
        stage[i] = 4;
        deliveries++;
      }
    },
    get complete() { return documents.complete && responses === documents.total && deliveries === documents.total; },
  };
}

export function openMemberLedger(
  member: MemberBoot, store: Directory, documents: FiniteDocuments | undefined, fail: () => never, live: () => void,
) {
  const { assignment: { operations, visitor, submissions }, runId, profile: { concurrency } } = member;
  const collector = new MemberCollector(join(store.path, "journal.jsonl"), {
    ...DEFAULT_COLLECTOR_LIMITS, maxRequests: operations, maxJournalBytes: operations * 8192,
  }, fail);
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  const delivery = documents && documentGatewayAudit(documents);
  if (documents) {
    const { queuedEvents, unackedEvents } = member.profile.tiers;
    const pending = concurrency.ingressInFlight + 3 * (queuedEvents + unackedEvents);
    collector.enableDocumentAudit(operations, Math.min(operations, pending));
  }
  const ledger = runLedger(collector, runId);
  const records = new Map<string, Decision>();
  const statuses = new Map<string, number>();
  const hash = createHash("sha256");
  let bytes = 0;
  let acknowledged = 0;
  let posts = 0;
  const writer = openGatewayAudit<AuditEvent>(join(store.path, "gateway.jsonl"), (event, at) => {
    const line = encodeInquiryAudit(event, at);
    const size = Buffer.byteLength(line);
    requireFinite(size <= 512 && bytes + size <= operations * 2048);
    bytes += size;
    hash.update(line);
    return line;
  }, { groupCommit: true, concurrency, onFailure: fail });
  return {
    collector,
    ledger: {
      ...ledger,
      reserve(meta: Parameters<typeof ledger.reserve>[0]) {
        live();
        const post = meta.method === "POST";
        if (post) posts++;
        requireFinite(posts <= submissions && (post || collector.size - posts < operations - submissions));
        const entry = ledger.reserve(meta);
        requireFinite(entry);
        if (!documents && !post) collector.bind(entry.nonce, entry.receipt);
        return entry;
      },
    },
    async audit(event: AuditEvent) {
      try {
        live();
        const { kind, id, receipt, status } = event;
        const record = records.get(id);
        if (delivery) {
          delivery.observe(event);
        } else if (kind === "visitor_authorized") {
          requireFinite(!record && records.size < operations && event.visitor === visitor);
          records.set(id, { stage: "authorized" });
        } else if (kind === "gateway_queued") {
          requireFinite(record?.stage === "authorized");
          record.stage = "queued";
        } else if (kind === "ingress_response") {
          requireFinite((record?.stage === "authorized" || record?.stage === "queued")
            && receipt && receipt.startsWith(runId + ".r") && !statuses.has(receipt) && status !== undefined);
          statuses.set(receipt, status);
          record.stage = "response";
          record.receipt = receipt;
        } else {
          requireFinite(kind === "delivery_finished" && record?.stage === "response" && record.receipt);
          record.stage = "finished";
        }
        await writer.append(event);
        acknowledged++;
        if (documents && kind === "delivery_finished") requireFinite(documents.finish(id));
      } catch { fail(); }
    },
    healthy: () => !writer.status.failure && !collector.journalOverflowed && !collector.anomalyTotalSoFar
      && !collector.channel.droppedReported && !collector.appInfo.droppedReported && !collector.boundaryInfo.droppedReported,
    async close() {
      collector.freeze();
      const journal = await collector.closeJournal();
      await writer.close();
      const verdict = collector.finalize();
      requireFinite(journal && !journal.overflow && !verdict.anomalyTotal && !writer.status.failure && !writer.status.records
        && !writer.status.bytes && posts === submissions
        && collector.size === operations && !collector.byReceipt.size && !collector.byNonce.size
        && (delivery ? delivery.complete && collector.checkedDocuments === operations
          : records.size === operations && statuses.size === operations));
      for (const decision of records.values()) requireFinite(decision.stage === "finished");
      const gatewaySha256 = hash.digest("hex");
      await store.verifyClosed("gateway.jsonl", bytes, gatewaySha256);
      await store.verifyClosed("journal.jsonl", journal.bytes, journal.sha256);
      const events: PlaneEvent[] = [];
      const mutated: string[] = [];
      let openDecisions = collector.checkedDocuments;
      const responseCodes: Record<string, number> = {};
      if (delivery) responseCodes[200] = collector.checkedDocuments;
      for (const record of collector.allRecords()) {
        const completion = record.harness.find(e => e.kind === "CLIENT_COMPLETED");
        const status = statuses.get(runId + "." + record.rid);
        requireFinite(status && completion?.result === "response" && completion.status === status);
        responseCodes[status] = (responseCodes[status] ?? 0) + 1;
        for (const event of record.app) {
          if (event.kind === "APP_MUTATED") {
            requireFinite(event.inquiryId);
            mutated.push(event.inquiryId);
          }
        }
        for (const event of record.plane) {
          if (event.kind === "L2_DECIDED" && event.class === "open") {
            requireFinite(event.lane === "open" && event.outcome === "admitted"
              && Object.keys(event).every(k => ["kind", "class", "lane", "outcome", "nonce", "seq", "t"].includes(k)));
            openDecisions++;
          } else if (event.kind === "L2_DECIDED" || event.kind === "L2_ENROLLED" || event.kind === "L2_ENROLL_SKIPPED") {
            events.push({ ...event, nonce: null, seq: 0, t: 0 });
          }
        }
      }
      const summary = { operations, posts, acknowledged, bytes, gatewaySha256, responseCodes, journal,
        ...(documents && { permits: documents.counts }) };
      return { events, openDecisions, mutated, summary };
    },
  };
}
