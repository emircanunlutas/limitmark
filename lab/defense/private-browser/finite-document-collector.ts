import type { AppEvent, BoundaryEvent, PlaneEvent } from "../../../defense/core/ledger";
import { Collector, type RequestMeta } from "../collector";
import { requireFinite } from "./finite-plan";
import { groupProofAudit } from "./finite-proof-audit";

/** Only document groups opt in. Inquiry receipts still retain their complete records until FIN. */
export class FiniteDocumentCollector extends Collector {
  private documents?: {
    total: number; pendingLimit: number; checked: number; audit: ReturnType<typeof groupProofAudit>;
  };

  enableDocumentAudit(total: number, pendingLimit: number) {
    requireFinite(!this.documents && !this.size && !this.isFrozen && Number.isSafeInteger(pendingLimit)
      && pendingLimit > 0 && pendingLimit <= total);
    this.documents = { total, pendingLimit, checked: 0, audit: groupProofAudit(total) };
  }

  get checkedDocuments() { return this.documents?.checked ?? 0; }

  override sent(nonce: string, meta: RequestMeta) {
    const d = this.documents;
    if (d && (this.size >= d.total || this.size - d.checked >= d.pendingLimit)) {
      this.anomaly("ledger_capacity_exceeded", null, "finite document stock");
      return false;
    }
    return super.sent(nonce, meta);
  }

  override acceptPlaneEvent(event: PlaneEvent) {
    super.acceptPlaneEvent(event);
    this.observe(event.nonce);
  }

  override acceptBoundaryEvent(event: BoundaryEvent) {
    super.acceptBoundaryEvent(event);
    this.observe(event.nonce);
  }

  override acceptAppEvent(event: AppEvent) {
    super.acceptAppEvent(event);
    this.observe(event.nonce);
  }

  override clientCompleted(nonce: string, outcome: Parameters<Collector["clientCompleted"]>[1]) {
    super.clientCompleted(nonce, outcome);
    this.observe(nonce);
  }

  /** The four feeds can arrive in any order. An extra observation after retirement is fatal. */
  private observe(nonce: string | null) {
    const d = this.documents;
    if (!d) return;
    const record = nonce && this.recordFor(nonce);
    // Anonymous refusals are otherwise only counted at FIN. No such event belongs
    // to a fully attributed document cohort, even when the caller catches a fault.
    if (!record && !this.anomalyTotalSoFar) this.anomaly("unknown_nonce", null, "finite document attribution");
    requireFinite(record && !this.anomalyTotalSoFar);
    const { harness, plane, boundary, app, origin } = record;
    requireFinite(harness.length <= 2 && plane.length <= 9 && boundary.length <= 6 && app.length <= 3 && origin.length <= 2);
    if (harness.length !== 2 || plane.length !== 9 || boundary.length !== 6 || app.length !== 3 || origin.length !== 2) return;
    requireFinite(harness[1].kind === "CLIENT_COMPLETED" && harness[1].status === 200
      && Object.keys(plane[4]).every(k => ["kind", "class", "lane", "outcome", "nonce", "seq", "t"].includes(k)));
    this.retireDocument(record, r => d.audit.add(r));
    d.checked++;
  }

  documentProofs() {
    const d = this.documents;
    const { fin: plane } = this.channel;
    const { fin: boundary } = this.boundaryInfo;
    const { fin: app } = this.appInfo;
    requireFinite(d && this.isFrozen && plane && boundary && app && d.checked === d.total
      && this.size === d.total && !this.finalize().anomalyTotal);
    return d.audit.finish({ plane, boundary, app });
  }
}
