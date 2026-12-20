/**
 * Evidence segments for the continuous private-browser runtime.
 *
 * The finite run (run.ts) records a whole process lifetime in one collector and finalizes it when the processes stop: process exit is
 * its producer finality. The continuous runtime keeps the Plane, Boundary and app running and records consecutive SEGMENTS instead.
 * Each segment is an ordinary `private-browser-v1` evidence directory (journal.jsonl + summary.json, its own runId) with the same
 * completeness rule, scoped to the requests it recorded, plus an explicit producer-finality record:
 *
 *  - Admission: every request the ingress forwards has exactly one record, in the segment open at reservation time, and a correlation
 *    id that carries that segment's number (defense/core/finality.ts). With no open segment the ingress refuses the request (empty
 *    503, counted as an evidence refusal) before the Plane; it is never forwarded unrecorded.
 *  - Closing admission: after `segmentMs` (only once the segment recorded something), at `maxRecords`, at `softJournalBytes`, when the
 *    evidence store reaches its bound, or at shutdown. A new segment opens at once unless storage forbids it or two closed segments are
 *    already waiting (backpressure).
 *  - Sealing, one segment at a time, in order: wait for the segment's requests at the ingress (bounded by `settleMs`), then FENCE the
 *    segment at every producer (a FIN that carries the fence; the processes keep serving). Each producer, at that instant, starts
 *    refusing every later arrival of the segment's requests before processing them and reports how many of them it is still
 *    processing; it captures its channel's delivery target at the same instant, and its drain then delivers every earlier event while
 *    later events keep flowing (defense/core/ledger.ts `drainThrough`). The fence is retried (bounded by `finalityMs`) until no producer
 *    and not the ingress has a request of the segment in progress.
 *  - FINALITY of segment k is established when every producer answered the fence for k with a matching report, drained, and nothing of
 *    k in progress, and the ingress has nothing of k in flight. Then no event can ever again be attributed to a request of k under the
 *    contract. A segment whose finality could not be established records `producer_not_final` and is never complete.
 *  - complete = finality established, not service-exited, every checkpoint drained, no mutation, at least one request, zero anomalies.
 *  - Stream integrity belongs to the router because the streams outlive segments: a sequence gap, a reported drop, a crash or a failed
 *    checkpoint is recorded in EVERY segment live at that moment (the lost event could belong to any of them), and in the next segment
 *    when none is live. Nothing is silently lost.
 *  - After a seal: an event for a request of a sealed NON-final segment is expected (that request was reported in progress); it is
 *    journaled in the live segment as a post-seal row and counted, never attributed to the live segment's requests. An event for a
 *    request of a FINAL segment breaks the producers' contract: it is a `finality_violation`, recorded in every live segment and
 *    reported for the violated segment, and the runtime stops (fail closed).
 */
import { randomBytes, randomUUID } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { FINALITY_CONTRACT, nonceSegment, parseFinalityReport, segmentNonce, type FenceRequest, type FinalityReport } from "../../../defense/core/finality";
import { channelStatsConsistent, parseDrainTarget, type AnomalyCode, type AppEvent, type BoundaryEvent, type ClientResultKind, type EventFrame, type PlaneEvent } from "../../../defense/core/ledger";
import { assertEvidenceSafe } from "../../evidence/redact";
import { Collector, DEFAULT_COLLECTOR_LIMITS, type AppFin, type BoundaryFin, type CollectorSink, type PlaneFin, type RequestMeta } from "../collector";
import type { IngressCounts, IngressLedger } from "./ingress";

export type SegmentLimits = {
  /** Admission time of one segment. A segment that recorded nothing stays open. */
  segmentMs: number;
  /** Records per segment (the collector's `maxRequests`). */
  maxRecords: number;
  /** Admission closes once the journal passed this many bytes; the collector's hard cap is `DEFAULT_COLLECTOR_LIMITS.maxJournalBytes`. */
  softJournalBytes: number;
  /** Longest wait for a closed segment's in-flight requests before it is fenced anyway (it is then never final). */
  settleMs: number;
  /** Timeout of one checkpoint answer, and the number of attempts while a stream reports it could not drain. */
  checkpointMs: number;
  checkpointAttempts: number;
  /** Longest time to establish finality after the first fence, and the pause between fences while requests are in progress. */
  finalityMs: number;
  finalityRetryMs: number;
};

export const DEFAULT_SEGMENT_LIMITS: SegmentLimits = Object.freeze({
  segmentMs: 5 * 60_000,
  maxRecords: 1_024,
  softJournalBytes: 6 * 1_048_576,
  // The ingress completes every admitted request within its 8 s response deadline.
  settleMs: 10_000,
  checkpointMs: 5_000,
  checkpointAttempts: 3,
  // Liveness only: a segment that is not final by then is sealed without finality (never complete). Correctness never depends on it.
  finalityMs: 10_000,
  finalityRetryMs: 250,
});

export type CloseReason = "segment-ended" | "segment-records" | "segment-journal" | "evidence-storage" | "operator" | "service-exited";
export type Suspension = "starting" | "evidence-storage" | "segment-backpressure" | "evidence-write-failed" | "stopping";
export type StoreVerdict = { ok: true } | { ok: false; reason: string };

type StreamName = "plane" | "boundary" | "app";
type Checkpoint<F> = { fin: F; received: number; lastSeq: number };
const CODES = {
  plane: { crashed: "plane_crashed", notFinal: "plane_not_finalized", loss: "event_channel_loss" },
  boundary: { crashed: "boundary_crashed", notFinal: "boundary_not_finalized", loss: "boundary_channel_loss" },
  app: { crashed: "app_crashed", notFinal: "app_not_finalized", loss: "app_channel_loss" },
} as const satisfies Record<StreamName, { crashed: AnomalyCode; notFinal: AnomalyCode; loss: AnomalyCode }>;
/** Journal `src` of a post-seal row, by the stream that delivered it. */
const SOURCE = { plane: "p", boundary: "b", app: "a", ingress: "h" } as const;

class StreamWatch<F extends { drained: boolean; channel: { emitted: number; dropped: number; sent: number; queued: number }; finality?: FinalityReport }> {
  received = 0;
  lastSeq = 0;
  /**
   * What had arrived here when the current fence was issued. Every such event was emitted before the producer handled the fence (one
   * ordered channel each way), so a delivery target below it is stale or forged.
   */
  fenceFloor = { received: 0, lastSeq: 0 };
  /** Highest cumulative drop count already recorded as an anomaly. */
  droppedAccounted = 0;
  /** Highest cumulative fenced-arrival and violation counts already accounted. */
  fencedAccounted = 0;
  violationsAccounted = 0;
  /** Last validated report: a connected producer cannot reset its watermark or cumulative counters. */
  finalityReport: FinalityReport | null = null;
  crashed: string | null = null;
  checkpoint: Checkpoint<F> | null = null;
  constructor(readonly name: StreamName) {}
}

class Segment {
  readonly runId = randomUUID();
  readonly openedAt: number;
  admissionClosedAt: number | null = null;
  reason: CloseReason | null = null;
  inFlight = 0;
  /** Post-seal rows journaled here: events of in-progress requests of earlier segments sealed without finality. */
  postSeal = 0;
  /** Set the instant its finality is established: from then on no event may be attributed to its requests. */
  final = false;
  timer: NodeJS.Timeout | undefined;
  edgeAtClose: IngressCounts | null = null;
  constructor(readonly seq: number, readonly name: string, readonly collector: Collector, readonly edgeAtOpen: IngressCounts, now: number) {
    this.openedAt = now;
  }
}

export type SealedSegment = {
  seq: number; name: string; runId: string; complete: boolean; final: boolean; reason: CloseReason; requests: number; anomalyTotal: number;
  anomalyCodes: string[]; drained: boolean; sealedAt: number;
};

/** A sealed segment the router remembers for classifying later events. */
export type SealedIdentity = { seq: number; name: string; runId: string; final: boolean };

export type RouterOptions = {
  /** The evidence root; segments are written to `<root>/segments/<name>/`. */
  root: string;
  gitSha: string;
  runtimeId: string;
  appPlacement?: "isolated-linux-slot";
  limits: SegmentLimits;
  /**
   * Fences `fence.segment` at every process (a FIN carrying the fence); the answers arrive through the sink callbacks before this
   * resolves (or never, on timeout).
   */
  checkpoint: (timeoutMs: number, fence: FenceRequest) => Promise<unknown>;
  /** The latest evidence-store verdict (the caller refreshes it and calls `storeChanged`). */
  store: () => StoreVerdict;
  /** Cumulative ingress counters, for the per-segment edge counts. */
  edge: () => IngressCounts;
  /** A process exited without being asked to, a summary could not be written, or a fence was broken: the runtime must stop. */
  onFailure?: (detail: string) => void;
  /** An event was attributed to a request of a FINAL segment (called once per violated segment, before `onFailure`). */
  onViolation?: (violated: SealedIdentity) => void;
  /** A validated cumulative producer violation count increased, even after another checkpoint fault already called onFailure.
   * The report cannot identify its affected segment; this callback must not invent one.
   */
  onProducerViolation?: () => void;
  log?: (event: Record<string, unknown>) => void;
  now?: () => number;
};

const ZERO_EDGE: IngressCounts = { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 };
const MAX_PENDING = 64;
const MAX_CLOSED = 2;
/** Sealed segments remembered for classifying later events. An older segment is treated as final (a later event then stops the runtime). */
const MAX_REMEMBERED = 4_096;

function compactUtc(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

export class SegmentRouter implements CollectorSink, IngressLedger {
  private open: Segment | null = null;
  /** Admission closed, oldest first; sealed one at a time. */
  private readonly closed: Segment[] = [];
  /** Highest sealed segment number, and the most recent sealed segments by number. */
  private sealedThrough = 0;
  private readonly sealed = new Map<number, SealedIdentity>();
  private readonly violated = new Set<number>();
  private seq = 0;
  private fenceIds = 0;
  private previousRunId: string | null = null;
  private suspension: Suspension | null = "starting";
  private stopping = false;
  /** A lost checkpoint cannot safely be followed by another uncorrelated FIN on the same child IPC streams. */
  private terminalFailure: string | null = null;
  private checkpointActive = false;
  private sealing: Promise<void> | null = null;
  private mutationsSeen = 0;
  private readonly pending: { code: AnomalyCode; detail: string }[] = [];
  private pendingOverflow = 0;
  /** Post-seal rows that arrived while no segment could take them (bounded; an overflow is an anomaly of the next segment). */
  private readonly pendingPostSeal: { src: string; k: string; post: number }[] = [];
  private pendingPostSealOverflow = 0;
  private readonly streams = {
    plane: new StreamWatch<PlaneFin>("plane"),
    boundary: new StreamWatch<BoundaryFin>("boundary"),
    app: new StreamWatch<AppFin>("app"),
  };
  readonly totals = {
    opened: 0, sealed: 0, complete: 0, incomplete: 0, empty: 0, sealFailures: 0, lateEvents: 0, unattributedAnomalies: 0,
    final: 0, notFinal: 0, postSealEvents: 0, fencedArrivals: 0, finalityViolations: 0,
    refusals: { suspended: 0, backpressure: 0, ledger: 0 },
  };
  lastSealed: SealedSegment | null = null;
  private readonly now: () => number;

  constructor(private readonly options: RouterOptions) {
    this.now = options.now ?? Date.now;
    const { limits } = options;
    if (!(limits.maxRecords >= 1 && limits.softJournalBytes <= DEFAULT_COLLECTOR_LIMITS.maxJournalBytes && limits.checkpointAttempts >= 1
        && limits.finalityMs >= 0 && limits.finalityRetryMs >= 1)) {
      throw new Error("Invalid segment limits");
    }
    mkdirSync(path.join(options.root, "segments"), { recursive: true, mode: 0o700 });
  }

  // ---- admission (IngressLedger)

  reserve(meta: RequestMeta): { nonce: string; receipt: string } | null {
    // A segment that reached a budget closes when the NEXT request arrives, so the ingress has already counted every request it recorded
    // (the edge counts of a segment are exact) and the collector never reaches its own capacity refusal.
    // Enforce expiry even if the request runs before a due timer.
    if (this.open && !this.options.store().ok) this.closeAdmission("evidence-storage");
    const full = this.open;
    if (full && full.collector.size >= this.options.limits.maxRecords) this.closeAdmission("segment-records");
    else if (full && full.collector.journalBytes >= this.options.limits.softJournalBytes) this.closeAdmission("segment-journal");
    const segment = this.open;
    if (!segment) {
      if (this.suspension === "segment-backpressure") this.totals.refusals.backpressure++;
      else this.totals.refusals.suspended++;
      return null;
    }
    // The correlation id carries the segment that records the request: every producer can fence it without any other state.
    const nonce = segmentNonce(segment.seq, randomBytes(10));
    if (!segment.collector.sent(nonce, meta)) {
      this.totals.refusals.ledger++;
      return null;
    }
    segment.inFlight++;
    return { nonce, receipt: segment.runId + "." + segment.collector.recordFor(nonce)!.rid };
  }

  completed(nonce: string, outcome: { result: ClientResultKind; status?: number; outcomeHeader?: string; latencyMs: number }): void {
    const owner = this.owner(nonce);
    if (owner?.final) {
      this.violation(owner.seq, { seq: owner.seq, name: owner.name, runId: owner.runId, final: true }, "ingress CLIENT_COMPLETED");
    } else if (owner) {
      owner.collector.clientCompleted(nonce, outcome);
      owner.inFlight--;
    } else if (!this.afterSeal("ingress", "CLIENT_COMPLETED", nonce)) {
      this.everyLive("unknown_nonce", "CLIENT_COMPLETED has no live request owner");
    }
  }

  // ---- lifecycle

  /** Opens the first segment (when the store allows it). */
  start(): void {
    this.openNext();
  }

  /** Re-evaluates admission after the caller refreshed the store verdict. */
  storeChanged(): void {
    if (this.stopping) return;
    const verdict = this.options.store();
    if (!verdict.ok && this.open) this.closeAdmission("evidence-storage");
    else if (verdict.ok && !this.open) this.openNext();
  }

  /** Closes admission with `reason`, seals every remaining segment and resolves when all summaries are written. */
  async shutdown(reason: "operator" | "service-exited"): Promise<void> {
    this.stopping = true;
    this.suspension = "stopping";
    if (this.open) this.closeAdmission(reason);
    while (this.sealing) await this.sealing;
  }

  // ---- stream sink (CollectorSink)

  ingestFrame(frame: EventFrame<PlaneEvent>): number {
    return this.ingest(this.streams.plane, frame, (collector, event) => collector.acceptPlaneEvent(event));
  }
  ingestBoundaryFrame(frame: EventFrame<BoundaryEvent>): number {
    return this.ingest(this.streams.boundary, frame, (collector, event) => collector.acceptBoundaryEvent(event));
  }
  ingestAppFrame(frame: EventFrame<AppEvent>): number {
    return this.ingest(this.streams.app, frame, (collector, event) => collector.acceptAppEvent(event));
  }
  planeFinished(fin: PlaneFin): void { this.checkpointed(this.streams.plane, fin); }
  boundaryFinished(fin: BoundaryFin): void { this.checkpointed(this.streams.boundary, fin); }
  appFinished(fin: AppFin): void { this.checkpointed(this.streams.app, fin); }
  planeExited(detail: string): void { this.exited(this.streams.plane, detail); }
  boundaryExited(detail: string): void { this.exited(this.streams.boundary, detail); }
  appExited(detail: string): void { this.exited(this.streams.app, detail); }

  // ---- reads (status)

  status() {
    const describe = (segment: Segment) => ({
      seq: segment.seq, name: segment.name, runId: segment.runId, openedAt: segment.openedAt, admissionClosedAt: segment.admissionClosedAt,
      records: segment.collector.size, inFlight: segment.inFlight, journalBytes: segment.collector.journalBytes,
      anomaliesSoFar: segment.collector.anomalyTotalSoFar,
    });
    const stream = (watch: StreamWatch<PlaneFin> | StreamWatch<BoundaryFin> | StreamWatch<AppFin>) => ({
      received: watch.received, lastSeq: watch.lastSeq, dropped: watch.droppedAccounted, crashed: watch.crashed !== null,
      fenced: watch.fencedAccounted, violations: watch.violationsAccounted,
    });
    return {
      admission: this.open ? "open" as const : "refusing" as const,
      suspension: this.open ? null : this.suspension,
      open: this.open ? describe(this.open) : null,
      closed: this.closed.map(describe),
      lastSealed: this.lastSealed,
      totals: this.totals,
      finality: { contract: FINALITY_CONTRACT, sealedThrough: this.sealedThrough, violatedSegments: [...this.violated] },
      pendingAnomalies: this.pending.length + this.pendingOverflow,
      streams: { plane: stream(this.streams.plane), boundary: stream(this.streams.boundary), app: stream(this.streams.app) },
      limits: this.options.limits,
    };
  }

  // ---- internals: routing

  private ingest<E extends PlaneEvent | BoundaryEvent | AppEvent, F extends PlaneFin | BoundaryFin | AppFin>(
    watch: StreamWatch<F>, frame: EventFrame<E>, accept: (collector: Collector, event: E) => void,
  ): number {
    const codes = CODES[watch.name];
    if (frame.dropped > watch.droppedAccounted) {
      this.everyLive(codes.loss, `${watch.name} dropped ${frame.dropped - watch.droppedAccounted} events`);
      watch.droppedAccounted = frame.dropped;
    }
    for (const event of frame.events) {
      watch.received++;
      if (event.seq <= watch.lastSeq) this.attributed(event.nonce, "duplicate_sequence", `${watch.name} seq ${event.seq}`);
      else if (event.seq > watch.lastSeq + 1) this.everyLive(codes.loss, `${watch.name} gap of ${event.seq - watch.lastSeq - 1} before seq ${event.seq}`);
      watch.lastSeq = Math.max(watch.lastSeq, event.seq);
      const owner = event.nonce === null ? null : this.owner(event.nonce);
      if (owner?.final) {
        // Finality was established and the summary is being written: nothing may be attributed to the segment any more.
        this.violation(owner.seq, { seq: owner.seq, name: owner.name, runId: owner.runId, final: true }, `${watch.name} ${event.kind}`);
        continue;
      }
      if (owner) {
        accept(owner.collector, event);
        continue;
      }
      // Every non-null nonce in this profile was reserved before dispatch and names its segment. In particular an old APP_REFUSED
      // must not become an innocuous anonymous refusal merely because its segment is no longer retained in memory.
      if (event.nonce !== null) {
        if (!this.afterSeal(watch.name, event.kind, event.nonce)) this.everyLive("unknown_nonce", `${watch.name} ${event.kind} has no live request owner`);
        continue;
      }
      // Anonymous events: the newest live segment applies the collector's own rules to them.
      const target = this.newestLive();
      if (target) accept(target.collector, event);
      else this.pendingAnomaly("unknown_nonce", `${watch.name} ${event.kind} while no segment was live`);
    }
    return watch.received;
  }

  private owner(nonce: string): Segment | null {
    if (this.open?.collector.recordFor(nonce)) return this.open;
    for (const segment of this.closed) if (segment.collector.recordFor(nonce)) return segment;
    return null;
  }

  private newestLive(): Segment | null {
    return this.open ?? this.closed[this.closed.length - 1] ?? null;
  }

  /**
   * An event (or client completion) whose request belongs to an already sealed segment. False when the id names no sealed segment.
   * Non-final segment: an expected post-seal event, journaled and counted in the live segment. Final segment: a contract violation.
   */
  private afterSeal(stream: StreamName | "ingress", kind: string, nonce: string): boolean {
    const seq = nonceSegment(nonce);
    if (seq === null || seq < 1 || seq > this.sealedThrough) return false;
    this.totals.lateEvents++;
    const sealed = this.sealed.get(seq);
    if (sealed && !sealed.final) {
      this.totals.postSealEvents++;
      const row = { src: SOURCE[stream], k: kind, post: seq };
      const target = this.newestLive();
      // A segment whose journal is already closing cannot take the row: it goes to the next segment instead (bounded).
      if (target && !target.collector.isFrozen) this.postSeal(target, row);
      else if (this.pendingPostSeal.length < MAX_PENDING) this.pendingPostSeal.push(row);
      else this.pendingPostSealOverflow++;
      return true;
    }
    this.violation(seq, sealed ?? null, `${stream} ${kind}`);
    return true;
  }

  private postSeal(segment: Segment, row: { src: string; k: string; post: number }): void {
    segment.postSeal++;
    segment.collector.note(row);
  }

  private violation(seq: number, sealed: SealedIdentity | null, detail: string): void {
    this.totals.finalityViolations++;
    this.everyLive("finality_violation", `${detail} for a request of final segment ${seq}`);
    if (!this.violated.has(seq)) {
      this.violated.add(seq);
      this.options.log?.({ event: "finality-violation", seq, segment: sealed?.name ?? null });
      this.options.onViolation?.(sealed ?? { seq, name: "", runId: "", final: true });
    }
    this.fail(`finality violation for segment ${seq}`);
  }

  private attributed(nonce: string | null, code: AnomalyCode, detail: string): void {
    const target = (nonce === null ? null : this.owner(nonce)) ?? this.newestLive();
    if (target) target.collector.anomaly(code, nonce, detail);
    else this.pendingAnomaly(code, detail);
  }

  private everyLive(code: AnomalyCode, detail: string): void {
    const live = [...(this.open ? [this.open] : []), ...this.closed];
    if (live.length === 0) this.pendingAnomaly(code, detail);
    for (const segment of live) segment.collector.anomaly(code, null, detail);
  }

  private pendingAnomaly(code: AnomalyCode, detail: string): void {
    this.totals.unattributedAnomalies++;
    if (this.pending.length < MAX_PENDING) this.pending.push({ code, detail });
    else this.pendingOverflow++;
  }

  private checkpointed<F extends PlaneFin | BoundaryFin | AppFin>(watch: StreamWatch<F>, fin: F): void {
    if (!this.checkpointActive || this.terminalFailure !== null) return;
    // Frames before the FIN answer arrived first (one ordered IPC channel), so these are the counts the answer must match.
    watch.checkpoint = { fin, received: watch.received, lastSeq: watch.lastSeq };
  }

  private exited<F extends PlaneFin | BoundaryFin | AppFin>(watch: StreamWatch<F>, detail: string): void {
    if (watch.crashed !== null) return;
    watch.crashed = detail;
    this.everyLive(CODES[watch.name].crashed, detail);
    this.fail(detail);
  }

  /** Stop admission synchronously, before the runtime's asynchronous shutdown can run. Never reuse a failed IPC checkpoint. */
  private fail(detail: string): void {
    if (this.terminalFailure !== null) return;
    this.terminalFailure = detail;
    this.stopping = true;
    this.suspension = "stopping";
    for (const segment of this.closed) segment.reason = "service-exited";
    if (this.open) this.closeAdmission("service-exited");
    this.options.onFailure?.(detail);
  }

  // ---- internals: segments

  private openNext(): void {
    if (this.open || this.stopping) return;
    if (this.closed.length >= MAX_CLOSED) {
      this.suspend("segment-backpressure");
      return;
    }
    const verdict = this.options.store();
    if (!verdict.ok) {
      this.suspend("evidence-storage", verdict.reason);
      return;
    }
    const now = this.now();
    const seq = this.seq + 1;
    const name = `${compactUtc(now)}-${this.options.runtimeId.slice(0, 8)}-${String(seq).padStart(6, "0")}`;
    let collector: Collector;
    try {
      const dir = path.join(this.options.root, "segments", name);
      mkdirSync(dir, { mode: 0o700 });
      collector = new Collector(
        path.join(dir, "journal.jsonl"),
        { ...DEFAULT_COLLECTOR_LIMITS, maxRequests: this.options.limits.maxRecords },
        () => this.fail("segment journal write failed"),
      );
    } catch {
      this.suspend("evidence-write-failed");
      return;
    }
    collector.enableOriginStreams();
    collector.enableLaneStreams();
    this.seq = seq;
    const segment = new Segment(seq, name, collector, this.options.edge(), now);
    for (const { code, detail } of this.pending.splice(0)) collector.anomaly(code, null, detail);
    if (this.pendingOverflow > 0) {
      collector.anomaly("event_channel_loss", null, `${this.pendingOverflow} more anomalies while no segment was live`);
      this.pendingOverflow = 0;
    }
    for (const row of this.pendingPostSeal.splice(0)) this.postSeal(segment, row);
    if (this.pendingPostSealOverflow > 0) {
      // Rows that could not be kept are never silently dropped: their loss is an anomaly here.
      collector.anomaly("event_channel_loss", null, `${this.pendingPostSealOverflow} post-seal events while no segment could record them`);
      this.pendingPostSealOverflow = 0;
    }
    this.arm(segment);
    this.open = segment;
    const resumed = this.suspension !== null && this.suspension !== "starting";
    this.suspension = null;
    this.totals.opened++;
    this.options.log?.({ event: "segment-opened", seq, segment: name, runId: segment.runId, ...(resumed && { admissionResumed: true }) });
  }

  private arm(segment: Segment): void {
    segment.timer = setTimeout(() => {
      if (this.open !== segment) return;
      // A segment that recorded nothing has nothing to seal: keep admitting into it.
      if (segment.collector.size === 0 && segment.collector.anomalyTotalSoFar === 0) this.arm(segment);
      else this.closeAdmission("segment-ended");
    }, this.options.limits.segmentMs);
    segment.timer.unref();
  }

  private suspend(suspension: Suspension, detail?: string): void {
    if (this.suspension === suspension) return;
    this.suspension = suspension;
    this.options.log?.({ event: "admission-suspended", suspension, ...(detail && { detail }) });
  }

  private closeAdmission(reason: CloseReason): void {
    const segment = this.open;
    if (!segment) return;
    clearTimeout(segment.timer);
    segment.admissionClosedAt = this.now();
    segment.reason = reason;
    segment.edgeAtClose = this.options.edge();
    this.open = null;
    this.closed.push(segment);
    this.options.log?.({ event: "segment-admission-closed", seq: segment.seq, reason, records: segment.collector.size });
    this.sealing ??= this.sealAll().finally(() => { this.sealing = null; });
    this.openNext();
  }

  private async sealAll(): Promise<void> {
    while (this.closed.length > 0) {
      const segment = this.closed[0];
      await this.settle(segment);
      let final = false;
      try {
        final = await this.seal(segment);
      } catch (error) {
        // A failed journal or summary leaves the segment unfinalized on disk; it is never reported as sealed. Evidence can no
        // longer be finalized, so the runtime stops (fail closed) instead of admitting requests it may not be able to account for.
        this.options.log?.({ event: "segment-seal-failed", seq: segment.seq, error: (error as Error).name });
        this.totals.sealFailures++;
        this.everyLive("event_channel_loss", this.terminalFailure ?? "segment summary could not be written");
        this.fail("segment summary could not be written");
        final = false;
      }
      this.closed.shift();
      this.remember({ seq: segment.seq, name: segment.name, runId: segment.runId, final });
      if (!this.open) this.openNext();
    }
  }

  private remember(identity: SealedIdentity): void {
    this.sealedThrough = Math.max(this.sealedThrough, identity.seq);
    this.sealed.set(identity.seq, identity);
    if (this.sealed.size > MAX_REMEMBERED) this.sealed.delete(this.sealed.keys().next().value!);
  }

  private async settle(segment: Segment): Promise<void> {
    const deadline = (segment.admissionClosedAt ?? this.now()) + this.options.limits.settleMs;
    while (segment.inFlight > 0 && this.now() < deadline) await new Promise(resolve => setTimeout(resolve, 25));
  }

  /** Fences the segment until finality is established or its time is up, then writes the summary. Resolves to the segment's finality. */
  private async seal(segment: Segment): Promise<boolean> {
    const { limits } = this.options;
    let attempts = 0;
    let undrainedAttempts = 0;
    let final = false;
    let unresolved: string[] = [];
    if (this.terminalFailure === null) {
      const deadline = this.now() + limits.finalityMs;
      for (;;) {
        attempts++;
        const fence: FenceRequest = { segment: segment.seq, id: ++this.fenceIds };
        for (const watch of Object.values(this.streams)) {
          watch.checkpoint = null;
          watch.fenceFloor = { received: watch.received, lastSeq: watch.lastSeq };
        }
        this.checkpointActive = true;
        try {
          await this.options.checkpoint(limits.checkpointMs, fence);
        } catch {
          this.everyLive("event_channel_loss", "checkpoint operation failed");
          this.fail("checkpoint operation failed");
        } finally {
          this.checkpointActive = false;
        }
        const retryUndrained = undrainedAttempts + 1 < limits.checkpointAttempts;
        this.checkStream(this.streams.plane, fence, retryUndrained);
        this.checkStream(this.streams.boundary, fence, retryUndrained);
        this.checkStream(this.streams.app, fence, retryUndrained);
        if (this.terminalFailure !== null) break;
        if (this.anyUndrained()) {
          undrainedAttempts++;
          continue;
        }
        unresolved = this.unresolved(segment);
        if (unresolved.length === 0) {
          final = true;
          segment.final = true;
          break;
        }
        if (this.now() >= deadline) break;
        await new Promise(resolve => setTimeout(resolve, limits.finalityRetryMs));
      }
    }
    if (!final && this.terminalFailure === null) {
      for (const detail of unresolved) segment.collector.anomaly("producer_not_final", null, detail);
    }
    const drained = this.terminalFailure === null && Object.values(this.streams).every(watch => watch.checkpoint?.fin.drained === true);
    const appFin = this.terminalFailure === null ? this.streams.app.checkpoint?.fin : undefined;
    const planeAdvisory = this.terminalFailure === null ? this.streams.plane.checkpoint?.fin.advisory : undefined;
    const l2 = planeAdvisory?.l2;
    const localOpenReads = l2?.localOpenReads;
    const evaluator = l2?.composer;
    const errors = evaluator?.error;
    // These are lifetime counters, recorded only if all fields were observed. They have no finality authority.
    const count = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
    const readContinuity = count(localOpenReads) && count(evaluator?.evaluated) && count(evaluator?.shed)
      && count(errors?.throw) && count(errors?.timeout) && count(errors?.invalid_verdict)
      ? { localOpenReads, evaluator: { evaluated: evaluator.evaluated, shed: evaluator.shed,
        errors: { throw: errors.throw, timeout: errors.timeout, invalid_verdict: errors.invalid_verdict } } }
      : null;
    let mutations: number | null = null;
    if (appFin) {
      mutations = appFin.stats.counters.stateMutations - this.mutationsSeen;
      this.mutationsSeen = appFin.stats.counters.stateMutations;
    }
    const producers = Object.fromEntries(Object.values(this.streams).map(watch => {
      const report = this.terminalFailure === null ? watch.checkpoint?.fin.finality : undefined;
      if (!report) return [watch.name, null];
      const fenced = report.fenced - watch.fencedAccounted;
      watch.fencedAccounted = report.fenced;
      this.totals.fencedArrivals += fenced;
      return [watch.name, { open: report.open, openEarlier: report.openEarlier, fenced }];
    }));

    segment.collector.freeze();
    const journal = await segment.collector.closeJournal();
    if (!journal) throw new Error("Expected a segment journal");
    // Child frames and exits can arrive while the journal's final write is pending. Include those anomalies in the summary too.
    const { anomalies, anomalyTotal } = await segment.collector.validateSegment();
    final &&= this.terminalFailure === null;
    const reason = this.terminalFailure !== null ? "service-exited" : segment.reason ?? "service-exited";
    const requests = segment.collector.size;
    const complete = final && reason !== "service-exited" && drained && mutations === 0 && requests > 0 && anomalyTotal === 0;
    const sealedAt = this.now();
    const edgeAtClose = segment.edgeAtClose ?? this.options.edge();
    const edge = Object.fromEntries(Object.keys(ZERO_EDGE).map(key => {
      const name = key as keyof IngressCounts;
      return [name, edgeAtClose[name] - segment.edgeAtOpen[name]];
    }));
    const summary = {
      schema: "private-browser-v1", runId: segment.runId, gitSha: this.options.gitSha,
      ...(this.options.appPlacement && { appPlacement: this.options.appPlacement }),
      complete, reason, edge, drained, mutations, requests, anomalyTotal,
      anomalyCodes: [...new Set(anomalies.map(anomaly => anomaly.code))], journal,
      // Producer finality (defense/core/finality.ts): what makes `complete` final while the producers keep running.
      finality: {
        contract: FINALITY_CONTRACT, established: final, fence: segment.seq, attempts,
        ingress: { inFlight: segment.inFlight }, producers, postSeal: segment.postSeal,
      },
      continuous: {
        runtime: { runId: this.options.runtimeId },
        segment: segment.seq,
        previous: this.previousRunId === null ? null : { runId: this.previousRunId },
        openedAt: new Date(segment.openedAt).toISOString(),
        admissionClosedAt: new Date(segment.admissionClosedAt ?? sealedAt).toISOString(),
        sealedAt: new Date(sealedAt).toISOString(),
        checkpointAttempts: attempts,
        readContinuity: this.terminalFailure === null ? readContinuity : null,
        // Wall clock movement against the monotonic clock since each verifier started (reported, as in the finite run, not gated).
        clockStepMs: { boundary: this.streams.boundary.checkpoint?.fin.stats.clockStepMs ?? null, app: appFin?.stats.guard.clockStepMs ?? null },
        limits: { segmentMs: limits.segmentMs, maxRecords: limits.maxRecords, softJournalBytes: limits.softJournalBytes },
      },
    };
    assertEvidenceSafe(summary);
    const dir = path.join(this.options.root, "segments", segment.name);
    const staged = path.join(dir, "summary.json.partial");
    writeFileSync(staged, JSON.stringify(summary, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    renameSync(staged, path.join(dir, "summary.json"));

    this.previousRunId = segment.runId;
    this.totals.sealed++;
    if (final) this.totals.final++;
    else this.totals.notFinal++;
    if (complete) this.totals.complete++;
    else if (requests === 0 && anomalyTotal === 0) this.totals.empty++;
    else this.totals.incomplete++;
    this.lastSealed = {
      seq: segment.seq, name: segment.name, runId: segment.runId, complete, final, reason, requests, anomalyTotal,
      anomalyCodes: summary.anomalyCodes, drained, sealedAt,
    };
    this.options.log?.({ event: "segment-sealed", seq: segment.seq, runId: segment.runId, complete, final, reason, requests, anomalyTotal, attempts });
    return final;
  }

  /** What still keeps the segment from being final: requests of it in progress at the ingress or at a producer's last fence. */
  private unresolved(segment: Segment): string[] {
    const found: string[] = [];
    if (segment.inFlight > 0) found.push(`ingress has ${segment.inFlight} request(s) of the segment in flight`);
    for (const watch of Object.values(this.streams)) {
      const open = watch.checkpoint?.fin.finality?.open ?? 0;
      if (open > 0) found.push(`${watch.name} has ${open} request(s) of the segment in progress at its fence`);
    }
    return found;
  }

  private anyUndrained(): boolean {
    return Object.values(this.streams).some(watch => watch.crashed === null && watch.checkpoint !== null && !watch.checkpoint.fin.drained);
  }

  /** The checkpoint checks apply to EVERY live segment; a stream fault cannot be placed more precisely. */
  private checkStream<F extends PlaneFin | BoundaryFin | AppFin>(watch: StreamWatch<F>, fence: FenceRequest, retryUndrained: boolean): void {
    const codes = CODES[watch.name];
    const record = (code: AnomalyCode, detail: string) => {
      this.everyLive(code, detail);
      this.fail(detail);
    };
    // A crash was recorded in every segment live at the exit; a segment opened afterwards cannot exist (the runtime stops).
    if (watch.crashed !== null) return;
    const point = watch.checkpoint;
    if (!point) {
      record(codes.notFinal, `no checkpoint answer from the ${watch.name}`);
      return;
    }
    const channel = point.fin.channel;
    if (!point.fin.drained && !retryUndrained) record(codes.loss, `${watch.name} could not drain its queue at the checkpoint`);
    if (!channelStatsConsistent(channel)) {
      // Malformed or self-contradictory counters prove nothing about delivery, whether a delivery target or quiescence is claimed.
      record(codes.loss, `${watch.name} reported malformed or inconsistent channel counters at the checkpoint`);
    } else {
      this.checkDelivery(watch, point, record);
    }
    // The finality report must answer exactly this fence. Anything else (missing, another contract, another segment or attempt, a
    // malformed counters, a watermark below the fence, an overflowed table) means the producer cannot vouch for the segment: fail closed.
    this.checkFinality(watch, point, fence, record);
  }

  /** Delivery checks on counters already validated by channelStatsConsistent. */
  private checkDelivery<F extends PlaneFin | BoundaryFin | AppFin>(watch: StreamWatch<F>, point: NonNullable<StreamWatch<F>["checkpoint"]>,
    record: (code: AnomalyCode, detail: string) => void): void {
    const codes = CODES[watch.name];
    const channel = point.fin.channel;
    if (channel.dropped > watch.droppedAccounted) {
      record(codes.loss, `${watch.name} dropped ${channel.dropped - watch.droppedAccounted} events`);
      watch.droppedAccounted = channel.dropped;
    }
    if (channel.sent !== point.received) record(codes.loss, `${watch.name} sent ${channel.sent}, router received ${point.received}`);
    if (channel.dropped === 0 && point.lastSeq !== channel.sent) record(codes.loss, `${watch.name} last seq ${point.lastSeq}, sent ${channel.sent}`);
    if (point.fin.drained) {
      const pending = channel.queued !== 0 || channel.unacknowledged !== 0 || channel.received !== channel.sent;
      if (point.fin.drainTarget === undefined) {
        // No delivery target: only a quiescent channel can prove that every event before the fence arrived.
        if (pending) record(codes.loss, `${watch.name} reports a drained checkpoint with pending events`);
      } else {
        // A fenced drain: every event emitted before the fence instant must have been acknowledged by the producer AND received here.
        // FIFO order then places every event still queued or unacknowledged after the fence, so later activity may continue.
        // A drop is already recorded as loss above, so the sequence bound is needed (and exact) only for a drop-free stream.
        const target = parseDrainTarget(point.fin.drainTarget);
        if (target === null || target.lastSeq > channel.lastSeq || target.dropped > channel.dropped || target.count > channel.sent + channel.queued) {
          record(codes.loss, `${watch.name} answered the fence with an invalid delivery target`);
        } else if (target.lastSeq < watch.fenceFloor.lastSeq || target.count < watch.fenceFloor.received) {
          record(codes.loss, `${watch.name} answered the fence with a delivery target older than events received before the fence`);
        } else if (channel.received < target.count) {
          // The router's own receipt needs no separate test: with consistent stats count <= received <= sent, and sent equal to what
          // the router received (and lastSeq to sent when drop-free) is checked unconditionally above.
          record(codes.loss, `${watch.name} reports a drained checkpoint before its earlier events arrived`);
        }
      }
    }
  }

  private checkFinality<F extends PlaneFin | BoundaryFin | AppFin>(watch: StreamWatch<F>, point: NonNullable<StreamWatch<F>["checkpoint"]>,
    fence: FenceRequest, record: (code: AnomalyCode, detail: string) => void): void {
    const report = parseFinalityReport(point.fin.finality);
    if (!report || report.segment !== fence.segment || report.id !== fence.id) {
      record("producer_not_final", `${watch.name} answered the fence without a matching finality report`);
      return;
    }
    const previous = watch.finalityReport;
    if (previous && (report.watermark < previous.watermark || report.fenced < previous.fenced || report.violations < previous.violations)) {
      record("producer_not_final", `${watch.name} rolled back its finality watermark or cumulative counters`);
      return;
    }
    watch.finalityReport = report;
    if (report.overflow) record("producer_not_final", `${watch.name} could not track its requests in progress`);
    if (report.violations > watch.violationsAccounted) {
      const violations = report.violations - watch.violationsAccounted;
      this.totals.finalityViolations += violations;
      watch.violationsAccounted = report.violations;
      // Failure notification is idempotent, but incident persistence must still run when a preceding channel/stream fault failed first.
      record("finality_violation", `${watch.name} attributed ${violations} event(s) to fenced requests`);
      this.options.onProducerViolation?.();
    }
  }
}
