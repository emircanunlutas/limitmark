/**
 * Evidence segments for the continuous private-browser runtime.
 *
 * The finite run (run.ts) records a whole process lifetime in one collector and finalizes it when the processes stop. The continuous
 * runtime keeps the Plane, Boundary and app running and records consecutive SEGMENTS instead. Each segment is an ordinary
 * `private-browser-v1` evidence directory (journal.jsonl + summary.json, its own runId) with the same completeness rule, scoped to the
 * requests it recorded:
 *
 *  - Admission: every request the ingress forwards has exactly one record, in the segment open at reservation time. With no open
 *    segment the ingress refuses the request (empty 503, counted as an evidence refusal) before the Plane; it is never forwarded unrecorded.
 *  - Closing admission: after `segmentMs` (only once the segment recorded something), at `maxRecords`, at `softJournalBytes`, when the
 *    evidence store reaches its bound, or at shutdown. A new segment opens at once unless storage forbids it or two closed segments are
 *    already waiting (backpressure).
 *  - Sealing, one segment at a time: wait for the segment's in-flight requests (bounded by `settleMs`), ask every process to drain its
 *    event channel (a FIN checkpoint; the processes keep serving), check each stream, validate every recorded lifecycle, write the summary.
 *  - Stream integrity belongs to the router because the streams outlive segments: a sequence gap, a reported drop, a crash or a failed
 *    checkpoint is recorded in EVERY segment live at that moment (the lost event could belong to any of them), and in the next segment
 *    when none is live. An event for a request of the last sealed segment is a late event in the current segment. Nothing is silently lost.
 *  - complete = not service-exited, every checkpoint drained, no mutation, at least one request, and zero anomalies.
 */
import { randomUUID } from "node:crypto";
import { mkdirSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { AnomalyCode, AppEvent, BoundaryEvent, ClientResultKind, EventFrame, PlaneEvent } from "../../../defense/core/ledger";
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
  /** Longest wait for a closed segment's in-flight requests before it is sealed anyway (their lifecycles are then incomplete). */
  settleMs: number;
  /** Timeout of one checkpoint answer, and the number of attempts while a stream reports it could not drain. */
  checkpointMs: number;
  checkpointAttempts: number;
};

export const DEFAULT_SEGMENT_LIMITS: SegmentLimits = Object.freeze({
  segmentMs: 5 * 60_000,
  maxRecords: 1_024,
  softJournalBytes: 6 * 1_048_576,
  // The ingress completes every admitted request within its 8 s response deadline.
  settleMs: 10_000,
  checkpointMs: 5_000,
  checkpointAttempts: 3,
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

class StreamWatch<F extends { drained: boolean; channel: { emitted: number; dropped: number; sent: number; queued: number } }> {
  received = 0;
  lastSeq = 0;
  /** Highest cumulative drop count already recorded as an anomaly. */
  droppedAccounted = 0;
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
  timer: NodeJS.Timeout | undefined;
  edgeAtClose: IngressCounts | null = null;
  constructor(readonly seq: number, readonly name: string, readonly collector: Collector, readonly edgeAtOpen: IngressCounts, now: number) {
    this.openedAt = now;
  }
}

export type SealedSegment = {
  seq: number; name: string; runId: string; complete: boolean; reason: CloseReason; requests: number; anomalyTotal: number;
  anomalyCodes: string[]; drained: boolean; sealedAt: number;
};

export type RouterOptions = {
  /** The evidence root; segments are written to `<root>/segments/<name>/`. */
  root: string;
  gitSha: string;
  runtimeId: string;
  appPlacement?: "isolated-linux-slot";
  limits: SegmentLimits;
  /** Asks every process for a FIN; the answers arrive through the sink callbacks before this resolves (or never, on timeout). */
  checkpoint: (timeoutMs: number) => Promise<unknown>;
  /** The latest evidence-store verdict (the caller refreshes it and calls `storeChanged`). */
  store: () => StoreVerdict;
  /** Cumulative ingress counters, for the per-segment edge counts. */
  edge: () => IngressCounts;
  /** A process exited without being asked to, or a summary could not be written: the runtime must stop. */
  onFailure?: (detail: string) => void;
  log?: (event: Record<string, unknown>) => void;
  now?: () => number;
};

const ZERO_EDGE: IngressCounts = { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 };
const MAX_PENDING = 64;
const MAX_CLOSED = 2;

function compactUtc(ms: number): string {
  return new Date(ms).toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
}

export class SegmentRouter implements CollectorSink, IngressLedger {
  private open: Segment | null = null;
  /** Admission closed, oldest first; sealed one at a time. */
  private readonly closed: Segment[] = [];
  private sealedLast: Segment | null = null;
  private seq = 0;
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
  private readonly streams = {
    plane: new StreamWatch<PlaneFin>("plane"),
    boundary: new StreamWatch<BoundaryFin>("boundary"),
    app: new StreamWatch<AppFin>("app"),
  };
  readonly totals = {
    opened: 0, sealed: 0, complete: 0, incomplete: 0, empty: 0, sealFailures: 0, lateEvents: 0, unattributedAnomalies: 0,
    refusals: { suspended: 0, backpressure: 0, ledger: 0 },
  };
  lastSealed: SealedSegment | null = null;
  private readonly now: () => number;

  constructor(private readonly options: RouterOptions) {
    this.now = options.now ?? Date.now;
    const { limits } = options;
    if (!(limits.maxRecords >= 1 && limits.softJournalBytes <= DEFAULT_COLLECTOR_LIMITS.maxJournalBytes && limits.checkpointAttempts >= 1)) {
      throw new Error("Invalid segment limits");
    }
    mkdirSync(path.join(options.root, "segments"), { recursive: true, mode: 0o700 });
  }

  // ---- admission (IngressLedger)

  reserve(nonce: string, meta: RequestMeta): string | null {
    // A segment that reached a budget closes when the NEXT request arrives, so the ingress has already counted every request it recorded
    // (the edge counts of a segment are exact) and the collector never reaches its own capacity refusal.
    const full = this.open;
    if (full && full.collector.size >= this.options.limits.maxRecords) this.closeAdmission("segment-records");
    else if (full && full.collector.journalBytes >= this.options.limits.softJournalBytes) this.closeAdmission("segment-journal");
    const segment = this.open;
    if (!segment) {
      if (this.suspension === "segment-backpressure") this.totals.refusals.backpressure++;
      else this.totals.refusals.suspended++;
      return null;
    }
    if (!segment.collector.sent(nonce, meta)) {
      this.totals.refusals.ledger++;
      return null;
    }
    segment.inFlight++;
    return segment.runId + "." + segment.collector.recordFor(nonce)!.rid;
  }

  completed(nonce: string, outcome: { result: ClientResultKind; status?: number; outcomeHeader?: string; latencyMs: number }): void {
    const owner = this.owner(nonce);
    if (owner) {
      owner.collector.clientCompleted(nonce, outcome);
      owner.inFlight--;
    } else {
      this.late("CLIENT_COMPLETED", nonce);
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
    });
    return {
      admission: this.open ? "open" as const : "refusing" as const,
      suspension: this.open ? null : this.suspension,
      open: this.open ? describe(this.open) : null,
      closed: this.closed.map(describe),
      lastSealed: this.lastSealed,
      totals: this.totals,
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
      if (owner) {
        accept(owner.collector, event);
        continue;
      }
      if (event.nonce !== null && this.sealedLast?.collector.recordFor(event.nonce)) {
        this.late(event.kind, event.nonce);
        continue;
      }
      // Every non-null nonce in this profile must have been reserved before dispatch. In particular an old APP_REFUSED must not
      // become an innocuous anonymous refusal merely because its segment is no longer retained in memory.
      if (event.nonce !== null) {
        this.everyLive("unknown_nonce", `${watch.name} ${event.kind} has no live request owner`);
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

  private late(kind: string, nonce: string): void {
    this.totals.lateEvents++;
    const target = this.newestLive();
    const detail = `${kind} after its segment ${this.sealedLast?.seq ?? "unknown"} was sealed`;
    if (target) target.collector.anomaly("late_event_after_finalization", nonce, detail);
    else this.pendingAnomaly("late_event_after_finalization", detail);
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
      collector = new Collector(path.join(dir, "journal.jsonl"), { ...DEFAULT_COLLECTOR_LIMITS, maxRequests: this.options.limits.maxRecords });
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
    if (this.suspension !== suspension) this.options.log?.({ event: "admission-suspended", suspension, ...(detail && { detail }) });
    this.suspension = suspension;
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
      try {
        await this.seal(segment);
      } catch (error) {
        // A summary that cannot be written leaves the segment unfinalized on disk; it is never reported as sealed. Evidence can no
        // longer be finalized, so the runtime stops (fail closed) instead of admitting requests it may not be able to account for.
        this.options.log?.({ event: "segment-seal-failed", seq: segment.seq, error: (error as Error).name });
        this.totals.sealFailures++;
        this.everyLive("event_channel_loss", "segment summary could not be written");
        this.fail("segment summary could not be written");
      }
      this.closed.shift();
      this.sealedLast = segment;
      if (!this.open) this.openNext();
    }
  }

  private async settle(segment: Segment): Promise<void> {
    const deadline = (segment.admissionClosedAt ?? this.now()) + this.options.limits.settleMs;
    while (segment.inFlight > 0 && this.now() < deadline) await new Promise(resolve => setTimeout(resolve, 25));
  }

  private async seal(segment: Segment): Promise<void> {
    const { limits } = this.options;
    let attempts = 0;
    if (this.terminalFailure === null) {
      do {
        attempts++;
        for (const watch of Object.values(this.streams)) watch.checkpoint = null;
        this.checkpointActive = true;
        try {
          await this.options.checkpoint(limits.checkpointMs);
        } catch {
          this.everyLive("event_channel_loss", "checkpoint operation failed");
          this.fail("checkpoint operation failed");
        } finally {
          this.checkpointActive = false;
        }
        const retryUndrained = attempts < limits.checkpointAttempts;
        this.checkStream(this.streams.plane, retryUndrained);
        this.checkStream(this.streams.boundary, retryUndrained);
        this.checkStream(this.streams.app, retryUndrained);
      } while (this.terminalFailure === null && attempts < limits.checkpointAttempts && this.anyUndrained());
    }
    const drained = this.terminalFailure === null && Object.values(this.streams).every(watch => watch.checkpoint?.fin.drained === true);
    const appFin = this.terminalFailure === null ? this.streams.app.checkpoint?.fin : undefined;
    let mutations: number | null = null;
    if (appFin) {
      mutations = appFin.stats.counters.stateMutations - this.mutationsSeen;
      this.mutationsSeen = appFin.stats.counters.stateMutations;
    }

    segment.collector.freeze();
    const journal = await segment.collector.closeJournal();
    if (!journal) throw new Error("Expected a segment journal");
    // Child frames and exits can arrive while the journal's final write is pending. Include those anomalies in the summary too.
    const { anomalies, anomalyTotal } = segment.collector.finalize({ streams: false });
    const reason = this.terminalFailure !== null ? "service-exited" : segment.reason ?? "service-exited";
    const requests = segment.collector.size;
    const complete = reason !== "service-exited" && drained && mutations === 0 && requests > 0 && anomalyTotal === 0;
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
      continuous: {
        runtime: { runId: this.options.runtimeId },
        segment: segment.seq,
        previous: this.previousRunId === null ? null : { runId: this.previousRunId },
        openedAt: new Date(segment.openedAt).toISOString(),
        admissionClosedAt: new Date(segment.admissionClosedAt ?? sealedAt).toISOString(),
        sealedAt: new Date(sealedAt).toISOString(),
        checkpointAttempts: attempts,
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
    if (complete) this.totals.complete++;
    else if (requests === 0 && anomalyTotal === 0) this.totals.empty++;
    else this.totals.incomplete++;
    this.lastSealed = {
      seq: segment.seq, name: segment.name, runId: segment.runId, complete, reason, requests, anomalyTotal,
      anomalyCodes: summary.anomalyCodes, drained, sealedAt,
    };
    this.options.log?.({ event: "segment-sealed", seq: segment.seq, runId: segment.runId, complete, reason, requests, anomalyTotal, attempts });
  }

  private anyUndrained(): boolean {
    return Object.values(this.streams).some(watch => watch.crashed === null && watch.checkpoint !== null && !watch.checkpoint.fin.drained);
  }

  /** The checkpoint checks apply to EVERY live segment; a stream fault cannot be placed more precisely. */
  private checkStream<F extends PlaneFin | BoundaryFin | AppFin>(watch: StreamWatch<F>, retryUndrained: boolean): void {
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
    if (channel.dropped > watch.droppedAccounted) {
      record(codes.loss, `${watch.name} dropped ${channel.dropped - watch.droppedAccounted} events`);
      watch.droppedAccounted = channel.dropped;
    }
    if (channel.sent !== point.received) record(codes.loss, `${watch.name} sent ${channel.sent}, router received ${point.received}`);
    if (channel.emitted !== channel.sent + channel.queued + channel.dropped) record(codes.loss, `${watch.name} counters disagree at the checkpoint`);
    if (channel.dropped === 0 && point.lastSeq !== channel.sent) record(codes.loss, `${watch.name} last seq ${point.lastSeq}, sent ${channel.sent}`);
    if (point.fin.drained && (channel.queued !== 0 || channel.unacknowledged !== 0 || channel.received !== channel.sent)) {
      record(codes.loss, `${watch.name} reports a drained checkpoint with pending events`);
    }
  }
}
