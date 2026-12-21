/**
 * Finite FIN only. The collector checks lifecycles at retirement or close.
 * Stream and producer totals remain provisional until finalization.
 * The request audit joins each natural decision to its exact proof chain, then
 * checks the independent producer counters. No request identity leaves the group.
 */
import { isDeepStrictEqual } from "node:util";
import type { ComposerStats } from "../../../defense/core/composer";
import { UNIT } from "../../../defense/core/lanes";
import { channelStatsConsistent, type PlaneEvent } from "../../../defense/core/ledger";
import type { ReplayStats } from "../../../defense/core/replay-guard";
import { MAX_SEMANTIC_BODY } from "../../../defense/core/semantic-request";
import { NONCE_PATTERN } from "../../../defense/core/types";
import type { PlaneL2Advisory } from "../../../defense/plane/l2-protocol";
import type { AppFin, BoundaryFin, LedgerRecord, PlaneFin } from "../collector";
import { FINITE_REQUESTS_PER_GROUP, SINGLE_DOCUMENT_STOCK } from "./finite-documents";
import type { FiniteReplaySnapshot } from "./finite-replay";

const zero = {
  records: 0, approved: 0, shed: 0, pbIssued: 0, boundaryPbVerified: 0, boundaryAdmitted: 0,
  baIssued: 0, appBaVerified: 0, appLineageVerified: 0, appAdmitted: 0, executed: 0, completed: 0, mutated: 0,
};
export type ProofTotals = typeof zero;
export type GroupProofs = { totals: ProofTotals; pb: ReplayStats; ba: ReplayStats };
type GroupFin = { plane: PlaneFin; boundary: BoundaryFin; app: AppFin };
const totalFields = Object.keys(zero) as (keyof ProofTotals)[];
const replayFields = [
  "reserved", "committed", "burned", "replayRejected", "capacityRejected", "purged", "open", "size", "highWater", "stateViolations",
] as const;

function check(condition: unknown, stage: string): asserts condition {
  if (!condition) throw new Error("Finite proof audit failed at " + stage);
}
const count = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const positive = (n: unknown): n is number => count(n) && n > 0;
const tag = (s: unknown): s is string => typeof s === "string" && /^[A-Za-z0-9_-]{16}$/.test(s);
const noFailures = (counts: Record<string, number>) => Object.values(counts).every(n => n === 0);
const clockOk = (s: { clockStep: boolean; clockStepMs: number }) =>
  s.clockStep === false && Number.isSafeInteger(s.clockStepMs) && Math.abs(s.clockStepMs) <= 250;

function verifyTotals(t: ProofTotals) {
  check(Object.keys(t).length === totalFields.length && totalFields.every(key => Object.hasOwn(t, key) && count(t[key])), "totals");
  const n = t.approved;
  check(t.records === n + t.shed && t.mutated <= n && t.pbIssued === n && t.boundaryPbVerified === n &&
    t.boundaryAdmitted === n && t.baIssued === n && t.appBaVerified === n && t.appLineageVerified === n &&
    t.appAdmitted === n && t.executed === n && t.completed === n, "approval, issuance, verification and execution counts");
}

/** Each seq must be attributed exactly once, even with interleaved requests. One bit per event. */
function stream(maximum: number) {
  const seen = new Uint8Array(Math.ceil(maximum / 8));
  let attributed = 0;
  let greatest = 0;
  return {
    add(events: readonly { seq: number; nonce: string | null }[], nonce: string) {
      let last = 0;
      for (const e of events) {
        const index = e.seq - 1;
        const mask = 1 << (index & 7);
        check(e.nonce === nonce && positive(e.seq) && e.seq > last && e.seq <= maximum &&
          !(seen[index >>> 3] & mask), "event attribution");
        seen[index >>> 3] |= mask;
        last = e.seq;
        greatest = Math.max(greatest, last);
        attributed++;
      }
    },
    finish(fin: PlaneFin | BoundaryFin | AppFin) {
      const c = fin.channel;
      check(fin.drained === true && fin.finality === undefined && fin.drainTarget === undefined && channelStatsConsistent(c) &&
        c.emitted <= maximum && c.received === c.emitted && c.dropped === 0 && c.queued === 0 && c.unacknowledged === 0 &&
        c.queueHighWater <= c.emitted && (!c.emitted || c.queueHighWater > 0), "strict channel drain");
      // Unique positive integers, with cardinality and maximum both equal to the producer's count.
      check(attributed === c.emitted && greatest === c.emitted, "unattributed events");
    },
  };
}

function decision(e: PlaneEvent, method: LedgerRecord["meta"]["method"]) {
  check(e.kind === "L2_DECIDED" && e.l2ErrorKind === undefined && e.spent === undefined && e.touched === undefined,
    "natural L2 decision");
  if (method === "GET") {
    check(e.class === "open" && e.lane === "open" && e.outcome === "admitted" && e.creditTag === undefined &&
      e.shedReason === undefined && e.held === undefined && e.policySeq === undefined && e.dt === undefined &&
      e.lseq === undefined && e.lvl === undefined, "open admission");
  } else {
    check(method === "POST" && e.class === "mutation" && (e.lane === "credited" || e.lane === "unverified") &&
      positive(e.policySeq) && positive(e.lseq) && count(e.dt) && count(e.lvl), "mutation decision");
    if (e.outcome === "shed") {
      check(e.shedReason === "lane_budget" && e.creditTag === undefined &&
        (e.held === undefined ? e.lvl < UNIT : e.held === true && e.lane === "credited" && e.lvl >= UNIT && e.lvl < 2 * UNIT),
        "ordinary lane shed");
    } else {
      check(e.outcome === "admitted" && e.shedReason === undefined && e.held === undefined &&
        (e.lane === "credited" ? tag(e.creditTag) : e.creditTag === undefined), "mutation admission");
    }
  }
}

/** Response success and persistence are scored separately for each operation family. */
function approved(record: LedgerRecord, tags: Set<string>): boolean {
  const { meta, nonce, harness: h, plane: p, boundary: b, app: a, origin: o } = record;
  check(meta.lane === "protected" && typeof nonce === "string" && NONCE_PATTERN.test(nonce) &&
    h.length === 2 && h[0].kind === "SENT" && h[1].kind === "CLIENT_COMPLETED" && h[1].result === "response", "protected receipt");
  const status = h[1].status;
  check(count(status) && status >= 200 && status <= 599 && p.length >= 6 && p[0].kind === "INGRESS_ACCEPTED" &&
    p[0].stripped === 0 && p[0].uncorrelated === undefined && p[0].ingress === undefined && p[1].kind === "L1_ENTERED" &&
    p[2].kind === "L1_PASSED" && p[3].kind === "L2_ENTERED" && p[p.length - 1].kind === "INGRESS_RESPONDED" &&
    p[p.length - 1].status === status, "protected ingress");
  for (const event of p) {
    check(event.basis === undefined && event.shadow === undefined && (event.kind === "PROOF_ISSUED" || event.pbTag === undefined),
      "natural Plane evidence");
  }
  decision(p[4], meta.method);
  if (p[4].outcome === "shed") {
    check(status === 503 && h[1].outcomeHeader === "l2_shed" && p.length === 6 &&
      !b.length && !a.length && !o.length, "shed isolation");
    return false;
  }
  check(h[1].outcomeHeader === "proxied" && (p.length === 9 || (p.length === 10 && meta.method === "GET" &&
    (p[8].kind === "L2_ENROLLED" || p[8].kind === "L2_ENROLL_SKIPPED"))) && p[5].kind === "EGRESS_ATTEMPTED" &&
    p[6].kind === "PROOF_ISSUED" && p[7].kind === "EGRESS_RESPONDED" && p[7].status === status, "PB issuance");
  const hop = p[5].seq, pb = p[6].pbTag;
  check(b.length === 6 && b[0].kind === "BOUNDARY_ARRIVED" && b[1].kind === "BOUNDARY_ADMITTED" &&
    b[2].kind === "APP_PROOF_ISSUED" && b[3].kind === "BOUNDARY_FORWARDED" && b[4].kind === "BOUNDARY_FORWARD_RESPONDED" &&
    b[4].status === status && b[5].kind === "BOUNDARY_RESPONDED" && b[5].status === status, "Boundary forwarding");
  const ba = b[2].baTag;
  check(tag(pb) && tag(ba) && pb !== ba && !tags.has(pb) && !tags.has(ba) && b[1].hop === hop && b[1].pbTag === pb &&
    b[2].hop === hop && b[2].pbTag === pb && b[3].hop === hop && b[3].pbTag === pb && b[3].baTag === ba, "PB and BA lineage");
  tags.add(pb);
  tags.add(ba);
  check((a.length === 3 || (a.length === 4 && meta.method === "POST" && a[2].kind === "APP_MUTATED")) &&
    a[0].kind === "APP_ADMITTED" && a[0].spoofed === 0 && a[1].kind === "APP_EXECUTED" &&
    a[a.length - 1].kind === "APP_COMPLETED" && a[a.length - 1].status === status, "application execution");
  for (const event of a) check(event.hop === hop && event.pbTag === pb && event.baTag === ba, "application lineage");
  check(o.length === 2 && o[0].kind === "ORIGIN_RECEIVED" && o[0].spoofed === 0 &&
    o[1].kind === "ORIGIN_COMPLETED" && o[1].status === status, "origin completion");
  for (const event of o) check(event.instance === "protected" && event.nonce === nonce && event.hop === hop, "origin lineage");
  return true;
}

function composer(stats: ComposerStats, pass: number, reject: number) {
  check(stats.evaluated === pass + reject && stats.pass === pass && stats.reject === reject &&
    stats.shed === 0 && stats.inFlight === 0 && stats.abandoned === 0 && stats.abandonedReclaimed === 0 &&
    stats.lateVerdictsDiscarded === 0 && noFailures(stats.error), "composer verdicts");
}

function replay(s: ReplayStats, requests: number, width: 1 | 2): ReplayStats {
  check(Object.keys(s).length === replayFields.length && replayFields.every(key => Object.hasOwn(s, key) && count(s[key])) &&
    s.reserved === requests * width && s.committed === s.reserved && !s.burned && !s.replayRejected && !s.capacityRejected &&
    !s.stateViolations && !s.open && s.size === s.reserved - s.purged && s.size <= s.highWater &&
    s.highWater <= s.reserved && (!requests || s.highWater >= width), "settled replay counts");
  // Return a closed projection, never the object supplied by another process.
  return Object.fromEntries(replayFields.map(key => [key, s[key]])) as ReplayStats;
}

export function groupProofs(records: Iterable<LedgerRecord>, fin: GroupFin): GroupProofs {
  const audit = groupProofAudit(FINITE_REQUESTS_PER_GROUP);
  for (const record of records) audit.add(record);
  return audit.finish(fin);
}

/** A receipt can be checked before FIN. A group can only be accepted after the final producer snapshots. */
export function groupProofAudit(limit: number) {
  check(positive(limit) && limit <= SINGLE_DOCUMENT_STOCK, "group stock");
  const planes = stream(10 * limit), boundaries = stream(6 * limit), apps = stream(4 * limit);
  const tags = new Set<string>();
  const decisions: Record<string, number> = {};
  let n = 0, admitted = 0, posts = 0, mutated = 0;
  let unavailable = false;
  return {
    add(record: LedgerRecord) {
      check(!unavailable, "closed proof audit");
      unavailable = true;
      check(++n <= limit, "group size");
      if (approved(record, tags)) {
        admitted++;
        if (record.meta.method === "POST") posts++;
        if (record.app.length === 4) mutated++;
      }
      const d = record.plane[4];
      const key = d.class + "." + d.lane + "." + d.outcome;
      decisions[key] = (decisions[key] ?? 0) + 1;
      planes.add(record.plane, record.nonce);
      boundaries.add(record.boundary, record.nonce);
      apps.add(record.app, record.nonce);
      unavailable = false;
    },
    finish(fin: GroupFin): GroupProofs {
      check(!unavailable, "closed proof audit");
      unavailable = true;
      planes.finish(fin.plane);
      boundaries.finish(fin.boundary);
      apps.finish(fin.app);
      return closeGroup(fin, n, admitted, posts, mutated, decisions);
    },
  };
}

function closeGroup(
  fin: GroupFin, n: number, admitted: number, posts: number, mutated: number, decisions: Record<string, number>,
): GroupProofs {
  const p = fin.plane.advisory as PlaneL2Advisory;
  const { front, hop, l2 } = p;
  const shed = n - admitted;
  check(p.overrideInjected === false && isDeepStrictEqual(p.channelNow, fin.plane.channel) && hop && hop.signFailures === 0 &&
    front.accepted === n && front.proxied === admitted && front.completed === n && front.aborted === 0 &&
    front.parserRejected === 0 && front.inFlight === 0 && front.strippedHeaders === 0 && p.l1.evaluated === n, "Plane FIN");
  check(l2?.sharedPolicy === true && l2.localOpenReads === undefined && l2.occupancy === 0 &&
    isDeepStrictEqual(l2.lanes.decisions, decisions) && l2.lanes.spentOnDiscard.credited === 0 &&
    l2.lanes.spentOnDiscard.unverified === 0, "L2 FIN");
  composer(p.composer, n, 0);
  // A natural bucket shed is a layer reject. A composer shed is saturation.
  composer(l2.composer, admitted, shed);

  const b = fin.boundary.stats;
  const { counters: a, served, guard } = fin.app.stats;
  check(clockOk(b) && clockOk(guard), "verifier clocks");
  check(b.arrived === admitted && b.relayed === admitted && b.forwardResponded === admitted && b.responded === admitted &&
    b.rejected === 0 && b.forwardFailed === 0 && b.aborted === 0 && b.parserRejected === 0 && b.protocolRefused === 0 &&
    noFailures(b.forwardFailedByKind) && noFailures(b.rejectedByReason), "Boundary FIN");
  check(a.refused === 0 && a.parserRejected === 0 && a.protocolRefused === 0 && noFailures(a.refusedByReason) &&
    a.stateMutations === mutated && served.received === admitted && served.aborted === 0 && served.overloaded === 0 &&
    served.spoofedHeadersSeen === 0, "App FIN");
  check(b.contentReadsStarted === posts && guard.contentReadsStarted === posts && count(b.contentBytesRead) &&
    b.contentBytesRead >= posts && b.contentBytesRead <= posts * MAX_SEMANTIC_BODY &&
    b.contentBytesRead === guard.contentBytesRead, "verified request bodies");
  check(count(b.pbVerified) && count(guard.baVerified) && count(guard.lineageVerified), "missing verification counters");
  const totals = {
    records: n, approved: admitted, shed, pbIssued: hop.issued, boundaryPbVerified: b.pbVerified,
    boundaryAdmitted: b.admitted, baIssued: b.appProofsIssued, appBaVerified: guard.baVerified,
    appLineageVerified: guard.lineageVerified, appAdmitted: a.admitted, executed: a.executed, completed: served.completed, mutated,
  };
  verifyTotals(totals);
  return { totals, pb: replay(b.replay, admitted, 1), ba: replay(guard.replay, admitted, 2) };
}

function verifyOwner(owner: FiniteReplaySnapshot, role: "pb" | "ba", groups: Map<number, GroupProofs>, total: ProofTotals) {
  const width = role === "pb" ? 1 : 2;
  check(owner.role === role && positive(owner.capacity) && count(owner.capacity * width) &&
    owner.failed === false && positive(owner.fenceMs) && clockOk(owner) && owner.openTickets === 0 &&
    Array.isArray(owner.workers) && owner.workers.length === groups.size, "closed replay owner");
  const global = replay(owner.replay, total.approved, width);
  check(global.highWater <= owner.capacity * width && (!total.approved || global.size >= width), "replay capacity and retained stock");
  const seen = new Set<number>();
  let committed = 0, purged = 0, stock = 0, peaks = 0;
  for (const worker of owner.workers) {
    const group = groups.get(worker.worker);
    check(group && !seen.has(worker.worker) && worker.disconnected === true && worker.openTickets === 0, "closed worker roster");
    seen.add(worker.worker);
    const reported = replay(group[role], group.totals.approved, width);
    const actual = replay(worker.replay, group.totals.approved, width);
    // All ingress drains precede every FIN. Only a new reservation can trigger expiry,
    // so even retained stock and purge counts must match across these snapshots.
    check(isDeepStrictEqual(reported, actual) && actual.highWater <= global.highWater, "worker replay attribution");
    committed += actual.committed;
    purged += actual.purged;
    stock += actual.size;
    peaks += actual.highWater;
  }
  // Peaks need not coincide. All other fields are additive or independently required to be zero.
  check(global.committed === committed && global.purged === purged && global.size === stock &&
    global.highWater <= peaks, "global replay attribution");
}

export function reconcileProofs(
  pb: FiniteReplaySnapshot, ba: FiniteReplaySnapshot, inputs: readonly { worker: number; proofs: GroupProofs }[],
  singleDocuments = false,
): ProofTotals {
  check(Array.isArray(inputs) && inputs.length > 0 && inputs.length <= 128 && pb.capacity === ba.capacity, "replay topology");
  const groups = new Map<number, GroupProofs>();
  const total = { ...zero };
  for (const { worker, proofs } of inputs) {
    check(count(worker) && worker < inputs.length && !groups.has(worker), "group roster");
    groups.set(worker, proofs);
    check(Object.keys(proofs).length === 3 && Object.hasOwn(proofs, "totals") &&
      Object.hasOwn(proofs, "pb") && Object.hasOwn(proofs, "ba"), "group summary");
    verifyTotals(proofs.totals);
    check(proofs.totals.records <= (singleDocuments && inputs.length === 1 ? SINGLE_DOCUMENT_STOCK : FINITE_REQUESTS_PER_GROUP), "group totals");
    for (const field of totalFields) total[field] += proofs.totals[field];
  }
  verifyTotals(total);
  verifyOwner(pb, "pb", groups, total);
  verifyOwner(ba, "ba", groups, total);
  return total;
}
