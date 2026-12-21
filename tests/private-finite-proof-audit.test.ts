import assert from "node:assert/strict";
import { test } from "node:test";
import type { ComposerStats } from "../defense/core/composer";
import { UNIT } from "../defense/core/lanes";
import type { AppEvent, BoundaryEvent, ChannelStats, PlaneEvent } from "../defense/core/ledger";
import type { ReplayStats } from "../defense/core/replay-guard";
import type { PlaneL2Advisory } from "../defense/plane/l2-protocol";
import type { AppFin, BoundaryFin, LedgerRecord, PlaneFin } from "../lab/defense/collector";
import { DEFAULT_COLLECTOR_LIMITS } from "../lab/defense/collector";
import { FiniteDocumentCollector } from "../lab/defense/private-browser/finite-document-collector";
import { groupProofAudit, groupProofs, reconcileProofs, type GroupProofs } from "../lab/defense/private-browser/finite-proof-audit";
import type { FiniteReplaySnapshot } from "../lab/defense/private-browser/finite-replay";

function replay(committed: number, purged = 0, highWater = committed): ReplayStats {
  return { reserved: committed, committed, burned: 0, replayRejected: 0, capacityRejected: 0, purged,
    open: 0, size: committed - purged, highWater, stateViolations: 0 };
}
function channel(n: number): ChannelStats {
  return { emitted: n, lastSeq: n, sent: n, received: n, queued: 0, dropped: 0, unacknowledged: 0, queueHighWater: n };
}
function composer(pass: number, reject: number): ComposerStats {
  return { evaluated: pass + reject, pass, reject, shed: 0, error: { throw: 0, timeout: 0, invalid_verdict: 0 },
    inFlight: 0, inFlightHighWater: 1, abandoned: 0, abandonedReclaimed: 0, lateVerdictsDiscarded: 0 };
}

type Kind = "document" | "enroll" | "credited" | "shed" | "held" | "unverified";
function fixture(...kinds: Kind[]) {
  const records: LedgerRecord[] = [];
  const decisions: Record<string, number> = {};
  let planeSeq = 0, boundarySeq = 0, appSeq = 0, admitted = 0, posts = 0, mutations = 0;
  const creditTag = "C".repeat(16);
  for (const [i, kind] of kinds.entries()) {
    const nonce = String(i).padStart(22, "N");
    const pbTag = String(i).padStart(16, "P"), baTag = String(i).padStart(16, "B");
    const next = (kind: PlaneEvent["kind"]): PlaneEvent => ({ kind, nonce, t: planeSeq, seq: ++planeSeq });
    const open = kind === "document" || kind === "enroll";
    const shed = kind === "shed" || kind === "held";
    const status = shed ? 503 : open ? 200 : kind === "credited" ? 303 : 422;
    const plane: PlaneEvent[] = [{ ...next("INGRESS_ACCEPTED"), stripped: 0 }, next("L1_ENTERED"), next("L1_PASSED"), next("L2_ENTERED")];
    const d: PlaneEvent = open ? { ...next("L2_DECIDED"), class: "open", lane: "open", outcome: "admitted" } :
      { ...next("L2_DECIDED"), class: "mutation", lane: kind === "held" || kind === "credited" ? "credited" : "unverified",
        dt: 1, lvl: kind === "held" ? UNIT : 0, lseq: i + 1, policySeq: i + 1, outcome: shed ? "shed" : "admitted",
        ...(shed && { shedReason: "lane_budget" as const }), ...(kind === "held" && { held: true as const }),
        ...(kind === "credited" && { creditTag }) };
    const key = d.class + "." + d.lane + "." + d.outcome;
    decisions[key] = (decisions[key] ?? 0) + 1;
    const r: LedgerRecord = {
      nonce, rid: "r" + i, latencyMs: 1,
      meta: { lane: "protected", phase: "private-browser", cls: "canary", scenario: open ? "document" : "inquiry",
        journey: null, step: null, method: open ? "GET" : "POST" },
      harness: [{ kind: "SENT" }, { kind: "CLIENT_COMPLETED", result: "response", outcomeHeader: shed ? "l2_shed" : "proxied", status }],
      plane, boundary: [], app: [], origin: [],
    };
    r.plane.push(d);
    if (!shed) {
      admitted++;
      if (!open) posts++;
      const attempt = next("EGRESS_ATTEMPTED");
      r.plane.push(attempt, { ...next("PROOF_ISSUED"), pbTag }, { ...next("EGRESS_RESPONDED"), status });
      if (kind === "enroll") r.plane.push({ ...next("L2_ENROLLED"), creditTag, fill: [4, 0], policySeq: i + 1 });
      const hop = attempt.seq;
      const identity = { hop, pbTag, baTag };
      const b = (kind: BoundaryEvent["kind"]): BoundaryEvent => ({ kind, nonce, t: boundarySeq, seq: ++boundarySeq });
      r.boundary.push(b("BOUNDARY_ARRIVED"), { ...b("BOUNDARY_ADMITTED"), hop, pbTag },
        { ...b("APP_PROOF_ISSUED"), ...identity }, { ...b("BOUNDARY_FORWARDED"), ...identity },
        { ...b("BOUNDARY_FORWARD_RESPONDED"), status }, { ...b("BOUNDARY_RESPONDED"), status });
      const a = (kind: AppEvent["kind"]): AppEvent => ({ kind, nonce, ...identity, t: appSeq, seq: ++appSeq });
      r.app.push({ ...a("APP_ADMITTED"), spoofed: 0 }, a("APP_EXECUTED"));
      if (kind === "credited") {
        mutations++;
        r.app.push({ ...a("APP_MUTATED"), inquiryId: "private-inquiry-row" });
      }
      r.app.push({ ...a("APP_COMPLETED"), status });
      r.origin.push({ instance: "protected", nonce, hop, kind: "ORIGIN_RECEIVED", spoofed: 0 },
        { instance: "protected", nonce, hop, kind: "ORIGIN_COMPLETED", status });
    }
    r.plane.push({ ...next("INGRESS_RESPONDED"), status });
    records.push(r);
  }
  const n = records.length;
  const bucket = { capacity: 1, levelUnits: UNIT, takes: 0, admitted: 0, shed: 0 };
  const advisory: PlaneL2Advisory = {
    rssMaxMb: 0, eventLoopDelayMaxMs: 0, eventLoopDelayP99Ms: 0, cpuUserMs: 0, cpuSystemMs: 0,
    front: { accepted: n, completed: n, inFlight: 0, inFlightHighWater: 1, parserRejected: 0, proxied: admitted,
      aborted: 0, strippedHeaders: 0 },
    l1: { evaluated: n, grammarParses: posts }, composer: composer(n, 0), hop: { issued: admitted, signFailures: 0, droppedUnbound: 0 },
    overrideInjected: false, channelNow: channel(planeSeq),
    l2: {
      sharedPolicy: true, composer: composer(admitted, n - admitted), occupancy: 0,
      lanes: {
        epoch: 0, poisoned: false, digest: "", credited: bucket, unverified: { ...bucket }, decisions,
        spentOnDiscard: { credited: 0, unverified: 0 },
        filter: { epoch: 0, bitsPerGeneration: 128, hashes: 4, popcount: [0, 0], fillRatio: [0, 0], fprEstimate: 0,
          inserts: 0, lookups: 0, hits: 0, rotations: 0 },
        ledger: { size: 0, capacity: 1, highWater: 0, committedLive: 0, allocated: 0, purged: 0, fullRefusals: 0, stateViolations: 0 },
      },
    },
  };
  const verification = { contentReadsStarted: posts, contentBytesRead: posts * 200, clockStep: false, clockStepMs: -1 };
  const plane: PlaneFin = { drained: true, channel: channel(planeSeq), advisory };
  const boundary: BoundaryFin = { drained: true, channel: channel(boundarySeq), stats: {
    ...verification, arrived: admitted, admitted, rejected: 0, rejectedByReason: {}, pbVerified: admitted,
    appProofsIssued: admitted, relayed: admitted, forwardResponded: admitted, forwardFailed: 0,
    forwardFailedByKind: { refused: 0, reset: 0, timeout: 0, error: 0, busy: 0, cancelled: 0 }, responded: admitted,
    aborted: 0, parserRejected: 0, protocolRefused: 0, replay: replay(admitted),
  } };
  const app: AppFin = { drained: true, channel: channel(appSeq), stats: {
    counters: { admitted, refused: 0, executed: admitted, stateMutations: mutations, parserRejected: 0, protocolRefused: 0, refusedByReason: {} },
    served: { received: admitted, completed: admitted, aborted: 0, overloaded: 0, activeHighWater: 1, spoofedHeadersSeen: 0 },
    guard: { ...verification, replay: replay(admitted * 2), baVerified: admitted, lineageVerified: admitted },
  } };
  return { records, fin: { plane, boundary, app }, advisory };
}

test("a single ledger pass joins both issuances, all three checks, execution and independent lane sheds", () => {
  const { records, fin } = fixture("document", "enroll", "credited", "shed", "held", "unverified");
  const proofs = groupProofs(records.reverse().values(), fin);
  assert.deepEqual(proofs, {
    totals: {
      records: 6, approved: 4, shed: 2, pbIssued: 4, boundaryPbVerified: 4, boundaryAdmitted: 4,
      baIssued: 4, appBaVerified: 4, appLineageVerified: 4, appAdmitted: 4, executed: 4, completed: 4, mutated: 1,
    },
    pb: replay(4), ba: replay(8),
  });
  const wire = JSON.stringify(proofs);
  assert.ok(Buffer.byteLength(wire) < 1024);
  assert.doesNotMatch(wire, /private-inquiry-row|NNNN|PPPP|BBBB|CCCC|nonce|rid|inquiryId/);
  fin.app.stats.guard.replay.open++;
  assert.equal(proofs.ba.open, 0);
});

function receipts(n: number, pending = n) {
  const c = new FiniteDocumentCollector(null, { ...DEFAULT_COLLECTOR_LIMITS, maxRequests: n });
  c.enableOriginStreams();
  c.enableLaneStreams();
  c.enableDocumentAudit(n, pending);
  return c;
}

function feeds(c: FiniteDocumentCollector, record: LedgerRecord) {
  const { nonce } = record;
  return {
    plane: () => c.ingestFrame({ type: "events", events: record.plane, dropped: 0 }),
    boundary: () => c.ingestBoundaryFrame({ type: "events", events: record.boundary, dropped: 0 }),
    app: () => c.ingestAppFrame({ type: "events", events: record.app, dropped: 0 }),
    response: () => c.clientCompleted(nonce, { result: "response", status: 200, outcomeHeader: "proxied", latencyMs: 1 }),
  };
}

function finalize(c: FiniteDocumentCollector, fin: ReturnType<typeof fixture>["fin"]) {
  c.planeFinished(fin.plane);
  c.boundaryFinished(fin.boundary);
  c.appFinished(fin.app);
  c.freeze();
}

test("all four document feeds can finish last, a later receipt can finish first, and final totals match full retention", () => {
  for (const last of ["plane", "app", "boundary", "response"] as const) {
    const { records, fin } = fixture("document", "document");
    const c = receipts(2);
    for (const r of records) assert(c.sent(r.nonce, r.meta));
    const [first, second] = records.map(r => feeds(c, r));
    for (const [name, feed] of Object.entries(first)) if (name !== last) feed();
    assert.equal(c.checkedDocuments, 0);
    if (last === "response") for (const feed of Object.values(second)) feed();
    assert.equal(c.checkedDocuments, last === "response" ? 1 : 0);
    first[last]();
    if (last !== "response") for (const feed of Object.values(second)) feed();
    assert.equal(c.size, 2);
    assert.equal(c.checkedDocuments, 2);
    assert.equal([...c.allRecords()].length, 0);
    assert.throws(() => c.documentProofs());
    finalize(c, fin);
    assert.deepEqual(c.documentProofs(), groupProofs(records, fin));
    assert.throws(() => c.documentProofs());
  }
});

test("retirement validates the document lifecycle even with complete feeds and an intact proof chain", () => {
  const { records: [r], fin } = fixture("document");
  // A later Plane event contradicts the correlated ingress. Neither the tags nor the counts change.
  r.plane[8].uncorrelated = true;
  assert.equal(groupProofs([r], fin).totals.approved, 1);
  const c = receipts(1);
  assert(c.sent(r.nonce, r.meta));
  const f = feeds(c, r);
  f.plane(); f.boundary(); f.app();
  assert.equal(c.anomalyTotalSoFar, 0);
  assert.throws(f.response, /Invalid finite lifecycle/);
  assert.equal(c.checkedDocuments, 0);
  assert.equal(c.anomalyTotalSoFar, 1);
  finalize(c, fin);
  assert.throws(() => c.documentProofs());
});

test("a non-200 client response is refused before document retirement", () => {
  const { records: [r], fin } = fixture("document");
  const c = receipts(1);
  assert(c.sent(r.nonce, r.meta));
  const f = feeds(c, r);
  f.plane(); f.boundary(); f.app();
  assert.throws(() => c.clientCompleted(r.nonce, {
    result: "response", status: 503, outcomeHeader: "proxied", latencyMs: 1,
  }), /Inconsistent finite window/);
  assert.equal(c.checkedDocuments, 0);
  finalize(c, fin);
  assert.throws(() => c.documentProofs());
});

test("retirement retains nonce uniqueness, a strict incomplete-receipt limit, and late-event rejection", () => {
  for (const fault of ["full", "duplicate", "late", "missing", "unknown", "tampered"]) {
    const { records: [r, next], fin } = fixture("document", "document");
    const c = receipts(2, 1);
    assert(c.sent(r.nonce, r.meta));
    const f = feeds(c, r);
    if (fault === "full") assert.equal(c.sent(next.nonce, next.meta), false);
    else if (fault === "unknown") assert.throws(() => c.acceptAppEvent({ ...r.app[0], kind: "APP_REFUSED", nonce: null }));
    else {
      f.boundary(); f.plane(); f.response();
      if (fault === "tampered") {
        r.app[1].baTag = r.app[1].pbTag;
        assert.throws(f.app);
      } else if (fault !== "missing") {
        f.app();
        assert.equal(c.checkedDocuments, 1);
        if (fault === "late") assert.throws(() => c.acceptBoundaryEvent(r.boundary[0]));
        if (fault === "duplicate") assert.equal(c.sent(r.nonce, r.meta), false);
      }
    }
    finalize(c, fin);
    assert.throws(() => c.documentProofs());
  }
});

test("producer loss, bad clocks and finality still invalidate an entirely retired group", () => {
  for (const fault of ["drop", "late", "anonymous", "clock", "gap", "reservation", "counter", "stopped"]) {
    const { records: [r], fin } = fixture("document");
    const c = receipts(1);
    assert(c.sent(r.nonce, r.meta));
    for (const feed of Object.values(feeds(c, r))) feed();
    assert.equal(c.checkedDocuments, 1);
    if (fault === "drop") c.ingestAppFrame({ type: "events", events: [], dropped: 1 });
    if (fault === "late") assert.throws(() => c.acceptPlaneEvent(r.plane[0]));
    if (fault === "anonymous") {
      assert.throws(() => c.acceptAppEvent({ ...r.app[0], kind: "APP_REFUSED", nonce: null }));
      assert(c.anomalyTotalSoFar > 0);
    }
    if (fault === "clock") fin.app.stats.guard.clockStep = true;
    if (fault === "gap") fin.plane.channel.lastSeq++;
    if (fault === "reservation") fin.boundary.stats.replay.open++;
    if (fault === "counter") fin.app.stats.guard.lineageVerified = 0;
    if (fault === "stopped") fin.plane.drained = false;
    finalize(c, fin);
    assert.throws(() => c.documentProofs());
  }
});

test("the incremental audit cannot recover after an attribution error or close twice", () => {
  const { records: [a, b], fin } = fixture("document", "document");
  const audit = groupProofAudit(2);
  audit.add(b);
  a.app[2].seq = b.app[2].seq;
  assert.throws(() => audit.add(a), /event attribution/);
  assert.throws(() => audit.add(b), /closed/);
  assert.throws(() => audit.finish(fin), /closed/);
  const missing = groupProofAudit(2);
  missing.add(b);
  assert.throws(() => missing.finish(fin), /unattributed/);
  assert.throws(() => missing.finish(fin), /closed/);
});

test("a fully shed group accounts for every refusal without any reservations", () => {
  const { records, fin } = fixture("shed", "held");
  const proofs = groupProofs(records, fin);
  assert.equal(proofs.totals.shed, 2);
  assert.equal(proofs.totals.executed, 0);
  assert.deepEqual(proofs.pb, replay(0));
  assert.deepEqual(proofs.ba, replay(0));
});

test("one missing, extra, misattributed or simulated event invalidates the chain despite unchanged FINs", () => {
  const changes: ((records: LedgerRecord[]) => void)[] = [
    ([r]) => { r.plane[2].basis = "simulated"; },
    ([r]) => { r.plane[4].outcome = "degraded"; },
    ([r]) => { r.plane[6].kind = "EGRESS_ATTEMPTED"; },
    ([r]) => { r.boundary[1].hop = r.plane[0].seq; },
    ([r]) => { r.boundary[2].pbTag = r.boundary[2].baTag; },
    ([r]) => { r.boundary[3].kind = "APP_PROOF_ISSUED"; },
    ([r]) => { r.app[0].nonce = "x".repeat(22); },
    ([r]) => { r.app[1].kind = "APP_ADMITTED"; },
    ([r]) => { r.app[1].baTag = r.app[0].pbTag; },
    ([r]) => { r.app[2].hop = 77; },
    ([r]) => { r.origin[1].status = 500; },
    ([r]) => { r.harness[1].result = "timeout"; },
    ([a, b]) => { b.plane[0].seq = a.plane[0].seq; },
    ([a, b]) => {
      const pbTag = a.plane[6].pbTag;
      b.plane[6].pbTag = pbTag;
      for (const e of [...b.boundary, ...b.app]) if (e.pbTag) e.pbTag = pbTag;
    },
  ];
  for (const change of changes) {
    const { records, fin } = fixture("document", "credited");
    change(records);
    assert.throws(() => groupProofs(records, fin), /Finite proof audit/);
  }
});

test("a shed requires a genuine budget decision, 503 delivery and no downstream activity", () => {
  const changes: ((r: LedgerRecord) => void)[] = [
    r => { r.plane[4].shedReason = "evaluator_saturation"; },
    r => { r.plane[4].held = true; },
    r => { r.plane[4].creditTag = "C".repeat(16); },
    r => { r.plane[4].policySeq = undefined; },
    r => { r.harness[1].outcomeHeader = "proxied"; },
    r => { r.harness[1].status = r.plane[5].status = 200; },
    r => { r.origin.push({ instance: "protected", hop: 1, nonce: r.nonce, kind: "ORIGIN_RECEIVED" }); },
  ];
  for (const change of changes) {
    const { records, fin } = fixture("shed");
    change(records[0]);
    assert.throws(() => groupProofs(records, fin), /Finite proof audit/);
  }
});

test("producer FINs must independently prove issuance, verification, execution, replay and complete delivery", () => {
  const changes: ((f: ReturnType<typeof fixture>) => void)[] = [
    ({ advisory }) => { advisory.overrideInjected = true; },
    ({ advisory }) => { advisory.hop!.issued++; },
    ({ advisory }) => { advisory.l2.composer.shed++; },
    ({ advisory }) => { advisory.l2.lanes.decisions["open.open.admitted"]++; },
    ({ advisory }) => { advisory.l2.sharedPolicy = undefined; },
    ({ fin }) => { fin.boundary.stats.pbVerified = 1; },
    ({ fin }) => { fin.boundary.stats.appProofsIssued++; },
    ({ fin }) => { fin.app.stats.guard.baVerified = undefined; },
    ({ fin }) => { fin.app.stats.guard.lineageVerified = 1; },
    ({ fin }) => { fin.app.stats.guard.contentBytesRead--; },
    ({ fin }) => { fin.app.stats.guard.clockStep = true; },
    ({ fin }) => { fin.app.stats.counters.executed--; },
    ({ fin }) => { fin.app.stats.counters.stateMutations--; },
    ({ fin }) => { fin.app.stats.served.completed--; },
    ({ fin }) => { fin.boundary.stats.replay.open++; },
    ({ fin }) => { fin.boundary.stats.replay.replayRejected++; },
    ({ fin }) => { fin.app.stats.guard.replay = replay(2); },
    ({ fin }) => { fin.plane.drained = false; },
    ({ fin }) => { fin.app.drainTarget = { count: 0, dropped: 0, lastSeq: 0 }; },
    ({ fin }) => { fin.boundary.channel = channel(fin.boundary.channel.emitted + 1); },
    ({ fin }) => { fin.app.channel.received--; fin.app.channel.unacknowledged++; },
    ({ fin }) => { fin.app.channel.emitted++; fin.app.channel.lastSeq++; fin.app.channel.dropped++; },
  ];
  for (const change of changes) {
    const f = fixture("document", "credited");
    change(f);
    assert.throws(() => groupProofs(f.records, f.fin), /Finite proof audit/);
  }
});

function group(...kinds: Kind[]): GroupProofs {
  const { records, fin } = fixture(...kinds);
  return JSON.parse(JSON.stringify(groupProofs(records, fin)));
}

function owners() {
  const inputs = [{ worker: 1, proofs: group("document") }, { worker: 0, proofs: group("enroll", "credited", "held") }];
  const worker = (worker: number, replay: ReplayStats) => ({ worker, replay, disconnected: true, openTickets: 0 });
  const common = { failed: false, openTickets: 0, capacity: 3, fenceMs: 1_790_000_000_000, clockStepMs: 1, clockStep: false };
  // Worker 1 reserves last. Before any FIN, one PB and three app entries of worker 0 have expired.
  inputs[1].proofs.pb = replay(2, 1);
  inputs[1].proofs.ba = replay(4, 3);
  const pb: FiniteReplaySnapshot = { ...common, role: "pb", replay: replay(3, 1, 2),
    workers: [worker(0, replay(2, 1)), worker(1, replay(1))] };
  const ba: FiniteReplaySnapshot = { ...common, role: "ba", replay: replay(6, 3, 4),
    workers: [worker(1, replay(2)), worker(0, replay(4, 3))] };
  return { pb, ba, inputs };
}

test("global reconciliation permits pre-drain purges, odd BA stock and non-coincident peaks", () => {
  const { pb, ba, inputs } = owners();
  assert.deepEqual(reconcileProofs(pb, ba, inputs), {
    records: 4, approved: 3, shed: 1, pbIssued: 3, boundaryPbVerified: 3, boundaryAdmitted: 3,
    baIssued: 3, appBaVerified: 3, appLineageVerified: 3, appAdmitted: 3, executed: 3, completed: 3, mutated: 1,
  });
});

test("global totals cannot hide worker loss, reassignment, replay anomalies, unsafe clocks or outstanding tickets", () => {
  const changes: ((f: ReturnType<typeof owners>) => void)[] = [
    ({ inputs }) => { inputs[0].worker = 0; },
    ({ inputs }) => { inputs[0].proofs.totals.approved = NaN; },
    ({ inputs }) => { inputs[1].proofs.totals.boundaryPbVerified--; inputs[0].proofs.totals.boundaryPbVerified++; },
    ({ inputs }) => { inputs[1].proofs.pb = replay(2, 2); },
    ({ inputs }) => { inputs[1].proofs.pb = replay(2); },
    ({ inputs }) => { inputs[1].proofs.ba = replay(4, 3, 3); },
    ({ inputs }) => { Object.assign(inputs[0].proofs, { nonce: "unexpected" }); },
    ({ pb }) => { pb.workers.pop(); },
    ({ pb }) => { pb.workers[0].worker = 1; },
    ({ pb }) => { pb.workers[1].disconnected = false; },
    ({ pb }) => { pb.workers[1].openTickets++; },
    ({ pb }) => { pb.workers[0].replay = replay(1); pb.workers[1].replay = replay(2, 1); },
    ({ pb }) => { pb.workers[0].replay = replay(2); },
    ({ pb }) => { pb.replay = replay(3); },
    ({ pb }) => { pb.clockStepMs = -251; },
    ({ pb }) => { pb.replay.stateViolations++; },
    ({ ba }) => { ba.replay.highWater = 3; },
    ({ ba }) => { ba.replay.burned++; ba.replay.committed--; },
    ({ ba }) => { ba.role = "pb"; },
    ({ ba }) => { ba.workers[0].replay.open++; },
    ({ ba }) => { ba.openTickets++; },
    ({ ba }) => { ba.failed = true; },
    ({ ba }) => { ba.clockStep = true; },
    ({ pb, ba }) => { pb.capacity = ba.capacity = 1; },
  ];
  for (const change of changes) {
    const f = owners();
    change(f);
    assert.throws(() => reconcileProofs(f.pb, f.ba, f.inputs), /Finite proof audit/);
  }
});
