import assert from "node:assert/strict";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import {
  APP_FINALITY_KINDS, BOUNDARY_FINALITY_KINDS, PLANE_FINALITY_KINDS, ProducerFinality, nonceSegment, type FenceRequest, type FinalityReport,
} from "../defense/core/finality";
import type { AppEvent, BoundaryEvent, BoundaryEventKind, ChannelStats, PlaneEvent, PlaneEventKind } from "../defense/core/ledger";
import { Collector, type RequestMeta } from "../lab/defense/collector";
import type { IngressCounts } from "../lab/defense/private-browser/ingress";
import { reconcilePrivateBrowser } from "../lab/defense/private-browser/reconcile";
import { DEFAULT_SEGMENT_LIMITS, SegmentRouter, type SealedIdentity, type SegmentLimits, type StoreVerdict } from "../lab/defense/private-browser/segments";
import { scanStore, storeVerdict } from "../lab/defense/private-browser/store";
import { recordFinalityViolation, VIOLATION_MARKER } from "../lab/defense/private-browser/finality-violation";

const META: RequestMeta = { lane: "protected", phase: "private-browser", cls: "canary", scenario: "other-read", journey: null, step: null, method: "GET" };
const SHA = "a".repeat(40);
type Summary = {
  runId: string; complete: boolean; reason: string; requests: number; anomalyTotal: number; anomalyCodes: string[]; drained: boolean;
  mutations: number | null; edge: IngressCounts; journal: { lines: number; bytes: number; sha256: string; overflow: boolean };
  finality: {
    contract: string; established: boolean; fence: number; attempts: number; ingress: { inFlight: number }; postSeal: number;
    producers: Record<"plane" | "boundary" | "app", { open: number; openEarlier: number; fenced: number } | null>;
  };
  continuous: { runtime: { runId: string }; segment: number; previous: { runId: string } | null };
};
type Producers = { plane: ProducerFinality; boundary: ProducerFinality; app: ProducerFinality };
type CheckpointContext = {
  router: SegmentRouter; call: number; fence: FenceRequest; channel: (count: number) => ChannelStats; sent: { plane: number; boundary: number; app: number };
  producers: Producers;
};

/**
 * One fake runtime: the router plus three child streams whose sequence numbers, FIN counters and finality reports behave like the real
 * producers'. Each fake producer keeps a REAL `ProducerFinality`: it observes every event the harness sends for it and answers fences.
 */
function harness(options: {
  limits?: Partial<SegmentLimits>; store?: StoreVerdict; answer?: boolean; mutations?: () => number;
  checkpoint?: (context: CheckpointContext) => void | Promise<void>;
  latchProducerViolations?: boolean;
} = {}) {
  const root = mkdtempSync(path.join(tmpdir(), "lm-continuous-"));
  let verdict: StoreVerdict = options.store ?? { ok: true };
  const edge: IngressCounts = { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 };
  const sent = { plane: 0, boundary: 0, app: 0 };
  const failures: string[] = [];
  const violations: SealedIdentity[] = [];
  const fences: FenceRequest[] = [];
  const producerViolations: number[] = [];
  const producers: Producers = {
    plane: new ProducerFinality(PLANE_FINALITY_KINDS), boundary: new ProducerFinality(BOUNDARY_FINALITY_KINDS), app: new ProducerFinality(APP_FINALITY_KINDS),
  };
  let release: (() => void) | null = null;
  let hold = false;
  let checkpoints = 0;
  const channel = (count: number): ChannelStats => ({ emitted: count, dropped: 0, sent: count, received: count, queued: 0, unacknowledged: 0, queueHighWater: 1, lastSeq: count });
  const answer = (router: SegmentRouter, fence: FenceRequest, overrides: { plane?: Partial<FinalityReport> | null } = {}) => {
    const plane = overrides.plane === null ? undefined : { ...producers.plane.fence(fence), ...overrides.plane };
    router.planeFinished({ drained: true, channel: channel(sent.plane), advisory: {} as never, ...(plane && { finality: plane }) });
    router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never, finality: producers.boundary.fence(fence) });
    router.appFinished({ drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: options.mutations?.() ?? 0 }, guard: { clockStepMs: 0 } } as never, finality: producers.app.fence(fence) });
  };
  const router: SegmentRouter = new SegmentRouter({
    root, gitSha: SHA, runtimeId: "6924111b-0e3f-42da-b5c1-0ffbbb517462",
    limits: { ...DEFAULT_SEGMENT_LIMITS, settleMs: 500, checkpointMs: 50, finalityMs: 200, finalityRetryMs: 10, ...options.limits },
    store: () => verdict,
    edge: () => ({ ...edge }),
    onFailure: detail => failures.push(detail),
    onViolation: violated => violations.push(violated),
    onProducerViolation: () => {
      producerViolations.push(router.totals.finalityViolations);
      if (options.latchProducerViolations) recordFinalityViolation(root, "6924111b-0e3f-42da-b5c1-0ffbbb517462", null);
    },
    checkpoint: async (_timeoutMs, fence): Promise<void> => {
      checkpoints++;
      fences.push(fence);
      if (hold) await new Promise<void>(resolve => { release = resolve; });
      if (options.checkpoint) return options.checkpoint({ router, call: checkpoints, fence, channel, sent, producers });
      if (options.answer === false) return;
      answer(router, fence);
    },
  });
  const plane = (nonce: string | null, kind: PlaneEventKind, extra: Partial<PlaneEvent> = {}, seq = ++sent.plane): PlaneEvent => ({ seq, nonce, kind, t: 0, ...extra });
  const boundary = (nonce: string | null, kind: BoundaryEventKind, extra: Partial<BoundaryEvent> = {}, seq = ++sent.boundary): BoundaryEvent => ({ seq, nonce, kind, t: 0, ...extra });
  return {
    root, router, edge, failures, violations, fences, sent, producers, answer, producerViolations,
    get checkpoints() { return checkpoints; },
    setStore(next: StoreVerdict, notify = true) { verdict = next; if (notify) router.storeChanged(); },
    holdCheckpoints() { hold = true; },
    releaseCheckpoint() { hold = false; release?.(); },
    /** A frame from the fake Plane: every event passes its finality bookkeeping first, as in defense/plane/runtime.ts. */
    planeFrame(events: PlaneEvent[], dropped = 0) {
      for (const event of events) producers.plane.observe(event);
      router.ingestFrame({ type: "events", events, dropped });
    },
    boundaryFrame(events: BoundaryEvent[]) {
      for (const event of events) producers.boundary.observe(event);
      router.ingestBoundaryFrame({ type: "events", events, dropped: 0 });
    },
    appFrame(events: AppEvent[]) {
      for (const event of events) producers.app.observe(event);
      router.ingestAppFrame({ type: "events", events, dropped: 0 });
    },
    plane, boundary,
    /** The Plane's L1 refusal of `nonce` (404), as the real front emits it. False when the fake Plane's fence refuses it instead. */
    planeRefusal(nonce: string): boolean {
      if (!producers.plane.admit(nonce)) return false;
      this.planeFrame([plane(nonce, "INGRESS_ACCEPTED", { stripped: 0 }), plane(nonce, "L1_ENTERED"),
        plane(nonce, "L1_REJECTED", { reason: "a7.path_not_allowed", stage: "pre_parse" }), plane(nonce, "INGRESS_RESPONDED", { status: 404 })]);
      return true;
    },
    /** A request the Plane refuses at L1, delivered and completed as the ingress would. */
    refused(): { nonce: string | null; receipt: string | null } {
      const reserved = router.reserve(META);
      if (reserved === null) return { nonce: null, receipt: null };
      edge.admitted++;
      this.planeRefusal(reserved.nonce);
      router.completed(reserved.nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
      return reserved;
    },
    summaries(): (Summary & { dir: string })[] {
      return readdirSync(path.join(root, "segments")).sort().flatMap(name => {
        const dir = path.join(root, "segments", name);
        try { return [{ ...JSON.parse(readFileSync(path.join(dir, "summary.json"), "utf8")) as Summary, dir }]; } catch { return []; }
      });
    },
    journalRows(dir: string): Record<string, unknown>[] {
      return readFileSync(path.join(dir, "journal.jsonl"), "utf8").split("\n").filter(Boolean).map(line => JSON.parse(line) as Record<string, unknown>);
    },
    cleanup() { rmSync(root, { recursive: true, force: true }); },
  };
}

const until = async (condition: () => boolean) => { while (!condition()) await new Promise(resolve => setTimeout(resolve, 5)); };

test("consecutive segments are complete, final, verifier-compatible bundles chained by runtime and previous run", async () => {
  const h = harness({ limits: { maxRecords: 2 } });
  try {
    h.router.start();
    const first = [h.refused(), h.refused()];
    const third = h.refused();
    await h.router.shutdown("operator");
    const [one, two] = h.summaries();
    assert.equal(h.summaries().length, 2);
    assert.deepEqual([one.complete, one.reason, one.requests, one.anomalyTotal, one.drained, one.mutations], [true, "segment-records", 2, 0, true, 0]);
    assert.deepEqual([two.complete, two.reason, two.requests, two.continuous.segment], [true, "operator", 1, 2]);
    assert.deepEqual(one.finality, {
      contract: "producer-fence-v1", established: true, fence: 1, attempts: 1, ingress: { inFlight: 0 }, postSeal: 0,
      producers: { plane: { open: 0, openEarlier: 0, fenced: 0 }, boundary: { open: 0, openEarlier: 0, fenced: 0 }, app: { open: 0, openEarlier: 0, fenced: 0 } },
    });
    assert.deepEqual([two.finality.established, two.finality.fence], [true, 2]);
    assert.equal(one.continuous.previous, null);
    assert.equal(two.continuous.previous?.runId, one.runId);
    assert.equal(two.continuous.runtime.runId, one.continuous.runtime.runId);
    assert.deepEqual(first.map(request => request.receipt), [one.runId + ".r1", one.runId + ".r2"]);
    assert.equal(third.receipt, two.runId + ".r1");
    // Every correlation id carries the segment that recorded it.
    assert.deepEqual([...first, third].map(request => nonceSegment(request.nonce!)), [1, 1, 2]);
    assert.deepEqual(h.fences.map(fence => fence.segment), [1, 2]);
    assert.equal(one.edge.admitted, 2);
    // The bundle is the finite run's format: the existing verifier joins receipts to it unchanged.
    const journal = readFileSync(path.join(one.dir, "journal.jsonl"));
    assert.equal(createHash("sha256").update(journal).digest("hex"), one.journal.sha256);
    const joined = reconcilePrivateBrowser(one, journal, first.map(request => ({ receipt: request.receipt!, status: 404 })));
    assert.deepEqual(joined.matches.map(match => match.decision), ["plane-l1-refusal", "plane-l1-refusal"]);
    assert.deepEqual(h.router.totals, { ...h.router.totals, sealed: 2, complete: 2, incomplete: 0, opened: 2, final: 2, notFinal: 0, finalityViolations: 0 });
  } finally { h.cleanup(); }
});

for (const stage of ["open", "periodic-write", "final-write", "file-close"] as const) {
  test(`journal failure at ${stage} stops admission and prevents sealing`, { timeout: 3_000 }, async t => {
    const h = harness();
    const create = fs.createWriteStream;
    const injected = new Error(`fixture ${stage} failure`);
    t.mock.method(fs, "createWriteStream", (file: fs.PathLike, options: Parameters<typeof create>[1]) =>
      create(file, {
        ...(typeof options === "string" ? { encoding: options } : options),
        fs: {
          open: stage === "open" ? (_file, _flags, _mode, done) => { setImmediate(done, injected); } : fs.open,
          write: stage === "periodic-write" || stage === "final-write"
            ? (fd, data, offset, length, position, done) => {
              // Preserve a partial write before reporting the failure.
              fs.write(fd, data, offset, Math.min(length, 1), position, error => done(error ?? injected, 0, data));
            }
            : fs.write,
          close: stage === "file-close" ? (fd, done) => fs.close(fd, error => done(error ?? injected)) : fs.close,
        },
      }));
    syncBuiltinESMExports();
    try {
      h.router.start();
      const opened = h.router.status().open;
      assert.ok(opened);
      assert.ok(h.refused().receipt);
      if (stage === "final-write" || stage === "file-close") await h.router.shutdown("operator");
      else {
        for (let check = 0; check < 100 && h.failures.length === 0; check++) {
          await new Promise(resolve => setTimeout(resolve, 10));
        }
      }
      assert.deepEqual(h.failures, ["segment journal write failed"]);
      assert.equal(h.router.reserve(META), null);
      assert.equal(h.router.status().admission, "refusing");
      assert.equal(h.router.status().suspension, "stopping");
      await h.router.shutdown("service-exited");
      assert.equal(h.router.totals.sealFailures, 1);
      assert.equal(h.router.totals.sealed, 0);
      assert.deepEqual(h.summaries(), []);
      const dir = path.join(h.root, "segments", opened.name);
      assert.deepEqual(readdirSync(dir), stage === "open" ? [] : ["journal.jsonl"]);
      if (stage === "periodic-write" || stage === "final-write") {
        assert.equal(readFileSync(path.join(dir, "journal.jsonl"), "utf8"), "{");
      }
    } finally {
      t.mock.restoreAll();
      syncBuiltinESMExports();
      await h.router.shutdown("operator");
      h.cleanup();
    }
  });
}

test("a segment whose journal failed is remembered as not final: its late events are not a finality violation", { timeout: 3_000 }, async t => {
  const h = harness({ latchProducerViolations: true });
  const create = fs.createWriteStream;
  const injected = new Error("fixture journal write failure");
  t.mock.method(fs, "createWriteStream", (file: fs.PathLike, options: Parameters<typeof create>[1]) =>
    create(file, {
      ...(typeof options === "string" ? { encoding: options } : options),
      fs: { open: fs.open, close: fs.close, write: (_fd, data, _offset, _length, _position, done) => done(injected, 0, data) },
    }));
  syncBuiltinESMExports();
  try {
    h.router.start();
    const request = h.router.reserve(META);
    assert.ok(request);
    for (let check = 0; check < 100 && h.failures.length === 0; check++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.deepEqual(h.failures, ["segment journal write failed"]);
    await h.router.shutdown("service-exited");
    assert.equal(h.router.status().finality.sealedThrough, 1);
    // The producers and the ingress still account for the request after its unsealed segment has left the live set. A segment that never
    // reached finality must not turn that traffic into a finality violation (and its permanent root latch).
    h.planeRefusal(request.nonce);
    h.router.completed(request.nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
    assert.equal(h.router.totals.finalityViolations, 0);
    assert.deepEqual(h.violations, []);
    assert.deepEqual(h.producerViolations, []);
    assert.deepEqual(h.router.status().finality.violatedSegments, []);
    assert.equal(h.router.totals.sealed, 0);
  } finally {
    t.mock.restoreAll();
    syncBuiltinESMExports();
    h.cleanup();
  }
});

test("a sequence gap or a reported drop makes every live segment incomplete", async () => {
  for (const fault of ["gap", "drop"] as const) {
    const h = harness();
    try {
      h.router.start();
      h.refused();
      if (fault === "gap") h.planeFrame([h.plane(null, "INGRESS_ACCEPTED", {}, h.sent.plane += 3)]);
      else h.planeFrame([], 2);
      await h.router.shutdown("operator");
      const [only] = h.summaries();
      assert.equal(only.complete, false, fault);
      assert.ok(only.anomalyCodes.includes("event_channel_loss"), fault);
    } finally { h.cleanup(); }
  }
});

test("ACCEPTANCE PROBE: a contradictory event for a request of a FINAL segment is a finality violation that stops the runtime", async () => {
  // The reproduced blocker: a valid refusal, its segment sealed complete, then a contradictory response for the same request.
  const h = harness({ limits: { maxRecords: 1 } });
  try {
    h.router.start();
    const first = h.refused();
    h.refused();
    await until(() => h.router.totals.sealed >= 1);
    const [sealed] = h.summaries();
    assert.deepEqual([sealed.complete, sealed.finality.established], [true, true]);
    // A producer that breaks the contract (a correct producer would refuse a second delivery: see the next test).
    h.planeFrame([h.plane(first.nonce, "INGRESS_RESPONDED", { status: 403 })]);
    assert.equal(h.failures.length, 1, "the runtime stops at once");
    assert.equal(h.router.status().admission, "refusing");
    assert.deepEqual(h.violations.map(violated => [violated.seq, violated.runId, violated.final]), [[1, sealed.runId, true]]);
    await h.router.shutdown("operator");
    const [, two] = h.summaries();
    assert.deepEqual([two.complete, two.reason, two.finality.established], [false, "service-exited", false]);
    assert.ok(two.anomalyCodes.includes("finality_violation"));
    assert.equal(h.router.totals.finalityViolations, 1);
    assert.deepEqual(h.router.status().finality.violatedSegments, [1]);
    // The fake Plane's own bookkeeping counted the same event as a violation of its fence.
    assert.equal(h.producers.plane.fence({ segment: 2, id: 99 }).violations, 1);
    // The older bundle is still byte-verifiable; its contradiction is reported (status, marker, monitoring), never silently kept.
    reconcilePrivateBrowser(sealed, readFileSync(path.join(sealed.dir, "journal.jsonl")), [{ receipt: first.receipt!, status: 404 }]);
  } finally { h.cleanup(); }
});

test("a correct producer refuses a later delivery of a fenced request: no event, the newer segment stays complete, the refusal is counted", async () => {
  const h = harness({ limits: { maxRecords: 1 } });
  try {
    h.router.start();
    const first = h.refused();
    h.refused();
    await until(() => h.router.totals.sealed >= 1);
    // The same request arrives at the Plane again (a duplicate or delayed delivery): its segment is fenced, so it is refused unprocessed.
    assert.equal(h.planeRefusal(first.nonce!), false);
    await h.router.shutdown("operator");
    const [one, two] = h.summaries();
    assert.deepEqual([one.complete, two.complete, two.anomalyTotal], [true, true, 0]);
    assert.deepEqual(two.finality.producers.plane, { open: 0, openEarlier: 0, fenced: 1 });
    assert.deepEqual([h.failures.length, h.router.totals.fencedArrivals, h.router.totals.finalityViolations], [0, 1, 0]);
  } finally { h.cleanup(); }
});

test("a request in progress at a producer keeps its segment from being final until the producer finishes it", async () => {
  let nonce = "";
  const h = harness({
    checkpoint: ({ router, call, fence, producers, channel, sent }) => {
      // The Boundary is still processing the request at the first fence; it finishes before the second.
      if (call === 2) h.boundaryFrame([h.boundary(nonce, "BOUNDARY_RESPONDED", { status: 403 })]);
      h.answer(router, fence);
      void producers; void channel; void sent;
    },
  });
  try {
    h.router.start();
    const reserved = h.router.reserve(META)!;
    nonce = reserved.nonce;
    h.edge.admitted++;
    h.planeRefusal(nonce);
    h.boundaryFrame([h.boundary(nonce, "BOUNDARY_ARRIVED"), h.boundary(nonce, "BOUNDARY_REJECTED", { reason: "ob.expired" })]);
    h.router.completed(nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
    await h.router.shutdown("operator");
    const [only] = h.summaries();
    assert.equal(h.checkpoints, 2);
    assert.deepEqual([only.finality.established, only.finality.attempts], [true, 2]);
    assert.deepEqual(h.fences.map(fence => fence.segment), [1, 1]);
    assert.notEqual(h.fences[0].id, h.fences[1].id, "every fence attempt has its own correlation id");
    // Final, but its record is what it is: a Boundary refusal of a request the Plane never forwarded is an anomaly of its own.
    assert.equal(only.complete, false);
    assert.ok(!only.anomalyCodes.includes("producer_not_final"));
  } finally { h.cleanup(); }
});

test("a request still in progress when finality time is up: the segment is never final; its later events are post-seal rows, not violations", async () => {
  const h = harness({ limits: { maxRecords: 1, finalityMs: 30 } });
  try {
    h.router.start();
    const stuck = h.router.reserve(META)!;
    h.edge.admitted++;
    h.planeRefusal(stuck.nonce);
    h.appFrame([{ seq: ++h.sent.app, t: 0, nonce: stuck.nonce, kind: "APP_ADMITTED", hop: 1 }]);
    h.router.completed(stuck.nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
    h.refused(); // closes segment 1
    await until(() => h.router.totals.sealed >= 1);
    const [one] = h.summaries();
    assert.deepEqual([one.complete, one.finality.established], [false, false]);
    assert.ok(one.anomalyCodes.includes("producer_not_final"));
    assert.deepEqual(one.finality.producers.app, { open: 1, openEarlier: 0, fenced: 0 });
    // The app finishes the request after the seal: expected (it was reported in progress), recorded in the live segment.
    h.appFrame([{ seq: ++h.sent.app, t: 0, nonce: stuck.nonce, kind: "APP_ABORTED", hop: 1 }]);
    h.refused();
    await h.router.shutdown("operator");
    const [, two] = h.summaries();
    assert.deepEqual([two.complete, two.finality.established, two.finality.postSeal], [true, true, 1]);
    assert.deepEqual(h.journalRows(two.dir).filter(row => "post" in row), [{ src: "a", k: "APP_ABORTED", post: 1 }]);
    // The post-seal row has no rid: the verifier never joins it to this segment's receipts.
    reconcilePrivateBrowser(two, readFileSync(path.join(two.dir, "journal.jsonl")), [{ receipt: two.runId + ".r1", status: 404 }]);
    // Segment 2's fence reported the straggler as an earlier segment's request, not as its own.
    assert.deepEqual([h.failures.length, h.router.totals.postSealEvents, h.router.totals.finalityViolations, h.router.totals.notFinal], [0, 1, 0, 1]);
  } finally { h.cleanup(); }
});

test("a post-seal event that arrives while the only live segment is being sealed is journaled in the next segment", async () => {
  const h = harness({ limits: { maxRecords: 1, finalityMs: 30 } });
  const original = Collector.prototype.closeJournal;
  try {
    h.router.start();
    const stuck = h.router.reserve(META)!;
    h.edge.admitted++;
    h.planeRefusal(stuck.nonce);
    h.appFrame([{ seq: ++h.sent.app, t: 0, nonce: stuck.nonce, kind: "APP_ADMITTED", hop: 1 }]);
    h.router.completed(stuck.nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
    h.refused(); // segment 1 (never final) closes; segment 2 opens
    await until(() => h.router.totals.sealed >= 1);
    let inject = true;
    Collector.prototype.closeJournal = async function () {
      if (inject) {
        inject = false;
        // Segment 2 is the only live segment and its journal is closing: the row must not be lost or counted twice.
        h.appFrame([{ seq: ++h.sent.app, t: 0, nonce: stuck.nonce, kind: "APP_ABORTED", hop: 1 }]);
      }
      return original.call(this);
    };
    h.setStore({ ok: false, reason: "store-bytes" }); // segment 2 closes, nothing opens
    await until(() => h.router.totals.sealed >= 2);
    Collector.prototype.closeJournal = original;
    h.setStore({ ok: true });
    h.refused();
    await h.router.shutdown("operator");
    const [, two, three] = h.summaries();
    assert.deepEqual([two.complete, two.finality.postSeal, three.complete, three.finality.postSeal], [true, 0, true, 1]);
    assert.deepEqual(h.journalRows(three.dir).filter(row => "post" in row), [{ src: "a", k: "APP_ABORTED", post: 1 }]);
    assert.equal(h.router.totals.postSealEvents, 1);
  } finally { Collector.prototype.closeJournal = original; h.cleanup(); }
});

test("an ingress request still in flight leaves the segment not final; its late completion is a post-seal row", async () => {
  const h = harness({ limits: { maxRecords: 1, settleMs: 20, finalityMs: 20 } });
  try {
    h.router.start();
    const slow = h.router.reserve(META)!;
    h.edge.admitted++;
    h.planeRefusal(slow.nonce);
    h.refused();
    await until(() => h.router.totals.sealed >= 1);
    const [one] = h.summaries();
    assert.deepEqual([one.complete, one.finality.established, one.finality.ingress.inFlight], [false, false, 1]);
    assert.ok(one.anomalyCodes.includes("producer_not_final"));
    h.router.completed(slow.nonce, { result: "timeout", latencyMs: 9_000 });
    await h.router.shutdown("operator");
    const [, two] = h.summaries();
    assert.deepEqual([two.complete, two.finality.postSeal], [true, 1]);
    assert.deepEqual(h.journalRows(two.dir).filter(row => "post" in row), [{ src: "h", k: "CLIENT_COMPLETED", post: 1 }]);
  } finally { h.cleanup(); }
});

test("missing, stale, mismatched, overflowed or violated finality reports fail closed", async () => {
  const faults: [string, Partial<FinalityReport> | null, string][] = [
    ["missing", null, "producer_not_final"],
    ["stale attempt", { id: 0 }, "producer_not_final"],
    ["other segment", { segment: 7 }, "producer_not_final"],
    ["other contract", { contract: "drain-only" as never }, "producer_not_final"],
    ["watermark below the fence", { watermark: 0 }, "producer_not_final"],
    ["overflowed table", { overflow: true }, "producer_not_final"],
    ["violation", { violations: 1 }, "finality_violation"],
  ];
  for (const [name, override, code] of faults) {
    const h = harness({ checkpoint: ({ router, fence }) => h.answer(router, fence, { plane: override }) });
    try {
      h.router.start();
      h.refused();
      await h.router.shutdown("operator");
      const [only] = h.summaries();
      assert.deepEqual([only.complete, only.reason, only.finality.established], [false, "service-exited", false], name);
      assert.ok(only.anomalyCodes.includes(code), name);
      assert.equal(h.failures.length, 1, name);
    } finally { h.cleanup(); }
  }
});

test("producer violations latch even after same-stream or earlier-stream checkpoint failure", async () => {
  for (const source of ["same-stream-loss", "earlier-stream-loss", "earlier-stream-overflow"] as const) {
    const h = harness({ latchProducerViolations: true, checkpoint: ({ router, fence, channel, sent, producers }) => {
      const plane = producers.plane.fence(fence);
      const app = producers.app.fence(fence);
      // A dropped contradiction may be visible only in the producer's cumulative violation count.
      router.planeFinished({ drained: true, channel: source === "earlier-stream-overflow" ? channel(sent.plane)
        : { ...channel(sent.plane), dropped: 1, emitted: sent.plane + 1 }, advisory: {} as never,
      finality: { ...plane, violations: source === "same-stream-loss" ? 1 : 0, overflow: source === "earlier-stream-overflow" } });
      router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never,
        finality: producers.boundary.fence(fence) });
      router.appFinished({ drained: true, channel: channel(sent.app),
        stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never,
        finality: { ...app, violations: source === "same-stream-loss" ? 0 : 1 } });
    } });
    try {
      h.router.start();
      h.refused();
      await h.router.shutdown("operator");
      const [only] = h.summaries();
      assert.deepEqual([only.complete, only.finality.established, only.reason], [false, false, "service-exited"], source);
      assert.equal(h.failures.length, 1, source);
      assert.equal(h.router.totals.finalityViolations, 1, source);
      assert.deepEqual(h.producerViolations, [1], source);
      const marker = JSON.parse(readFileSync(path.join(h.root, VIOLATION_MARKER), "utf8"));
      assert.equal(marker.source, "producer-counter", source);
      assert.equal(marker.segment, null, source);
    } finally { h.cleanup(); }
  }
});

test("malformed finality report fields never establish finality or authorize a complete summary", async () => {
  const malformed: [string, Partial<FinalityReport>][] = [
    ["missing open", { open: undefined }], ["negative open", { open: -1 }], ["fractional open", { open: 0.5 }],
    ["missing openEarlier", { openEarlier: undefined }], ["negative openEarlier", { openEarlier: -1 }],
    ["missing watermark", { watermark: undefined }], ["NaN watermark", { watermark: Number.NaN }],
    ["unsafe watermark", { watermark: Number.MAX_SAFE_INTEGER }],
    ["missing fenced", { fenced: undefined }], ["negative fenced", { fenced: -1 }],
    ["missing violations", { violations: undefined }], ["negative violations", { violations: -1 }],
    ["unsafe violations", { violations: Number.MAX_SAFE_INTEGER + 1 }],
    ["missing overflow", { overflow: undefined }], ["non-boolean overflow", { overflow: 0 as never }],
  ];
  for (const [name, override] of malformed) {
    const h = harness({ checkpoint: ({ router, fence }) => h.answer(router, fence, { plane: override }) });
    try {
      h.router.start();
      h.refused();
      await h.router.shutdown("operator");
      const [only] = h.summaries();
      assert.deepEqual([only.complete, only.reason, only.finality.established], [false, "service-exited", false], name);
      assert.ok(only.anomalyCodes.includes("producer_not_final"), name);
      assert.equal(h.failures.length, 1, name);
    } finally { h.cleanup(); }
  }
});

test("producer watermark and cumulative fenced counts cannot roll back between matching fence attempts", async () => {
  for (const field of ["watermark", "fenced"] as const) {
    const h = harness({ checkpoint: ({ router, fence, call }) => {
      // The first valid report requires a retry; the next matching report rolls back one cumulative field.
      h.answer(router, fence, { plane: {
        open: call === 1 ? 1 : 0,
        watermark: field === "watermark" && call === 1 ? fence.segment + 1 : fence.segment,
        fenced: field === "fenced" && call === 1 ? 1 : 0,
      } });
    } });
    try {
      h.router.start();
      h.refused();
      await h.router.shutdown("operator");
      const [only] = h.summaries();
      assert.deepEqual([only.complete, only.reason, only.finality.established], [false, "service-exited", false], field);
      assert.ok(only.anomalyCodes.includes("producer_not_final"), field);
      assert.equal(h.failures.length, 1, field);
    } finally { h.cleanup(); }
  }
});

test("an event for a request of a closed, not yet sealed segment is routed to that segment across the boundary", async () => {
  const h = harness({ limits: { maxRecords: 1 } });
  try {
    h.holdCheckpoints();
    h.router.start();
    const reserved = h.router.reserve(META)!;
    h.edge.admitted++;
    h.refused(); // segment 1 closes; its checkpoint is held, segment 2 is open
    // Segment 1's request is processed now, while segment 2 admits.
    h.planeRefusal(reserved.nonce);
    h.router.completed(reserved.nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
    h.releaseCheckpoint();
    await h.router.shutdown("operator");
    const [one, two] = h.summaries();
    assert.deepEqual([one.complete, one.requests, two.complete, two.requests], [true, 1, true, 1]);
    reconcilePrivateBrowser(one, readFileSync(path.join(one.dir, "journal.jsonl")), [{ receipt: reserved.receipt, status: 404 }]);
  } finally { h.cleanup(); }
});

test("duplicated and reordered producer events are anomalies of the segment that owns the request", async () => {
  for (const fault of ["duplicate", "reordered"] as const) {
    const h = harness();
    try {
      h.router.start();
      const reserved = h.router.reserve(META)!;
      h.edge.admitted++;
      const events = [h.plane(reserved.nonce, "INGRESS_ACCEPTED", { stripped: 0 }), h.plane(reserved.nonce, "L1_ENTERED"),
        h.plane(reserved.nonce, "L1_REJECTED", { reason: "a7.path_not_allowed", stage: "pre_parse" }), h.plane(reserved.nonce, "INGRESS_RESPONDED", { status: 404 })];
      if (fault === "duplicate") h.planeFrame([...events, events[3]]);
      else h.planeFrame([events[0], events[2], events[1], events[3]]);
      h.router.completed(reserved.nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
      await h.router.shutdown("operator");
      const [only] = h.summaries();
      assert.equal(only.complete, false, fault);
      assert.ok(only.anomalyCodes.includes(fault === "duplicate" ? "duplicate_sequence" : "impossible_order"), fault);
    } finally { h.cleanup(); }
  }
});

test("a producer exit while finality is being established leaves every live segment not final and stops the runtime", async () => {
  const h = harness({
    limits: { maxRecords: 1 },
    checkpoint: ({ router, call }) => { if (call === 1) router.boundaryExited("origin boundary exited unexpectedly: code none signal SIGKILL"); },
  });
  try {
    h.router.start();
    h.refused();
    h.refused();
    await until(() => h.failures.length > 0);
    await h.router.shutdown("operator");
    assert.equal(h.checkpoints, 1);
    for (const summary of h.summaries()) {
      assert.deepEqual([summary.complete, summary.reason, summary.finality.established], [false, "service-exited", false]);
      assert.ok(summary.anomalyCodes.includes("boundary_crashed"));
    }
  } finally { h.cleanup(); }
});

test("without an open segment the ledger refuses; admission resumes when the store is back under its bounds", async () => {
  const h = harness({ store: { ok: false, reason: "store-bytes" } });
  try {
    h.router.start();
    assert.equal(h.refused().receipt, null);
    assert.equal(h.router.totals.refusals.suspended, 1);
    assert.deepEqual([h.router.status().admission, h.router.status().suspension], ["refusing", "evidence-storage"]);
    h.setStore({ ok: true });
    assert.ok(h.refused().receipt);
    // Reaching the bound mid-segment closes admission at once; the segment is sealed with that reason.
    h.setStore({ ok: false, reason: "filesystem-free" });
    assert.equal(h.refused().receipt, null);
    await h.router.shutdown("operator");
    const [only] = h.summaries();
    assert.deepEqual([only.complete, only.reason, only.requests], [true, "evidence-storage", 1]);
    assert.equal(h.router.totals.refusals.suspended, 2);
  } finally { h.cleanup(); }
});

test("the first request after expiry refuses even before the router receives a store update", async () => {
  const h = harness();
  try {
    h.router.start();
    assert.ok(h.refused().receipt);
    h.setStore({ ok: false, reason: "store-stale" }, false);
    assert.equal(h.router.status().admission, "open");
    assert.equal(h.refused().receipt, null);
    assert.deepEqual([h.router.status().admission, h.router.status().suspension], ["refusing", "evidence-storage"]);
    h.setStore({ ok: true });
    assert.ok(h.refused().receipt);
    await h.router.shutdown("operator");
    assert.deepEqual(h.summaries().map(s => [s.complete, s.reason, s.requests]), [
      [true, "evidence-storage", 1],
      [true, "operator", 1],
    ]);
  } finally { h.cleanup(); }
});

test("a process exit is recorded in every live segment, stops the runtime and is never complete", async () => {
  const h = harness();
  try {
    h.router.start();
    h.refused();
    h.router.planeExited("plane exited unexpectedly: code none signal SIGKILL");
    assert.equal(h.failures.length, 1);
    await h.router.shutdown("service-exited");
    const [only] = h.summaries();
    assert.deepEqual([only.complete, only.reason], [false, "service-exited"]);
    assert.ok(only.anomalyCodes.includes("plane_crashed"));
  } finally { h.cleanup(); }
});

test("a checkpoint without answers or with a mutation is incomplete", async () => {
  const silent = harness({ answer: false, limits: { checkpointAttempts: 2 } });
  try {
    silent.router.start();
    silent.refused();
    await silent.router.shutdown("operator");
    const [only] = silent.summaries();
    assert.deepEqual([only.complete, only.drained, only.mutations, only.finality.established], [false, false, null, false]);
    for (const code of ["plane_not_finalized", "boundary_not_finalized", "app_not_finalized"]) assert.ok(only.anomalyCodes.includes(code), code);
  } finally { silent.cleanup(); }
  let mutations = 0;
  const mutated = harness({ mutations: () => mutations, limits: { maxRecords: 1 } });
  try {
    mutated.router.start();
    mutations = 1;
    mutated.refused();
    mutated.refused();
    await mutated.router.shutdown("operator");
    const [first, second] = mutated.summaries();
    assert.deepEqual([first.complete, first.mutations, second.complete, second.mutations], [false, 1, true, 0]);
  } finally { mutated.cleanup(); }
});

test("a sealed segment carries the Plane's read-continuity counters from its own checkpoint, and null when any counter is unobserved", { timeout: 30_000 }, async () => {
  const l2 = (localOpenReads: unknown, timeout: unknown = 1) => ({ localOpenReads, composer: { evaluated: 7, shed: 2, error: { throw: 0, timeout, invalid_verdict: 0 } } });
  // One checkpoint per segment, in seal order: two observed samples, then a Plane without the mode, a malformed counter and no L2 advisory.
  const advisories = [{ l2: l2(5) }, { l2: l2(9, 2) }, { l2: l2(undefined) }, { l2: l2(11, 1.5) }, {}];
  const h = harness({
    limits: { maxRecords: 1 },
    checkpoint: ({ router, call, fence, channel, sent, producers }) => {
      router.planeFinished({ drained: true, channel: channel(sent.plane), advisory: advisories[call - 1] as never, finality: producers.plane.fence(fence) });
      router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never, finality: producers.boundary.fence(fence) });
      router.appFinished({
        drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never, finality: producers.app.fence(fence),
      });
    },
  });
  let stopped = false;
  try {
    h.router.start();
    for (let index = 0; index < advisories.length; index++) {
      assert.ok(h.refused().receipt);
      // This reservation rotated the previous full segment: its seal (and checkpoint) completes before the next request.
      for (const end = Date.now() + 10_000; index > 0 && h.summaries().length < index;) {
        if (Date.now() > end) throw new Error(`segment ${index} was not sealed`);
        await new Promise(resolve => setTimeout(resolve, 5));
      }
    }
    stopped = true;
    await h.router.shutdown("operator");
    const summaries = h.summaries();
    assert.deepEqual(summaries.map(summary => [summary.complete, summary.continuous.segment]), advisories.map((_, index) => [true, index + 1]));
    assert.equal(h.checkpoints, advisories.length);
    assert.deepEqual(summaries.map(summary => (summary.continuous as { readContinuity?: unknown }).readContinuity), [
      { localOpenReads: 5, evaluator: { evaluated: 7, shed: 2, errors: { throw: 0, timeout: 1, invalid_verdict: 0 } } },
      { localOpenReads: 9, evaluator: { evaluated: 7, shed: 2, errors: { throw: 0, timeout: 2, invalid_verdict: 0 } } },
      null, null, null,
    ]);
  } finally {
    if (!stopped) await h.router.shutdown("operator").catch(() => undefined);
    h.cleanup();
  }
});

test("an idle segment is not rotated, and a full segment waits behind two unsealed ones", async () => {
  const idle = harness({ limits: { segmentMs: 30 } });
  try {
    idle.router.start();
    await new Promise(resolve => setTimeout(resolve, 120));
    assert.deepEqual([idle.router.status().open?.seq, idle.router.totals.sealed], [1, 0]);
    await idle.router.shutdown("operator");
    const [only] = idle.summaries();
    assert.deepEqual([only.complete, only.requests, idle.router.totals.empty], [false, 0, 1]);
  } finally { idle.cleanup(); }

  const busy = harness({ limits: { maxRecords: 1 } });
  try {
    busy.holdCheckpoints();
    busy.router.start();
    busy.refused();
    busy.refused();
    const refused = busy.refused();
    // Segment 1 is sealing (held), segment 2 is full and waits behind it: no third segment may open.
    assert.equal(refused.receipt, null);
    assert.deepEqual([busy.router.status().suspension, busy.router.totals.refusals.backpressure], ["segment-backpressure", 1]);
    busy.releaseCheckpoint();
    while (busy.router.status().open === null) await new Promise(resolve => setTimeout(resolve, 10));
    assert.ok(busy.refused().receipt);
    await busy.router.shutdown("operator");
    assert.deepEqual(busy.summaries().map(summary => summary.complete), [true, true, true]);
  } finally { busy.cleanup(); }
});

test("the store bound counts every segment directory and the free space", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-store-"));
  try {
    for (const name of ["a", "b"]) {
      mkdirSync(path.join(root, "segments", name), { recursive: true });
      writeFileSync(path.join(root, "segments", name, "journal.jsonl"), "x".repeat(100));
    }
    writeFileSync(path.join(root, "segments", "stray-file"), "ignored");
    const usage = await scanStore(root);
    assert.deepEqual([usage.bytes, usage.segments], [200, 2]);
    assert.ok(usage.freeBytes > 0);
    const limits = { maxBytes: 1_000, maxSegments: 10, minFreeBytes: 0 };
    assert.deepEqual(storeVerdict(usage, limits), { ok: true });
    assert.deepEqual(storeVerdict(usage, { ...limits, maxBytes: 200 }), { ok: false, reason: "store-bytes" });
    assert.deepEqual(storeVerdict(usage, { ...limits, maxSegments: 2 }), { ok: false, reason: "store-segments" });
    assert.deepEqual(storeVerdict(usage, { ...limits, minFreeBytes: usage.freeBytes + 1 }), { ok: false, reason: "filesystem-free" });
  } finally { rmSync(root, { recursive: true, force: true }); }
});

test("a missing checkpoint stops admission and no later segment can reuse its delayed FIN", async () => {
  const h = harness({ answer: false, limits: { maxRecords: 1 } });
  try {
    h.holdCheckpoints();
    h.router.start();
    h.refused();
    h.refused();
    assert.equal(h.refused().receipt, null); // two closed segments, the first checkpoint held
    h.releaseCheckpoint();
    while (h.failures.length === 0) await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(h.router.status().admission, "refusing");
    assert.equal(h.refused().receipt, null);
    // A reply to that timed-out checkpoint must never become a checkpoint for the next segment.
    h.router.planeFinished({ drained: true, channel: {} as never, advisory: {} as never, finality: h.producers.plane.fence(h.fences[0]) });
    await h.router.shutdown("operator");
    assert.equal(h.checkpoints, 1);
    assert.equal(h.failures.length, 1);
    assert.equal(h.summaries().length, 2);
    for (const summary of h.summaries()) {
      assert.equal(summary.complete, false);
      assert.equal(summary.reason, "service-exited");
      assert.equal(summary.drained, false);
      assert.equal(summary.finality.established, false);
      assert.ok(summary.anomalyCodes.includes("plane_not_finalized"));
    }
  } finally { h.cleanup(); }
});

test("checkpoint counter loss and exhausted drain retries make all closed and open evidence incomplete", async () => {
  for (const fault of ["counters", "undrained"] as const) {
    const h = harness({
      limits: { maxRecords: 1, checkpointAttempts: 2 },
      checkpoint: ({ router, channel, sent, fence, producers }) => {
        router.planeFinished({
          drained: fault !== "undrained", channel: { ...channel(sent.plane), ...(fault === "counters" ? { emitted: sent.plane + 1 } : {}) }, advisory: {} as never,
          finality: producers.plane.fence(fence),
        });
        router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never, finality: producers.boundary.fence(fence) });
        router.appFinished({ drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never, finality: producers.app.fence(fence) });
      },
    });
    try {
      h.holdCheckpoints();
      h.router.start();
      h.refused();
      h.refused(); // segment 1 closed, segment 2 open
      h.releaseCheckpoint();
      while (h.failures.length === 0) await new Promise(resolve => setTimeout(resolve, 5));
      assert.equal(h.refused().receipt, null);
      await h.router.shutdown("operator");
      assert.equal(h.checkpoints, fault === "undrained" ? 2 : 1);
      assert.equal(h.summaries().length, 2);
      for (const summary of h.summaries()) {
        assert.equal(summary.complete, false, fault);
        assert.equal(summary.reason, "service-exited", fault);
        assert.ok(summary.anomalyCodes.includes("event_channel_loss"), fault);
      }
    } finally { h.cleanup(); }
  }
});

test("an event arriving during the final journal flush of a fenced segment is a violation included in its summary", async () => {
  const h = harness();
  const original = Collector.prototype.closeJournal;
  let inject = true;
  try {
    h.router.start();
    const { nonce } = h.refused();
    Collector.prototype.closeJournal = async function () {
      const journal = await original.call(this);
      if (inject) {
        inject = false;
        h.planeFrame([h.plane(nonce, "INGRESS_RESPONDED", { status: 404 })]);
      }
      return journal;
    };
    await h.router.shutdown("operator");
    const [only] = h.summaries();
    assert.deepEqual([only.complete, only.finality.established], [false, false]);
    assert.ok(only.anomalyCodes.includes("finality_violation"));
    assert.equal(h.failures.length, 1);
  } finally { Collector.prototype.closeJournal = original; h.cleanup(); }
});

test("an answered undrained checkpoint can retry before its streams become terminal", async () => {
  const h = harness({
    checkpoint: ({ router, call, channel, sent, fence, producers }) => {
      router.planeFinished({ drained: call > 1, channel: channel(sent.plane), advisory: {} as never, finality: producers.plane.fence(fence) });
      router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never, finality: producers.boundary.fence(fence) });
      router.appFinished({ drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never, finality: producers.app.fence(fence) });
    },
  });
  try {
    h.router.start();
    h.refused();
    await h.router.shutdown("operator");
    assert.equal(h.checkpoints, 2);
    assert.equal(h.failures.length, 0);
    assert.deepEqual([h.summaries()[0].complete, h.summaries()[0].finality.established], [true, true]);
  } finally { h.cleanup(); }
});

test("a seal write failure immediately closes admission and does not start another checkpoint", async () => {
  const h = harness({ limits: { maxRecords: 1 } });
  const original = Collector.prototype.closeJournal;
  let fail = true;
  try {
    h.holdCheckpoints();
    h.router.start();
    h.refused();
    h.refused();
    Collector.prototype.closeJournal = async function () {
      const journal = await original.call(this);
      if (fail) { fail = false; throw new Error("fixture write failure"); }
      return journal;
    };
    h.releaseCheckpoint();
    while (h.failures.length === 0) await new Promise(resolve => setTimeout(resolve, 5));
    assert.equal(h.refused().receipt, null);
    await h.router.shutdown("operator");
    assert.equal(h.checkpoints, 1);
    assert.equal(h.router.totals.sealFailures, 1);
    assert.equal(h.summaries().length, 1); // failed first segment remains unfinalized
    assert.equal(h.summaries()[0].reason, "service-exited");
    assert.equal(h.summaries()[0].complete, false);
  } finally { Collector.prototype.closeJournal = original; h.cleanup(); }
});

test("a non-null nonce without a live owner cannot be downgraded to an anonymous app refusal", async () => {
  const h = harness();
  try {
    h.router.start();
    h.refused();
    // An id that names no segment of this runtime (and one that names a segment not yet sealed) is unknown, never anonymous.
    h.router.ingestAppFrame({ type: "events", events: [{ nonce: "oldnonce00000000000000", kind: "APP_REFUSED", seq: 1, t: 0, reason: "ob.expired" }], dropped: 0 });
    h.sent.app = 1;
    await h.router.shutdown("operator");
    const [only] = h.summaries();
    assert.equal(only.complete, false);
    assert.ok(only.anomalyCodes.includes("unknown_nonce"));
  } finally { h.cleanup(); }
});

test("continuous validation yields to ingress and includes anomalies arriving mid-validation", async () => {
  const collector = new Collector(null);
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  for (let i = 0; i < 150; i++) assert.ok(collector.sent(String(i), META));
  await assert.rejects(collector.validateSegment(), /frozen/);
  collector.freeze();
  let serviced = false;
  setImmediate(() => {
    serviced = true;
    collector.anomaly("event_channel_loss", null, "during validation");
  });
  const result = await collector.validateSegment();
  assert.ok(serviced);
  assert.equal(result.anomalies[0].detail, "during validation");
  assert.deepEqual(result, collector.finalize({ streams: false }));
});

// ---- DC2012-F1: a fenced checkpoint with a captured delivery target, while later activity continues

/**
 * Segment 1 holds requests 1-2 (plane seq 1..8). Request 3 (seq 9..12) closes it and opens segment 2, before the fence. Request 4
 * (seq 13..16) arrives AFTER segment 1's fence instant (inside the checkpoint, before the answers): later activity. Segment 1's answer
 * reports the Plane's delivery target as of the fence instant, seq 12. All 16 were received here, but the Plane has seen only `planeAcked`
 * acknowledged.
 * `target` overrides the reported target (null: none reported).
 */
function fencedWithLaterActivity(options: {
  planeAcked: number; target?: Record<string, unknown> | null;
  /** Replaces one stream's channel stats in segment 1's answer, as a faulty or hostile producer could over IPC. */
  forge?: { stream: "plane" | "boundary" | "app"; channel: (real: ChannelStats) => unknown; withTarget: boolean };
}) {
  const h: ReturnType<typeof harness> = harness({
    limits: { maxRecords: 2 },
    checkpoint: ({ router, call, fence, channel, sent, producers }) => {
      const first = call === 1;
      if (first) assert.ok(h.refused().receipt, "later activity is admitted while segment 1 is being fenced");
      const target = first ? (options.target === undefined ? { lastSeq: 12, dropped: 0, count: 12 } : options.target) : { lastSeq: sent.plane, dropped: 0, count: sent.plane };
      const acked = first ? options.planeAcked : sent.plane;
      const real = { plane: { ...channel(sent.plane), received: acked, unacknowledged: sent.plane - acked }, boundary: channel(sent.boundary), app: channel(sent.app) };
      const forged = first && options.forge ? options.forge : null;
      const stats = (stream: keyof typeof real) => (forged?.stream === stream ? forged.channel(real[stream]) : real[stream]) as ChannelStats;
      const targetOf = (stream: "boundary" | "app") =>
        forged?.stream === stream && forged.withTarget ? { drainTarget: { lastSeq: sent[stream], dropped: 0, count: sent[stream] } as never } : {};
      router.planeFinished({
        drained: true, channel: stats("plane"), advisory: {} as never,
        finality: producers.plane.fence(fence), ...(target !== null && !(forged?.stream === "plane" && !forged.withTarget) && { drainTarget: target as never }),
      });
      router.boundaryFinished({ drained: true, channel: stats("boundary"), stats: { clockStepMs: 0 } as never, finality: producers.boundary.fence(fence), ...targetOf("boundary") });
      router.appFinished({
        drained: true, channel: stats("app"), stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never, finality: producers.app.fence(fence), ...targetOf("app"),
      });
    },
  });
  return h;
}

async function runTwoSegments(h: ReturnType<typeof harness>) {
  h.router.start();
  h.refused(); // segment 1: plane seq 1..4
  h.refused(); // segment 1: seq 5..8
  h.refused(); // closes segment 1 at maxRecords; segment 2: seq 9..12, emitted before the fence. Request 4 follows inside the checkpoint.
  await until(() => h.checkpoints >= 1 && (h.summaries().length >= 1 || h.failures.length > 0));
  await h.router.shutdown("operator");
  return h.summaries();
}

test("F1: a fenced checkpoint is final and complete once its earlier events are acknowledged, though later events are still unacknowledged", async () => {
  const h = fencedWithLaterActivity({ planeAcked: 12 });
  try {
    const [one, two] = await runTwoSegments(h);
    assert.equal(h.failures.length, 0, h.failures.join("; "));
    assert.deepEqual([one.complete, one.drained, one.finality.established, one.anomalyTotal], [true, true, true, 0]);
    assert.deepEqual([two.complete, two.finality.established, two.requests], [true, true, 2]);
    assert.equal(h.sent.plane, 16, "the later request's events were emitted and received during segment 1's checkpoint");
  } finally { h.cleanup(); }
});

test("F1 control: the same answer without a delivery target is still refused as pending (quiescence remains the only target-free proof)", async () => {
  const h = fencedWithLaterActivity({ planeAcked: 12, target: null });
  try {
    const [one] = await runTwoSegments(h);
    assert.ok(h.failures.some(detail => detail.includes("drained checkpoint with pending events")), h.failures.join("; "));
    assert.equal(one.complete, false);
    assert.ok(one.anomalyCodes.includes("event_channel_loss"));
  } finally { h.cleanup(); }
});

for (const [name, acked, target, expected] of [
  ["an earlier event not yet acknowledged (premature success)", 11, undefined, "before its earlier events arrived"],
  ["a target beyond what the producer emitted", 16, { lastSeq: 17, dropped: 0, count: 17 }, "invalid delivery target"],
  ["an internally inconsistent target", 16, { lastSeq: 12, dropped: 0, count: 11 }, "invalid delivery target"],
  ["a target that hides drops", 16, { lastSeq: 12, dropped: 1, count: 11 }, "invalid delivery target"],
  ["a malformed target", 16, { lastSeq: "12", dropped: 0, count: 12 }, "invalid delivery target"],
  ["a stale target below what the router received before the fence", 16, { lastSeq: 8, dropped: 0, count: 8 }, "older than events received before the fence"],
] as const) {
  test(`F1 negative: a drained fence answer with ${name} fails closed`, async () => {
    const h = fencedWithLaterActivity({ planeAcked: acked, target: target as Record<string, unknown> | undefined });
    try {
      const [one] = await runTwoSegments(h);
      assert.ok(h.failures.some(detail => detail.includes(expected)), `${name}: ${h.failures.join("; ")}`);
      assert.equal(one.complete, false);
      assert.ok(one.anomalyCodes.includes("event_channel_loss"));
    } finally { h.cleanup(); }
  });
}

const FORGED_CHANNELS: readonly [string, (real: ChannelStats) => unknown][] = [
  ["received omitted", real => ({ ...real, received: undefined })],
  ["received as text", real => ({ ...real, received: String(real.received) })],
  ["received above sent, later work queued", real => ({ ...real, received: real.sent + 1, queued: 2, emitted: real.emitted + 2, lastSeq: real.lastSeq + 2 })],
  ["unacknowledged inconsistent with sent and received", real => ({ ...real, unacknowledged: real.unacknowledged + 1 })],
  ["lastSeq inconsistent with emitted", real => ({ ...real, lastSeq: real.lastSeq + 1 })],
];
for (const stream of ["plane", "boundary", "app"] as const) {
  for (const withTarget of [true, false]) {
    for (const [name, forge] of FORGED_CHANNELS) {
      test(`F1 negative: ${stream} channel stats with ${name} fail closed (${withTarget ? "with" : "without"} a delivery target)`, async () => {
        const h = fencedWithLaterActivity({ planeAcked: 12, forge: { stream, channel: forge, withTarget } });
        try {
          const [one] = await runTwoSegments(h);
          assert.ok(h.failures.some(detail => detail.includes(`${stream} reported malformed or inconsistent channel counters`)), h.failures.join("; "));
          assert.equal(one.complete, false);
        } finally { h.cleanup(); }
      });
    }
  }
}