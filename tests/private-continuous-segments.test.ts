import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import type { ChannelStats, PlaneEvent, PlaneEventKind } from "../defense/core/ledger";
import { Collector, type RequestMeta } from "../lab/defense/collector";
import type { IngressCounts } from "../lab/defense/private-browser/ingress";
import { reconcilePrivateBrowser } from "../lab/defense/private-browser/reconcile";
import { DEFAULT_SEGMENT_LIMITS, SegmentRouter, type SegmentLimits, type StoreVerdict } from "../lab/defense/private-browser/segments";
import { scanStore, storeVerdict } from "../lab/defense/private-browser/store";

const META: RequestMeta = { lane: "protected", phase: "private-browser", cls: "canary", scenario: "other-read", journey: null, step: null, method: "GET" };
const SHA = "a".repeat(40);
type Summary = {
  runId: string; complete: boolean; reason: string; requests: number; anomalyTotal: number; anomalyCodes: string[]; drained: boolean;
  mutations: number | null; edge: IngressCounts; journal: { lines: number; bytes: number; sha256: string; overflow: boolean };
  continuous: { runtime: { runId: string }; segment: number; previous: { runId: string } | null };
};

/** One fake runtime: the router plus three child streams whose sequence numbers and FIN counters behave like BoundedEventChannel's. */
function harness(options: {
  limits?: Partial<SegmentLimits>; store?: StoreVerdict; answer?: boolean; mutations?: () => number;
  checkpoint?: (context: { router: SegmentRouter; call: number; channel: (count: number) => ChannelStats; sent: { plane: number; boundary: number; app: number } }) => void;
} = {}) {
  const root = mkdtempSync(path.join(tmpdir(), "lm-continuous-"));
  let verdict: StoreVerdict = options.store ?? { ok: true };
  const edge: IngressCounts = { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 };
  const sent = { plane: 0, boundary: 0, app: 0 };
  const failures: string[] = [];
  let release: (() => void) | null = null;
  let hold = false;
  let checkpoints = 0;
  const channel = (count: number): ChannelStats => ({ emitted: count, dropped: 0, sent: count, received: count, queued: 0, unacknowledged: 0, queueHighWater: 1, lastSeq: count });
  const router: SegmentRouter = new SegmentRouter({
    root, gitSha: SHA, runtimeId: "6924111b-0e3f-42da-b5c1-0ffbbb517462",
    limits: { ...DEFAULT_SEGMENT_LIMITS, settleMs: 500, checkpointMs: 50, ...options.limits },
    store: () => verdict,
    edge: () => ({ ...edge }),
    onFailure: detail => failures.push(detail),
    checkpoint: async (): Promise<void> => {
      checkpoints++;
      if (hold) await new Promise<void>(resolve => { release = resolve; });
      if (options.checkpoint) return options.checkpoint({ router, call: checkpoints, channel, sent });
      if (options.answer === false) return;
      router.planeFinished({ drained: true, channel: channel(sent.plane), advisory: {} as never });
      router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never });
      router.appFinished({ drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: options.mutations?.() ?? 0 }, guard: { clockStepMs: 0 } } as never });
    },
  });
  const plane = (nonce: string | null, kind: PlaneEventKind, extra: Partial<PlaneEvent> = {}, seq = ++sent.plane): PlaneEvent => ({ seq, nonce, kind, t: 0, ...extra });
  let nonces = 0;
  return {
    root, router, edge, failures, sent,
    get checkpoints() { return checkpoints; },
    setStore(next: StoreVerdict) { verdict = next; router.storeChanged(); },
    holdCheckpoints() { hold = true; },
    releaseCheckpoint() { hold = false; release?.(); },
    planeFrame(events: PlaneEvent[], dropped = 0) { router.ingestFrame({ type: "events", events, dropped }); },
    plane,
    /** A request the Plane refuses at L1, delivered and completed as the ingress would. */
    refused(): { nonce: string; receipt: string | null } {
      const nonce = `nonce${String(++nonces).padStart(17, "0")}`;
      const receipt = router.reserve(nonce, META);
      if (receipt === null) return { nonce, receipt };
      edge.admitted++;
      this.planeFrame([plane(nonce, "INGRESS_ACCEPTED", { stripped: 0 }), plane(nonce, "L1_ENTERED"),
        plane(nonce, "L1_REJECTED", { reason: "a7.path_not_allowed", stage: "pre_parse" }), plane(nonce, "INGRESS_RESPONDED", { status: 404 })]);
      router.completed(nonce, { result: "response", status: 404, outcomeHeader: "rejected", latencyMs: 1 });
      return { nonce, receipt };
    },
    summaries(): (Summary & { dir: string })[] {
      return readdirSync(path.join(root, "segments")).sort().flatMap(name => {
        const dir = path.join(root, "segments", name);
        try { return [{ ...JSON.parse(readFileSync(path.join(dir, "summary.json"), "utf8")) as Summary, dir }]; } catch { return []; }
      });
    },
    cleanup() { rmSync(root, { recursive: true, force: true }); },
  };
}

test("consecutive segments are complete, verifier-compatible bundles chained by runtime and previous run", async () => {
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
    assert.equal(one.continuous.previous, null);
    assert.equal(two.continuous.previous?.runId, one.runId);
    assert.equal(two.continuous.runtime.runId, one.continuous.runtime.runId);
    assert.deepEqual(first.map(request => request.receipt), [one.runId + ".r1", one.runId + ".r2"]);
    assert.equal(third.receipt, two.runId + ".r1");
    assert.equal(one.edge.admitted, 2);
    // The bundle is the finite run's format: the existing verifier joins receipts to it unchanged.
    const journal = readFileSync(path.join(one.dir, "journal.jsonl"));
    assert.equal(createHash("sha256").update(journal).digest("hex"), one.journal.sha256);
    const joined = reconcilePrivateBrowser(one, journal, first.map(request => ({ receipt: request.receipt!, status: 404 })));
    assert.deepEqual(joined.matches.map(match => match.decision), ["plane-l1-refusal", "plane-l1-refusal"]);
    assert.deepEqual(h.router.totals, { ...h.router.totals, sealed: 2, complete: 2, incomplete: 0, opened: 2 });
  } finally { h.cleanup(); }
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

test("an event for a request of a sealed segment is a late event in the segment that is live", async () => {
  const h = harness({ limits: { maxRecords: 1 } });
  try {
    h.router.start();
    const { nonce } = h.refused();
    h.refused();
    while (h.router.totals.sealed < 1) await new Promise(resolve => setTimeout(resolve, 10));
    h.planeFrame([h.plane(nonce, "INGRESS_RESPONDED", { status: 404 })]);
    await h.router.shutdown("operator");
    const [first, second] = h.summaries();
    assert.equal(first.complete, true);
    assert.equal(second.complete, false);
    assert.ok(second.anomalyCodes.includes("late_event_after_finalization"));
    assert.equal(h.router.totals.lateEvents, 1);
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
    assert.deepEqual([only.complete, only.drained, only.mutations], [false, false, null]);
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
    h.router.planeFinished({ drained: true, channel: {} as never, advisory: {} as never });
    await h.router.shutdown("operator");
    assert.equal(h.checkpoints, 1);
    assert.equal(h.failures.length, 1);
    assert.equal(h.summaries().length, 2);
    for (const summary of h.summaries()) {
      assert.equal(summary.complete, false);
      assert.equal(summary.reason, "service-exited");
      assert.equal(summary.drained, false);
      assert.ok(summary.anomalyCodes.includes("plane_not_finalized"));
    }
  } finally { h.cleanup(); }
});

test("checkpoint counter loss and exhausted drain retries make all closed and open evidence incomplete", async () => {
  for (const fault of ["counters", "undrained"] as const) {
    const h = harness({
      limits: { maxRecords: 1, checkpointAttempts: 2 },
      checkpoint: ({ router, channel, sent }) => {
        router.planeFinished({ drained: fault !== "undrained", channel: { ...channel(sent.plane), ...(fault === "counters" ? { emitted: sent.plane + 1 } : {}) }, advisory: {} as never });
        router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never });
        router.appFinished({ drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never });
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

test("an anomaly arriving during the final journal flush is included in the sealed summary", async () => {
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
    assert.equal(only.complete, false);
    assert.ok(only.anomalyCodes.includes("late_event_after_finalization"));
  } finally { Collector.prototype.closeJournal = original; h.cleanup(); }
});

test("an answered undrained checkpoint can retry before its streams become terminal", async () => {
  const h = harness({
    checkpoint: ({ router, call, channel, sent }) => {
      router.planeFinished({ drained: call > 1, channel: channel(sent.plane), advisory: {} as never });
      router.boundaryFinished({ drained: true, channel: channel(sent.boundary), stats: { clockStepMs: 0 } as never });
      router.appFinished({ drained: true, channel: channel(sent.app), stats: { counters: { stateMutations: 0 }, guard: { clockStepMs: 0 } } as never });
    },
  });
  try {
    h.router.start();
    h.refused();
    await h.router.shutdown("operator");
    assert.equal(h.checkpoints, 2);
    assert.equal(h.failures.length, 0);
    assert.equal(h.summaries()[0].complete, true);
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
    h.router.ingestAppFrame({ type: "events", events: [{ nonce: "oldnonce00000000000000", kind: "APP_REFUSED", seq: 1, t: 0, reason: "ob.expired" }], dropped: 0 });
    h.sent.app = 1;
    await h.router.shutdown("operator");
    const [only] = h.summaries();
    assert.equal(only.complete, false);
    assert.ok(only.anomalyCodes.includes("unknown_nonce"));
  } finally { h.cleanup(); }
});
