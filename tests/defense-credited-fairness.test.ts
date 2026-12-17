import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { isValidDecision, JourneyLanes, TokenBucket, UNIT, type LaneDecision } from "../defense/core/lanes";
import type { PlaneEvent } from "../defense/core/ledger";
import type { LayerRequest } from "../defense/core/types";
import { L2Stage } from "../defense/plane/l2-stage";
import { auditBucket, bucketLaneOf } from "../lab/defense/lane-accounting";

const credited = { capacity: 16, refillPerSecond: 8 };
const config = {
  credited, unverified: { capacity: 3, refillPerSecond: 1 }, maxUses: 3,
  filterBits: 8192, filterHashes: 7, epochMs: 2_000, ledgerCapacity: 64,
};
function form(token: string): LayerRequest {
  return { method: "POST", target: "/api/public-inquiries", headers: [], bodyStatus: "complete", body: Buffer.from("submissionToken=" + token) };
}
function fixture(seed: number) {
  let now = 0, serial = 0;
  const lanes = new JourneyLanes({ ...config, key: Buffer.alloc(32, seed), mono: () => now });
  function journey() {
    const token = createHash("sha256").update(String(++serial)).digest("base64url");
    assert.ok(lanes.enroll(token).ok);
    return form(token);
  }
  return { lanes, journey, at: (ms: number) => { now = ms; } };
}

function comparePhases(otherPeriod: 50 | 80 | 100) {
  // The two labels are recorded only after classification. Every arrival has a distinct genuine credit.
  const otherCount = 10_000 / otherPeriod;
  let totalFocal = 0, totalOther = 0, absoluteGap = 0, worstRun = 0;
  const offsets = otherPeriod === 80 ? Array.from({ length: 25 }, (_, i) => 10 * i) : [10, 60, 110, 160, 210];
  for (const offset of offsets) {
    let focal = 0, other = 0;
    const trials = 32;
    for (let seed = 0; seed < trials; seed++) {
      const { lanes, at, journey } = fixture(seed);
      let misses = 0;
      for (let ms = 0; ms < 10_000; ms += 10) {
        at(ms);
        if (ms % otherPeriod === 0 && lanes.decide(journey()).outcome === "admitted") other++;
        if (ms % 250 === offset) {
          if (lanes.decide(journey()).outcome === "admitted") { focal++; misses = 0; }
          else worstRun = Math.max(worstRun, ++misses);
        }
      }
      const state = lanes.snapshot();
      assert.equal(state.credited.takes, 40 + otherCount);
      assert.ok(state.credited.admitted >= 94 && state.credited.admitted <= 95);
      assert.equal(state.unverified.takes, 0);
      assert.equal(state.ledger.allocated, state.credited.admitted);
      assert.equal(state.ledger.stateViolations, 0);
      at(13_000);
      assert.equal(lanes.decide(journey()).outcome, "admitted");
    }
    const a = focal / (40 * trials), b = other / (otherCount * trials);
    absoluteGap += Math.abs(a - b);
    assert.ok(a >= 0.20, `offset ${offset} ms, focal arrivals excluded once the initial burst was spent`);
    const limit = otherPeriod === 100 ? 0.30 : otherPeriod === 80 ? 0.25 : 0.15;
    assert.ok(Math.abs(a - b) < limit, `offset ${offset} ms, admission shares ${a} / ${b}`);
    totalFocal += a;
    totalOther += b;
  }
  assert.ok(Math.abs(totalFocal - totalOther) / offsets.length < 0.05, "mean admission gap across timings");
  // Favouring opposite groups at different offsets can make the aggregate look fair.
  assert.ok(absoluteGap / offsets.length < 0.10, `mean absolute gap ${absoluteGap / offsets.length}`);
  assert.ok(worstRun < 20, `longest focal miss streak ${worstRun} of 40`);
}

test("recurring credited arrivals compete across refill phases without raising the budget", () => comparePhases(100));
test("credited arrivals beyond the second position can still compete during sustained pressure", () => comparePhases(50));
test("alternating long and short gaps can sustain more than two attempts per refill", () => comparePhases(80));

test("when four arrivals fit every refill, no position is systematically favoured", t => {
  for (const offsets of [[0, 31, 62, 93], [0, 20, 70, 90], [0, 10, 20, 30]]) {
    const counts = [0, 0, 0, 0];
    for (let seed = 0; seed < 32; seed++) {
      const { lanes, at, journey } = fixture(seed);
      for (let round = 0; round < 80; round++) {
        for (const [index, offset] of offsets.entries()) {
          at(round * 125 + offset);
          const decision = lanes.decide(journey());
          assert.equal(decision.lane, "credited");
          if (round >= 8 && decision.outcome === "admitted") counts[index]++;
        }
      }
      assert.equal(lanes.snapshot().credited.admitted, 95);
    }
    t.diagnostic(`offsets ${offsets} ms, post-burst admissions by position ${counts}`);
    assert.equal(counts.reduce((a, b) => a + b), 32 * 72);
    for (const n of counts) assert.ok(Math.abs(n / (32 * 72) - 0.25) < 0.05, `offsets ${offsets}, counts ${counts}`);
  }
});

test("no tie-break on initial burst, after quiet, with two permits, or twice in a two-way contest", () => {
  let now = 0;
  const bucket = new TokenBucket(2, 8, () => now);
  const take = () => bucket.take(0xffff_ffff);
  assert.ok(take().ok && take().ok);
  now = 100;
  assert.equal(take().ok, false);
  now = 125;
  assert.equal(take().held, true);
  assert.equal(bucket.levelUnits(), UNIT);
  assert.equal(take().ok, true);
  assert.equal(bucket.levelUnits(), 0);
  assert.equal(take().ok, false);
  now = 249;
  bucket.snapshot();
  now = 250;
  assert.ok(take().ok, "a snapshot cannot turn a quiet interval into contention");
  now = 350;
  assert.equal(take().ok, false);
  now = 375;
  assert.equal(take().held, true);
  now = 500;
  assert.ok(take().ok && take().ok, "both accumulated permits can be spent");
});

function entry(d: LaneDecision) {
  const event: PlaneEvent = { seq: d.lseq!, nonce: "n", t: 0, kind: "L2_DECIDED", class: d.class, lane: d.lane, outcome: d.outcome,
    shedReason: d.shedReason, l2ErrorKind: d.errorKind, touched: d.touched, held: d.held, dt: d.dt, lvl: d.lvl, lseq: d.lseq };
  return { event, bucketLane: bucketLaneOf(event) };
}

function recordedBucket(capacity = 2, refillPerSecond = 8) {
  let now = 0;
  const bucket = new TokenBucket(capacity, refillPerSecond, () => now);
  const events: ReturnType<typeof entry>[] = [];
  function attempt(ms: number, bits = 0xffff_ffff) {
    now = ms;
    const { ok, ...step } = bucket.take(bits);
    events.push(entry({ ...step, class: "mutation", lane: "credited", outcome: ok ? "admitted" : "shed", shedReason: ok ? undefined : "lane_budget" }));
    return { ok, ...step };
  }
  return { attempt, events, audit: () => auditBucket(events, "credited", { capacity, refillPerSecond }) };
}

test("replay requires two full clusters before widening a draw across a longer gap", () => {
  for (const full of [false, true]) {
    const { attempt, events, audit } = recordedBucket();
    assert.ok(attempt(0).ok && attempt(0).ok);
    assert.equal(attempt(80).ok, false);
    assert.ok(attempt(125, 0).ok);
    for (const t of [135, 145, 155]) assert.equal(attempt(t).ok, false);
    assert.ok(attempt(250).held && attempt(260).ok, "a single cluster does not widen the draw");
    assert.equal(attempt(270).ok, false);
    if (full) assert.equal(attempt(280).ok, false);
    assert.ok(attempt(376).held);
    assert.equal(attempt(386).ok, !full);
    if (full) assert.ok(attempt(396).held && attempt(406).ok);
    assert.equal(audit().mismatches, 0);
    const end = events.at(-1)!.event;
    Object.assign(end, { held: true, outcome: "shed", shedReason: "lane_budget", lvl: end.lvl! + UNIT });
    assert.match(audit().firstMismatch!, /invalid hold/);
  }
});

test("four closely spaced arrivals permit at most three holds, even if all subsequent bits ask for more", () => {
  const { attempt, events, audit } = recordedBucket();
  for (const t of [0, 0, 40, 80, 125, 126, 127, 128]) attempt(t);
  assert.deepEqual(events.map(e => e.event.held === true), [false, false, false, false, true, true, true, false]);
  assert.equal(events[7].event.outcome, "admitted");
  assert.equal(audit().mismatches, 0);
  const end = events[7].event;
  Object.assign(end, { held: true, outcome: "shed", shedReason: "lane_budget", lvl: end.lvl! + UNIT });
  assert.match(audit().firstMismatch!, /invalid hold/);
  // A later change of bits cannot redraw or extend a selected position.
  for (const t of [165, 200, 230]) assert.equal(attempt(t, 0).ok, false);
  assert.equal(attempt(250).held, true);
  assert.equal(attempt(251, 0).held, true);
  assert.equal(attempt(252, 0).held, true);
  assert.equal(attempt(253, 0).ok, true);
});

test("a refill during a dense hold spends immediately without awarding the next permit to a fixed position", () => {
  const { attempt, events, audit } = recordedBucket();
  assert.ok(attempt(0).ok && attempt(0).ok);
  assert.equal(attempt(50).ok, false);
  assert.equal(attempt(100).ok, false);
  assert.ok(attempt(150).held && attempt(200).held);
  const crossing = attempt(250);
  assert.ok(crossing.ok && !crossing.held);
  assert.equal(crossing.lvl, UNIT);
  assert.ok(attempt(260).held, "the remaining permit is still contested");
  assert.ok(attempt(300).held && attempt(350).held);
  assert.ok(attempt(360).ok);
  assert.equal(audit().mismatches, 0);
  const cross = events[6].event;
  Object.assign(cross, { held: true, outcome: "shed", shedReason: "lane_budget", lvl: 2 * UNIT });
  assert.match(audit().firstMismatch!, /invalid hold/);
});

test("a sparse hold cannot carry contention across a forced spend", () => {
  const { attempt, events, audit } = recordedBucket();
  assert.ok(attempt(0).ok && attempt(0).ok);
  assert.equal(attempt(80).ok, false);
  assert.ok(attempt(170).held);
  assert.ok(attempt(260).ok && attempt(270).ok);
  assert.equal(audit().mismatches, 0);
  const end = events.at(-1)!.event;
  Object.assign(end, { held: true, outcome: "shed", shedReason: "lane_budget", lvl: end.lvl! + UNIT });
  assert.match(audit().firstMismatch!, /invalid hold/);
});

test("a new draw late in the refill narrows without shortening a draw already in progress", () => {
  for (const start of [249, 250]) {
    const { attempt, events, audit } = recordedBucket(3, 10);
    for (const ms of [0, 0, 0, 40, 80, 120, 160]) attempt(ms);
    assert.equal(attempt(205).lvl, 1_050_000);
    assert.ok(attempt(start).held);
    assert.equal(attempt(251).ok, start === 250);
    if (start === 249) assert.ok(attempt(252).held && attempt(253).ok);
    assert.equal(audit().mismatches, 0);
    const end = events.at(-1)!.event;
    Object.assign(end, { held: true, outcome: "shed", shedReason: "lane_budget", lvl: end.lvl! + UNIT });
    assert.match(audit().firstMismatch!, /invalid hold/);
  }
});

test("a repeated dense position gets one alternate choice in its band, cleared on quiet", () => {
  for (const start of [250, 275]) {
    const { attempt, audit } = recordedBucket();
    for (const ms of [0, 0, 40, 80, 125, 165, 205, 245]) attempt(ms, 0);
    // After eight decisions the rotated primary is zero and all three alternate bits are set.
    assert.equal(attempt(start, 0x0700_0000).ok, start === 275);
    if (start === 250) {
      assert.ok(attempt(251, 0).held && attempt(252, 0).held && attempt(253, 0).ok);
    }
    assert.equal(audit().mismatches, 0);
  }
  const { attempt, audit } = recordedBucket();
  for (const ms of [0, 0, 40, 80, 125, 250, 290, 330]) attempt(ms, 0);
  assert.ok(attempt(375, 0x0700_0000).ok);
  assert.equal(audit().mismatches, 0);
});

test("a held permit spends no use, survives verdict discard, and is independently checked in bucket replay", async () => {
  for (const discard of [false, true]) {
    const { lanes, journey, at } = fixture(0);
    const events = Array.from({ length: 16 }, () => entry(lanes.decide(journey())));
    at(80);
    events.push(entry(lanes.decide(journey())));
    const stage = new L2Stage(lanes, {
      maxResponseBytes: 1024,
      wrapLayer: inner => ({
        id: inner.id,
        evaluate(request) {
          const result = inner.evaluate(request);
          if (discard) throw new Error("discard after evaluation");
          return result;
        },
      }),
    });
    at(125);
    const request = journey();
    const decision = await stage.decide(request);
    assert.equal(decision.held, true);
    assert.equal(decision.outcome, discard ? "error" : "shed");
    assert.equal(decision.touched, discard ? "credited" : undefined);
    assert.ok(isValidDecision(decision));
    assert.ok(!isValidDecision({ ...decision, class: "unknown" }));
    if (discard) assert.ok(!isValidDecision({ ...decision, errorKind: "ledger_full" }));
    assert.equal(lanes.snapshot().ledger.allocated, 16);
    events.push(entry(decision));
    const next = lanes.decide(request);
    assert.equal(next.outcome, "admitted");
    events.push(entry(next));
    const audit = () => auditBucket(events, "credited", credited).mismatches;
    assert.equal(audit(), 0);
    events[17].event.held = undefined;
    assert.ok(audit() > 0, "available permit cannot silently disappear");
    events[17].event.held = true;
    events[16].event.held = true;
    assert.ok(audit() > 0, "genuine shortage cannot be marked as a hold");
    events[16].event.held = undefined;
    events[18] = entry(decision);
    events[18].event.lseq = 19;
    assert.ok(audit() > 0, "consecutive holds must fail audit");
    for (const ms of [500, 600]) {
      at(ms);
      assert.equal(lanes.decide(request).lane, "credited");
    }
    assert.equal(lanes.decide(request).lane, "unverified", "exactly K uses remain available after the shed");
    assert.equal(lanes.snapshot().ledger.committedLive, 19);
  }
});

test("a hold needs real contention: capacity one never holds, and replay rejects a forged hold or hold shape", () => {
  let now = 0;
  const single = new TokenBucket(1, 8, () => now);
  assert.ok(single.take(0xffff_ffff).ok);
  for (const ms of [40, 80, 120, 125, 126, 250, 260]) {
    now = ms;
    assert.equal(single.take(0xffff_ffff).held, undefined, `capacity one held at ${ms} ms`);
  }
  // A shed marked as a hold must not carry the discarded-decision marker, and a hold never spends.
  const hold: LaneDecision = { class: "mutation", lane: "credited", outcome: "shed", shedReason: "lane_budget", held: true, dt: 0, lvl: UNIT, lseq: 2 };
  assert.ok(isValidDecision(hold));
  assert.ok(!isValidDecision({ ...hold, touched: "credited" }));
  assert.ok(!isValidDecision({ ...hold, spent: "credited" }));
  assert.ok(!isValidDecision({ ...hold, class: "open" }));
  // A bucket that was never depleted cannot have a contested permit, whatever the evidence claims.
  now = 0;
  const bucket = new TokenBucket(2, 8, () => now);
  const first = bucket.take(0xffff_ffff);
  const { ok, ...step } = first;
  assert.ok(ok);
  const events = [entry({ ...step, class: "mutation", lane: "credited", outcome: "admitted" }), entry(hold)];
  assert.match(auditBucket(events, "credited", { capacity: 2, refillPerSecond: 8 }).firstMismatch ?? "", /invalid hold/);
});
