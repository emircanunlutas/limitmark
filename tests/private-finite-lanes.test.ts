import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { FORM_ROUTE_TARGETS } from "../defense/core/enrollment";
import type { EnrollmentEvent } from "../defense/core/l2-port";
import { JourneyLanes, type LaneDecision, type LanesConfig } from "../defense/core/lanes";
import type { PlaneEvent } from "../defense/core/ledger";
import type { LayerRequest, LayerVerdict } from "../defense/core/types";
import { PRIVATE_INQUIRY_L2 } from "../defense/plane/inquiry-credit";
import { L2Stage, type L2StageOptions } from "../defense/plane/l2-stage";
import { auditBucket, bucketLaneOf } from "../lab/defense/lane-accounting";
import { FiniteLanesOwner, finiteLanesPort } from "../lab/defense/private-browser/finite-lanes";

const value = (serial: number) => createHash("sha256").update(String(serial)).digest("base64url");
const get = (target: string): LayerRequest => ({ method: "GET", target, headers: [], bodyStatus: "none", body: null });
const post = (serial: number): LayerRequest => ({
  method: "POST", target: "/api/public-inquiries", headers: [["authorization", "private-header"]], bodyStatus: "complete",
  body: Buffer.from("name=private-field&submissionToken=" + value(serial) + "&notes=private-notes"),
});
const fatal = (): never => { throw new Error("worker stopped"); };

function fixture() {
  let now = 0;
  const config: LanesConfig = {
    ...PRIVATE_INQUIRY_L2, key: Buffer.alloc(32), mono: () => now,
    authorizationPage: true, openAssets: new Set(["/_next/static/chunks/example.js"]),
  };
  const owner = new FiniteLanesOwner(config);
  let calls = 0;
  function port(worker: number) {
    return finiteLanesPort({
      fatal,
      call(input) {
        calls++;
        const wire = JSON.stringify(input);
        assert.ok(wire.length < 8192 && !/private-header|private-field|private-notes|submissionToken=/.test(wire));
        const reply = JSON.stringify(owner.handle(worker, JSON.parse(wire)));
        assert.ok(reply.length < 8192);
        return JSON.parse(reply);
      },
    });
  }
  function stage(worker: number, options: Partial<L2StageOptions> = {}) {
    // Different local secrets and clocks must have no effect on the shared policy.
    const local = new JourneyLanes({ ...config, key: Buffer.alloc(32, worker + 1), mono: () => 41_000 + worker });
    return new L2Stage(local, { maxResponseBytes: 2048, finiteLanes: port(worker), ...options });
  }
  return { owner, stage, port, config, at: (ms: number) => { now = ms; }, calls: () => calls };
}

async function render(stage: L2Stage, serial: number, simulated = false) {
  const request = get(FORM_ROUTE_TARGETS[serial % FORM_ROUTE_TARGETS.length]);
  const decision = await stage.decide(request);
  const events: EnrollmentEvent[] = [];
  const observation = stage.observe(request, decision, { simulated, emit: event => events.push(event) });
  assert.ok(observation);
  observation.onUpstream({
    status: 200, rawHeaders: ["Content-Type", "text/html; charset=utf-8"],
    payload: Buffer.from(`<form class="request-form"><input type="hidden" name="submissionToken" value="${value(serial)}"></form>`),
  });
  return {
    events,
    finish(delivered = true) {
      if (delivered) observation.onDelivered();
      observation.finalize();
      observation.onDelivered();
      observation.finalize();
      assert.equal(events.length, 1);
      return events[0];
    },
  };
}

function audit(decisions: LaneDecision[], lane: "credited" | "unverified") {
  const entries = decisions.map((d, i) => {
    const event: PlaneEvent = {
      seq: i + 1, nonce: "n", t: 0, kind: "L2_DECIDED", class: d.class, lane: d.lane, outcome: d.outcome,
      shedReason: d.shedReason, l2ErrorKind: d.errorKind, spent: d.spent, touched: d.touched, held: d.held, dt: d.dt, lvl: d.lvl, lseq: d.lseq,
    };
    return { event, bucketLane: bucketLaneOf(event) };
  });
  const result = auditBucket(entries, lane, PRIVATE_INQUIRY_L2[lane]);
  assert.equal(result.gaps, 0);
  assert.equal(result.mismatches, 0);
  return result;
}

test("finite ordinary reads use the full local evaluator and ineligible deliveries never contact the authority", async () => {
  const { owner, stage, calls } = fixture();
  const worker = stage(0);
  for (const target of ["/", "/gizlilik", "/test-yetkilendirmesi", "/_next/static/chunks/example.js"]) {
    const request = get(target);
    const decision = await worker.decide(request);
    assert.deepEqual(decision, { class: "open", lane: "open", outcome: "admitted" });
    assert.equal(worker.observe(request, decision, { simulated: false, emit: () => assert.fail() }), null);
  }
  assert.deepEqual((await render(worker, 1)).finish(false), { kind: "L2_ENROLL_SKIPPED", skipReason: "delivery_incomplete" });
  assert.deepEqual((await render(worker, 2, true)).finish(), { kind: "L2_ENROLL_SKIPPED", skipReason: "simulated" });
  const broken = stage(1, { wrapLayer: inner => ({ id: inner.id, evaluate() { throw new Error("late"); } }) });
  assert.deepEqual((await render(broken, 3)).finish(), { kind: "L2_ENROLL_SKIPPED", skipReason: "degraded" });
  assert.equal(worker.stats().composer.evaluated, 6);
  assert.equal(worker.stats().lanes.decisions["open.open.admitted"], 6);
  assert.equal(worker.stats().sharedPolicy, true);
  assert.equal(calls(), 0);
  assert.equal(owner.snapshot().policySeq, 0);
  assert.throws(() => stage(2, { localOpenReads: true }), /composition/);
});

test("one delivered form and competing worker observations share three uses and a single epoch history", async () => {
  const { owner, stage, at } = fixture();
  const a = stage(0), b = stage(1);
  const first = await render(a, 1), second = await render(b, 1);
  assert.equal(first.events.length, 0);
  assert.equal((await b.decide(post(1))).lane, "unverified");
  const enrolled = first.finish();
  assert.ok(enrolled.kind === "L2_ENROLLED");
  assert.equal(enrolled.policySeq, 2);
  assert.deepEqual(second.finish(), { kind: "L2_ENROLL_SKIPPED", skipReason: "already_enrolled", policySeq: 3 });
  const answers = await Promise.all([b, a, b, a].map(worker => worker.decide(post(1))));
  assert.deepEqual(answers.map(d => d.policySeq), [4, 5, 6, 7]);
  assert.deepEqual(answers.map(d => d.lane), ["credited", "credited", "credited", "unverified"]);
  assert.ok(answers.slice(0, 3).every(d => d.creditTag === enrolled.creditTag));
  assert.equal(owner.snapshot().ledger.committedLive, 3);
  at(120_000);
  assert.deepEqual((await render(b, 1)).finish(), { kind: "L2_ENROLL_SKIPPED", skipReason: "already_enrolled", policySeq: 8 });
  assert.equal((await a.decide(post(1))).lane, "unverified");
  at(240_000);
  assert.equal((await b.decide(post(1))).lane, "unverified");
  const snapshot = owner.snapshot();
  assert.equal(snapshot.ledger.size, 0);
  assert.equal(snapshot.enrolled, 1);
  assert.equal(snapshot.alreadyEnrolled, 2);
  assert.equal(snapshot.filter.inserts, 1);
  assert.equal(snapshot.pending, 0);
  assert.equal(snapshot.failed, false);
  assert.equal(snapshot.policySeq, 10);
  assert.ok(!JSON.stringify(snapshot).includes(value(1)));
  for (const [id, worker] of [a, b].entries()) {
    const local = worker.stats().lanes;
    const stateful = Object.fromEntries(Object.entries(local.decisions).filter(([key]) => !key.startsWith("open.")));
    assert.deepEqual(snapshot.workers[id].decisions, stateful);
    assert.equal(local.filter.inserts + local.credited.takes + local.unverified.takes, 0);
  }
});

test("shared caps, token projection and contested holds match one serialized JourneyLanes", async () => {
  const { owner, stage, at, config } = fixture();
  const a = stage(0), b = stage(1);
  const reference = new JourneyLanes(config);
  const decisions: LaneDecision[] = [];
  async function compare(worker: L2Stage, request: LayerRequest) {
    const expected = reference.decide(request);
    const actual = await worker.decide(request);
    assert.deepEqual(actual, { ...expected, policySeq: owner.snapshot().policySeq });
    decisions.push(actual);
    return actual;
  }
  for (let serial = 1; serial <= 18; serial++) {
    const event = (await render(serial % 2 ? a : b, serial)).finish();
    assert.equal(event.kind, "L2_ENROLLED");
    assert.ok(reference.enroll(value(serial)).ok);
  }
  for (let serial = 1; serial <= 16; serial++) await compare(serial % 2 ? b : a, post(serial));
  at(80);
  assert.equal((await compare(b, post(17))).outcome, "shed");
  at(125);
  assert.equal((await compare(a, post(18))).held, true);
  assert.equal(owner.snapshot().ledger.allocated, 16);
  assert.equal((await compare(b, post(18))).outcome, "admitted");
  assert.equal(owner.snapshot().unverified.takes, 0);
  const literal = "submissionToken=" + value(1);
  const other = [
    { ...post(1), target: "/other" },
    { ...post(1), body: Buffer.from(literal + "&" + literal) },
    { ...post(1), body: Buffer.from("submissionToken=%41" + value(1).slice(1)) },
    get("/other"),
  ];
  for (const [i, request] of other.entries()) await compare(i % 2 ? a : b, request);
  assert.equal(audit(decisions, "credited").admitted, 17);
  assert.equal(audit(decisions, "unverified").admitted, 3);
  assert.deepEqual(owner.snapshot().credited, reference.snapshot().credited);
  assert.deepEqual(owner.snapshot().unverified, reference.snapshot().unverified);
  assert.deepEqual(owner.snapshot().ledger, reference.snapshot().ledger);
});

test("a late verdict stays spent while another worker proceeds and a saturated evaluation uses no permit", async () => {
  const { owner, stage } = fixture();
  let finish = () => {};
  const late = stage(0, {
    composer: { timeoutMs: 25, maxConcurrent: 1 },
    wrapLayer: inner => ({
      id: inner.id,
      evaluate(request) {
        const verdict = inner.evaluate(request);
        return new Promise<LayerVerdict>(resolve => { finish = () => resolve(verdict); });
      },
    }),
  });
  const peer = stage(1);
  const enrollment = (await render(peer, 1)).finish();
  assert.equal(enrollment.policySeq, 1);
  const pending = late.decide(post(1));
  try {
    assert.equal(owner.snapshot().pending, 1);
    assert.equal(owner.snapshot().ledger.committedLive, 1);
    assert.deepEqual(await late.decide(post(1)), {
      class: "mutation", lane: null, outcome: "shed", shedReason: "evaluator_saturation", policySeq: 3,
    });
    const second = await peer.decide(post(1));
    assert.equal(second.policySeq, 4);
    assert.equal(second.lseq, 2);
    const discarded = await pending;
    assert.deepEqual(discarded, {
      class: "mutation", lane: null, outcome: "error", errorKind: "timeout", spent: "credited",
      dt: 0, lvl: 15_000_000, lseq: 1, policySeq: 2,
    });
    const third = await peer.decide(post(1));
    assert.equal(third.lane, "credited");
    assert.equal((await peer.decide(post(1))).lane, "unverified");
    assert.equal(audit([second, discarded, third], "credited").admitted, 3);
    const snapshot = owner.snapshot();
    assert.equal(snapshot.pending, 0);
    assert.deepEqual(snapshot.spentOnDiscard, { credited: 1, unverified: 0 });
    assert.deepEqual(late.stats().lanes.spentOnDiscard, snapshot.workers[0].spentOnDiscard);
  } finally { finish(); }
});

test("a discarded contested hold retains its bucket sequence and may be spent only by a later arrival", async () => {
  const { owner, stage, at } = fixture();
  const worker = stage(0);
  const discard = stage(1, { wrapLayer: inner => ({
    id: inner.id,
    evaluate(request) {
      inner.evaluate(request);
      throw new Error("discard");
    },
  }) });
  const decisions: LaneDecision[] = [];
  for (let serial = 1; serial <= 18; serial++) {
    (await render(worker, serial)).finish();
    if (serial <= 16) decisions.push(await worker.decide(post(serial)));
  }
  at(80);
  decisions.push(await worker.decide(post(17)));
  at(125);
  const held = await discard.decide(post(18));
  assert.equal(held.outcome, "error");
  assert.equal(held.touched, "credited");
  assert.equal(held.held, true);
  assert.equal(owner.snapshot().ledger.committedLive, 16);
  decisions.push(held, await worker.decide(post(18)));
  assert.equal(audit(decisions, "credited").admitted, 17);
  assert.equal(owner.snapshot().pending, 0);
});

test("a foreign finalization, a duplicate or an unresolved disconnect stops the owner without a second spend", () => {
  for (const mode of ["foreign", "duplicate", "disconnect", "changed"]) {
    const { owner, port } = fixture();
    const a = port(0), b = port(1);
    const made = a.decide("mutation", null);
    if (mode === "disconnect") owner.disconnect(0);
    if (mode === "duplicate") {
      a.record(made);
      assert.throws(() => a.record(made), /worker stopped/);
    }
    if (mode === "foreign") assert.throws(() => b.record(made), /worker stopped/);
    if (mode === "changed") assert.throws(() => a.record({ ...made, lvl: 0 }), /worker stopped/);
    assert.equal(owner.snapshot().failed, true);
    assert.equal(owner.snapshot().pending, mode === "duplicate" ? 0 : 1);
    assert.throws(() => port(2).decide("mutation", null), /worker stopped/);
    assert.equal(owner.snapshot().unverified.admitted, 1);
  }
});

test("an operation whose class changes during evaluation cannot proceed as a local open decision", async () => {
  const { owner, stage } = fixture();
  const worker = stage(0, { wrapLayer: inner => ({
    id: inner.id,
    evaluate(request) {
      Reflect.set(request, "target", "/");
      return inner.evaluate(request);
    },
  }) });
  await assert.rejects(worker.decide(get("/other")), /worker stopped/);
  assert.equal(owner.snapshot().policySeq, 0);
  assert.deepEqual(worker.stats().lanes.decisions, {});
});

test("invalid commands and unknown owner replies terminate the exchange with no retry or local fallback", async () => {
  for (const bad of [
    { op: "decide", cls: "open", token: null },
    { op: "decide", cls: "unknown", token: value(1) },
    { op: "enroll", token: value(1), extra: true },
    { op: "record", decision: { class: "mutation", lane: "credited", outcome: "admitted" } },
  ]) {
    const { owner } = fixture();
    assert.throws(() => owner.handle(0, bad), /owner stopped/);
    assert.equal(owner.snapshot().failed, true);
    assert.equal(owner.snapshot().policySeq, 0);
  }
  for (const bad of [undefined, { error: true }, { kind: "L2_ENROLLED", policySeq: 1 }, { kind: "L2_ENROLL_SKIPPED", skipReason: "degraded", policySeq: 1 }]) {
    let calls = 0;
    const port = finiteLanesPort({ call() { calls++; return bad; }, fatal });
    const { stage } = fixture();
    const observer = await render(stage(0, { finiteLanes: port }), 1);
    assert.throws(() => observer.finish(), /worker stopped/);
    assert.equal(observer.events.length, 0);
    assert.throws(() => port.decide("mutation", null), /worker stopped/);
    assert.equal(calls, 1);
  }
  const { owner, stage } = fixture();
  const port = finiteLanesPort({
    fatal,
    call(command) {
      const actual = owner.handle(0, command);
      return { ...actual as object, unexpected: true };
    },
  });
  const worker = stage(0, { finiteLanes: port });
  await assert.rejects(worker.decide(post(1)), /worker stopped/);
  assert.equal(worker.stats().lanes.unverified.takes, 0);
  assert.equal(owner.snapshot().unverified.takes, 1);
  owner.disconnect(0);
  assert.equal(owner.snapshot().failed, true);
});
