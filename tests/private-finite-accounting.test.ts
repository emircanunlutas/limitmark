import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { JourneyLanes } from "../defense/core/lanes";
import type { PlaneEvent } from "../defense/core/ledger";
import type { LayerRequest } from "../defense/core/types";
import { PRIVATE_INQUIRY_L2 } from "../defense/plane/inquiry-credit";
import { L2Stage } from "../defense/plane/l2-stage";
import { reconcilePolicy } from "../lab/defense/private-browser/finite-accounting";
import { FiniteLanesOwner, finiteLanesPort } from "../lab/defense/private-browser/finite-lanes";

const value = (id: number) => createHash("sha256").update(String(id)).digest("base64url");
const get = (target: string): LayerRequest => ({ method: "GET", target, headers: [], bodyStatus: "none", body: null });
const envelope = { nonce: null, seq: 0, t: 0 };

function cohort() {
  let now = 0;
  const config = { ...PRIVATE_INQUIRY_L2, mono: () => now, key: Buffer.alloc(32) };
  const owner = new FiniteLanesOwner(config);
  const workers = [0, 1].map(worker => {
    const events: PlaneEvent[] = [];
    let discard = false;
    const stage = new L2Stage(new JourneyLanes(config), {
      maxResponseBytes: 1024,
      finiteLanes: finiteLanesPort({
        call: input => owner.handle(worker, input),
        fatal(): never { throw new Error("worker stopped"); },
      }),
      wrapLayer: inner => ({
        id: inner.id,
        evaluate(request) {
          const result = inner.evaluate(request);
          if (discard) throw new Error("discarded verdict");
          return result;
        },
      }),
    });
    async function decide(request: LayerRequest) {
      const decision = await stage.decide(request);
      const { errorKind, ...fields } = decision;
      events.push({ ...envelope, kind: "L2_DECIDED", ...fields, ...(errorKind && { l2ErrorKind: errorKind }) });
      return decision;
    }
    async function render(id: number) {
      const request = get("/test-talep-et");
      const observation = stage.observe(request, await decide(request), {
        simulated: false, emit: event => events.push({ ...envelope, ...event }),
      });
      assert.ok(observation);
      observation.onUpstream({
        status: 200, rawHeaders: ["content-type", "text/html; charset=utf-8"],
        payload: Buffer.from(`<form class="request-form"><input type="hidden" name="submissionToken" value="${value(id)}"></form>`),
      });
      observation.onDelivered();
      observation.finalize();
    }
    async function submit(id: number, late = false) {
      discard = late;
      try {
        return await decide({
          method: "POST", target: "/api/public-inquiries", headers: [], bodyStatus: "complete",
          body: Buffer.from("submissionToken=" + value(id)),
        });
      } finally { discard = false; }
    }
    function finish(compact: boolean) {
      owner.disconnect(worker);
      const keep = compact ? events.filter(e => e.class !== "open") : events.slice();
      return { worker, openDecisions: events.length - keep.length, events: keep.reverse(), l2: stage.stats() };
    }
    return { decide, render, submit, finish };
  });
  return {
    a: workers[0], b: workers[1], at: (ms: number) => { now = ms; },
    finish(compact = true) {
      const groups = workers.map(w => w.finish(compact));
      return { owner: owner.snapshot(), groups };
    },
  };
}

type Evidence = ReturnType<ReturnType<typeof cohort>["finish"]>;
const audit = (e: Evidence) => reconcilePolicy(e.owner, e.groups);
function row(e: Evidence, seq: number) {
  const event = e.groups.flatMap(g => g.events).find(event => event.policySeq === seq);
  assert.ok(event);
  return event;
}
function rejects(original: Evidence, changes: ((copy: Evidence) => void)[]) {
  for (const edit of changes) {
    const copy = structuredClone(original);
    edit(copy);
    assert.throws(() => audit(copy), /Finite policy mismatch/);
  }
}

test("finite FIN counts explicit and prechecked compact document reads once, including large synthetic counters", async () => {
  for (const compact of [false, true]) {
    const rig = cohort();
    await rig.a.decide(get("/"));
    await rig.b.decide(get("/gizlilik"));
    const evidence = rig.finish(compact);
    assert.equal(audit(evidence).decisions, 2);
    assert.equal(audit(evidence).policySeq, 0);
    rejects(evidence, [
      e => e.groups[0].openDecisions++,
      e => e.groups[0].l2.composer.pass++,
      e => e.groups[1].l2.lanes.decisions["open.open.admitted"]++,
      e => { e.groups[1].l2.sharedPolicy = undefined; },
      e => { e.groups[0].l2.occupancy = 1; },
      e => { e.groups[0].l2.lanes.unverified.shed = e.groups[0].l2.lanes.unverified.takes = 1; },
      e => { e.groups[0].openDecisions = -1; },
    ]);
    if (compact) {
      for (const group of evidence.groups) {
        group.openDecisions = group.l2.composer.pass = group.l2.composer.evaluated = 7_200_000;
        group.l2.lanes.decisions["open.open.admitted"] = group.openDecisions;
      }
      assert.equal(audit(evidence).decisions, 14_400_000);
    }
  }
});

test("cross-worker use follows authority order even after records are reversed and the ledger ages out", async () => {
  const rig = cohort();
  await rig.a.render(1);
  await rig.b.render(1);
  for (const worker of [rig.b, rig.a, rig.b, rig.a]) await worker.submit(1);
  await rig.b.decide(get("/other"));
  rig.at(240_000);
  const evidence = rig.finish();
  evidence.groups.reverse();
  const result = audit(evidence);
  assert.deepEqual(result, {
    decisions: 7, policySeq: 7, enrolled: 1, alreadyEnrolled: 1, credited: 3, unverified: 2, held: 0,
    spent: { credited: 0, unverified: 0 }, touched: { credited: 0, unverified: 0 },
  });
  assert.ok(!JSON.stringify(result).includes(row(evidence, 1).creditTag!));
  assert.equal(evidence.owner.ledger.purged, 1);
  rejects(evidence, [
    e => { e.owner.failed = true; },
    e => { e.owner.pending = 1; },
    e => { e.owner.workers[0].disconnected = false; },
    e => { e.owner.workers[0].pending = 1; },
    e => { e.owner.workers[1].worker = 0; },
    e => { e.groups[0].worker = e.groups[1].worker; },
    e => { e.groups.pop(); },
    e => { e.owner.enrolled++; },
    e => { e.owner.workers[1].alreadyEnrolled = 0; },
    e => { e.owner.decisions["mutation.credited.admitted"]--; },
    e => { e.owner.workers[0].decisions["mutation.credited.admitted"]++; },
    e => { e.owner.policySeq++; },
    e => { row(e, 3).policySeq = 1; },
    e => { row(e, 1).policySeq = undefined; },
    e => { const a = row(e, 1), b = row(e, 3); a.policySeq = 3; b.policySeq = 1; },
    e => { const a = row(e, 3), b = row(e, 4); a.policySeq = 4; b.policySeq = 3; },
    e => { row(e, 3).creditTag = "Z".repeat(16); },
    e => { row(e, 3).creditTag = undefined; },
    e => { row(e, 6).creditTag = row(e, 1).creditTag; },
    e => { row(e, 3).basis = "simulated"; },
    e => { row(e, 4).lseq = 1; },
    e => { row(e, 3).lvl = 0; },
    e => { row(e, 3).dt = 1; },
    e => { row(e, 1).fill = [500, 0]; },
    e => { e.owner.ledger.purged++; },
    e => { e.owner.ledger.stateViolations++; },
    e => { e.owner.filter.hits = 0; },
    e => { e.owner.filter.inserts++; },
    e => { e.owner.digest = "0".repeat(16); },
    e => { e.owner.credited.admitted++; e.owner.credited.takes++; },
  ]);
});

test("a fourth use of one tag fails even when aggregate counts would allow a different tag", async () => {
  const rig = cohort();
  await rig.a.render(1);
  await rig.b.render(2);
  await rig.a.submit(1);
  await rig.b.submit(1);
  await rig.a.submit(1);
  await rig.b.submit(2);
  const evidence = rig.finish(false);
  assert.equal(audit(evidence).credited, 4);
  rejects(evidence, [
    e => { row(e, 6).creditTag = row(e, 1).creditTag; },
    e => { row(e, 2).creditTag = row(e, 1).creditTag; },
    e => { row(e, 1).creditTag = undefined; },
    e => { row(e, 6).held = true; },
  ]);
});

test("joint FIN replays a discarded credited spend, a contested hold and a later use across workers", async () => {
  const rig = cohort();
  for (let i = 1; i <= 18; i++) {
    await rig.a.render(i);
    if (i <= 16) await rig.b.submit(i, i === 1);
  }
  rig.at(80);
  await rig.a.submit(17);
  rig.at(125);
  const held = await rig.b.submit(18, true);
  assert.equal(held.held, true);
  await rig.a.submit(18);
  const evidence = rig.finish();
  const result = audit(evidence);
  assert.equal(result.credited, 16);
  assert.equal(result.held, 1);
  assert.equal(result.touched.credited, 1);
  assert.equal(result.spent.credited, 1);
  rejects(evidence, [
    e => { row(e, held.policySeq!).held = undefined; },
    e => { row(e, held.policySeq!).touched = "unverified"; },
    e => { row(e, 2).spent = undefined; },
    e => { e.owner.spentOnDiscard.credited = 0; },
    e => { e.owner.workers[1].spentOnDiscard.credited = 0; },
    e => { e.groups[1].l2.lanes.spentOnDiscard.credited = 0; },
    e => { e.groups[1].l2.composer.error.throw = 0; },
  ]);
});

test("unverified spends and touches reconcile independently of credit", async () => {
  const rig = cohort();
  await rig.a.submit(10, true);
  await rig.b.submit(11);
  await rig.a.submit(12);
  await rig.b.submit(13, true);
  const evidence = rig.finish();
  const result = audit(evidence);
  assert.equal(result.unverified, 2);
  assert.equal(result.spent.unverified, 1);
  assert.equal(result.touched.unverified, 1);
  rejects(evidence, [
    e => { row(e, 4).held = true; },
    e => { row(e, 4).l2ErrorKind = "ledger_full"; },
    e => { row(e, 1).touched = "unverified"; },
    e => { row(e, 2).lane = "credited"; },
    e => { e.owner.unverified.shed = 0; },
  ]);
});
