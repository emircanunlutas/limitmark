import assert from "node:assert/strict";
import type { IncomingMessage } from "node:http";
import { PassThrough } from "node:stream";
import { test, type TestContext } from "node:test";
import { admitHopRequest, RETAIN_BA_MS, RETAIN_PB_MS } from "../defense/core/hop-admission";
import { importPublicKey, type HopRole } from "../defense/core/hop-proof";
import { ClockFence } from "../defense/core/replay-guard";
import type { SharedReplay, SharedReserveResult } from "../defense/core/shared-replay";
import { createAppGuard, type AppGuardOptions } from "../defense/origin/app-guard";
import { HopTrustRoot, type OracleRequest } from "../lab/defense/hop-keys";
import { FiniteReplayOwner, finiteReplayPort } from "../lab/defense/private-browser/finite-replay";

const id = (n: number) => String(n).padStart(22, "A");
const pb = (n: number) => ({ key: "pb:" + id(n), retainMs: RETAIN_PB_MS });
const pair = (n: number, lineage: number) => [
  { key: "ba:" + id(n), retainMs: RETAIN_BA_MS }, { key: "ln:" + id(lineage), retainMs: RETAIN_PB_MS },
];
const windowAt = (iat = Date.now(), age = 1_500) => ({ iat, exp: iat + age });
const reserve = (port: SharedReplay, n: number, lineage = n) => port.role === "pb"
  ? port.reserve([pb(n)], [windowAt()])
  : port.reserve(pair(n, lineage), [windowAt(), windowAt()]);

function granted(result: SharedReserveResult) {
  assert.ok(result.ok);
  return result.ticket;
}

function copy(value: unknown): unknown {
  const wire = JSON.stringify(value);
  assert.ok(Buffer.byteLength(wire) < 2_048);
  return JSON.parse(wire);
}

function connect(owner: FiniteReplayOwner, role: HopRole, worker: number, after?: (reply: unknown) => unknown) {
  return finiteReplayPort(role, {
    call(input) {
      const output = copy(owner.handle(worker, copy(input)));
      return after ? after(output) : output;
    },
    fatal(): never { throw new Error("lost replay endpoint"); },
  });
}

function clocks(t: TestContext) {
  const time = { epoch: 1_790_000_000_000, elapsed: 0, step: 0 };
  t.mock.method(Date, "now", () => time.epoch + time.elapsed + time.step);
  t.mock.method(performance, "now", () => time.elapsed);
  return time;
}

test("PB admission excludes every other worker while open and after settlement, including under pressure", () => {
  const owner = new FiniteReplayOwner("pb", 1);
  const a = connect(owner, "pb", 0), b = connect(owner, "pb", 1);
  const first = granted(reserve(a, 1));
  assert.equal(owner.snapshot().openTickets, 1);
  assert.deepEqual(reserve(b, 1), { ok: false, reason: "replayed" });
  assert.deepEqual(reserve(b, 2), { ok: false, reason: "full" });
  first.commit();
  assert.deepEqual(reserve(b, 1), { ok: false, reason: "replayed" });
  assert.equal(a.stats().committed, 1);
  assert.equal(b.stats().reserved, 0);
  const totals = owner.snapshot();
  assert.deepEqual(totals.replay, { reserved: 1, committed: 1, burned: 0, replayRejected: 2, capacityRejected: 1,
    purged: 0, open: 0, size: 1, highWater: 1, stateViolations: 0 });
  assert.equal(totals.failed, false);
  assert.equal(JSON.stringify(totals).includes(id(1)), false);
  totals.workers[0].replay.open = 98;
  assert.equal(owner.snapshot().workers[0].replay.open, 0);
});

test("the BA and lineage pair conflicts on either key, without partially reserving the other", () => {
  const owner = new FiniteReplayOwner("ba", 2);
  const a = connect(owner, "ba", 1), b = connect(owner, "ba", 2);
  const first = granted(reserve(a, 1, 11));
  assert.deepEqual(reserve(b, 1, 12), { ok: false, reason: "replayed" });
  assert.deepEqual(reserve(b, 2, 11), { ok: false, reason: "replayed" });
  const second = granted(reserve(b, 2, 12));
  assert.deepEqual(reserve(a, 3, 13), { ok: false, reason: "full" });
  assert.deepEqual([owner.snapshot().openTickets, owner.snapshot().replay.open], [2, 4]);
  second.burn();
  first.commit();
  assert.deepEqual(reserve(a, 2, 13), { ok: false, reason: "replayed" });
  assert.deepEqual(reserve(a, 3, 12), { ok: false, reason: "replayed" });
  assert.deepEqual([a.stats().committed, b.stats().burned, b.stats().replayRejected], [2, 2, 2]);
  const done = owner.snapshot();
  assert.deepEqual([done.replay.reserved, done.replay.committed, done.replay.burned, done.openTickets], [4, 2, 2, 0]);
});

test("expiry belongs to the reserving worker and an overdue open ticket survives both deadlines", t => {
  const time = clocks(t);
  const owner = new FiniteReplayOwner("ba", 4);
  const a = connect(owner, "ba", 1), b = connect(owner, "ba", 2);
  const held = granted(reserve(a, 1, 10));
  granted(reserve(b, 2, 20)).commit();
  time.elapsed = RETAIN_BA_MS;
  granted(reserve(a, 2, 30)).commit();
  assert.deepEqual([a.stats().size, b.stats().size, b.stats().purged], [4, 1, 1]);
  time.elapsed = RETAIN_PB_MS;
  granted(reserve(b, 4, 20)).commit();
  assert.equal(b.stats().purged, 2);
  assert.deepEqual(reserve(b, 1, 10), { ok: false, reason: "replayed" });
  held.burn();
  time.elapsed += 250;
  granted(reserve(b, 1, 10)).commit();
  const snapshot = owner.snapshot();
  assert.deepEqual([snapshot.replay.purged, snapshot.replay.size, snapshot.openTickets], [4, 6, 0]);
  assert.deepEqual([a.stats().purged, a.stats().size, b.stats().size], [2, 2, 4]);
  for (const key of ["reserved", "committed", "burned", "purged", "size", "open"] as const) {
    assert.equal(snapshot.workers.reduce((n, w) => n + w.replay[key], 0), snapshot.replay[key]);
  }
});

test("an owner clock jump between grant and commit burns the whole ticket and poisons every endpoint", t => {
  const time = clocks(t);
  for (const role of ["pb", "ba"] as const) {
    for (const jump of [-251, 251]) {
      time.step = 0;
      const owner = new FiniteReplayOwner(role, 4);
      const port = connect(owner, role, 0);
      const held = granted(reserve(port, 1, 2));
      const width = role === "pb" ? 1 : 2;
      assert.equal(owner.snapshot().replay.open, width);
      time.step = jump;
      assert.throws(() => held.commit(), /lost replay endpoint/);
      const snapshot = owner.snapshot();
      assert(snapshot.clockStep && snapshot.failed);
      assert.equal(snapshot.openTickets, 0);
      for (const stats of [snapshot.replay, snapshot.workers[0].replay]) {
        assert.deepEqual([stats.open, stats.committed, stats.burned, stats.size], [0, 0, width, width]);
      }
      time.step = 0;
      assert.throws(() => owner.handle(1, { op: "stats", role, seq: 1 }), /owner stopped/);
      assert.deepEqual(owner.snapshot().replay, snapshot.replay);
    }
  }
});

test("a retired worker burns unfinished pairs once and cannot reopen the session", () => {
  const owner = new FiniteReplayOwner("ba", 3);
  const port = connect(owner, "ba", 7);
  granted(reserve(port, 1)).commit();
  const held = granted(reserve(port, 2));
  owner.disconnect(7);
  owner.disconnect(7);
  const done = owner.snapshot();
  assert.deepEqual([done.failed, done.workers[0].disconnected, done.replay.committed, done.replay.burned, done.openTickets], [true, true, 2, 2, 0]);
  assert.throws(() => held.commit(), /lost replay endpoint/);
  assert.deepEqual(owner.snapshot().replay, done.replay);
  const clean = new FiniteReplayOwner("pb", 1);
  clean.disconnect(4);
  assert.equal(clean.snapshot().failed, false);
  assert.throws(() => reserve(connect(clean, "pb", 4), 1), /lost replay endpoint/);
  assert.equal(clean.snapshot().failed, true);
});

test("a stale settlement cannot close a new reservation for the same ID", t => {
  const time = clocks(t);
  const owner = new FiniteReplayOwner("pb", 1);
  const port = connect(owner, "pb", 1);
  granted(reserve(port, 42)).commit();
  time.elapsed = RETAIN_PB_MS;
  granted(reserve(port, 42));
  assert.throws(() => owner.handle(1, { role: "pb", seq: 4, op: "burn", ticket: 1 }), /owner stopped/);
  const s = owner.snapshot();
  assert.deepEqual([s.failed, s.openTickets, s.replay.burned, s.replay.committed, s.replay.purged], [true, 1, 0, 1, 1]);
  owner.disconnect(1);
  assert.equal(owner.snapshot().replay.burned, 1);
});

test("foreign, wrongly scoped, malformed and duplicate commands cannot move state", () => {
  const base = { role: "pb", seq: 1, op: "reserve", proofs: [{ jti: id(1), ...windowAt() }] };
  for (const invalid of [null, { ...base, role: "ba" }, { ...base, seq: 2 }, { ...base, proofs: [] },
    { ...base, proofs: [{ jti: id(1), ...windowAt(), retainMs: 0 }] }, { ...base, worker: 5 }, { ...base, op: "clear" }]) {
    const owner = new FiniteReplayOwner("pb", 1);
    assert.throws(() => owner.handle(0, invalid), /owner stopped/);
    assert.deepEqual([owner.snapshot().failed, owner.snapshot().replay.reserved], [true, 0]);
  }
  for (const [worker, input] of [[0, base], [1, { role: "pb", seq: 1, op: "commit", ticket: 1 }]] as const) {
    const owner = new FiniteReplayOwner("pb", 1);
    granted(reserve(connect(owner, "pb", 0), 8));
    assert.throws(() => owner.handle(worker, input), /owner stopped/);
    assert.equal(owner.snapshot().openTickets, 1);
    owner.disconnect(0);
    assert.equal(owner.snapshot().replay.burned, 1);
  }
});

test("a dropped or mismatched ACK stops the worker and cannot cause a second settlement", () => {
  for (const which of ["reserve", "commit", "burn", "wrongTicket", "staleSeq"] as const) {
    const owner = new FiniteReplayOwner("pb", 1);
    let calls = 0;
    const port = connect(owner, "pb", 5, message => {
      calls++;
      const reply = message as { op: string };
      if (reply.op === which) throw new Error("lost ACK");
      if (which === "wrongTicket" && reply.op === "commit") return { ...reply, settled: 999 };
      if (which === "staleSeq") return { ...reply, seq: 0 };
      return reply;
    });
    assert.throws(() => {
      const ticket = granted(reserve(port, 7));
      if (which === "burn") ticket.burn();
      else ticket.commit();
    }, /lost replay endpoint/);
    const before = calls;
    assert.throws(() => port.stats(), /endpoint stopped/);
    assert.equal(calls, before);
    owner.disconnect(5);
    const { replay, openTickets } = owner.snapshot();
    assert.deepEqual([replay.reserved, replay.committed + replay.burned, openTickets, replay.stateViolations], [1, 1, 0, 0]);
    assert.equal(replay.committed, which === "commit" || which === "wrongTicket" ? 1 : 0);
  }
});

test("an echoed commit command cannot substitute for a settlement acknowledgement", () => {
  const owner = new FiniteReplayOwner("pb", 1);
  const port = finiteReplayPort("pb", {
    call(input) {
      return (input as { op: string }).op === "commit" ? copy(input) : copy(owner.handle(1, copy(input)));
    },
    fatal(): never { throw new Error("lost replay endpoint"); },
  });
  const ticket = granted(reserve(port, 7));
  assert.throws(() => ticket.commit(), /lost replay endpoint/);
  assert.equal(ticket.isSettled, true);
  assert.deepEqual([owner.snapshot().replay.committed, owner.snapshot().openTickets], [0, 1]);
  owner.disconnect(1);
  assert.deepEqual([owner.snapshot().replay.burned, owner.snapshot().openTickets], [1, 0]);
});

test("the owner checks both time windows, its own start fence and a latched step before reservation", t => {
  const time = clocks(t), owner = new FiniteReplayOwner("ba", 4), port = connect(owner, "ba", 1);
  const at = time.epoch;
  const attempt = (a: number, b: number, span = 1_500) => port.reserve(pair(1, 2), [windowAt(a, span), windowAt(b)]);
  assert.deepEqual(attempt(at, at - 1), { ok: false, reason: "ob.before_fence" });
  assert.deepEqual(attempt(at, at + 1_001), { ok: false, reason: "ob.not_yet_valid" });
  assert.deepEqual(attempt(at, at, 2_001), { ok: false, reason: "ob.lifetime_invalid" });
  time.elapsed = 2_501;
  assert.deepEqual(attempt(Date.now(), at), { ok: false, reason: "ob.expired" });
  time.step = -251;
  assert.deepEqual(attempt(Date.now(), Date.now()), { ok: false, reason: "ob.clock_step" });
  time.step = 0;
  assert.deepEqual(attempt(Date.now(), Date.now()), { ok: false, reason: "ob.clock_step" });
  const s = owner.snapshot();
  assert.deepEqual([s.clockStep, s.clockStepMs, s.failed, s.replay.reserved], [true, 0, true, 0]);
});

const post: OracleRequest = {
  method: "POST", target: "/api/public-inquiries", host: "limitmark.test",
  contentType: "application/x-www-form-urlencoded", body: Buffer.from("name=Example"),
};

function message(chain: ReturnType<HopTrustRoot["mintChain"]>, includeBa = true): IncomingMessage {
  const headers = { host: post.host, "content-type": post.contentType!, "content-length": String(post.body.length),
    "x-ba0-hop-pb": chain.pb.header, ...(includeBa && { "x-ba0-hop-ba": chain.ba.header }) };
  return Object.assign(new PassThrough(), {
    method: post.method, url: post.target, headers, rawHeaders: Object.entries(headers).flat(),
  }) as unknown as IncomingMessage;
}

function app(root: HopTrustRoot, sharedReplay: SharedReplay, clock?: Pick<AppGuardOptions, "now" | "mono">) {
  const init = root.appInit({ replayCapacity: 3, bodyDeadlineMs: 1_000 });
  return createAppGuard({ keyP: importPublicKey(init.publicKeyP), keyB: importPublicKey(init.publicKeyB),
    kidP: init.kidP, kidB: init.kidB, boundaryId: init.boundaryId, appId: init.appId,
    ...init.limits, sharedReplay, ...clock });
}

test("real admissions reserve synchronously before a body read and commit before returning accepted facts", async () => {
  const root = new HopTrustRoot(), edge = new FiniteReplayOwner("pb", 3), origin = new FiniteReplayOwner("ba", 3);
  const makeEdge = (worker: number) => ({
    role: "pb" as const, keyP: importPublicKey(root.keyMaterial().publicP), kidP: root.kidP, boundaryId: root.boundaryId,
    guard: connect(edge, "pb", worker), fence: new ClockFence(() => Date.now(), () => performance.now()), now: () => Date.now(), bodyDeadlineMs: 1_000,
  });
  const first = makeEdge(1), second = makeEdge(2);
  const one = app(root, connect(origin, "ba", 1)), two = app(root, connect(origin, "ba", 2));
  const chain = root.mintChain(post, id(6));
  const boundary = (cfg: ReturnType<typeof makeEdge>, stream: IncomingMessage) =>
    admitHopRequest(cfg, { method: post.method, url: post.target, rawHeaders: stream.rawHeaders, stream });
  const req = message(chain, false);
  const wait = boundary(first, req);
  assert.equal(edge.snapshot().openTickets, 1);
  assert.deepEqual(await boundary(second, message(chain, false)), { ok: false, reason: "ob.replayed", nonce: id(6) });
  req.push(post.body); req.push(null);
  assert.ok((await wait).ok);
  assert.equal(edge.snapshot().replay.committed, 1);
  const stream = message(chain);
  const admitted = one.guard(stream);
  assert.equal(origin.snapshot().replay.open, 2);
  assert.deepEqual(await two.guard(message(chain)), { ok: false, reason: "ob.replayed", nonce: id(6) });
  assert.equal(two.stats().contentReadsStarted, 0);
  stream.push(post.body); stream.push(null);
  const result = await admitted;
  assert.ok(result.ok);
  assert.deepEqual(result.facts.body, post.body);
  assert.deepEqual([origin.snapshot().replay.committed, one.stats().replay.committed, two.stats().replay.committed], [2, 2, 0]);
});

test("late grants burn both entries before reading the body, including a lineage-only expiry", async () => {
  for (const kind of ["lineage", "step"] as const) {
    const root = new HopTrustRoot(), owner = new FiniteReplayOwner("ba", 1);
    const at = Date.now();
    let elapsed = 0;
    const port = connect(owner, "ba", 1, reply => { elapsed = 1_002; return reply; });
    const guarded = app(root, port, { now: () => at + elapsed, mono: () => kind === "step" ? 0 : elapsed });
    const spec = { request: post, corr: id(6), iat: at };
    const pb = root.mintPb({ ...spec, exp: at + 1 });
    const ba = root.mintBa({ ...spec, pb, hop: pb.hop, exp: at + 2_000 });
    const denied = await guarded.guard(message({ pb, ba }));
    assert.deepEqual(denied, { ok: false, reason: kind === "step" ? "ob.clock_step" : "ob.expired", nonce: spec.corr });
    assert.equal(guarded.stats().contentReadsStarted, 0);
    assert.deepEqual([owner.snapshot().replay.open, owner.snapshot().replay.burned], [0, 2]);
  }
});

test("merged-header and body faults burn both entries and a lost commit ACK never returns accepted facts", async () => {
  for (const kind of ["merged", "body", "short", "lost"] as const) {
    const root = new HopTrustRoot(), owner = new FiniteReplayOwner("ba", 3);
    const calls: string[] = [];
    const port = connect(owner, "ba", 0, response => {
      const { op } = response as { op: string };
      calls.push(op);
      if (kind === "lost" && op === "commit") throw new Error("ack lost");
      return response;
    });
    const guarded = app(root, port);
    const request = message(root.mintChain(post, id(8)));
    if (kind === "merged") request.headers.host = "different.test";
    request.push(kind === "body" ? Buffer.alloc(post.body.length) : kind === "short" ? post.body.subarray(1) : post.body);
    request.push(null);
    const decision = await guarded.guard(request);
    assert.ok(!decision.ok);
    assert.equal(decision.reason, ({ merged: "ob.canon_error", body: "ob.digest_mismatch", short: "ob.content_incomplete", lost: "ob.canon_error" })[kind]);
    assert.deepEqual(calls, ["reserve", kind === "lost" ? "commit" : "burn"]);
    const stats = owner.snapshot().replay;
    assert.deepEqual([stats.burned, stats.committed, stats.open], kind === "lost" ? [0, 2, 0] : [2, 0, 0]);
  }
});
