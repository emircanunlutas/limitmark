import assert from "node:assert/strict";
import { test } from "node:test";
import { RETAIN_BA_MS, RETAIN_PB_MS } from "../defense/core/hop-admission";
import { REPLAY_PURGE_MS, ReplayGuard } from "../defense/core/replay-guard";
import { BA0_COLLAPSE_LOCAL_V1 } from "../lab/defense/collapse-thresholds";
import { PRIVATE_REPLAY_CAPACITY } from "../lab/defense/private-browser/chain";
import { MAX_IN_FLIGHT } from "../lab/defense/private-browser/ingress";

test("the private replay budget covers the longer proof retention, purge lag and one ingress burst", () => {
  assert.equal(BA0_COLLAPSE_LOCAL_V1.hop.replayCapacity, 4096, "historical laboratory profile");
  assert.deepEqual([RETAIN_PB_MS, RETAIN_BA_MS, REPLAY_PURGE_MS, MAX_IN_FLIGHT], [8000, 5000, 250, 16]);
  assert.equal(PRIVATE_REPLAY_CAPACITY, 82_516);
});

test("the old saturation point passes both verifiers and actual exhaustion still fails closed", () => {
  let now = 0;
  const boundary = new ReplayGuard(PRIVATE_REPLAY_CAPACITY, () => now);
  const app = new ReplayGuard(PRIVATE_REPLAY_CAPACITY * 2, () => now);
  const pb = (id: number) => ({ key: "pb:" + id, retainMs: RETAIN_PB_MS });
  const pair = (id: number) => [{ key: "ba:" + id, retainMs: RETAIN_BA_MS }, { key: "ln:" + id, retainMs: RETAIN_PB_MS }];
  // Concentrate all admissions at the same instant so even the shorter-lived app keys fill.
  for (let id = 1; id <= PRIVATE_REPLAY_CAPACITY; id++) {
    const first = boundary.reserve([pb(id)]);
    const second = app.reserve(pair(id));
    assert.ok(first.ok && second.ok);
    first.ticket.commit();
    second.ticket.commit();
  }
  for (const [guard, size] of [[boundary, PRIVATE_REPLAY_CAPACITY], [app, 2 * PRIVATE_REPLAY_CAPACITY]] as const) {
    assert.equal(guard.stats().committed, size);
    assert.equal(guard.stats().highWater, size);
  }
  assert.deepEqual(boundary.reserve([pb(0)]), { ok: false, reason: "full" });
  assert.deepEqual(app.reserve(pair(0)), { ok: false, reason: "full" });
  assert.deepEqual(app.reserve([pair(0)[0], pair(1)[1]]), { ok: false, reason: "replayed" });
  assert.equal(app.stateOf("ba:0"), "UNSEEN");
  now = RETAIN_BA_MS;
  assert.deepEqual(app.reserve(pair(1)), { ok: false, reason: "replayed" });
  assert.equal(app.stateOf("ba:1"), "UNSEEN");
  assert.equal(app.stateOf("ln:1"), "COMMITTED");
  now = RETAIN_PB_MS - 1;
  assert.deepEqual(boundary.reserve([pb(0)]), { ok: false, reason: "full" });
  assert.deepEqual(boundary.reserve([pb(1)]), { ok: false, reason: "replayed" });
  now = RETAIN_PB_MS;
  const after = boundary.reserve([pb(0)]);
  assert.ok(after.ok);
  after.ticket.burn();
  assert.equal(boundary.stats().purged, PRIVATE_REPLAY_CAPACITY);
  now += REPLAY_PURGE_MS;
  const second = app.reserve(pair(0));
  assert.ok(second.ok);
  second.ticket.commit();
  assert.equal(app.stats().purged, PRIVATE_REPLAY_CAPACITY * 2);
  for (const guard of [boundary, app]) {
    assert.equal(guard.stats().stateViolations, 0);
    assert.equal(guard.stats().open, 0);
  }
});
