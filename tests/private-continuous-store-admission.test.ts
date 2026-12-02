import assert from "node:assert/strict";
import test from "node:test";
import { StoreAdmission, STORE_MAX_AGE_MS } from "../lab/defense/private-browser/store-admission";
import type { StoreUsage } from "../lab/defense/private-browser/store";

const limits = { maxBytes: 100, maxSegments: 16, minFreeBytes: 50 };
const usage = { bytes: 4, segments: 2, freeBytes: 200 };
/** Lets a scan continuation that the class started itself (a deferred update) run to completion. */
const settled = () => new Promise(resolve => setImmediate(resolve));

test("a stale store observation cannot authorize admission or be replaced by the late measurement", async t => {
  let now = 0;
  let scans = 0;
  let changes = 0;
  const calls: { resolve: (usage: StoreUsage) => void; reject: (error: Error) => void }[] = [];
  const store = new StoreAdmission(limits, () => {
    scans++;
    return new Promise((resolve, reject) => calls.push({ resolve, reject }));
  }, () => changes++, () => now);
  t.after(() => store.stop());

  assert.equal(store.status().observation, "missing");
  const initial = store.refresh();
  now = 100;
  calls[0].resolve(usage);
  await initial;
  assert.equal(store.status().ageMs, 100);
  assert.equal(store.status().bytes, 4);

  now = 5_000;
  const pending = store.refresh();
  now = STORE_MAX_AGE_MS - 1;
  assert.deepEqual(store.verdict(), { ok: true });
  now++;
  assert.deepEqual(store.verdict(), { ok: false, reason: "store-stale" });
  assert.equal(store.status().scan, "running");
  assert.equal(store.status().bytes, undefined);
  now = 5_000 + STORE_MAX_AGE_MS;
  await store.refresh();
  assert.equal(store.status().scan, "overdue");
  assert.equal(scans, 2);
  calls[1].resolve(usage);
  await pending;
  // The late result is discarded. The update that found the slot busy was deferred, not dropped: it starts at once.
  assert.equal(store.status().observation, "stale");
  assert.equal(store.status().scan, "running");
  assert.equal(scans, 3);
  assert.equal(store.verdict().ok, false);
  calls[2].resolve({ ...usage, freeBytes: 49 });
  await settled();
  assert.equal(store.status().observation, "current");
  assert.deepEqual(store.verdict(), { ok: false, reason: "filesystem-free" });

  const failure = store.refresh();
  calls[3].reject(new Error("filesystem unavailable"));
  await failure;
  assert.equal(store.status().observation, "unavailable");
  assert.equal(store.status().freeBytes, undefined);
  assert.deepEqual(store.verdict(), { ok: false, reason: "store-unreadable" });

  const restored = store.refresh();
  calls[4].resolve(usage);
  await restored;
  assert.deepEqual(store.verdict(), { ok: true });
  assert.equal(store.status().observation, "current");

  const atStop = store.refresh();
  store.stop();
  calls[5].resolve({ ...usage, segments: 16 });
  await atStop;
  await store.refresh();
  assert.equal(scans, 6);
  assert.equal(changes, 5);
  assert.equal(store.status().segments, 2);
});

test("an overdue initial measurement cannot briefly open admission", async t => {
  let now = 0;
  const pending = Promise.withResolvers<StoreUsage>();
  const store = new StoreAdmission(limits, () => pending.promise, () => undefined, () => now);
  t.after(() => store.stop());
  const refresh = store.refresh();
  now = STORE_MAX_AGE_MS;
  assert.equal(store.status().observation, "unavailable");
  assert.equal(store.status().scan, "overdue");
  assert.deepEqual(store.verdict(), { ok: false, reason: "store-scan-timeout" });

  pending.resolve(usage);
  await refresh;
  assert.deepEqual(store.verdict(), { ok: false, reason: "store-scan-timeout" });
  assert.equal(store.status().scan, "idle");
  assert.equal(store.status().ageMs, null);
});

test("an update deferred by a slow scan starts when it settles, so the slow result is replaced before it expires", async t => {
  let now = 0;
  const calls: ((usage: StoreUsage) => void)[] = [];
  const store = new StoreAdmission(limits, () => new Promise(resolve => calls.push(resolve)), () => undefined, () => now);
  t.after(() => store.stop());
  const first = store.refresh();
  now = 50;
  calls[0](usage);
  await first;

  // The update at 5 s takes 6 s. Two later updates find the slot busy.
  now = 5_000;
  const slow = store.refresh();
  now = 10_000;
  await store.refresh();
  await store.refresh();
  assert.equal(calls.length, 2);
  // The observation from 0 s expires while the slow scan runs; that refusal is inherent to the freshness window.
  assert.deepEqual(store.verdict(), { ok: false, reason: "store-stale" });

  now = 11_000;
  calls[1](usage);
  await slow;
  assert.deepEqual(store.verdict(), { ok: true });
  assert.equal(calls.length, 3, "the deferred update starts as soon as the slow scan settles");
  assert.equal(store.status().scan, "running");
  now = 11_040;
  calls[2](usage);
  await settled();
  assert.equal(calls.length, 3, "updates that found the slot busy are coalesced into one scan");

  // At 15 s the slow result (begun at 5 s) has expired. The deferred result replaced it, so admission did not lapse again.
  now = 15_000;
  assert.deepEqual(store.verdict(), { ok: true });
  assert.equal(store.status().ageMs, 4_000);

  // A deferred update never starts after stop.
  const last = store.refresh();
  await store.refresh();
  store.stop();
  calls[3](usage);
  await last;
  await settled();
  assert.equal(calls.length, 4);
});

test("the scan schedule is anchored at the first scan's start, so a slow first result is replaced before it expires", async t => {
  t.mock.timers.enable({ apis: ["setInterval", "setTimeout"] });
  let now = 0;
  let ticks = 0;
  const calls: ((usage: StoreUsage) => void)[] = [];
  const store = new StoreAdmission(limits, () => new Promise(resolve => calls.push(resolve)), () => undefined, () => now);
  t.after(() => store.stop());
  const first = store.start(5_000, () => ticks++);

  // The first scheduled update is due while the 6 s first scan still runs.
  now = 5_000;
  t.mock.timers.tick(5_000);
  assert.deepEqual([ticks, calls.length], [1, 1]);
  now = 6_000;
  calls[0](usage);
  await first;
  assert.deepEqual(store.verdict(), { ok: true });
  assert.equal(calls.length, 2, "the update due at 5 s starts when the first scan settles");
  now = 6_040;
  calls[1](usage);
  await settled();

  // The first observation (begun at 0 s) expires at 10 s, when the next scheduled scan is only starting.
  now = 10_000;
  t.mock.timers.tick(5_000);
  assert.deepEqual([ticks, calls.length], [2, 3]);
  assert.deepEqual(store.verdict(), { ok: true });
  assert.equal(store.status().ageMs, 4_000);

  store.stop();
  now = 15_000;
  t.mock.timers.tick(5_000);
  assert.deepEqual([ticks, calls.length], [2, 3], "stop ends the schedule");
});
