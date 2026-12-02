import assert from "node:assert/strict";
import test from "node:test";
import { StoreAdmission, STORE_MAX_AGE_MS } from "../lab/defense/private-browser/store-admission";
import type { StoreUsage } from "../lab/defense/private-browser/store";

const limits = { maxBytes: 100, maxSegments: 16, minFreeBytes: 50 };
const usage = { bytes: 4, segments: 2, freeBytes: 200 };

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
  assert.equal(store.status().observation, "stale");
  assert.equal(store.status().scan, "idle");

  const recovery = store.refresh();
  assert.equal(store.status().scan, "running");
  assert.equal(store.verdict().ok, false);
  calls[2].resolve({ ...usage, freeBytes: 49 });
  await recovery;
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
