/**
 * DC2012-F1: a fenced checkpoint drains to the delivery target captured at the fence instant (BoundedEventChannel.drainThrough), so it
 * finishes once every earlier event is acknowledged while later activity continues. The strict drain() keeps its quiescence meaning for
 * final shutdown and finite runs.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { BoundedEventChannel, channelStatsConsistent, parseDrainTarget, type EventFrame, type PlaneEvent } from "../defense/core/ledger";

const EVENT = { nonce: null, kind: "PARSER_REJECTED", code: "x" } as const;

/** A collector that receives every frame and acknowledges according to `ack` (default: its cumulative count one turn later). */
function harness(options: { ack?: (total: number, channel: BoundedEventChannel) => void; queueCap?: number; windowCap?: number; maxFrameEvents?: number } = {}) {
  const frames: EventFrame<PlaneEvent>[] = [];
  let received = 0;
  const channel: BoundedEventChannel = new BoundedEventChannel({
    send(frame) {
      frames.push(frame);
      received += frame.events.length;
      const total = received;
      (options.ack ?? ((n, ch) => setImmediate(() => ch.acknowledge(n))))(total, channel);
    },
  }, { flushIntervalMs: 1, queueCap: options.queueCap, windowCap: options.windowCap, maxFrameEvents: options.maxFrameEvents });
  return { channel, frames, get received() { return received; } };
}

/** One event per event-loop turn: denser than one acknowledgement round trip, so the channel is never quiescent at an ACK. */
function sustain(channel: BoundedEventChannel) {
  let producing = true;
  const produce = () => { if (!producing) return; channel.emit(EVENT); setImmediate(produce); };
  produce();
  return () => { producing = false; };
}

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

test("old failure kept for the strict drain: under sustained emission drain() times out although earlier events were acknowledged", async t => {
  const h = harness();
  t.after(sustain(h.channel));
  await pause(30);
  const before = h.channel.stats().lastSeq;
  const drained = await h.channel.drain(200);
  assert.equal(drained, false, "strict drain requires quiescence, which sustained emission never reaches");
  assert.ok(h.channel.stats().received >= before, "every event emitted before the drain was acknowledged meanwhile");
});

test("drainThrough resolves once every event before the fence is acknowledged, while emission continues", async t => {
  const h = harness();
  const stop = sustain(h.channel);
  t.after(stop);
  await pause(30);
  const target = h.channel.checkpointTarget();
  const started = performance.now();
  const drained = await h.channel.drainThrough(target, 500);
  const elapsed = performance.now() - started;
  const stats = h.channel.stats();
  stop();
  assert.equal(drained, true);
  assert.ok(elapsed < 100, `resolved after ${elapsed.toFixed(1)} ms`);
  assert.ok(stats.received >= target.count);
  assert.ok(stats.lastSeq > target.lastSeq, "later events kept flowing during the checkpoint");
  // FIFO: the first `target.count` delivered events are exactly the pre-fence ones; everything after carries a later seq.
  const delivered = h.frames.flatMap(frame => frame.events.map(event => event.seq));
  assert.deepEqual(delivered.slice(0, target.count), Array.from({ length: target.count }, (_, i) => i + 1));
  assert.ok(delivered.slice(target.count).every(seq => seq > target.lastSeq));
});

test("target accounting: sequence numbers include drops, the acknowledgement count does not", async () => {
  // Nothing is acknowledged until released, so a tiny window and queue force drops before the fence.
  const acks: number[] = [];
  const h = harness({ queueCap: 4, windowCap: 2, maxFrameEvents: 2, ack: n => { acks.push(n); } });
  for (let i = 0; i < 10; i++) h.channel.emit(EVENT);
  const target = h.channel.checkpointTarget();
  const stats = h.channel.stats();
  assert.equal(target.lastSeq, 10);
  assert.equal(target.dropped, stats.dropped);
  assert.ok(target.dropped > 0);
  assert.equal(target.count, target.lastSeq - target.dropped);
  assert.deepEqual(parseDrainTarget(target), target);
  const pending = h.channel.drainThrough(target, 500);
  // Delayed acknowledgements arrive one window at a time; the drain completes only at the full target.
  while (h.channel.stats().received < target.count) { await pause(2); h.channel.acknowledge(h.received); }
  assert.equal(await pending, true);
});

test("a missing pre-fence acknowledgement times out; the waiter is removed and a late ACK cannot resolve it", async () => {
  const h = harness({ ack: () => undefined }); // the collector never acknowledges
  for (let i = 0; i < 5; i++) h.channel.emit(EVENT);
  const target = h.channel.checkpointTarget();
  assert.equal(await h.channel.drainThrough(target, 30), false);
  assert.equal((h.channel as unknown as { waiters: unknown[] }).waiters.length, 0, "timeout cleanup");
  h.channel.acknowledge(target.count);
  assert.equal(await h.channel.drainThrough(target, 30), true, "a fresh drain after the ACK succeeds");
});

test("partial, duplicate and stale acknowledgements never complete a fenced drain early", async () => {
  const h = harness({ ack: () => undefined });
  for (let i = 0; i < 6; i++) h.channel.emit(EVENT);
  h.channel.flush();
  const target = h.channel.checkpointTarget();
  let resolved: boolean | null = null;
  const pending = h.channel.drainThrough(target, 300).then(value => { resolved = value; });
  h.channel.acknowledge(5); // one short of the target
  h.channel.acknowledge(5); // duplicate
  h.channel.acknowledge(3); // stale: cannot lower the count
  h.channel.acknowledge(99); // beyond what was sent: ignored
  await pause(10);
  assert.equal(resolved, null);
  assert.equal(h.channel.stats().received, 5);
  h.channel.acknowledge(6);
  await pending;
  assert.equal(resolved, true);
});

test("a fenced drain with the window full at the fence flushes earlier events as acknowledgements create room", async t => {
  const h = harness({ windowCap: 2, maxFrameEvents: 1 });
  for (let i = 0; i < 8; i++) h.channel.emit(EVENT);
  const target = h.channel.checkpointTarget();
  assert.ok(h.channel.stats().queued > 0, "pre-fence events are still queued behind the window");
  t.after(sustain(h.channel));
  const drained = await h.channel.drainThrough(target, 500);
  assert.equal(drained, true);
});

test("invalid or impossible targets are refused at once, never treated as drained", async () => {
  const h = harness();
  for (let i = 0; i < 3; i++) h.channel.emit(EVENT);
  assert.equal(await h.channel.drainThrough({ lastSeq: 3, dropped: 0, count: 2 }, 50), false, "inconsistent count");
  assert.equal(await h.channel.drainThrough({ lastSeq: 9, dropped: 0, count: 9 }, 50), false, "beyond what this channel emitted");
  assert.equal(await h.channel.drainThrough({ lastSeq: -1, dropped: 0, count: -1 } as never, 50), false, "negative");
  for (const bad of [null, [], {}, { lastSeq: 1, dropped: 0, count: "1" }, { lastSeq: 1.5, dropped: 0, count: 1.5 }]) assert.equal(parseDrainTarget(bad), null);
});

test("control: with emission stopped both drains resolve at once and agree", async () => {
  const h = harness();
  for (let i = 0; i < 1000; i++) h.channel.emit(EVENT);
  const target = h.channel.checkpointTarget();
  assert.equal(await h.channel.drain(500), true);
  assert.equal(await h.channel.drainThrough(target, 500), true);
  const stats = h.channel.stats();
  assert.equal(stats.received, 1000);
  assert.equal(stats.queued, 0);
});

test("a target claiming more drops than the channel ever had is refused by drainThrough", async () => {
  const h = harness({ ack: () => undefined, queueCap: 2, windowCap: 1, maxFrameEvents: 1 });
  h.channel.emit(EVENT);
  h.channel.flush(); // seq 1 sent (window 1)
  for (let i = 0; i < 5; i++) h.channel.emit(EVENT); // seq 2-3 queued (cap 2), seq 4-6 dropped
  const { dropped } = h.channel.stats();
  assert.equal(dropped, 3);
  h.channel.acknowledge(1);
  assert.equal(h.channel.stats().received, 1, "the forged target's count is already acknowledged");
  // Consistent in itself and below lastSeq, but more drops than happened: its count would be satisfied too early.
  assert.equal(await h.channel.drainThrough({ lastSeq: 6, dropped: 5, count: 1 }, 30), false);
});

test("channel stats from IPC are accepted only when they satisfy the identities the channel always keeps", () => {
  const h = harness({ ack: () => undefined });
  for (let i = 0; i < 5; i++) h.channel.emit(EVENT);
  h.channel.flush();
  h.channel.acknowledge(2);
  const real = h.channel.stats();
  assert.equal(channelStatsConsistent(real), true);
  for (const [name, bad] of [
    ["received missing", { ...real, received: undefined }],
    ["received as text", { ...real, received: String(real.received) }],
    ["received above sent", { ...real, received: real.sent + 1, unacknowledged: -1 }],
    ["unacknowledged inconsistent", { ...real, unacknowledged: 0 }],
    ["lastSeq not emitted", { ...real, lastSeq: real.emitted + 1 }],
    ["emitted not sent + queued + dropped", { ...real, emitted: real.emitted + 1, lastSeq: real.lastSeq + 1 }],
    ["fractional", { ...real, queueHighWater: 1.5 }],
    ["negative", { ...real, queued: -1, emitted: real.emitted - 1, lastSeq: real.lastSeq - 1 }],
    ["unsafe integer", { ...real, sent: 2 ** 53, received: 2 ** 53 }],
    ["not an object", null],
  ] as const) assert.equal(channelStatsConsistent(bad), false, name);
});