/**
 * Event-contract properties that no other test pins (each was a surviving mutant in a focused mutation check):
 *  - a stale or duplicate cumulative acknowledgement never moves the channel's received count backwards;
 *  - drain() is not satisfied by an empty queue alone: events sent but not acknowledged keep it pending;
 *  - a fence reports as open only requests of exactly the fenced segment; later segments never hold it back.
 */
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import test from "node:test";
import { BOUNDARY_FINALITY_KINDS, ProducerFinality, segmentNonce } from "../defense/core/finality";
import { BoundedEventChannel, type EventFrame } from "../defense/core/ledger";

const event = () => ({ nonce: null, kind: "PARSER_REJECTED" as const, code: "x" });

test("a stale or duplicate cumulative acknowledgement never lowers the received count or the window credit", () => {
  const frames: EventFrame[] = [];
  const channel = new BoundedEventChannel({ send: (frame) => frames.push(frame) }, { windowCap: 4, maxFrameEvents: 4 });
  for (let i = 0; i < 4; i++) channel.emit(event());
  assert.equal(channel.stats().sent, 4);
  channel.acknowledge(3);
  channel.acknowledge(3); // duplicate
  channel.acknowledge(1); // stale: a reordered or replayed acknowledgement
  assert.equal(channel.stats().received, 3);
  assert.equal(channel.stats().unacknowledged, 1);
  // The credit for three events is still there: three more events go out without another acknowledgement.
  for (let i = 0; i < 3; i++) channel.emit(event());
  channel.flush();
  assert.equal(channel.stats().sent, 7);
  assert.equal(channel.stats().queued, 0);
});

test("drain is not satisfied by an empty queue while sent events are unacknowledged", async () => {
  const channel = new BoundedEventChannel({ send: () => undefined });
  channel.emit(event());
  channel.flush();
  assert.deepEqual([channel.stats().queued, channel.stats().unacknowledged], [0, 1]);
  assert.equal(await channel.drain(30), false);
  const pending = channel.drain(1_000);
  channel.acknowledge(1);
  assert.equal(await pending, true);
});

test("a fence counts as open only requests of exactly its own segment", () => {
  const producer = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
  const nonce = (segment: number) => segmentNonce(segment, randomBytes(10));
  producer.observe({ nonce: nonce(3), kind: "BOUNDARY_ARRIVED" });
  producer.observe({ nonce: nonce(4), kind: "BOUNDARY_ARRIVED" });
  producer.observe({ nonce: nonce(5), kind: "BOUNDARY_ARRIVED" });
  producer.observe({ nonce: nonce(5), kind: "BOUNDARY_ARRIVED" });
  const report = producer.fence({ segment: 4, id: 1 });
  assert.deepEqual([report.open, report.openEarlier], [1, 1], "the two requests of segment 5 belong to no fenced segment");
});
