import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import type { Socket } from "node:net";
import { test } from "node:test";
import { finiteProfile } from "../lab/defense/private-browser/finite-profile";
import { serveAuthority, type FiniteBinding } from "../lab/defense/private-browser/finite-wire";

const binding: FiniteBinding = {
  worker: 0, role: "pb", generation: "a".repeat(32), profile: finiteProfile({ family: "documents" }),
};

function frame(seq: number, value: unknown) {
  const body = Buffer.from(JSON.stringify([seq, value]));
  const head = Buffer.alloc(4);
  head.writeUInt32BE(body.length);
  return Buffer.concat([head, body]);
}

function channel(handle: (v: unknown) => unknown = v => v) {
  const events = new EventEmitter();
  const replies: unknown[] = [];
  const closes: boolean[] = [];
  const calls: unknown[] = [];
  let faults = 0;
  const pipe = Object.assign(events, {
    resume() {},
    destroy() { events.emit("close"); },
    write(data: Buffer, done: (error?: Error) => void) {
      assert.equal(data.readUInt32BE(), data.length - 4);
      replies.push(JSON.parse(data.subarray(4).toString()));
      done();
    },
  });
  const stats = serveAuthority(pipe as unknown as Socket, binding,
    input => { calls.push(input); return handle(input); }, bad => closes.push(bad), () => { faults++; });
  return {
    calls, replies, closes, stats, faults: () => faults,
    read: (data: Buffer) => events.emit("data", data),
    end: () => events.emit("end"),
  };
}

test("fragmented private messages preserve the binding and acknowledge every command once", async () => {
  const trial = channel(async v => ({ answer: v }));
  for (const chunk of [frame(0, "pb"), frame(1, "a")]) {
    for (const byte of chunk) trial.read(Buffer.of(byte));
  }
  assert.equal(trial.stats().pending, 1);
  await Promise.resolve();
  assert.deepEqual(trial.replies, [[0, binding], [1, { answer: "a" }]]);
  trial.end();
  assert.deepEqual(trial.calls, ["a"]);
  assert.deepEqual(trial.closes, [false]);
  assert.equal(trial.faults(), 0);
  assert.deepEqual(trial.stats(), { hello: true, requests: 2, responses: 2, pending: 0, closed: true });
});

test("an uncertain authority exchange never becomes a command or a clean FIN", () => {
  const hello = frame(0, "pb");
  for (const chunks of [
    [], [frame(0, "ba")], [hello, hello], [hello, frame(2, "gap")], [hello, Buffer.alloc(4)],
    [hello, Buffer.from([0, 0, 128, 1])], [hello, frame(1, "short").subarray(0, 6)],
    [Buffer.concat([hello, frame(1, "early")])],
  ]) {
    const trial = channel();
    for (const data of chunks) trial.read(data);
    trial.end();
    assert.deepEqual(trial.closes, [true]);
    assert.equal(trial.faults(), 1);
    assert.deepEqual(trial.calls, []);
    assert.equal(trial.stats().closed, true);
  }
});

test("a lost or busy reply channel cannot admit a second operation or emit a late reply", async () => {
  for (const early of [false, true]) {
    let resolve!: (answer: unknown) => void;
    const trial = channel(() => new Promise(done => { resolve = done; }));
    trial.read(frame(0, "pb"));
    trial.read(frame(1, "one"));
    assert.equal(trial.stats().pending, 1);
    if (early) trial.read(frame(2, "two"));
    trial.end();
    resolve("late");
    await Promise.resolve();
    assert.equal(trial.faults(), 1);
    assert.deepEqual(trial.closes, [true]);
    assert.deepEqual(trial.replies, [[0, binding]]);
    assert.deepEqual(trial.calls, ["one"]);
    assert.equal(trial.stats().pending, 1);
  }
});
