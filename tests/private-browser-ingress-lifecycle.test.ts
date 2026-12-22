import assert from "node:assert/strict";
import crypto from "node:crypto";
import { EventEmitter } from "node:events";
import http from "node:http";
import https from "node:https";
import test, { type TestContext } from "node:test";
import { PrivateReadPool } from "../defense/transport/private-read-pool";
import { createPrivateBrowserIngress, type IngressLedger } from "../lab/defense/private-browser/ingress";

class Peer extends EventEmitter {
  destructions = 0;
  writableEnded = false;
  end() { this.writableEnded = true; this.emit("close"); }
  destroy() { this.destructions++; this.emit("close"); }
}

class Response extends EventEmitter {
  writableFinished = false;
  shouldKeepAlive = true;
  status?: number;

  constructor(readonly req: http.IncomingMessage) {
    super();
  }

  writeHead(status: number) { this.status = status; }
  setHeader() { /* Timeout responses include a receipt. */ }
  end() { /* The test emits lifecycle events independently of end(). */ }
}

class Upstream extends EventEmitter {
  destructions = 0;

  end() { /* Hold the upstream open until the fixture completes it. */ }
  destroy() { this.destructions++; }
}

function fixture(t: TestContext) {
  let handle!: (req: http.IncomingMessage, res: http.ServerResponse) => void;
  const upstreams: Upstream[] = [];
  const replies: ((response: EventEmitter) => void)[] = [];
  const outcomes: Array<[string, string, number | undefined]> = [];
  let reservations = 0;
  const server = new EventEmitter();
  t.mock.method(https, "createServer", (_options: unknown, handler: typeof handle) => {
    handle = handler;
    return server;
  });
  t.mock.method(http, "request", (_options: unknown, reply: (response: EventEmitter) => void) => {
    replies.push(reply);
    const upstream = new Upstream();
    upstreams.push(upstream);
    return upstream;
  });
  const ledger: IngressLedger = {
    reserve() {
      const nonce = String(++reservations);
      return { nonce, receipt: nonce };
    },
    completed(nonce, { result, status }) { outcomes.push([nonce, result, status]); },
  };
  const ingress = createPrivateBrowserIngress({ port: 4443, planePort: 4444, tls: {}, assets: new Set(), ledger });

  function connect() {
    const socket = new Peer();
    server.emit("secureConnection", socket);
    return socket;
  }

  function read(socket: Peer, host = "127.0.0.1:4443") {
    const req = { url: "/", method: "GET", socket, headers: { host }, headersDistinct: { host: [host] } } as unknown as http.IncomingMessage;
    const response = new Response(req);
    handle(req, response as unknown as http.ServerResponse);
    return response;
  }

  function answer(res: Response, index = replies.length - 1) {
    const reply = Object.assign(new EventEmitter(), { complete: true, statusCode: 200, headers: {} });
    replies[index](reply);
    reply.emit("end");
    res.writableFinished = true;
    res.emit("finish");
  }

  return { ingress, connect, read, answer, replies, upstreams, outcomes, reservations: () => reservations };
}

test("each mTLS socket draws one limit from 1,000 ±10% and refuses pipelined work past it", t => {
  const limits = [900, 1_000, 1_100];
  let draws = 0;
  t.mock.method(crypto, "randomInt", (min: number, max: number) => {
    assert.deepEqual([min, max], [900, 1_101]); // Exclusive upper bound.
    return limits[draws++];
  });
  const { connect, read, answer, reservations, ingress } = fixture(t);
  const sockets = limits.map(() => connect());
  for (const [index, socket] of sockets.entries()) {
    for (let i = 1; i < limits[index]; i++) {
      const res = read(socket);
      assert.ok(res.shouldKeepAlive);
      answer(res);
    }
    assert.equal(read(socket).shouldKeepAlive, false);
    const admitted = reservations();
    assert.equal(read(socket).status, 503);
    assert.equal(reservations(), admitted);
    socket.destroy();
  }
  assert.equal(draws, 3);
  assert.equal(ingress.counts().admitted, 3_000);
  assert.equal(ingress.counts().busyRefusals, 3);
});

test("the five-second close signal starts at reply time and fences the draining socket before expiry", t => {
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const { connect, read, answer, outcomes, reservations, upstreams, ingress } = fixture(t);
  const socket = connect();
  now = 54_999;
  const reusable = read(socket);
  answer(reusable);
  assert.equal(reusable.shouldKeepAlive, true);
  const first = read(socket);
  const last = read(socket);
  now = 55_000;
  answer(first, 1);
  assert.equal(first.shouldKeepAlive, true);
  assert.equal(last.shouldKeepAlive, false);
  assert.equal(socket.writableEnded, false);
  // The absolute age check still passes. Only the drain started by the reply can stop this follower.
  read(socket);
  assert.equal(reservations(), 3);
  assert.equal(upstreams.length, 3);
  assert.equal(ingress.counts().busyRefusals, 1);
  answer(last, 2);
  assert.equal(socket.writableEnded, true);
  assert.deepEqual(outcomes, [["1", "response", 200], ["2", "response", 200], ["3", "response", 200]]);
});

test("the 60 s mTLS age drains all admitted requests in order and blocks later pipelined work", t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  function advance(ms: number) { now += ms; t.mock.timers.tick(ms); }
  const { connect, read, answer, outcomes, ingress, reservations } = fixture(t);
  const first = connect();
  const early = connect();
  early.destroy();
  advance(30_000);
  const second = connect();
  advance(29_999);
  const active = read(first);
  const last = read(first);
  assert.equal(ingress.inFlight(), 2);
  advance(1);
  read(first);
  assert.equal(reservations(), 2);
  assert.equal(ingress.counts().busyRefusals, 1);
  assert.equal(active.shouldKeepAlive, true);
  assert.equal(last.shouldKeepAlive, false);
  assert.equal(first.destructions, 0);
  answer(active, 0);
  assert.equal(first.writableEnded, false);
  answer(last, 1);
  assert.equal(first.writableEnded, true);
  assert.equal(ingress.inFlight(), 0);
  assert.deepEqual(outcomes, [["1", "response", 200], ["2", "response", 200]]);
  assert.equal(second.writableEnded, false);
  advance(30_000);
  assert.equal(second.writableEnded, true);
  assert.equal(early.destructions, 1);
  assert.equal(early.writableEnded, false);
});

test("the one-second peer shutdown grace starts only after the last held read finishes", t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  function advance(ms: number) { now += ms; t.mock.timers.tick(ms); }
  const { connect, read, answer, outcomes, ingress } = fixture(t);
  const socket = connect();
  // The peer keeps its side open when the ingress finishes writing.
  t.mock.method(socket, "end", () => { socket.writableEnded = true; });
  advance(59_500);
  const first = read(socket);
  const last = read(socket);
  advance(500);
  assert.equal(last.shouldKeepAlive, false);
  advance(1_500);
  assert.equal(socket.destructions, 0);
  answer(first, 0);
  advance(1_500);
  assert.equal(socket.destructions, 0);
  assert.equal(socket.writableEnded, false);
  assert.equal(ingress.inFlight(), 1);
  answer(last, 1);
  assert.deepEqual(outcomes, [["1", "response", 200], ["2", "response", 200]]);
  assert.equal(socket.writableEnded, true);
  advance(999);
  assert.equal(socket.destructions, 0);
  advance(1);
  assert.equal(socket.destructions, 1);
});

test("an overdue mTLS socket cannot reserve work while its age timer is delayed", t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 100;
  t.mock.method(performance, "now", () => now);
  const { connect, read, reservations, ingress, upstreams } = fixture(t);
  const socket = connect();
  now += 60_000;
  read(socket);
  assert.equal(socket.writableEnded, true);
  assert.equal(ingress.counts().busyRefusals, 1);
  assert.equal(reservations(), 0);
  assert.equal(upstreams.length, 0);
});

test("an aged connection draining a response retains the original eight-second deadline", t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const { connect, read, outcomes, upstreams } = fixture(t);
  const socket = connect();
  t.mock.timers.tick(56_000);
  const held = read(socket);
  t.mock.timers.tick(7_999);
  assert.equal(socket.destructions, 0);
  assert.equal(held.status, undefined);
  assert.equal(held.shouldKeepAlive, false);
  t.mock.timers.tick(1);
  assert.equal(upstreams[0].destructions, 1);
  held.writableFinished = true;
  held.emit("finish");
  assert.equal(outcomes.length, 1);
  assert.equal(outcomes[0][1], "timeout");
});

test("a response ready before the overdue timer runs still closes the aged socket", t => {
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const { connect, read, answer, outcomes } = fixture(t);
  const socket = connect();
  now = 59_999;
  const active = read(socket);
  now = 60_000;
  answer(active);
  assert.equal(active.shouldKeepAlive, false);
  assert.deepEqual(outcomes, [["1", "response", 200]]);
});

test("overlapping socket and response terminal events complete each interrupted reservation exactly once", t => {
  const { ingress, connect, read, upstreams, outcomes } = fixture(t);
  const socket = connect();
  const first = read(socket);
  const second = read(socket);
  assert.equal(ingress.inFlight(), 2);

  first.emit("close");
  socket.emit("close");
  second.emit("close");
  upstreams[1].emit("error", new Error("late upstream close"));
  first.emit("finish");
  second.emit("finish");

  assert.equal(ingress.inFlight(), 0);
  assert.deepEqual(outcomes, [["1", "reset", undefined], ["2", "reset", undefined]]);
  assert.deepEqual(upstreams.map(upstream => upstream.destructions), [1, 1]);
  assert.equal(socket.listenerCount("close"), 0);
});

test("a closing refusal prevents a later valid request from reserving evidence or dispatching", t => {
  const { ingress, connect, read, upstreams, outcomes, reservations } = fixture(t);
  const socket = connect();
  assert.equal(read(socket, "wrong-host").status, 400);
  assert.equal(read(socket).status, 503);
  socket.emit("close");
  assert.deepEqual(ingress.counts(), { tlsErrors: 0, httpRefusals: 1, busyRefusals: 1, evidenceRefusals: 0, admitted: 0 });
  assert.equal(ingress.inFlight(), 0);
  assert.equal(reservations(), 0);
  assert.deepEqual(upstreams, []);
  assert.deepEqual(outcomes, []);
});

test("admitted work shares one close listener on a keep-alive socket", t => {
  const { ingress, connect, read, upstreams, outcomes } = fixture(t);
  const socket = connect();
  const count = socket.getMaxListeners();
  const responses = Array.from({ length: count }, () => read(socket));
  try {
    assert.equal(ingress.counts().admitted, count);
    assert.equal(socket.listenerCount("close"), 1);
    responses[0].emit("close");
    assert.equal(socket.listenerCount("close"), 1);
  } finally {
    socket.emit("close");
  }
  assert.equal(socket.listenerCount("close"), 0);
  assert.equal(ingress.inFlight(), 0);
  assert.equal(outcomes.length, count);
  assert.ok(upstreams.every(upstream => upstream.destructions === 1));
});

test("a retiring pooled connection can refuse a read before ingress reserves evidence", t => {
  const { ingress, connect, read, reservations, upstreams } = fixture(t);
  t.mock.method(PrivateReadPool.prototype, "available", () => false);
  const socket = connect();
  assert.equal(read(socket).status, 503);
  socket.destroy();
  assert.equal(reservations(), 0);
  assert.equal(ingress.counts().busyRefusals, 1);
  assert.equal(upstreams.length, 0);
});

test("a delayed TLS reset cannot cancel a released GET transport", t => {
  const { connect, read, replies, upstreams, outcomes } = fixture(t);
  const socket = connect();
  const first = read(socket);
  const response = Object.assign(new EventEmitter(), { complete: true, statusCode: 200, headers: {} });
  replies[0](response);
  response.emit("data", Buffer.from("first"));
  response.emit("end");
  const other = connect();
  const second = read(other);
  first.emit("close");
  assert.deepEqual(upstreams.map(request => request.destructions), [0, 0]);
  second.emit("close");
  socket.destroy();
  other.destroy();
  assert.deepEqual(upstreams.map(request => request.destructions), [0, 1]);
  assert.deepEqual(outcomes, [["1", "reset", undefined], ["2", "reset", undefined]]);
});
