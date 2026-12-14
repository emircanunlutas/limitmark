import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import http from "node:http";
import https from "node:https";
import test, { type TestContext } from "node:test";
import { PrivateReadPool } from "../defense/transport/private-read-pool";
import { createPrivateBrowserIngress, type IngressLedger } from "../lab/defense/private-browser/ingress";

class Response extends EventEmitter {
  writableFinished = false;
  shouldKeepAlive = true;
  status?: number;

  constructor(readonly req: http.IncomingMessage) {
    super();
  }

  writeHead(status: number) { this.status = status; }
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
  t.mock.method(https, "createServer", (_options: unknown, handler: typeof handle) => {
    handle = handler;
    return new EventEmitter();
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

  function read(socket: EventEmitter, host = "127.0.0.1:4443") {
    const req = { url: "/", method: "GET", socket, headers: { host }, headersDistinct: { host: [host] } } as unknown as http.IncomingMessage;
    const response = new Response(req);
    handle(req, response as unknown as http.ServerResponse);
    return response;
  }

  return { ingress, read, replies, upstreams, outcomes, reservations: () => reservations };
}

test("overlapping socket and response terminal events complete each interrupted reservation exactly once", t => {
  const { ingress, read, upstreams, outcomes } = fixture(t);
  const socket = new EventEmitter();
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
  const { ingress, read, upstreams, outcomes, reservations } = fixture(t);
  const socket = new EventEmitter();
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
  const { ingress, read, upstreams, outcomes } = fixture(t);
  const socket = new EventEmitter();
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
  const { ingress, read, reservations, upstreams } = fixture(t);
  t.mock.method(PrivateReadPool.prototype, "available", () => false);
  assert.equal(read(new EventEmitter()).status, 503);
  assert.equal(reservations(), 0);
  assert.equal(ingress.counts().busyRefusals, 1);
  assert.equal(upstreams.length, 0);
});

test("a delayed TLS reset cannot cancel a released GET transport", t => {
  const { read, replies, upstreams, outcomes } = fixture(t);
  const first = read(new EventEmitter());
  const response = Object.assign(new EventEmitter(), { complete: true, statusCode: 200, headers: {} });
  replies[0](response);
  response.emit("data", Buffer.from("first"));
  response.emit("end");
  const second = read(new EventEmitter());
  first.emit("close");
  assert.deepEqual(upstreams.map(request => request.destructions), [0, 0]);
  second.emit("close");
  assert.deepEqual(upstreams.map(request => request.destructions), [0, 1]);
  assert.deepEqual(outcomes, [["1", "reset", undefined], ["2", "reset", undefined]]);
});
