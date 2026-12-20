// CR4 acceptance: behavioral coverage for the ownership guarantees that independent mutation found pinned only by source hashes.
// - A finite FIN of the real Plane and Boundary processes answers only after their in-flight private read reached its terminal event.
// - The finite chain closeout drains senders before receivers: the app is asked only after the Plane and Boundary answered.
// - serveOwnedResponse decides the terminal from the response disposition, not from the end of the handler's work.
// - An early receipt (HTTP 103) is offered for reads only, never for the inquiry POST.
import assert from "node:assert/strict";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import { Duplex, PassThrough } from "node:stream";
import { buffer } from "node:stream/consumers";
import { test } from "node:test";
import tls from "node:tls";
import { NONCE_HEADER } from "../defense/core/types";
import { serveOwnedResponse } from "../defense/transport/request-owner";
import { newNonce } from "../lab/defense/client";
import { Collector, type CollectorSink } from "../lab/defense/collector";
import { NextAppProcess } from "../lab/defense/field-processes";
import { startDefenseChain } from "../lab/defense/private-browser/chain";
import { createPrivateBrowserIngress, EARLY_RECEIPT_HEADER, runLedger } from "../lab/defense/private-browser/ingress";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

function read(port: number, nonce: string) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const request = http.get({ host: "127.0.0.1", port, path: "/", agent: false, headers: { [NONCE_HEADER]: nonce } }, response => {
      let body = "";
      response.setEncoding("utf8").on("data", part => { body += part; });
      response.once("end", () => resolve({ status: response.statusCode ?? 0, body }));
    });
    request.once("error", reject);
    request.setTimeout(15_000, () => request.destroy(new Error("private read did not complete")));
  });
}

test("finite closeout: real Plane and Boundary FINs wait for an in-flight read, and the app is asked last", { timeout: 60_000 }, async t => {
  const held: http.ServerResponse[] = [];
  const app = http.createServer((_req, res) => { held.push(res); });
  app.listen(0, "127.0.0.1");
  await once(app, "listening");
  t.after(() => { app.closeAllConnections(); app.close(); });

  const log: string[] = [];
  t.mock.method(NextAppProcess, "start", async () => ({
    port: (app.address() as AddressInfo).port, hasExited: false, stop: async () => {},
    finish: async () => { log.push("app-fin-requested"); return { drained: true }; },
  }));
  const watched = new Set<string>();
  // Acknowledgements are cumulative counts, as the collector returns them.
  let planeReceived = 0, boundaryReceived = 0;
  const sink: CollectorSink = {
    ingestFrame: frame => {
      for (const event of frame.events) if (event.nonce !== null && watched.has(event.nonce)) log.push(`plane:${event.nonce}:${event.kind}`);
      return planeReceived += frame.events.length;
    },
    ingestBoundaryFrame: frame => {
      for (const event of frame.events) if (event.nonce !== null && watched.has(event.nonce)) log.push(`boundary:${event.nonce}:${event.kind}`);
      return boundaryReceived += frame.events.length;
    },
    ingestAppFrame: () => 0,
    planeFinished: () => { log.push("plane-fin"); }, boundaryFinished: () => { log.push("boundary-fin"); }, appFinished: () => {},
    planeExited: () => {}, boundaryExited: () => {}, appExited: () => {},
  };
  const chain = await startDefenseChain(sink, [], undefined, "finite");
  try {
    const at = (entry: string) => {
      const index = log.indexOf(entry);
      assert.notEqual(index, -1, `missing ${entry} in ${JSON.stringify(log)}`);
      return index;
    };
    const holdRead = async () => {
      const nonce = newNonce();
      watched.add(nonce);
      const before = held.length;
      const reply = read(chain.plane.port, nonce);
      for (let i = 0; i < 1_000 && held.length === before; i++) await pause(10);
      assert.equal(held.length, before + 1, "the read reached the app and is held there");
      return { nonce, reply, release: () => held[before].end("held page") };
    };

    // 1. The Boundary process answers a finite FIN only after its held forward settled and its terminal event was delivered.
    const first = await holdRead();
    let boundaryDone = false;
    const boundaryFin = chain.boundary.finish(10_000).then(fin => { boundaryDone = true; return fin; });
    await pause(400);
    assert.equal(boundaryDone, false, "the Boundary FIN must wait for owned handler work");
    first.release();
    assert.equal((await boundaryFin)?.drained, true);
    assert.deepEqual(await first.reply, { status: 200, body: "held page" });
    assert.ok(at(`boundary:${first.nonce}:BOUNDARY_RESPONDED`) < at("boundary-fin"));

    // 2. The finite chain closeout: Plane first (after its terminal), then Boundary, then the app; nobody answers early.
    log.length = 0;
    const second = await holdRead();
    let closed = false;
    const finishing = chain.finish(15_000).then(fins => { closed = true; return fins; });
    await pause(400);
    assert.equal(closed, false);
    assert.deepEqual(log.filter(entry => entry.endsWith("-fin") || entry === "app-fin-requested"), [],
      "no producer may answer, and the app may not be asked, while a read is in flight");
    second.release();
    const fins = await finishing;
    assert.deepEqual([fins.plane?.drained, fins.boundary?.drained, fins.app?.drained], [true, true, true]);
    assert.deepEqual(await second.reply, { status: 200, body: "held page" });
    assert.ok(at(`plane:${second.nonce}:INGRESS_RESPONDED`) < at("plane-fin"));
    assert.ok(at(`boundary:${second.nonce}:BOUNDARY_RESPONDED`) < at("boundary-fin"));
    assert.ok(at("plane-fin") < at("boundary-fin") && at("boundary-fin") < at("app-fin-requested"));
  } finally { await chain.stop(); }
});

test("serveOwnedResponse reports a response completed only after it was fully flushed to a slow reader", { timeout: 20_000 }, async t => {
  // A loopback socket can accept the entire body before the client pauses. Keep the real HTTP parser
  // and ServerResponse, but provide a bounded stream that cannot finish the write until we read it.
  const input = new PassThrough();
  const output = new PassThrough({ highWaterMark: 1024 });
  const transport = Duplex.from({ readable: input, writable: output });
  const body = Buffer.alloc(64 * 1024, 120);
  const terminals: boolean[] = [];
  let response!: http.ServerResponse;
  let terminal!: () => void;
  const settled = new Promise<void>(resolve => { terminal = resolve; });
  const server = http.createServer((_req, res) => {
    response = res;
    void serveOwnedResponse(res, async () => { res.writeHead(200, { "content-length": body.length }); res.end(body); }, () => {}, finished => {
      terminals.push(finished);
      terminal();
    });
  });
  t.after(() => { transport.destroy(); server.close(); });
  server.emit("connection", transport);
  const pending = once(output, "readable");
  input.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  await pending;
  await new Promise<void>(resolve => setImmediate(resolve));
  assert.equal(response.writableEnded, true);
  assert.equal(response.writableFinished, false);
  assert.deepEqual(terminals, [], "the handler's work ended, but the response is still owned until it is disposed of");
  const received = await buffer(output);
  await settled;
  const separator = received.indexOf("\r\n\r\n");
  assert.ok(separator >= 0);
  assert.deepEqual(received.subarray(separator + 4), body);
  assert.equal(response.writableFinished, true);
  assert.deepEqual(terminals, [true]);
});

test("serveOwnedResponse reports an ended response whose slow reader went away as not completed", { timeout: 20_000 }, async t => {
  // Same bounded transport: the body cannot be flushed, then the connection is lost. Ended is not delivered.
  const input = new PassThrough();
  const output = new PassThrough({ highWaterMark: 1024 });
  const transport = Duplex.from({ readable: input, writable: output });
  const body = Buffer.alloc(64 * 1024, 120);
  const terminals: boolean[] = [];
  let response!: http.ServerResponse;
  let terminal!: () => void;
  const settled = new Promise<void>(resolve => { terminal = resolve; });
  const server = http.createServer((_req, res) => {
    response = res;
    void serveOwnedResponse(res, async () => { res.writeHead(200, { "content-length": body.length }); res.end(body); }, () => {}, finished => {
      terminals.push(finished);
      terminal();
    });
  });
  t.after(() => { transport.destroy(); server.close(); });
  server.emit("connection", transport);
  const pending = once(output, "readable");
  input.write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
  await pending;
  await new Promise<void>(resolve => setImmediate(resolve));
  assert.deepEqual([response.writableEnded, response.writableFinished, terminals.length], [true, false, 0]);
  transport.destroy();
  await settled;
  assert.equal(response.writableFinished, false);
  assert.deepEqual(terminals, [false]);
});

test("ingress offers an early receipt for an opted-in read and never for the inquiry POST", { timeout: 20_000 }, async t => {
  const FORM = "application/x-www-form-urlencoded";
  const form = new URLSearchParams({
    name: "Canary Journey", email: "canary@example.test", company: "Synthetic Co", service: "web", system: "synthetic canary system",
    objective: "synthetic canary objective", environment: "staging", authority: "authorized", protection: "unknown", provider: "", notes: "",
    submissionToken: "A".repeat(43),
  }).toString();
  // A Plane stand-in that opens every exchange with 102, so only the ingress decides whether a 103 follows.
  const seen: string[] = [];
  const plane = http.createServer((req, res) => {
    seen.push(req.method ?? "");
    req.resume();
    res.writeProcessing();
    req.once("end", () => setTimeout(() => res.end("ok"), 50));
  });
  plane.listen(0, "127.0.0.1");
  await once(plane, "listening");
  t.after(() => { plane.closeAllConnections(); plane.close(); });
  const server = syntheticTlsCertificate();
  const client = syntheticTlsCertificate();
  const probe = net.createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>(resolve => probe.close(() => resolve()));
  const origin = "https://inquiry.example.test";
  const ingress = createPrivateBrowserIngress({
    port, planePort: (plane.address() as AddressInfo).port, ledger: runLedger(new Collector(null), "6924111b-0e3f-42da-b5c1-0ffbbb517462"),
    assets: new Set<string>(), tls: { ca: client.cert, cert: server.cert, key: server.key },
    inquiry: { origin, gatewayFingerprint: new X509Certificate(client.cert).fingerprint256, planeKey: "k".repeat(43) },
  });
  await ingress.listen();
  t.after(() => ingress.close());
  const exchange = (request: string) => new Promise<string>(resolve => {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: server.cert, minVersion: "TLSv1.3", ...client });
    let data = "";
    socket.on("secureConnect", () => socket.write(request));
    socket.on("data", chunk => { data += chunk.toString("latin1"); });
    socket.on("error", () => undefined);
    socket.on("close", () => resolve(data));
  });
  const host = `Host: 127.0.0.1:${port}\r\n${EARLY_RECEIPT_HEADER}: 1\r\nConnection: close\r\n`;
  const readReply = await exchange(`GET / HTTP/1.1\r\n${host}\r\n`);
  assert.match(readReply, /^HTTP\/1\.1 103 /, "the positive control: an opted-in read gets its reservation first");
  assert.match(readReply, /\r\n\r\nHTTP\/1\.1 200 /);
  const postReply = await exchange(`POST /api/public-inquiries HTTP/1.1\r\n${host}Origin: ${origin}\r\nContent-Type: ${FORM}\r\n`
    + `Content-Length: ${Buffer.byteLength(form)}\r\n\r\n${form}`);
  assert.match(postReply, /^HTTP\/1\.1 200 /, "a write is never offered a reservation it could be cancelled by");
  assert.doesNotMatch(postReply, /HTTP\/1\.1 1\d\d /);
  assert.deepEqual(seen, ["GET", "POST"]);
});
