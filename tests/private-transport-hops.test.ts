// CR3 acceptance: pin how each private hop uses its transports. Reads may share a bounded keep-alive pool; POSTs, legacy and public
// compositions stay one-shot; saturation refuses before signing or queueing; close() owns both pooled and one-shot upstream work.
import assert from "node:assert/strict";
import { createHash, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { readdirSync, readFileSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { BOUNDARY_FINALITY_KINDS, PLANE_FINALITY_KINDS, ProducerFinality, segmentNonce } from "../defense/core/finality";
import { responseClosed, serveOwnedResponse } from "../defense/transport/request-owner";
import { createStagingGateway, type AuditEvent } from "../lab/defense/private-browser/staging-gateway";
import { createAppRelay } from "../lab/defense/private-browser/app-relay";
import net, { type AddressInfo } from "node:net";
import path from "node:path";
import { test } from "node:test";
import tls from "node:tls";
import { createBoundary } from "../defense/boundary/boundary";
import { importPrivateKey, importPublicKey, issuePb } from "../defense/core/hop-proof";
import { ShapeGate } from "../defense/layers/a7-shape-gate";
import { createFront } from "../defense/plane/front";
import { SemanticGate } from "../defense/plane/semantic-gate";
import { PrivateReadPool } from "../defense/transport/private-read-pool";
import { receiveRelayBody, RelayBody } from "../defense/transport/relay-body";
import { BA0_COLLAPSE_LOCAL_V1 } from "../lab/defense/collapse-thresholds";
import { Collector, type CollectorSink } from "../lab/defense/collector";
import { HopTrustRoot } from "../lab/defense/hop-keys";
import { PLANE_L2_ENTRY, PlaneProcess, type PlaneStartOptions } from "../lab/defense/plane-process";
import { createPrivateBrowserIngress, runLedger } from "../lab/defense/private-browser/ingress";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const FORM = "application/x-www-form-urlencoded";
const validForm = new URLSearchParams({
  name: "Canary Journey", email: "canary@example.test", company: "Synthetic Co", service: "web", system: "synthetic canary system", objective: "synthetic canary objective",
  environment: "staging", authority: "authorized", protection: "unknown", provider: "", notes: "", submissionToken: "A".repeat(43),
}).toString();
let counter = 0;
const nonce = () => String(++counter).padStart(22, "N");
const pause = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));
const closedWithin = (socket: net.Socket, ms: number) => socket.destroyed ? Promise.resolve(true)
  : Promise.race([once(socket, "close").then(() => true), new Promise<boolean>(resolve => setTimeout(() => resolve(false), ms).unref())]);

function send(port: number, method: string, target: string, headers: Record<string, string> = {}, body?: string) {
  return new Promise<{ status: number; body: string }>((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port, method, path: target, agent: false, headers: { ...headers, ...(body !== undefined ? { "content-length": String(Buffer.byteLength(body)) } : {}) } }, response => {
      const chunks: Buffer[] = [];
      response.on("data", (chunk: Buffer) => chunks.push(chunk));
      response.on("end", () => resolve({ status: response.statusCode ?? 0, body: Buffer.concat(chunks).toString() }));
    });
    request.on("error", reject);
    request.end(body);
  });
}
const post = (port: number) => send(port, "POST", "/api/public-inquiries", { "x-ba0-nonce": nonce(), "content-type": FORM, origin: `http://127.0.0.1:${port}` }, validForm);

/** An upstream that records method, Connection header and socket of every request; `hold` decides whether it never answers. */
async function recorder(hold: (req: http.IncomingMessage) => boolean = () => false) {
  const seen: { method: string; connection: string | undefined; socket: net.Socket }[] = [];
  const server = http.createServer((req, res) => {
    seen.push({ method: req.method ?? "", connection: req.headers.connection, socket: req.socket });
    req.resume();
    if (!hold(req)) res.end("ok");
  }).listen(0, "127.0.0.1");
  await once(server, "listening");
  return { seen, port: (server.address() as AddressInfo).port, close: () => { server.closeAllConnections(); server.close(); } };
}

async function freePort() {
  const probe = net.createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const port = (probe.address() as AddressInfo).port;
  await new Promise<void>(resolve => probe.close(() => resolve()));
  return port;
}

function keys() {
  const root = new HopTrustRoot();
  const material = root.keyMaterial();
  const issuer = { kid: root.kidP, privateKey: importPrivateKey(material.privateP), boundaryId: root.boundaryId, lifetimeMs: 4_000, now: () => Date.now() };
  return { root, material, issue: { issue: (approved: Parameters<typeof issuePb>[1], context: Parameters<typeof issuePb>[2]) => issuePb(issuer, approved, context) } };
}

function signedFront(upstreamPort: number, options: { egressTimeoutMs?: number; privateReadPool?: true; ingress?: { ip: string; port: number } } = {}) {
  return createFront({
    upstream: { host: "127.0.0.1", port: upstreamPort }, emit: () => 1, layer: new SemanticGate(new ShapeGate()),
    hop: keys().issue, egressTimeoutMs: options.egressTimeoutMs ?? 3_000,
    ...(options.privateReadPool && { privateReadPool: true as const }), ...(options.ingress && { ingress: options.ingress }),
  });
}

function boundaryChain(appPort: number, readScope: boolean, forwardTimeoutMs: number, events: { nonce?: string | null; kind: string }[] = [], badSigner = false) {
  const { root, material, issue } = keys();
  const boundary = createBoundary({
    appPort, keyP: importPublicKey(material.publicP), kidP: root.kidP, boundaryId: root.boundaryId, keyB: badSigner ? importPublicKey(material.publicB) : importPrivateKey(material.privateB), kidB: root.kidB, appId: root.appId,
    limits: { replayCapacity: 4_096, bodyDeadlineMs: 2_000, forwardTimeoutMs, baLifetimeMs: 1_500 }, ...(readScope && { readOnlyAssets: [], privateInquiry: true as const }),
    emit: event => { events.push(event as { nonce?: string | null; kind: string }); return events.length; },
  });
  // The front itself stays one-shot here, so every read it accepts reaches the Boundary.
  const front = (boundaryPort: number, privateReadPool?: true) => createFront({
    privateReadPool,
    upstream: { host: "127.0.0.1", port: boundaryPort }, emit: () => 1, layer: new SemanticGate(new ShapeGate()), hop: issue, egressTimeoutMs: 10_000,
  });
  return { boundary, front };
}

test("relay: a body delivered from the fragment slab writes exactly its own bytes", () => {
  const writes: Buffer[] = [];
  const take = (part?: Buffer) => { if (part) writes.push(part); };
  const body = new RelayBody(9_000);
  const parts = Array.from({ length: 40 }, (_, i) => Buffer.from([i]));
  for (const part of parts) assert.ok(body.append(part));
  body.end({ write: take, end: take } as unknown as http.ServerResponse);
  assert.deepEqual(Buffer.concat(writes), Buffer.concat(parts));
});

test("relay: an oversized pooled response fails and its socket is never handed to the next GET", async () => {
  const agent = new PrivateReadPool();
  let calls = 0, connections = 0;
  const server = http.createServer((_req, res) => { calls++; res.end(calls === 1 ? "x".repeat(64) : "ok"); })
    .on("connection", () => connections++).listen(0, "127.0.0.1");
  await once(server, "listening");
  const port = (server.address() as AddressInfo).port;
  const read = () => new Promise<string>((resolve, reject) => {
    http.get({ host: "127.0.0.1", port, agent }, response => receiveRelayBody(response, 16, body => resolve(body.contiguous().toString()), resolve)).once("error", reject);
  });
  try {
    assert.equal(await read(), "error");
    await pause(50);
    assert.equal(await read(), "ok");
    assert.equal(connections, 2);
  } finally { agent.destroy(); server.closeAllConnections(); server.close(); }
});

test("Plane: signed GETs share one keep-alive socket, the POST stays one-shot, close releases the pool", async () => {
  const up = await recorder();
  const front = signedFront(up.port, { privateReadPool: true });
  const port = await front.listen();
  try {
    for (let i = 0; i < 2; i++) assert.equal((await send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() })).status, 200);
    assert.equal((await post(port)).status, 200);
    assert.deepEqual(up.seen.map(s => [s.method, s.connection]), [["GET", "keep-alive"], ["GET", "keep-alive"], ["POST", "close"]]);
    assert.equal(up.seen[0].socket, up.seen[1].socket);
    await front.close(200);
    assert.equal(await closedWithin(up.seen[0].socket, 1_000), true, "front.close() closes the pooled socket");
  } finally { await front.close(200); up.close(); }
});

test("Plane: close tears down an in-flight one-shot POST instead of leaving it to the egress timeout", async () => {
  const up = await recorder(req => req.method === "POST");
  const front = signedFront(up.port, { privateReadPool: true, egressTimeoutMs: 10_000 });
  const port = await front.listen();
  try {
    post(port).catch(() => undefined);
    while (up.seen.length === 0) await pause(10);
    const closing = Date.now();
    await front.close(100);
    assert.ok(Date.now() - closing < 2000);
    assert.equal(front.stats().inFlight, 0);
    assert.equal(front.stats().aborted, 1);
    assert.equal(await closedWithin(up.seen[0].socket, 1_000), true, "front.close() owns the one-shot upstream POST");
  } finally { up.close(); }
});

test("caller disconnect cannot cancel a dispatched write or trigger a retry", { timeout: 8000 }, async () => {
  const submitted = Promise.withResolvers<http.ServerResponse>();
  let count = 0;
  const app = http.createServer((req, res) => {
    count++;
    req.resume();
    req.on("end", () => submitted.resolve(res));
  }).listen(0, "127.0.0.1");
  await once(app, "listening");
  const { boundary, front: makeFront } = boundaryChain((app.address() as AddressInfo).port, true, 5000);
  const front = makeFront(await boundary.listen(), true);
  try {
    const port = await front.listen();
    const client = http.request({ host: "127.0.0.1", port, method: "POST", path: "/api/public-inquiries", agent: false,
      headers: { "x-ba0-nonce": nonce(), "content-type": FORM, origin: `http://127.0.0.1:${port}`, "content-length": Buffer.byteLength(validForm) },
    }).on("error", () => {});
    client.end(validForm);
    const reply = await submitted.promise;
    client.destroy();
    for (let i = 0; i < 200 && front.connectionStats().active; i++) await pause(5);
    assert.equal(front.connectionStats().active, 0);
    assert.equal(front.stats().inFlight, 1);
    reply.end("committed");
    await boundary.drainPrivate();
    await front.close(100);
    assert.equal(boundary.stats().forwardResponded, 1);
    assert.equal(front.stats().aborted, 1);
    assert.equal(count, 1);
  } finally { await front.close(100); await boundary.close(); app.closeAllConnections(); app.close(); }
});

test("Plane: a 17th concurrent signed GET is refused at once instead of queueing behind held reads", async () => {
  const up = await recorder(req => req.method === "GET");
  const front = signedFront(up.port, { privateReadPool: true, egressTimeoutMs: 10_000 });
  const port = await front.listen();
  try {
    for (let i = 0; i < 16; i++) send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() }).catch(() => undefined);
    while (up.seen.length < 16) await pause(10);
    const started = Date.now();
    assert.equal((await send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() })).status, 503);
    assert.ok(Date.now() - started < 2_000);
    assert.equal(up.seen.length, 16);
  } finally { up.close(); await front.close(100); }
});

test("Plane: a public ingress bind never uses the private read pool, even if asked", async () => {
  const up = await recorder();
  const front = signedFront(up.port, { privateReadPool: true, ingress: { ip: "127.0.0.1", port: await freePort() } });
  const port = await front.listen();
  try {
    assert.equal((await send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() })).status, 200);
    assert.deepEqual(up.seen.map(s => s.connection), ["close"]);
  } finally { await front.close(100); up.close(); }
});

test("Boundary: read-scoped GETs share one keep-alive app socket, the inquiry POST stays one-shot, close releases the pool", async () => {
  const app = await recorder();
  const { boundary, front: makeFront } = boundaryChain(app.port, true, 2_000);
  const front = makeFront(await boundary.listen());
  const port = await front.listen();
  try {
    for (let i = 0; i < 2; i++) assert.equal((await send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() })).status, 200);
    assert.equal((await post(port)).status, 200);
    assert.deepEqual(app.seen.map(s => [s.method, s.connection]), [["GET", "keep-alive"], ["GET", "keep-alive"], ["POST", "close"]]);
    assert.equal(app.seen[0].socket, app.seen[1].socket);
    await front.close(200);
    await boundary.close();
    assert.equal(await closedWithin(app.seen[0].socket, 1_000), true, "boundary.close() closes the pooled app socket");
  } finally { await front.close(200); await boundary.close(); app.close(); }
});

test("Boundary: a 17th concurrent read is refused before any app proof is issued", async () => {
  const app = await recorder(req => req.method === "GET");
  const events: { nonce?: string | null; kind: string }[] = [];
  const { boundary, front: makeFront } = boundaryChain(app.port, true, 10_000, events);
  const front = makeFront(await boundary.listen());
  const port = await front.listen();
  try {
    for (let i = 0; i < 16; i++) send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() }).catch(() => undefined);
    while (app.seen.length < 16) await pause(10);
    const id = nonce();
    assert.equal((await send(port, "GET", "/gizlilik", { "x-ba0-nonce": id })).status, 503);
    assert.equal(app.seen.length, 16);
    const mine = events.filter(event => event.nonce === id);
    assert.deepEqual(mine.map(event => event.kind), ["BOUNDARY_ARRIVED", "BOUNDARY_REJECTED", "BOUNDARY_RESPONDED"]);
    assert.equal("reason" in mine[1] && mine[1].reason, "ob.read_pool_full");
    assert.equal(boundary.stats().appProofsIssued, 16);
    assert.equal(boundary.stats().admitted, 16);
  } finally { app.close(); await front.close(100); await boundary.close(); }
});

test("Boundary: BA signing failure remains distinguishable from an exhausted read pool", async () => {
  const app = await recorder();
  const events: { kind: string }[] = [];
  const { boundary, front: makeFront } = boundaryChain(app.port, true, 5000, events, true);
  const front = makeFront(await boundary.listen());
  try {
    const reply = await send(await front.listen(), "GET", "/gizlilik", { "x-ba0-nonce": nonce() });
    await boundary.drainPrivate();
    assert.equal(reply.status, 503);
    assert.equal(app.seen.length, 0);
    assert.equal(boundary.stats().rejectedByReason["ob.read_pool_full"], 0);
    assert.deepEqual(events.map(event => event.kind), ["BOUNDARY_ARRIVED", "BOUNDARY_ADMITTED", "BOUNDARY_RESPONDED"]);
  } finally { await front.close(100); await boundary.close(); app.close(); }
});

test("Boundary: the default profile stays one-shot and close tears down an in-flight forward", async () => {
  const app = await recorder(req => req.method === "POST");
  const { boundary, front: makeFront } = boundaryChain(app.port, false, 10_000);
  const front = makeFront(await boundary.listen());
  const port = await front.listen();
  try {
    assert.equal((await send(port, "GET", "/gizlilik", { "x-ba0-nonce": nonce() })).status, 200);
    post(port).catch(() => undefined);
    while (app.seen.length < 2) await pause(10);
    assert.deepEqual(app.seen.map(s => [s.method, s.connection]), [["GET", "close"], ["POST", "close"]]);
    const closing = Date.now();
    await boundary.close();
    assert.ok(Date.now() - closing < 3000);
    assert.equal(boundary.stats().forwardFailed, 1);
    assert.equal(boundary.stats().aborted, 1);
    assert.equal(await closedWithin(app.seen[1].socket, 1_000), true, "boundary.close() owns the one-shot app forward");
  } finally { await front.close(100); await boundary.close(); app.close(); }
});

async function privateIngress(planePort: number, inquiryOrigin?: string) {
  const server = syntheticTlsCertificate();
  const client = syntheticTlsCertificate();
  const port = await freePort();
  const ingress = createPrivateBrowserIngress({
    port, planePort, ledger: runLedger(new Collector(null), "6924111b-0e3f-42da-b5c1-0ffbbb517462"), assets: new Set<string>(),
    tls: { ca: client.cert, cert: server.cert, key: server.key },
    ...(inquiryOrigin && { inquiry: { origin: inquiryOrigin, gatewayFingerprint: new X509Certificate(client.cert).fingerprint256, planeKey: "k".repeat(43) } }),
  });
  await ingress.listen();
  const exchange = (request: string) => new Promise<string>(resolve => {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: server.cert, minVersion: "TLSv1.3", ...client });
    let data = "";
    socket.on("secureConnect", () => socket.write(request.replaceAll("{port}", String(port))));
    socket.on("data", chunk => { data += chunk.toString("latin1"); });
    socket.on("error", () => undefined);
    socket.on("close", () => resolve(data));
  });
  return { ingress, exchange };
}
const GET_ROOT = "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n";

test("ingress: reads use the pool, the authenticated inquiry POST stays one-shot", async () => {
  const plane = await recorder();
  const origin = "https://inquiry.example.test";
  const { ingress, exchange } = await privateIngress(plane.port, origin);
  try {
    assert.match(await exchange(GET_ROOT), /^HTTP\/1\.1 200/);
    assert.match(await exchange(`POST /api/public-inquiries HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: ${origin}\r\nContent-Type: ${FORM}\r\n`
      + `Content-Length: ${Buffer.byteLength(validForm)}\r\nConnection: close\r\n\r\n${validForm}`), /^HTTP\/1\.1 200/);
    assert.deepEqual(plane.seen.map(s => [s.method, s.connection]), [["GET", "keep-alive"], ["POST", "close"]]);
  } finally { await ingress.close(); plane.close(); }
});

test("ingress: close releases the pooled Plane socket", async () => {
  const plane = await recorder();
  const { ingress, exchange } = await privateIngress(plane.port);
  try {
    assert.match(await exchange(GET_ROOT), /^HTTP\/1\.1 200/);
    assert.equal(plane.seen.length, 1);
    await ingress.close();
    assert.equal(await closedWithin(plane.seen[0].socket, 1_000), true, "ingress.close() closes the pooled Plane socket");
  } finally { plane.close(); }
});

const quietSink = (): CollectorSink => ({
  ingestFrame: () => 0, ingestBoundaryFrame: () => 0, ingestAppFrame: () => 0,
  planeFinished: () => {}, boundaryFinished: () => {}, appFinished: () => {}, planeExited: () => {}, boundaryExited: () => {}, appExited: () => {},
});

test("the real Plane accepts the private read pool only as exactly true and never beside a public ingress bind", { timeout: 90_000 }, async t => {
  const upstream = net.createServer(socket => socket.destroy()).listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => new Promise<void>(resolve => upstream.close(() => resolve())));
  const ingress = { ip: "127.0.0.1", port: await freePort() };
  const base: PlaneStartOptions = {
    upstreamPort: (upstream.address() as AddressInfo).port, hop: new HopTrustRoot().planeInit(BA0_COLLAPSE_LOCAL_V1.hop.pbLifetimeMs),
    l2: BA0_COLLAPSE_LOCAL_V1.l2, egressTimeoutMs: 1_000, assets: ["/_next/static/chunks/x.js"],
  };
  for (const invalid of [{ privateReadPool: true, ingress }, { privateReadPool: false }, { privateReadPool: "true" }, { privateReadPool: 1 }]) {
    const started = await PlaneProcess.start(quietSink(), { ...base, ...invalid } as never, 20_000, PLANE_L2_ENTRY).catch((error: unknown) => error);
    if (started instanceof PlaneProcess) await started.stop(); // a regression must fail this test, never leave a Plane running
    assert.match(started instanceof Error ? started.message : "started", /exited before it was ready|did not become ready/,
      `the init ${JSON.stringify(invalid)} must fail closed before any listener exists`);
  }
  // The same base with the pool starts, so the refusals above are the option guard and not the base.
  const pooled = await PlaneProcess.start(quietSink(), { ...base, privateReadPool: true }, 20_000, PLANE_L2_ENTRY);
  await pooled.stop();
});

test("only the fixed private chain enables the Plane read pool", () => {
  const root = path.join(__dirname, "..");
  const code = (file: string) => readFileSync(file, "utf8").replace(/\r\n/g, "\n").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
  const sources = (directory: string): string[] => readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(directory, entry.name);
    return entry.isDirectory() ? sources(full) : /\.[cm]?[jt]s$/.test(entry.name) ? [full] : [];
  });
  const setters = ["defense", "lab"].flatMap(directory => sources(path.join(root, directory)))
    .filter(file => /\bprivateReadPool\s*:\s*true\b/.test(code(file))).map(file => path.relative(root, file).replace(/\\/g, "/"));
  assert.deepEqual(setters, ["lab/defense/private-browser/chain.ts"]);
  assert.match(code(path.join(root, "lab/defense/private-browser/chain.ts")), /PlaneProcess\.start\(sink, \{[^}]*\bprivateReadPool: true\b/);
});

for (const partial of [false, true]) test(`abandoned private GET releases every hop (${partial ? "partial via relay" : "before headers"})`,
  { timeout: 12_000 }, async () => {
    const held = Promise.withResolvers<void>();
    const lost = Promise.withResolvers<void>();
    const calls: string[] = [];
    const app = http.createServer((req, res) => {
      calls.push(req.url!);
      assert.equal(req.headers.authorization, undefined);
      assert.equal(req.headers.cookie, undefined);
      if (req.url === "/") {
        res.once("close", () => lost.resolve());
        if (partial) res.write("private partial");
        held.resolve();
      } else res.end("independent");
    }).listen(0, "127.0.0.1");
    await once(app, "listening");
    const appPort = (app.address() as AddressInfo).port;
    const connections = new Set<net.Socket>();
    const relay = partial ? createAppRelay(() => net.connect(appPort, "127.0.0.1"), connections) : null;
    if (relay) await once(relay.listen(0, "127.0.0.1"), "listening");
    const { root, material, issue } = keys();
    const planeFinal = new ProducerFinality(PLANE_FINALITY_KINDS);
    const boundaryFinal = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
    const first = segmentNonce(1, Buffer.alloc(10));
    const plane: { kind: string; egressError?: string }[] = [];
    const origin: { kind: string; forwardError?: string }[] = [];
    const boundary = createBoundary({
      appPort: relay ? (relay.address() as AddressInfo).port : appPort,
      keyP: importPublicKey(material.publicP), kidP: root.kidP, boundaryId: root.boundaryId,
      keyB: importPrivateKey(material.privateB), kidB: root.kidB, appId: root.appId, readOnlyAssets: [],
      limits: { replayCapacity: 4096, bodyDeadlineMs: 2000, forwardTimeoutMs: 5000, baLifetimeMs: 1500 },
      emit(event) {
        boundaryFinal.observe(event);
        if (event.nonce === first) origin.push(event);
        return 1;
      },
    });
    const front = createFront({
      upstream: { host: "127.0.0.1", port: await boundary.listen() }, layer: new SemanticGate(new ShapeGate()),
      hop: issue, privateReadPool: true, egressTimeoutMs: 6000,
      emit(event) {
        planeFinal.observe(event);
        if (event.nonce === first) plane.push(event);
        return plane.length + 1;
      },
    });
    const ingressTls = syntheticTlsCertificate(), client = syntheticTlsCertificate(), browserTls = syntheticTlsCertificate();
    const ingressPort = await freePort();
    const receipt = "00000000-0000-0000-0000-000000000001.r";
    const completed: string[] = [];
    let reservations = 0;
    const ingress = createPrivateBrowserIngress({
      port: ingressPort, planePort: await front.listen(), assets: new Set(), tls: { ...ingressTls, ca: client.cert },
      ledger: {
        reserve: () => ({ nonce: ++reservations === 1 ? first : segmentNonce(2, Buffer.alloc(10)), receipt: receipt + reservations }),
        completed: (id, outcome) => completed.push((id === first ? "first" : "second") + ":" + outcome.result),
      },
    });
    const ack = Promise.withResolvers<void>();
    const reset = Promise.withResolvers<void>();
    const audit: AuditEvent[] = [];
    let sample = { tokens: 0, waiting: 0, active: 0 };
    const gateway = createStagingGateway({
      ingressPort, browserTls, ingressTls: { ...client, ca: ingressTls.cert },
      credentials: new Map(["a", "b"].map(name => [name, createHash("sha256").update(name.repeat(43)).digest()])),
      observe: state => { sample = state; },
      audit(event) {
        audit.push(event);
        if (event.kind === "delivery_reset") { reset.resolve(); return ack.promise; }
      },
    });
    await ingress.listen();
    await once(gateway.listen(0, "127.0.0.1"), "listening");
    const read = (name: string, path: string) => https.get({
      host: "127.0.0.1", port: (gateway.address() as AddressInfo).port, ca: browserTls.cert, path, agent: false,
      auth: name + ":" + name.repeat(43), headers: { cookie: name },
    });
    try {
      const abandoned = read("a", "/").on("error", () => {});
      abandoned.on("information", () => assert.fail("internal reservation escaped"));
      await held.promise;
      const relayClosed = [...connections].map(socket => new Promise<void>(resolve => socket.once("close", resolve)));
      abandoned.destroy();
      await Promise.race([Promise.all([reset.promise, lost.promise, ...relayClosed]), pause(2000).then(() => { throw new Error("GET was not cancelled"); })]);
      assert.equal(ingress.inFlight(), 0);
      assert.equal(front.stats().inFlight, 0);
      assert.equal(connections.size, 0);
      assert.deepEqual(sample, { tokens: 1, active: 1, waiting: 0 });
      assert.deepEqual(audit.map(event => event.kind), ["visitor_authorized", "delivery_reset"]);
      assert.equal(audit[1].receipt, receipt + 1);
      assert.equal(audit[1].id, audit[0].id);
      assert.equal(audit[1].status, undefined);
      assert.deepEqual(plane.slice(-2).map(event => event.kind), ["EGRESS_FAILED", "INGRESS_ABORTED"]);
      assert.equal(plane.at(-2)?.egressError, "cancelled");
      assert.deepEqual(origin.slice(-2).map(event => event.kind), ["BOUNDARY_FORWARD_FAILED", "BOUNDARY_ABORTED"]);
      assert.equal(origin.at(-2)?.forwardError, "cancelled");
      for (const producer of [planeFinal, boundaryFinal]) {
        const proof = producer.fence({ segment: 1, id: 1 });
        assert.deepEqual([proof.open, proof.violations], [0, 0]);
      }
      const [reply] = await once(read("b", "/gizlilik"), "response") as [http.IncomingMessage];
      assert.equal(reply.headers["x-limitmark-receipt"], receipt + 2);
      assert.equal(reply.statusCode, 200);
      let data = "";
      for await (const chunk of reply) data += chunk;
      assert.equal(data, "independent");
      assert.deepEqual(completed, ["first:reset", "second:response"]);
      assert.deepEqual(calls, ["/", "/gizlilik"]);
      assert.equal(audit.find(event => event.visitor === "b")?.id, audit.find(event => event.receipt === receipt + 2)?.id);
      assert.equal(audit.filter(event => event.kind === "delivery_finished").length, 1);
      await new Promise<void>(resolve => gateway.close(() => resolve()));
      let drained = false;
      const draining = gateway.drainAudit().then(() => { drained = true; });
      await new Promise(resolve => setImmediate(resolve));
      assert.equal(drained, false);
      ack.resolve();
      await draining;
      assert.deepEqual(sample, { tokens: 0, active: 0, waiting: 0 });
    } finally {
      ack.resolve();
      gateway.closeAllConnections();
      gateway.close();
      await gateway.drainAudit();
      await ingress.close();
      await front.close(100);
      await boundary.close();
      for (const socket of connections) socket.destroy();
      relay?.close();
      app.closeAllConnections();
      app.close();
    }
  });

test("a closed caller cannot put APP_ABORTED ahead of a transaction or strand a pipelined owner", async () => {
  const socket = new net.Socket();
  const res = new http.ServerResponse(new http.IncomingMessage(socket));
  const release = Promise.withResolvers<void>();
  const events: string[] = [];
  const work = serveOwnedResponse(res, async () => {
    await release.promise;
    events.push("mutated");
  }, () => assert.fail(), finished => events.push(finished ? "completed" : "aborted"));
  const queued = responseClosed(new http.ServerResponse(new http.IncomingMessage(socket)));
  socket.destroy();
  await queued;
  assert.equal(events.length, 0);
  release.resolve();
  await work;
  assert.deepEqual([...events], ["mutated", "aborted"]);
  await serveOwnedResponse(res, async () => assert.fail("dispatched after close"), () => assert.fail(), () => events.push("closed"));
  assert.deepEqual(events, ["mutated", "aborted", "closed"]);
});
