import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { closeSync, existsSync, fsyncSync, mkdtempSync, readFileSync, rmSync, writeSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import type { FiniteScope } from "../defense/core/finite-scope";
import { Collector } from "../lab/defense/collector";
import { finiteConcurrency, type FiniteConcurrencyInput } from "../lab/defense/private-browser/finite-concurrency";
import { finiteProfile } from "../lab/defense/private-browser/finite-profile";
import { openGatewayAudit } from "../lab/defense/private-browser/gateway-audit-writer";
import { createPrivateBrowserIngress, MAX_IN_FLIGHT, RECEIPT_HEADER, runLedger } from "../lab/defense/private-browser/ingress";
import { createStagingGateway, type AuditEvent } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const tiny = () => ({
  gatewayConnections: 4, gatewayActive: 1, gatewayWaiting: 2, gatewayWaitingPerVisitor: 1, gatewayPipelined: 1,
  ingressConnections: 2, ingressInFlight: 1, ingressReadSockets: 1, auditRecords: 8, auditBytes: 1024, auditGroup: 2,
});

test("finite defaults match the existing gateway, ingress, pool and writer", () => {
  const original = finiteConcurrency();
  assert.deepEqual(original, {
    gatewayConnections: 48, gatewayActive: 12, gatewayWaiting: 16, gatewayWaitingPerVisitor: 12,
    gatewayPipelined: 8, gatewayTokens: 76, gatewayMtlsSockets: 12, ingressConnections: 32,
    ingressInFlight: 16, ingressReadSockets: 16, auditRecords: 88, auditBytes: 32768, auditGroup: 16, auditFlushMs: 0,
  });
  assert.equal(MAX_IN_FLIGHT, 16);
  assert.deepEqual(finiteConcurrency({}), original);
  assert(Object.isFrozen(original));
  const input = tiny();
  const config = finiteConcurrency(input);
  input.gatewayActive = 2;
  assert(Object.isFrozen(config));
  assert.deepEqual(config, { ...tiny(), gatewayTokens: 7, gatewayMtlsSockets: 1, auditFlushMs: 0 });
  assert.deepEqual(finiteConcurrency(config), config);
  assert.equal(finiteConcurrency({ gatewayWaiting: 0 }).gatewayWaitingPerVisitor, 0);
  assert.equal(finiteConcurrency({ gatewayWaiting: 2 }).gatewayWaitingPerVisitor, 2);
  const wider = finiteConcurrency({
    gatewayConnections: 96, gatewayActive: 48, gatewayWaiting: 32, ingressConnections: 128,
    ingressInFlight: 64, ingressReadSockets: 64, auditRecords: 224, auditGroup: 32, auditBytes: 65536,
  });
  assert.equal(wider.gatewayWaitingPerVisitor, 12);
  assert.equal(wider.gatewayTokens, 176);
});

test("the document audit window defaults to zero and preserves explicit delays across validation", () => {
  assert.equal(finiteProfile({ family: "documents" }).concurrency.auditFlushMs, 0);
  assert.equal(finiteProfile({ family: "documents", concurrency: { auditGroup: 8 } }).concurrency.auditFlushMs, 0);
  assert.equal(finiteProfile({ family: "documents", concurrency: { auditGroup: 1 } }).concurrency.auditFlushMs, 0);
  assert.equal(finiteProfile({ family: "credited" }).concurrency.auditFlushMs, 0);
  for (const auditFlushMs of [0, 1, 2, 3, 4, 5]) {
    const concurrency = { auditFlushMs };
    const profile = finiteProfile({ family: "documents", concurrency });
    concurrency.auditFlushMs = 6;
    assert.equal(profile.concurrency.auditFlushMs, auditFlushMs);
    assert.deepEqual(finiteProfile(profile), profile);
  }
});

test("startup accepts only complete, bounded, internally consistent data fields", () => {
  let getterRead = false;
  const malformed: unknown[] = [
    null, false, "16", [], new Date(), new Proxy({}, {}), Object.create({ gatewayActive: 1 }),
    { unexpected: 1 }, { [Symbol("active")]: 1 }, { deadlineMs: 20000 }, { gatewayActive: undefined },
    Object.defineProperty({}, "gatewayActive", { value: 1 }),
    { get gatewayActive() { getterRead = true; return 1; } },
    { gatewayConnections: 0 }, { gatewayTokens: 77 }, { gatewayPipelined: 9 }, { gatewayWaitingPerVisitor: 13 },
    { gatewayWaiting: 1, gatewayWaitingPerVisitor: 2 }, { gatewayWaiting: 0, gatewayWaitingPerVisitor: 1 },
    { gatewayConnections: 8 }, { gatewayWaiting: 49 }, { gatewayMtlsSockets: 11 }, { gatewayMtlsSockets: 33 },
    { ingressConnections: 15 }, { ingressInFlight: 11 }, { ingressReadSockets: 15 }, { ingressReadSockets: 513 },
    { auditRecords: 87 }, { auditBytes: 8191 }, { auditGroup: 89 }, { auditBytes: 1048577 }, { auditFlushMs: 6 },
  ];
  for (const key of Object.keys(finiteConcurrency())) {
    for (const value of [NaN, Infinity, -1, 1.5, 2 ** 53, "1", true, null]) malformed.push({ [key]: value });
  }
  for (const input of malformed) {
    assert.throws(() => finiteConcurrency(input as FiniteConcurrencyInput), /Invalid finite concurrency/);
  }
  assert.equal(getterRead, false);
});

function auditFile(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), "private-finite-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return join(dir, "audit.jsonl");
}

test("invalid allocations fail at construction, before opening files, sockets or pools", t => {
  const path = auditFile(t);
  const concurrency = { gatewayActive: 0 };
  const tls = { cert: "", ca: "", key: "" };
  assert.throws(() => openGatewayAudit(path, String, { concurrency }), /finite concurrency/);
  assert.throws(() => openGatewayAudit(path, String, { concurrency: { auditFlushMs: 6 } }), /finite concurrency/);
  assert.throws(() => openGatewayAudit(path, String, { concurrency: tiny(), deadlineMs: 10001 }), /audit deadline/);
  assert.equal(existsSync(path), false);
  assert.throws(() => createStagingGateway({
    concurrency, browserTls: tls, ingressTls: tls, ingressPort: 1, credentials: new Map(), audit() {},
  }), /finite concurrency/);
  assert.throws(() => createPrivateBrowserIngress({
    concurrency, port: 1, planePort: 2, tls, ledger: runLedger(new Collector(null), randomUUID()), assets: new Set(),
  }), /finite concurrency/);
});

for (const [groupCommit, auditGroup, auditFlushMs] of [[true, 2, 0], [false, 2, 0], [true, 1, 5], [false, 2, 5]] as const) {
  test(`immediate writer with groupCommit ${groupCommit}, cap ${auditGroup} and ${auditFlushMs} ms`, async t => {
    const path = auditFile(t);
    const chunks: string[] = [];
    const input: FiniteConcurrencyInput = { ...tiny(), auditGroup, auditFlushMs };
    const writer = openGatewayAudit(path, (row: string) => row, {
      groupCommit, concurrency: input,
      io: {
        write(fd, bytes, done) {
          chunks.push(bytes.toString());
          done(null, writeSync(fd, bytes));
        },
        fsync(fd, done) { fsyncSync(fd); setImmediate(() => done(null)); },
        close: closeSync,
      },
    });
    input.auditGroup = 1;
    const acks: string[] = [];
    const pending = [..."abcd"].map(row => writer.append(row).then(() => { acks.push(row); }));
    assert.deepEqual(chunks, ["a"]);
    assert.deepEqual(acks, []);
    assert.equal(writer.status.records, 4);
    await Promise.all([...pending, writer.close()]);
    assert.deepEqual(chunks, groupCommit && auditGroup > 1 ? ["a", "bc", "d"] : [..."abcd"]);
    assert.deepEqual(acks, [..."abcd"]);
    assert.equal(readFileSync(path, "utf8"), "abcd");
  });
}

for (const byBytes of [false, true]) {
  test("configured audit " + (byBytes ? "bytes" : "records") + " includes outstanding writes", async t => {
    const writer = openGatewayAudit(auditFile(t), (row: string) => row, { concurrency: tiny(), groupCommit: true });
    const pending = byBytes ? [writer.append("x".repeat(1024))] : Array.from({ length: 8 }, () => writer.append("x"));
    assert.equal(writer.status.failure, undefined);
    pending.push(writer.append("x"));
    await Promise.all(pending.map(row => assert.rejects(row, /bound/)));
    await writer.close();
    assert.equal(writer.status.failure, "bound");
  });
}

const loopback = "127.0.0.1";
const browser = syntheticTlsCertificate();
const gateway = syntheticTlsCertificate();
const server = syntheticTlsCertificate();
const address = (listener: http.Server | https.Server) => (listener.address() as AddressInfo).port;
const timeout = { timeout: 15_000 };

function pending() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

function read(port: number, path: string, tls: https.RequestOptions) {
  const stop = new AbortController();
  let headers = false;
  const result = new Promise<{ status: number; data: string }>((resolve, reject) => {
    const req = https.get({ host: loopback, port, path, agent: false, minVersion: "TLSv1.3", signal: stop.signal, ...tls }, res => {
      headers = true;
      const data: Buffer[] = [];
      res.on("data", (chunk: Buffer) => data.push(chunk));
      res.once("error", reject);
      res.once("end", () => resolve({ status: res.statusCode!, data: Buffer.concat(data).toString() }));
    });
    req.once("error", reject);
  });
  return { result, headers: () => headers, abort: () => stop.abort() };
}

async function startGateway(t: TestContext, options: {
  serve: http.RequestListener;
  finiteScope?: FiniteScope;
  audit?: (event: AuditEvent) => void | Promise<void>;
  beforeFormRelease?: (receipt: string) => Promise<void>;
}) {
  const upstream = https.createServer({
    ...server, ca: gateway.cert, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3",
  }, options.serve).listen(0, loopback);
  await once(upstream, "listening");
  const password = randomBytes(32).toString("base64url");
  const events: AuditEvent[] = [];
  const input = tiny();
  const listener = createStagingGateway({
    ingressPort: address(upstream), ingressTls: { ...gateway, ca: server.cert }, browserTls: browser,
    credentials: new Map([["one", createHash("sha256").update(password).digest()]]),
    concurrency: input, beforeFormRelease: options.beforeFormRelease, finiteScope: options.finiteScope,
    audit(event) { events.push(event); return options.audit?.(event); },
  });
  input.gatewayActive = 3;
  assert.equal(listener.maxConnections, 4);
  listener.listen(0, loopback);
  await once(listener, "listening");
  t.after(async () => {
    listener.closeAllConnections();
    upstream.closeAllConnections();
    await Promise.all([listener, upstream].map(s => new Promise<void>(resolve => s.close(() => resolve()))));
  });
  return {
    events, listener,
    get: (path: string) => read(address(listener), path, { ca: browser.cert, auth: "one:" + password }),
  };
}

test("an exact startup scope refusal is audited before queueing or dispatch", timeout, async t => {
  const reads = ["/"];
  const forwarded: string[] = [];
  const s = await startGateway(t, {
    finiteScope: { reads },
    serve(req, res) { forwarded.push(req.url!); res.end("ok"); },
  });
  reads.push("/gizlilik");
  assert.equal((await s.get("/gizlilik").result).status, 403);
  assert.equal((await s.get("/?x=1").result).status, 403);
  assert.equal((await s.get("/").result).status, 200);
  await s.listener.drainAudit();
  assert.deepEqual(forwarded, ["/"]);
  assert.equal(s.events.filter(e => e.kind === "gateway_refused" && e.status === 403 && e.admissionRefusal === "finite-scope").length, 2);
});

test("one active slot survives the terminal ACK wait and the visitor cannot claim a second queue share", timeout, async t => {
  const gate = pending();
  const first = pending();
  const s = await startGateway(t, {
    serve(_req, res) { res.end("ok"); },
    audit(event) {
      if (event.kind === "delivery_finished") {
        first.release();
        return gate.promise;
      }
      if (event.admissionRefusal === "visitor-wait-limit") gate.release();
    },
  });
  try {
    assert.equal((await s.get("/").result).status, 200);
    await first.promise;
    const rest = await Promise.all([s.get("/").result, s.get("/").result]);
    assert.deepEqual(rest.map(r => r.status).sort(), [200, 503]);
    assert.equal(s.events.filter(e => e.kind === "gateway_queued").length, 1);
    assert.equal(s.events.filter(e => e.admissionRefusal === "visitor-wait-limit").length, 1);
    await s.listener.drainAudit();
  } finally { gate.release(); }
});

test("ingress stops before a second reservation while the configured flight slot is occupied", timeout, async t => {
  const held = pending();
  const started = pending();
  const plane = http.createServer((_req, res) => {
    started.release();
    void held.promise.then(() => res.end("ok"));
  }).listen(0, loopback);
  await once(plane, "listening");
  const probe = http.createServer().listen(0, loopback);
  await once(probe, "listening");
  const port = address(probe);
  await new Promise<void>(resolve => probe.close(() => resolve()));
  const collector = new Collector(null);
  const reads = ["/"];
  const ingress = createPrivateBrowserIngress({
    port, planePort: address(plane), tls: { ...server, ca: gateway.cert }, ledger: runLedger(collector, randomUUID()),
    assets: new Set(), concurrency: tiny(), finiteScope: { reads },
  });
  t.after(async () => { held.release(); await ingress.close(); plane.closeAllConnections(); plane.close(); });
  await ingress.listen();
  reads.push("/gizlilik");
  assert.equal((await read(port, "/gizlilik", { ...gateway, ca: server.cert }).result).status, 403);
  assert.equal(ingress.counts().httpRefusals, 1);
  assert.equal(collector.size, 0);
  const get = () => read(port, "/", { ...gateway, ca: server.cert }).result;
  const first = get();
  await started.promise;
  assert.equal((await get()).status, 503);
  assert.equal(ingress.counts().busyRefusals, 1);
  assert.equal(collector.size, 1);
  held.release();
  assert.equal((await first).status, 200);
});

test("a complete form waits for its metadata ACK and its own enrollment disposition before headers", timeout, async t => {
  const receipt = randomUUID() + ".r1";
  const recorded = pending();
  const metadata = pending();
  const disposition = pending();
  const allow = pending();
  const body = "f".repeat(128 * 1024);
  const seen: string[] = [];
  const s = await startGateway(t, {
    serve(_req, res) { res.setHeader(RECEIPT_HEADER, receipt); res.end(body); },
    audit(event) {
      if (event.kind === "ingress_response") {
        recorded.release();
        return metadata.promise;
      }
    },
    beforeFormRelease(value) { seen.push(value); disposition.release(); return allow.promise; },
  });
  try {
    const form = s.get("/test-talep-et?hizmet=web");
    await recorded.promise;
    assert.equal(form.headers(), false);
    assert.deepEqual(seen, []);
    metadata.release();
    await disposition.promise;
    assert.deepEqual(seen, [receipt]);
    assert.equal(form.headers(), false);
    allow.release();
    assert.deepEqual(await form.result, { status: 200, data: body });
    await s.listener.drainAudit();
    assert.deepEqual(s.events.map(e => e.kind), ["visitor_authorized", "ingress_response", "delivery_finished"]);
  } finally { metadata.release(); allow.release(); }
});

test("a failed disposition, missing receipt or oversized render cannot release form content", timeout, async t => {
  const seen: string[] = [];
  const receipt = randomUUID() + ".r1";
  const s = await startGateway(t, {
    serve(req, res) {
      if (req.url !== "/test-talep-et?hizmet=network") res.setHeader(RECEIPT_HEADER, receipt);
      if (req.url === "/test-talep-et?hizmet=unsure") res.statusCode = 403;
      res.end(req.url === "/test-talep-et?hizmet=web" ? "x".repeat(1_048_577) : "render");
    },
    async beforeFormRelease(value) { seen.push(value); throw new Error("owner unavailable"); },
  });
  for (const route of ["/test-talep-et", "/test-talep-et?hizmet=network", "/test-talep-et?hizmet=web"]) {
    assert.deepEqual(await s.get(route).result, { status: 502, data: "" });
  }
  assert.deepEqual(await s.get("/test-talep-et?hizmet=unsure").result, { status: 403, data: "render" });
  assert.deepEqual(await s.get("/").result, { status: 200, data: "render" });
  await s.listener.drainAudit();
  assert.deepEqual(seen, [receipt]);
  assert.equal(s.events.filter(e => e.kind === "delivery_reset").length, 2);
  assert.equal(s.events.filter(e => e.kind === "upstream_failure").length, 1);
});

test("a disconnect drains the gateway before the owner answers and a late disposition cannot send", timeout, async t => {
  const entered = pending();
  const allow = pending();
  const s = await startGateway(t, {
    serve(_req, res) { res.setHeader(RECEIPT_HEADER, randomUUID() + ".r1"); res.end("render"); },
    beforeFormRelease() { entered.release(); return allow.promise; },
  });
  const form = s.get("/test-talep-et");
  const aborted = assert.rejects(form.result, { name: "AbortError" });
  try {
    await entered.promise;
    form.abort();
    await aborted;
    await s.listener.drainAudit();
  } finally { allow.release(); }
  await new Promise<void>(resolve => setImmediate(resolve));
  assert.equal(form.headers(), false);
  assert.deepEqual(s.events.map(e => e.kind), ["visitor_authorized", "ingress_response", "delivery_reset"]);
});
