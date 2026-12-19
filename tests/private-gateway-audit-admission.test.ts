// CR1 acceptance tests for gateway admission, token and continuation rules (contract C-2 to C-5).
// Each test pins a clause that a mutant of the submitted CR1 head broke without failing the existing suite.
// Mutant IDs (Gnn, Wnn) refer to the mutation table in the CR1 acceptance evidence.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { closeSync, fsync, mkdtempSync, rmSync, write } from "node:fs";
import type { IncomingMessage, ServerResponse } from "node:http";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import tls, { type TLSSocket } from "node:tls";
import { encodeReadAudit, openGatewayAudit } from "../lab/defense/private-browser/gateway-audit-writer";
import { createStagingGateway, visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

type Audit = Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0];
type Sample = { tokens: number; active: number; waiting: number };
const ACTIVE = 12;

const tick = () => new Promise<void>(resolve => setImmediate(resolve));
async function until(check: () => boolean, what: string, ms = 5000) {
  const started = performance.now();
  while (!check()) {
    if (performance.now() - started > ms) throw new Error("Timed out waiting for " + what);
    await tick();
  }
}

/** The production writer on a real file, with an fsync gate and an fsync fault injector. */
function gatedWriter(t: TestContext, groupCommit = false) {
  const directory = mkdtempSync(join(tmpdir(), "cr1-r2-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  let paused = false;
  let failNext = false;
  let held: (() => void) | undefined;
  const writer = openGatewayAudit(join(directory, "gateway.jsonl"), encodeReadAudit, {
    groupCommit,
    io: {
      write: (fd, bytes, done) => write(fd, bytes, 0, bytes.length, null, done),
      fsync(fd, done) {
        const run = () => {
          if (!failNext) return fsync(fd, done);
          failNext = false;
          done(Object.assign(new Error("injected fsync fault"), { code: "EIO" }));
        };
        if (paused) held = run;
        else run();
      },
      close: closeSync,
    },
  });
  const acked: Audit[] = [];
  return {
    writer, acked,
    append(event: Audit) {
      const pending = writer.append(event);
      pending.then(() => { acked.push(event); }, () => {});
      return pending;
    },
    pause() { paused = true; },
    isHeld() { return held !== undefined; },
    resume() {
      paused = false;
      const run = held;
      held = undefined;
      run?.();
    },
    failNext() { failNext = true; },
  };
}

function holding(streaming = false) {
  const held = new Map<string, ServerResponse>();
  return {
    held,
    handler(req: IncomingMessage, res: ServerResponse) {
      if (!req.url!.startsWith("/held")) return res.end("ok");
      if (streaming) {
        res.writeHead(200, { "content-length": "2" });
        res.write("a");
      }
      held.set(req.url!, res);
    },
    release(path: string) {
      held.get(path)!.end(streaming ? "b" : "ok");
      held.delete(path);
    },
    releaseAll() {
      for (const path of [...held.keys()]) this.release(path);
    },
  };
}

async function startStaging(options: {
  handler: (req: IncomingMessage, res: ServerResponse) => void;
  visitors?: string[];
  onAudit?: (event: Audit) => void | Promise<void>;
}) {
  const browserTls = syntheticTlsCertificate();
  const ingressTls = syntheticTlsCertificate();
  const gatewayTls = syntheticTlsCertificate();
  const forwarded: string[] = [];
  const ingress = createServer({ ...ingressTls, ca: gatewayTls.cert, requestCert: true, rejectUnauthorized: true }, (req, res) => {
    forwarded.push(req.url!);
    options.handler(req, res);
  });
  ingress.listen(0, "127.0.0.1");
  await once(ingress, "listening");
  const ingressPort = (ingress.address() as { port: number }).port;
  const visitors = options.visitors ?? ["reviewer"];
  const tokens = new Map(visitors.map(visitor => [visitor, randomBytes(32).toString("base64url")]));
  const credentials = visitorCredentials(JSON.stringify(Object.fromEntries(
    [...tokens].map(([visitor, token]) => [visitor, createHash("sha256").update(token).digest("hex")]))));
  const audit: Audit[] = [];
  const samples: Sample[] = [];
  const gateway = createStagingGateway({
    ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials,
    observe: sample => { samples.push(sample); },
    audit: event => {
      audit.push(event);
      return options.onAudit?.(event);
    },
  });
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  const port = (gateway.address() as { port: number }).port;
  const auth = (visitor = visitors[0]) => "Basic " + Buffer.from(visitor + ":" + tokens.get(visitor)).toString("base64");
  const get = (path: string, visitor = visitors[0]) =>
    `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: ${auth(visitor)}\r\nConnection: close\r\n\r\n`;
  function exchange(payload: string) {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: browserTls.cert });
    let data = "";
    const response = new Promise<string>(resolve => {
      const timer = setTimeout(() => socket.destroy(), 10_000);
      socket.setEncoding("utf8").on("data", chunk => { data += chunk; }).on("error", () => {})
        .on("close", () => { clearTimeout(timer); resolve(data); });
      socket.once("secureConnect", () => socket.write(payload));
    });
    return { socket, response, received: () => data };
  }
  const statuses = (data: string) => [...data.matchAll(/HTTP\/1\.1 (\d{3})/g)].map(match => Number(match[1]));
  const kinds = (id: string) => audit.filter(event => event.id === id).map(event => event.kind);
  const count = (kind: Audit["kind"]) => audit.filter(event => event.kind === kind).length;
  return {
    port, audit, samples, forwarded, gateway, get, exchange, statuses, kinds, count,
    async close() {
      gateway.closeAllConnections();
      if (gateway.listening) await new Promise<void>(resolve => gateway.close(() => resolve()));
      ingress.closeAllConnections();
      await new Promise<void>(resolve => ingress.close(() => resolve()));
    },
  };
}

async function saturate(staging: Awaited<ReturnType<typeof startStaging>>, ingress: ReturnType<typeof holding>, prefix: string) {
  const paths = Array.from({ length: ACTIVE }, (_, i) => `/held-${prefix}-${i}`);
  const clients = paths.map(path => staging.exchange(staging.get(path)));
  await until(() => paths.every(path => ingress.held.has(path)), "every admission slot held");
  return { paths, clients };
}

for (const fail of [false, true]) {
  test("grouped authorizations wait for their own fsync before " + (fail ? "503" : "dispatch"), { timeout: 20_000 }, async t => {
    const fifo = gatedWriter(t, true);
    const staging = await startStaging({ handler: holding().handler, onAudit: fifo.append });
    try {
      fifo.pause();
      // An unrelated denial holds the writer while both authorizations arrive.
      const denial = staging.exchange("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      await until(fifo.isHeld, "the denial fsync");
      const clients = ["/one", "/two"].map(path => staging.exchange(staging.get(path)));
      await until(() => staging.count("visitor_authorized") === 2, "both authorizations");
      fifo.resume();
      fifo.pause();
      await until(fifo.isHeld, "the shared authorization fsync");
      assert.deepEqual(staging.statuses(await denial.response), [401]);
      assert.equal(fifo.acked.length, 1);
      assert.equal(staging.forwarded.length, 0);
      assert(clients.every(c => !c.received()));
      if (fail) fifo.failNext();
      fifo.resume();
      for (const client of clients) assert.deepEqual(staging.statuses(await client.response), [fail ? 503 : 200]);
      await until(() => staging.samples.at(-1)?.tokens === 0, "all tokens returned");
      assert.deepEqual(staging.forwarded.sort(), fail ? [] : ["/one", "/two"]);
      assert.equal(fifo.writer.status.failure, fail ? "fsync" : undefined);
      if (fail) assert.equal(fifo.acked.length, 1);
      else {
        assert.deepEqual(fifo.acked, staging.audit);
        for (const { id } of staging.audit.filter(row => row.kind === "visitor_authorized")) {
          assert.deepEqual(staging.kinds(id), ["visitor_authorized", "ingress_response", "delivery_finished"]);
        }
      }
    } finally {
      fifo.resume();
      await staging.close();
      await fifo.writer.close();
    }
  });
}

// Kills G23: a gateway_queued record still awaiting its acknowledgement must count toward MAX_WAITING (C-3).
test("CR1 acceptance K1: pending queue entries count toward the 16-entry wait bound while their records await the FIFO writer", { timeout: 20_000 }, async t => {
  const ingress = holding();
  const fifo = gatedWriter(t);
  const staging = await startStaging({ handler: ingress.handler, visitors: ["first", "second"], onAudit: event => fifo.append(event) });
  try {
    const { clients } = await saturate(staging, ingress, "k1");
    await until(() => fifo.acked.length === ACTIVE, "the saturating authorizations acknowledged");
    // Freeze the 500 ms wait budget. Where fsync is slow (about 60 ms in a Docker Desktop container) the 34 queued
    // records outlast it, and expired waiters would free queue entries before the seventeenth decision.
    t.mock.timers.enable({ apis: ["setTimeout"] });
    fifo.pause();
    const waiters = Array.from({ length: 17 }, (_, i) => staging.exchange(staging.get("/k1-wait-" + i, i < 9 ? "first" : "second")));
    await until(() => staging.count("visitor_authorized") === ACTIVE + 17, "seventeen authorizations queued behind one paused fsync");
    fifo.resume();
    await until(() => staging.count("gateway_queued") + staging.count("gateway_refused") === 17, "every waiter decided", 15_000);
    assert.equal(staging.count("gateway_queued"), 16);
    assert.deepEqual(staging.audit.filter(event => event.kind === "gateway_refused").map(event => event.admissionRefusal), ["queue-full"]);
    assert(Math.max(...staging.samples.map(sample => sample.waiting)) <= 16);
    t.mock.timers.reset();
    ingress.releaseAll();
    await Promise.all([...clients, ...waiters].map(client => client.response));
  } finally {
    fifo.resume();
    await staging.close();
    await fifo.writer.close().catch(() => {});
  }
});

// Kills G24: an entry whose gateway_queued is unacknowledged must not be started by a slot release, or the
// later acknowledgements dispatch more than MAX_ACTIVE reads.
test("CR1 acceptance K2: a terminal acknowledgement ahead of two queue records never admits more than twelve active reads", { timeout: 20_000 }, async t => {
  const ingress = holding(true);
  const fifo = gatedWriter(t);
  const staging = await startStaging({ handler: ingress.handler, onAudit: event => fifo.append(event) });
  try {
    const { paths, clients } = await saturate(staging, ingress, "k2");
    await until(() => clients.every(client => client.received().endsWith("\r\n\r\na")), "every held response streaming");
    fifo.pause();
    const first = staging.exchange(staging.get("/k2-first"));
    const second = staging.exchange(staging.get("/k2-second"));
    await until(() => staging.count("visitor_authorized") === ACTIVE + 2, "both authorizations enqueued");
    ingress.release(paths[0]);
    await until(() => staging.count("delivery_finished") === 1, "the terminal record enqueued behind both authorizations");
    fifo.resume();
    await until(() => staging.forwarded.includes("/k2-first"), "the first waiter dispatched");
    await Promise.all([first.response, second.response]);
    assert(Math.max(...staging.samples.map(sample => sample.active)) <= ACTIVE,
      "active peaked at " + Math.max(...staging.samples.map(sample => sample.active)));
    ingress.releaseAll();
    await Promise.all(clients.map(client => client.response));
  } finally {
    fifo.resume();
    await staging.close();
    await fifo.writer.close().catch(() => {});
  }
});

// Kills G42b: a waiting read cancelled by its own connection keeps its evidence token until gateway_cancelled is durable (C-3, C-4).
test("CR1 acceptance K3: a cancelled waiter holds its token until the cancellation is acknowledged", { timeout: 20_000 }, async t => {
  const ingress = holding();
  const fifo = gatedWriter(t);
  const staging = await startStaging({ handler: ingress.handler, onAudit: event => fifo.append(event) });
  const tokens = () => staging.samples.at(-1)?.tokens;
  try {
    const { clients } = await saturate(staging, ingress, "k3");
    const accepted = once(staging.gateway, "secureConnection");
    const waiter = staging.exchange(staging.get("/k3-wait"));
    const [serverSocket] = await accepted as [TLSSocket];
    await until(() => fifo.acked.some(event => event.kind === "gateway_queued"), "the queue record acknowledged");
    assert.equal(tokens(), ACTIVE + 1);
    fifo.pause();
    const closed = once(serverSocket, "close");
    waiter.socket.destroy();
    await closed;
    await until(() => staging.count("gateway_cancelled") === 1, "the cancellation enqueued");
    await tick();
    assert.equal(tokens(), ACTIVE + 1, "token returned before gateway_cancelled was durable");
    fifo.resume();
    await until(() => tokens() === ACTIVE, "the cancellation acknowledgement to return the token");
    assert(!staging.forwarded.includes("/k3-wait"));
    ingress.releaseAll();
    await Promise.all(clients.map(client => client.response));
  } finally {
    fifo.resume();
    await staging.close();
    await fifo.writer.close().catch(() => {});
  }
});

// Kills G05b: after the writer latches, a waiter started by a released slot needs no new record before dispatch,
// so its continuation must re-read auditHealthy and refuse with 503 without forwarding (C-2, C-5).
test("CR1 acceptance K4: a waiter started after the writer latches is refused without forwarding", { timeout: 20_000 }, async t => {
  const ingress = holding();
  const fifo = gatedWriter(t);
  const staging = await startStaging({ handler: ingress.handler, onAudit: event => fifo.append(event) });
  try {
    const { paths, clients } = await saturate(staging, ingress, "k4");
    const waiter = staging.exchange(staging.get("/k4-wait"));
    await until(() => fifo.acked.some(event => event.kind === "gateway_queued"), "the queue record acknowledged");
    fifo.failNext();
    ingress.release(paths[0]);
    assert.deepEqual(staging.statuses(await waiter.response), [503]);
    assert.equal(fifo.writer.status.failure, "fsync");
    assert(!staging.forwarded.includes("/k4-wait"), "a read was forwarded after the audit latched");
    ingress.releaseAll();
    await Promise.all(clients.map(client => client.response));
  } finally {
    await staging.close();
    await fifo.writer.close().catch(() => {});
  }
});

// Kills G05g: when the wait budget expires after the server socket is destroyed but before its close event,
// the continuation must re-read socket state and record a cancellation, not a refusal.
test("CR1 acceptance K5: a waiter whose socket is already destroyed when its budget expires is recorded as cancelled", { timeout: 20_000 }, async t => {
  const ingress = holding();
  const staging = await startStaging({ handler: ingress.handler });
  try {
    const { clients } = await saturate(staging, ingress, "k5");
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const accepted = once(staging.gateway, "secureConnection");
    const waiter = staging.exchange(staging.get("/k5-wait"));
    const [serverSocket] = await accepted as [TLSSocket];
    await until(() => staging.count("gateway_queued") === 1, "the read waiting");
    const id = staging.audit.find(event => event.kind === "gateway_queued")!.id;
    serverSocket.destroy();
    t.mock.timers.tick(500);
    t.mock.timers.reset();
    await until(() => staging.kinds(id).length === 3, "the waiter's outcome");
    assert.deepEqual(staging.kinds(id), ["visitor_authorized", "gateway_queued", "gateway_cancelled"]);
    await waiter.response;
    ingress.releaseAll();
    await Promise.all(clients.map(client => client.response));
  } finally {
    t.mock.timers.reset();
    await staging.close();
  }
});

// Kills G12b (exhaustion answered 503 without a record). The existing 76-token test destroys the parsed request at
// once and its next request is parsed only after the resume, so an unaudited reply at exhaustion goes unseen.
test("CR1 acceptance K7: a request parsed while all 76 tokens are held gets no reply until a token frees, then an audited 401", { timeout: 20_000 }, async () => {
  const gate = Promise.withResolvers<void>();
  let paused = false;
  const staging = await startStaging({
    handler: (req, res) => res.end("ok"),
    onAudit(event) {
      if (event.kind === "visitor_denied") paused = true;
      if (paused) return gate.promise;
    },
  });
  try {
    const denied = "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + staging.port + "\r\nConnection: close\r\n\r\n";
    for (let i = 0; i < 76; i++) {
      const client = staging.exchange(denied);
      await until(() => staging.audit.length === i + 1, "denied decision " + (i + 1));
      client.socket.destroy();
      await client.response;
    }
    const parsed = once(staging.gateway, "request", { signal: AbortSignal.timeout(5000) });
    const next = staging.exchange(denied);
    await parsed;
    await new Promise(resolve => setTimeout(resolve, 100));
    assert.equal(next.received(), "", "replied without a durable record while tokens were exhausted");
    assert.equal(staging.audit.length, 76);
    gate.resolve();
    paused = false;
    assert.deepEqual(staging.statuses(await next.response), [401]);
    assert.equal(staging.audit.length, 77);
  } finally {
    gate.resolve();
    await staging.close();
  }
});

// Kills G13b: a token released or a decision made on another socket must not start the next pipelined decision on a
// socket whose earlier authorization is still awaiting acknowledgement (C-2 / B2).
test("CR1 acceptance K8: another socket's decision does not start a pipelined decision behind a pending authorization", { timeout: 20_000 }, async () => {
  const gate = Promise.withResolvers<void>();
  let paused = false;
  const staging = await startStaging({
    handler: (req, res) => res.end("ok"),
    onAudit(event) {
      if (event.kind === "visitor_authorized") paused = true;
      if (paused) return gate.promise;
    },
  });
  try {
    const keepAlive = (path: string) => staging.get(path).replace("Connection: close\r\n", "");
    const pipelined = staging.exchange(keepAlive("/first") + staging.get("/second"));
    await until(() => staging.count("visitor_authorized") === 1, "the first authorization enqueued");
    const other = staging.exchange("GET / HTTP/1.1\r\nHost: 127.0.0.1:" + staging.port + "\r\nConnection: close\r\n\r\n");
    await until(() => staging.count("visitor_denied") === 1, "a denial on another socket");
    await tick();
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(staging.count("visitor_authorized"), 1, "the pipelined read was decided before the first authorization settled");
    gate.resolve();
    assert.deepEqual(staging.statuses(await pipelined.response), [200, 200]);
    assert.deepEqual(staging.statuses(await other.response), [401]);
    assert.deepEqual(staging.forwarded, ["/first", "/second"]);
  } finally {
    gate.resolve();
    await staging.close();
  }
});

// Kills G20a: a visitor who leaves mid-stream fires both the response and the socket close watchers; the transition
// guard must keep that to exactly one delivery_reset (B4), and the token must still return once.
// A synchronous sink releases (and unwatches) inside the first close callback, which hides the second; the production
// writer acknowledges later, so both close callbacks run while the reset is pending.
test("CR1 acceptance K10: a response abandoned mid-stream records exactly one delivery_reset", { timeout: 20_000 }, async t => {
  const ingress = holding(true);
  const fifo = gatedWriter(t);
  const staging = await startStaging({ handler: ingress.handler, onAudit: event => fifo.append(event) });
  try {
    const accepted = once(staging.gateway, "secureConnection");
    const client = staging.exchange(staging.get("/held-k10"));
    const [serverSocket] = await accepted as [TLSSocket];
    await until(() => client.received().endsWith("\r\n\r\na"), "the first streamed byte");
    const closed = once(serverSocket, "close");
    client.socket.destroy();
    await closed;
    await until(() => staging.samples.at(-1)?.tokens === 0, "the reset acknowledgement to return the token");
    await new Promise(resolve => setTimeout(resolve, 100));
    const id = staging.audit.find(event => event.kind === "delivery_reset")!.id;
    assert.deepEqual(staging.kinds(id), ["visitor_authorized", "ingress_response", "delivery_reset"]);
    ingress.releaseAll();
  } finally {
    await staging.close();
    await fifo.writer.close().catch(() => {});
  }
});

// Kills G21 and G22: denials and refusals must commit socket closure when their record is enqueued (C-3), so a read
// pipelined behind them is never decided while the 401/4xx acknowledgement is pending. The existing serialization test
// acknowledges synchronously after its resume, which hides both mutants; the production writer always acknowledges later.
test("CR1 acceptance K11: nothing pipelined behind a denial or refusal is decided while its record awaits the writer", { timeout: 20_000 }, async t => {
  for (const [name, first, status] of [["denial", false, 401], ["refusal", true, 400]] as const) {
    await t.test(name, async tt => {
      const fifo = gatedWriter(tt);
      const staging = await startStaging({ handler: (req, res) => res.end("ok"), onAudit: event => fifo.append(event) });
      try {
        const keepAlive = (path: string) => staging.get(path).replace("Connection: close\r\n", "");
        const head = first
          ? keepAlive("/refused").replace("\r\n\r\n", "\r\nContent-Length: 0\r\n\r\n")
          : "GET /denied HTTP/1.1\r\nHost: 127.0.0.1:" + staging.port + "\r\n\r\n";
        const client = staging.exchange(head + staging.get("/behind"));
        assert.deepEqual(staging.statuses(await client.response), [status]);
        await new Promise(resolve => setTimeout(resolve, 50));
        assert.deepEqual(staging.audit.map(event => event.kind), first ? ["visitor_authorized", "gateway_refused"] : ["visitor_denied"]);
        assert.deepEqual(staging.forwarded, []);
      } finally {
        await staging.close();
        await fifo.writer.close().catch(() => {});
      }
    });
  }
});

// Kills G49: an earlier response on the socket commits to closing while a later authorization is still pending.
// The authorization continuation must re-check the closure marker before dispatch (C-2 / B2). The existing
// "rechecks an earlier response" test only reaches handle()'s closing check, because its later read arrives after the closure.
test("CR1 acceptance K12: an authorization acknowledged after an earlier same-socket response failed is cancelled, not forwarded", { timeout: 20_000 }, async () => {
  const held = new Map<string, ServerResponse>();
  const gate = Promise.withResolvers<void>();
  let authorizations = 0;
  let paused = false;
  const staging = await startStaging({
    handler: (req, res) => { if (req.url === "/earlier") held.set(req.url, res); else res.end("ok"); },
    onAudit(event) {
      if (event.kind === "visitor_authorized" && ++authorizations === 2) paused = true;
      if (paused) return gate.promise;
    },
  });
  try {
    const keepAlive = (path: string) => staging.get(path).replace("Connection: close\r\n", "");
    const client = staging.exchange(keepAlive("/earlier"));
    await until(() => held.has("/earlier"), "the earlier read at the ingress");
    client.socket.write(staging.get("/behind"));
    await until(() => authorizations === 2, "the later authorization enqueued");
    held.get("/earlier")!.socket!.destroy();
    await until(() => staging.count("upstream_failure") === 1, "the earlier failure enqueued behind the later authorization");
    paused = false;
    gate.resolve();
    assert.deepEqual(staging.statuses(await client.response), [502]);
    const behind = staging.audit.filter(event => event.kind === "visitor_authorized")[1].id;
    assert.deepEqual(staging.kinds(behind), ["visitor_authorized", "gateway_cancelled"]);
    assert.equal(staging.audit.find(event => event.id === behind && event.kind === "gateway_cancelled")!.cancellation, "earlier-response-failed");
    assert.deepEqual(staging.forwarded, ["/earlier"]);
  } finally {
    gate.resolve();
    await staging.close();
  }
});

// Kills G50: a waiter whose earlier same-socket response has committed to closing (its upstream_failure is still
// awaiting the writer) is started by another slot's terminal acknowledgement. The waiter's continuation must re-check
// the closure marker and cancel instead of dispatching (C-2 / B2).
test("CR1 acceptance K14: a waiter started while its earlier same-socket failure awaits acknowledgement is cancelled, not forwarded", { timeout: 20_000 }, async t => {
  const held = new Map<string, ServerResponse>();
  const fifo = gatedWriter(t);
  const staging = await startStaging({
    handler(req, res) {
      if (req.url!.startsWith("/s-")) {
        res.writeHead(200, { "content-length": "2" });
        res.write("a");
        held.set(req.url!, res);
      } else if (req.url!.startsWith("/held")) held.set(req.url!, res);
      else res.end("ok");
    },
    onAudit: event => fifo.append(event),
  });
  try {
    const others = Array.from({ length: 10 }, (_, i) => staging.exchange(staging.get("/held-k14-" + i)));
    const streaming = staging.exchange(staging.get("/s-k14"));
    await until(() => held.size === 11 && streaming.received().endsWith("\r\n\r\na"), "eleven slots held, one streaming");
    const keepAlive = (path: string) => staging.get(path).replace("Connection: close\r\n", "");
    const shared = staging.exchange(keepAlive("/held-a") + staging.get("/w"));
    await until(() => held.has("/held-a") && fifo.acked.some(event => event.kind === "gateway_queued"), "the shared socket's waiter queued");
    fifo.pause();
    held.get("/s-k14")!.end("b");
    await until(() => staging.count("delivery_finished") === 1, "the streaming slot's terminal record enqueued");
    held.get("/held-a")!.socket!.destroy();
    await until(() => staging.count("upstream_failure") === 1, "the shared socket's failure enqueued");
    fifo.resume();
    assert.deepEqual(staging.statuses(await shared.response), [502]);
    const wait = staging.audit.find(event => event.kind === "gateway_queued")!.id;
    assert.deepEqual(staging.kinds(wait), ["visitor_authorized", "gateway_queued", "gateway_cancelled"]);
    assert.equal(staging.audit.find(event => event.id === wait && event.kind === "gateway_cancelled")!.cancellation, "earlier-response-failed");
    assert(!staging.forwarded.includes("/w"), "the waiter was forwarded behind a failed response");
    for (const [path, res] of held) if (path !== "/held-a" && path !== "/s-k14") res.end("ok");
    await Promise.all([...others, streaming].map(client => client.response));
  } finally {
    fifo.resume();
    await staging.close();
    await fifo.writer.close().catch(() => {});
  }
});

// Kills G56: when the failed response's own slot goes to an earlier waiter, the same-socket waiter must still be
// cancelled and attributed to the earlier failed response, not to the later connection close.
test("CR1 acceptance K15: a same-socket waiter behind a failed response is attributed to it even when another waiter takes the slot", { timeout: 20_000 }, async () => {
  const held = new Map<string, ServerResponse>();
  const staging = await startStaging({
    handler(req, res) { if (req.url!.startsWith("/held")) held.set(req.url!, res); else res.end("ok"); },
  });
  try {
    const others = Array.from({ length: 11 }, (_, i) => staging.exchange(staging.get("/held-k15-" + i)));
    await until(() => held.size === 11, "eleven slots held");
    const keepAlive = (path: string) => staging.get(path).replace("Connection: close\r\n", "");
    const shared = staging.exchange(keepAlive("/held-a"));
    await until(() => held.has("/held-a"), "the shared socket's read held");
    const first = staging.exchange(staging.get("/first-waiter"));
    await until(() => staging.count("gateway_queued") === 1, "an earlier waiter on another socket");
    shared.socket.write(staging.get("/w"));
    await until(() => staging.count("gateway_queued") === 2, "the shared socket's waiter");
    const wait = staging.audit.filter(event => event.kind === "gateway_queued")[1].id;
    held.get("/held-a")!.socket!.destroy();
    assert.deepEqual(staging.statuses(await shared.response), [502]);
    await until(() => staging.kinds(wait).length === 3, "the shared socket's waiter outcome");
    assert.equal(staging.audit.find(event => event.id === wait && event.kind === "gateway_cancelled")?.cancellation, "earlier-response-failed");
    await first.response;
    for (const [path, res] of held) if (path !== "/held-a") res.end("ok");
    await Promise.all(others.map(client => client.response));
  } finally {
    await staging.close();
  }
});

// Kills G64: the listener closes while an authorization awaits the writer. The admission continuation must re-read
// server.listening (C-2) and refuse with "shutdown" instead of forwarding.
test("CR1 acceptance K16: an authorization acknowledged after the listener closed is refused for shutdown, not forwarded", { timeout: 20_000 }, async () => {
  const gate = Promise.withResolvers<void>();
  let paused = false;
  const staging = await startStaging({
    handler: (req, res) => res.end("ok"),
    onAudit(event) {
      if (event.kind === "visitor_authorized") paused = true;
      if (paused) return gate.promise;
    },
  });
  try {
    const client = staging.exchange(staging.get("/late-shutdown"));
    await until(() => staging.count("visitor_authorized") === 1, "the authorization enqueued");
    const closed = new Promise<void>(resolve => staging.gateway.close(() => resolve()));
    gate.resolve();
    assert.deepEqual(staging.statuses(await client.response), [503]);
    await closed;
    assert.deepEqual(staging.audit.map(event => event.admissionRefusal ?? event.kind), ["visitor_authorized", "shutdown"]);
    assert.deepEqual(staging.forwarded, []);
  } finally {
    gate.resolve();
    await staging.close();
  }
});

// Kills G53: the baseline Atomics.wait stall test, kept alongside its paused-writer port. A synchronous sink stall
// still occurs in-process (GC, CPU starvation); a waiter started after its budget must be refused.
test("CR1 acceptance K6: baseline synchronous-stall test: a read started after its wait budget is refused", { timeout: 20_000 }, async () => {
  const ingress = holding();
  let blockNextDelivery = false;
  const staging = await startStaging({
    handler: ingress.handler,
    onAudit(event) {
      if (blockNextDelivery && event.kind === "delivery_finished") {
        blockNextDelivery = false;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 750);
      }
    },
  });
  try {
    const { paths, clients } = await saturate(staging, ingress, "k6");
    const waiter = staging.exchange(staging.get("/late"));
    await until(() => staging.count("gateway_queued") === 1, "the read waiting");
    blockNextDelivery = true;
    ingress.release(paths[0]);
    assert.deepEqual(staging.statuses(await waiter.response), [503]);
    const refusal = staging.audit.find(event => event.kind === "gateway_refused")!;
    assert.equal(refusal.admissionRefusal, "queue-deadline");
    assert.deepEqual(staging.kinds(refusal.id), ["visitor_authorized", "gateway_queued", "gateway_refused"]);
    assert(!staging.forwarded.includes("/late"));
    ingress.releaseAll();
    await Promise.all(clients.map(client => client.response));
  } finally {
    await staging.close();
  }
});
