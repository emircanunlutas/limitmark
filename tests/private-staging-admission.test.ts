import assert from "node:assert/strict";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { channel } from "node:diagnostics_channel";
import { once } from "node:events";
import type { IncomingMessage, ServerResponse } from "node:http";
import { Agent, createServer, request } from "node:https";
import { test } from "node:test";
import tls, { type TLSSocket } from "node:tls";
import { createStagingGateway, visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

// These tests pin the admission and pooled mTLS bounds by their audit outcome rather than by elapsed time.
type Audit = Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0];
const ACTIVE = 12;
const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

async function until(check: () => boolean, what: string, ms = 5000) {
  const started = Date.now();
  while (!check()) {
    if (Date.now() - started > ms) throw new Error("Timed out waiting for " + what);
    await sleep(5);
  }
}

/** Holds `/held*` responses until released and answers everything else at once. */
function holding() {
  const held = new Map<string, ServerResponse>();
  return {
    held,
    handler(req: IncomingMessage, res: ServerResponse) {
      if (req.url!.startsWith("/held")) held.set(req.url!, res);
      else res.end("ok");
    },
    release(path: string) {
      held.get(path)!.end("ok");
      held.delete(path);
    },
    releaseAll() {
      for (const path of [...held.keys()]) this.release(path);
    },
  };
}

async function startStaging(options: {
  handler: (req: IncomingMessage, res: ServerResponse) => void;
  concurrency?: Parameters<typeof createStagingGateway>[0]["concurrency"];
  visitors?: string[];
  inquiryOrigin?: string;
  onAudit?: (event: Audit) => void | Promise<void>;
  observe?: Parameters<typeof createStagingGateway>[0]["observe"];
}) {
  const browserTls = syntheticTlsCertificate();
  const ingressTls = syntheticTlsCertificate();
  const gatewayTls = syntheticTlsCertificate();
  // The TLS facts are read when each request arrives: a closed socket no longer reports them.
  const forwarded: { url: string; method: string; socket: TLSSocket; authorized: boolean; resumed: boolean; fingerprint?: string }[] = [];
  let open = 0, peakOpen = 0;
  // The ingress keeps idle connections far longer than the gateway pool, so only the gateway can retire them in these tests.
  const ingress = createServer({
    ...ingressTls, ca: gatewayTls.cert, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3", keepAliveTimeout: 60_000,
  }, (req, res) => {
    const socket = req.socket as TLSSocket;
    forwarded.push({
      url: req.url!, method: req.method!, socket, authorized: socket.authorized, resumed: socket.isSessionReused(),
      fingerprint: socket.getPeerCertificate().fingerprint256,
    });
    options.handler(req, res);
  });
  ingress.on("secureConnection", socket => {
    peakOpen = Math.max(peakOpen, ++open);
    socket.once("close", () => { open--; });
  });
  ingress.listen(0, "127.0.0.1");
  await once(ingress, "listening");
  const ingressPort = (ingress.address() as { port: number }).port;
  const visitors = options.visitors ?? ["reviewer"];
  const tokens = new Map(visitors.map(visitor => [visitor, randomBytes(32).toString("base64url")]));
  const credentials = visitorCredentials(JSON.stringify(Object.fromEntries(
    [...tokens].map(([visitor, token]) => [visitor, createHash("sha256").update(token).digest("hex")]))));
  const audit: Audit[] = [];
  const gateway = createStagingGateway({
    ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials, inquiryOrigin: options.inquiryOrigin,
    concurrency: options.concurrency, observe: options.observe,
    audit: event => {
      audit.push(event);
      return options.onAudit?.(event);
    },
  });
  gateway.listen(0, "127.0.0.1");
  await once(gateway, "listening");
  const port = (gateway.address() as { port: number }).port;
  const auth = (visitor = visitors[0]) => "Basic " + Buffer.from(visitor + ":" + tokens.get(visitor)).toString("base64");
  const get = (path: string, { visitor = visitors[0], close = true } = {}) =>
    `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: ${auth(visitor)}\r\n${close ? "Connection: close\r\n" : ""}\r\n`;
  function raw(payload: string) {
    return new Promise<string>(resolve => {
      const socket = tls.connect({ host: "127.0.0.1", port, ca: browserTls.cert });
      let data = "";
      const timer = setTimeout(() => socket.destroy(), 10_000);
      socket.setEncoding("utf8").on("data", chunk => { data += chunk; }).on("error", () => {})
        .on("close", () => { clearTimeout(timer); resolve(data); });
      socket.once("secureConnect", () => socket.write(payload));
    });
  }
  const statuses = (data: string) => [...data.matchAll(/HTTP\/1\.1 (\d{3})/g)].map(match => Number(match[1]));
  const kinds = (id: string) => audit.filter(event => event.id === id).map(event => event.kind);
  const queued = () => audit.filter(event => event.kind === "gateway_queued");
  async function saturate(prefix: string, handler: ReturnType<typeof holding>) {
    const paths = Array.from({ length: ACTIVE }, (_, i) => `/held-${prefix}-${i}`);
    const responses = paths.map(path => raw(get(path)));
    await until(() => paths.every(path => handler.held.has(path)), "every admission slot held");
    return { paths, responses };
  }
  return {
    port, audit, forwarded, get, raw, statuses, kinds, queued, auth, saturate, gateway,
    browserCa: browserTls.cert,
    gatewayFingerprint: new X509Certificate(gatewayTls.cert).fingerprint256,
    ingressSockets: () => ({ open, peakOpen }),
    resetPeak: () => { peakOpen = open; },
    async close() {
      gateway.closeAllConnections();
      if (gateway.listening) await new Promise<void>(resolve => gateway.close(() => resolve()));
      ingress.closeAllConnections();
      await new Promise<void>(resolve => ingress.close(() => resolve()));
    },
  };
}

test("private staging admission refuses waits beyond the queue and visitor bounds and drains waiting reads in arrival order", async () => {
  const ingress = holding();
  const staging = await startStaging({ handler: ingress.handler, visitors: ["first", "second"] });
  try {
    for (const round of [1, 2]) {
      const { paths, responses } = await staging.saturate(String(round), ingress);
      const before = staging.queued().length;
      const waiting: Promise<string>[] = [];
      const enqueue = async (path: string, visitor: string) => {
        waiting.push(staging.raw(staging.get(path, { visitor })));
        const expected = before + waiting.length;
        await until(() => staging.queued().length === expected, path + " waiting");
      };
      for (let i = 0; i < 12; i++) await enqueue(`/wait-${round}-first-${i}`, "first");
      const overVisitor = await staging.raw(staging.get(`/over-visitor-${round}`, { visitor: "first" }));
      for (let i = 0; i < 4; i++) await enqueue(`/wait-${round}-second-${i}`, "second");
      const overQueue = await staging.raw(staging.get(`/over-queue-${round}`, { visitor: "second" }));
      for (const refused of [overVisitor, overQueue]) {
        assert.deepEqual(staging.statuses(refused), [503]);
        assert.match(refused, /retry-after: 1/i);
      }
      // One circulating slot admits every waiting read, strictly in arrival order.
      ingress.release(paths[0]);
      assert.deepEqual((await Promise.all(waiting)).map(staging.statuses), Array(16).fill([200]));
      assert.deepEqual(staging.forwarded.map(entry => entry.url).filter(url => url.startsWith(`/wait-${round}-`)), [
        ...Array.from({ length: 12 }, (_, i) => `/wait-${round}-first-${i}`),
        ...Array.from({ length: 4 }, (_, i) => `/wait-${round}-second-${i}`),
      ]);
      ingress.releaseAll();
      await Promise.all(responses);
    }
    const refusals = staging.audit.filter(event => event.kind === "gateway_refused");
    assert.deepEqual(refusals.map(event => event.admissionRefusal), ["visitor-wait-limit", "queue-full", "visitor-wait-limit", "queue-full"]);
    for (const refusal of refusals) assert.deepEqual(staging.kinds(refusal.id), ["visitor_authorized", "gateway_refused"]);
    assert(!staging.forwarded.some(entry => entry.url.startsWith("/over-")));
  } finally {
    await staging.close();
  }
});

test("private staging admission lets only one read wait per connection and never queues an inquiry", async () => {
  const ingress = holding();
  const origin = "https://127.0.0.1:1";
  const staging = await startStaging({ handler: ingress.handler, inquiryOrigin: origin });
  try {
    const { paths, responses } = await staging.saturate("pipelined", ingress);
    const pipelined = staging.raw(staging.get("/first", { close: false }) + staging.get("/second", { close: false }));
    await until(() => staging.audit.some(event => event.admissionRefusal === "socket-busy"), "the pipelined read refused");
    const body = "name=x";
    const post = await staging.raw(`POST /api/public-inquiries HTTP/1.1\r\nHost: 127.0.0.1:${staging.port}\r\n`
      + `Authorization: ${staging.auth()}\r\nOrigin: ${origin}\r\nContent-Type: application/x-www-form-urlencoded\r\n`
      + `Content-Length: ${body.length}\r\n\r\n${body}`);
    assert.deepEqual(staging.statuses(post), [503]);
    ingress.release(paths[0]);
    assert.deepEqual(staging.statuses(await pipelined), [200, 503]);
    ingress.releaseAll();
    await Promise.all(responses);
    assert.deepEqual(staging.forwarded.filter(entry => entry.url === "/second" || entry.method === "POST"), []);
    const refusals = staging.audit.filter(event => event.kind === "gateway_refused");
    assert.deepEqual(refusals.map(event => event.admissionRefusal).sort(), ["post-busy", "socket-busy"]);
    for (const refusal of refusals) assert.deepEqual(staging.kinds(refusal.id), ["visitor_authorized", "gateway_refused"]);
  } finally {
    await staging.close();
  }
});

test("private staging admission refuses a read whose wait outlived its budget during a paused audit acknowledgement", async () => {
  const ingress = holding();
  const delivery = Promise.withResolvers<void>();
  let blockNextDelivery = false;
  let writerPaused = false;
  const staging = await startStaging({
    handler: ingress.handler,
    onAudit(event) {
      if (blockNextDelivery && event.kind === "delivery_finished") {
        blockNextDelivery = false;
        writerPaused = true;
      }
      // Subsequent records wait behind the paused terminal record, as in the FIFO writer.
      if (writerPaused) return delivery.promise;
    },
  });
  try {
    const { paths, responses } = await staging.saturate("stalled", ingress);
    const waiter = staging.raw(staging.get("/late"));
    await until(() => staging.queued().length === 1, "the read waiting");
    blockNextDelivery = true;
    ingress.release(paths[0]);
    await until(() => writerPaused, "terminal acknowledgement paused");
    await until(() => staging.audit.some(event => event.admissionRefusal === "queue-deadline"), "wait deadline while the writer is paused");
    assert(!staging.forwarded.some(entry => entry.url === "/late"));
    writerPaused = false;
    delivery.resolve();
    assert.deepEqual(staging.statuses(await waiter), [503]);
    const refusal = staging.audit.find(event => event.kind === "gateway_refused")!;
    assert.equal(refusal.admissionRefusal, "queue-deadline");
    assert.deepEqual(staging.kinds(refusal.id), ["visitor_authorized", "gateway_queued", "gateway_refused"]);
    assert(!staging.forwarded.some(entry => entry.url === "/late"));
    ingress.releaseAll();
    await Promise.all(responses);
  } finally {
    delivery.resolve();
    await staging.close();
  }
});

test("private staging admission refuses waiting reads at shutdown and closes its pooled ingress connections", async () => {
  const ingress = holding();
  const staging = await startStaging({ handler: ingress.handler });
  try {
    await Promise.all(Array.from({ length: 4 }, (_, i) => staging.raw(staging.get("/warm-" + i))));
    const { paths, responses } = await staging.saturate("shutdown", ingress);
    const waiting = [0, 1].map(i => staging.raw(staging.get("/waiting-" + i)));
    await until(() => staging.queued().length === 2, "two reads waiting");
    const closed = new Promise<void>(resolve => staging.gateway.close(() => resolve()));
    ingress.release(paths[0]);
    assert.deepEqual((await Promise.all(waiting)).map(staging.statuses), [[503], [503]]);
    ingress.releaseAll();
    await Promise.all(responses);
    await closed;
    // The ingress would hold these idle connections for a minute and the gateway pool for 4 s.
    await until(() => staging.ingressSockets().open === 0, "pooled ingress connections closed", 2500);
    assert.deepEqual(staging.audit.filter(event => event.kind === "gateway_refused").map(event => event.admissionRefusal), ["shutdown", "shutdown"]);
    assert(!staging.forwarded.some(entry => entry.url.startsWith("/waiting-")));
  } finally {
    await staging.close();
  }
});

test("private staging pins each gateway's own client context across fresh handshakes", async t => {
  const browser = syntheticTlsCertificate();
  const server = syntheticTlsCertificate();
  const first = syntheticTlsCertificate("gateway-a");
  const second = syntheticTlsCertificate("gateway-b");
  const peers: string[] = [];
  const ingress = createServer({
    ...server, ca: [first.cert, second.cert], requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3",
  }, (req, res) => {
    const socket = req.socket as TLSSocket;
    assert(socket.authorized && !socket.isSessionReused());
    peers.push(socket.getPeerCertificate().fingerprint256!);
    res.setHeader("connection", "close");
    res.end("ok");
  });
  async function listen(s: typeof ingress) {
    t.after(() => { s.closeAllConnections(); s.close(); });
    s.listen(0, "127.0.0.1");
    await once(s, "listening");
    return (s.address() as { port: number }).port;
  }
  const token = randomBytes(32).toString("base64url");
  const authorization = "Basic " + Buffer.from("reviewer:" + token).toString("base64");
  const options = {
    browserTls: browser, ingressPort: await listen(ingress), audit() {},
    credentials: new Map([["reviewer", createHash("sha256").update(token).digest()]]),
  };
  const ca = Buffer.from(server.cert);
  const a = await listen(createStagingGateway({ ...options, ingressTls: { ...first, ca } }));
  const b = await listen(createStagingGateway({ ...options, ingressTls: { ...second, ca: server.cert } }));
  const untrusted = await listen(createStagingGateway({ ...options, ingressTls: { ...first, ca: browser.cert } }));
  function get(port: number) {
    return new Promise<number | undefined>((resolve, reject) => {
      request({ hostname: "127.0.0.1", port, ca: browser.cert, agent: false, headers: { authorization } },
        res => res.resume().once("end", () => resolve(res.statusCode))).once("error", reject).end();
    });
  }
  assert.equal(await get(a), 200);
  // Discard the caller's input. New sockets must use this gateway's original trust snapshot.
  ca.fill(0);
  assert.equal(await get(b), 200);
  assert.equal(await get(untrusted), 502);
  assert.equal(await get(a), 200);
  assert.deepEqual(peers, [first, second, first].map(pair => new X509Certificate(pair.cert).fingerprint256));
  const legacy = createServer({
    ...server, ca: first.cert, requestCert: true, rejectUnauthorized: true, maxVersion: "TLSv1.2",
  }, (_req, res) => res.end("unexpected"));
  const downgrade = await listen(createStagingGateway({
    ...options, ingressPort: await listen(legacy), ingressTls: { ...first, ca: server.cert },
  }));
  assert.equal(await get(downgrade), 502);
  assert.throws(() => createStagingGateway({ ...options, ingressTls: { ...first, key: second.key, ca: server.cert } }));
});

test("private staging caps idle mTLS sockets at twelve or the smaller allocation", async () => {
  // The browser uses raw TLS here, so the only HTTP client is the gateway.
  const requests = channel("http.client.request.start");
  for (const [concurrency, sockets, idle] of [
    [undefined, 12, 12], [{ gatewayActive: 3 }, 3, 3], [{ gatewayMtlsSockets: 18 }, 18, 12],
  ] as const) {
    const staging = await startStaging({ handler: holding().handler, concurrency });
    const agents: Agent[] = [];
    const observe = (message: unknown) => agents.push((message as { request: { agent: Agent } }).request.agent);
    requests.subscribe(observe);
    try {
      assert.deepEqual(staging.statuses(await staging.raw(staging.get("/pool"))), [200]);
      assert.equal(agents.length, 1);
      const [agent] = agents;
      assert.equal(agent.maxSockets, sockets);
      assert.equal(agent.maxFreeSockets, idle);
      assert.equal(agent.options.timeout, 4_000);
      assert.equal(agent.options.maxCachedSessions, 0);
    } finally {
      requests.unsubscribe(observe);
      await staging.close();
    }
  }
});

test("private staging presents its certificate on every pooled ingress connection and bounds the pool", { timeout: 30_000 }, async () => {
  const ingress = holding();
  const staging = await startStaging({
    visitors: ["first", "second"],
    handler(req, res) {
      // Force a peer retirement partway through the short sequence.
      if (req.url === "/sequential-22") res.setHeader("connection", "close");
      ingress.handler(req, res);
    },
  });
  try {
    // The same visitor connection survives an ingress reconnect.
    const agent = new Agent({ ca: staging.browserCa, keepAlive: true, maxSockets: 1 });
    const reads: { status: number; reused: boolean }[] = [];
    for (let i = 0; i < 40; i++) {
      reads.push(await new Promise((resolve, reject) => {
        const req = request({
          hostname: "127.0.0.1", port: staging.port, path: "/sequential-" + i, agent, headers: { authorization: staging.auth() },
        }, res => res.resume().once("end", () => resolve({ status: res.statusCode!, reused: req.reusedSocket })));
        req.once("error", reject).end();
      }));
    }
    agent.destroy();
    assert(reads.every(read => read.status === 200));
    assert.equal(reads.filter(read => read.reused).length, 39);
    const perConnection = new Map<TLSSocket, number>();
    for (const entry of staging.forwarded) perConnection.set(entry.socket, (perConnection.get(entry.socket) ?? 0) + 1);
    assert.deepEqual([...perConnection.values()], [23, 17]);

    staging.resetPeak();
    // Holding both waves forces twelve distinct sockets in each. All twelve must survive the idle gap.
    const warm = await staging.saturate("warm", ingress);
    ingress.releaseAll();
    assert((await Promise.all(warm.responses)).every(data => staging.statuses(data)[0] === 200));
    const reusable = new Set(staging.forwarded.slice(-ACTIVE).map(entry => entry.socket));
    assert.equal(reusable.size, ACTIVE);
    const { responses } = await staging.saturate("pool", ingress);
    assert(staging.forwarded.slice(-ACTIVE).every(entry => reusable.has(entry.socket)), "second wave reused all twelve sockets");
    const waiting = Array.from({ length: 16 }, (_, i) => staging.raw(staging.get("/waiting-" + i, { visitor: i < 12 ? "first" : "second" })));
    await until(() => staging.queued().length === 16, "sixteen reads waiting");
    ingress.releaseAll();
    assert((await Promise.all([...responses, ...waiting])).every(data => staging.statuses(data)[0] === 200));
    const idleFrom = performance.now();
    assert(staging.ingressSockets().peakOpen <= ACTIVE, "pooled connections " + staging.ingressSockets().peakOpen);
    await until(() => staging.ingressSockets().open === 0, "idle pooled connections retired", 15_000);
    assert(performance.now() - idleFrom >= 3_500, "idle pooled connections retired before the gateway's idle timeout");
    // Every pooled connection completed a full handshake with the gateway certificate; none resumed a cached session.
    for (const entry of staging.forwarded) assert.deepEqual([entry.authorized, entry.resumed, entry.fingerprint], [true, false, staging.gatewayFingerprint]);
  } finally {
    await staging.close();
  }
});

test("private staging admission reserves a pending queue entry and waits for its acknowledgement before forwarding", { timeout: 10_000 }, async () => {
  const ingress = holding();
  const terminal = Promise.withResolvers<void>();
  const queued = Promise.withResolvers<void>();
  let pauseTerminal = false;
  let active = 0;
  const staging = await startStaging({
    handler: ingress.handler,
    observe: sample => { active = sample.active; },
    onAudit(event) {
      if (pauseTerminal && event.kind === "delivery_finished") return terminal.promise;
      if (event.kind === "gateway_queued") return queued.promise;
    },
  });
  try {
    const { paths, responses } = await staging.saturate("pending-ack", ingress);
    pauseTerminal = true;
    ingress.release(paths[0]);
    await until(() => staging.audit.some(event => event.kind === "delivery_finished"), "the prior active request to finish");
    const read = staging.raw(staging.get("/pending-ack"));
    await until(() => staging.queued().length === 1, "the pending queue record");
    pauseTerminal = false;
    terminal.resolve();
    await until(() => active === ACTIVE - 1, "the prior slot to release");
    assert(!staging.forwarded.some(entry => entry.url === "/pending-ack"));
    queued.resolve();
    assert.deepEqual(staging.statuses(await read), [200]);
    ingress.releaseAll();
    await Promise.all(responses);
    const wait = staging.queued()[0];
    await until(() => staging.kinds(wait.id).includes("delivery_finished"), "the dispatched waiter's delivery acknowledgement");
    assert.deepEqual(staging.kinds(wait.id), ["visitor_authorized", "gateway_queued", "ingress_response", "delivery_finished"]);
  } finally {
    terminal.resolve();
    queued.resolve();
    await staging.close();
  }
});

test("private staging removes a queue entry when its acknowledgement fails", { timeout: 10_000 }, async () => {
  const ingress = holding();
  const acknowledgement = Promise.withResolvers<void>();
  let waiting = 0;
  const staging = await startStaging({
    handler: ingress.handler,
    observe: sample => { waiting = sample.waiting; },
    onAudit: event => event.kind === "gateway_queued" ? acknowledgement.promise : undefined,
  });
  try {
    const { responses } = await staging.saturate("queue-error", ingress);
    const read = staging.raw(staging.get("/queue-error"));
    await until(() => staging.queued().length === 1, "the pending queue record");
    assert.equal(waiting, 1);
    acknowledgement.reject(new Error("expected queue persistence failure"));
    assert.deepEqual(staging.statuses(await read), [503]);
    assert.equal(waiting, 0);
    ingress.releaseAll();
    await Promise.all(responses);
    assert(!staging.forwarded.some(entry => entry.url === "/queue-error"));
    assert.deepEqual(staging.kinds(staging.queued()[0].id), ["visitor_authorized", "gateway_queued"]);
  } finally {
    acknowledgement.resolve();
    await staging.close();
  }
});
