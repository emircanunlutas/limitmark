import assert from "node:assert/strict";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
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
  visitors?: string[];
  inquiryOrigin?: string;
  onAudit?: (event: Audit) => void;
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
  ingress.maxRequestsPerSocket = 16;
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
    audit: event => {
      audit.push(event);
      options.onAudit?.(event);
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

test("private staging admission refuses a read whose wait outlived its budget while an audit write blocked the gateway", async () => {
  const ingress = holding();
  let blockNextDelivery = false;
  const staging = await startStaging({
    handler: ingress.handler,
    onAudit(event) {
      // A slow synchronous audit write on the slot's delivery outlasts the waiting read's 500 ms budget before the slot is released.
      if (blockNextDelivery && event.kind === "delivery_finished") {
        blockNextDelivery = false;
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 750);
      }
    },
  });
  try {
    const { paths, responses } = await staging.saturate("stalled", ingress);
    const waiter = staging.raw(staging.get("/late"));
    await until(() => staging.queued().length === 1, "the read waiting");
    blockNextDelivery = true;
    ingress.release(paths[0]);
    assert.deepEqual(staging.statuses(await waiter), [503]);
    const refusal = staging.audit.find(event => event.kind === "gateway_refused")!;
    assert.equal(refusal.admissionRefusal, "queue-deadline");
    assert.deepEqual(staging.kinds(refusal.id), ["visitor_authorized", "gateway_queued", "gateway_refused"]);
    assert(!staging.forwarded.some(entry => entry.url === "/late"));
    ingress.releaseAll();
    await Promise.all(responses);
  } finally {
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

test("private staging presents its certificate on every pooled ingress connection and bounds the pool", { timeout: 30_000 }, async () => {
  const ingress = holding();
  const staging = await startStaging({ handler: ingress.handler, visitors: ["first", "second"] });
  try {
    // Sequential reads on one visitor connection reuse it, and reach the ingress over pooled connections that it retires after 16 requests.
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
    assert.deepEqual([...perConnection.values()], [16, 16, 8]);

    staging.resetPeak();
    const { responses } = await staging.saturate("pool", ingress);
    const waiting = Array.from({ length: 16 }, (_, i) => staging.raw(staging.get("/waiting-" + i, { visitor: i < 12 ? "first" : "second" })));
    await until(() => staging.queued().length === 16, "sixteen reads waiting");
    ingress.releaseAll();
    assert((await Promise.all([...responses, ...waiting])).every(data => staging.statuses(data)[0] === 200));
    const idleFrom = performance.now();
    assert(staging.ingressSockets().peakOpen <= ACTIVE, "pooled connections " + staging.ingressSockets().peakOpen);
    await until(() => staging.ingressSockets().open <= 4, "at most four idle pooled connections", 2000);
    await until(() => staging.ingressSockets().open === 0, "idle pooled connections retired", 15_000);
    assert(performance.now() - idleFrom >= 3_500, "idle pooled connections retired before the gateway's idle timeout");
    // Every pooled connection completed a full handshake with the gateway certificate; none resumed a cached session.
    for (const entry of staging.forwarded) assert.deepEqual([entry.authorized, entry.resumed, entry.fingerprint], [true, false, staging.gatewayFingerprint]);
  } finally {
    await staging.close();
  }
});
