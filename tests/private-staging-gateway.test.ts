import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { EventEmitter, once } from "node:events";
import net from "node:net";
import type { RequestListener } from "node:http";
import { Agent, createServer, request } from "node:https";
import { test } from "node:test";
import tls from "node:tls";
import { createStagingGateway, visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

test("private staging gates the complete origin and records ingress outcomes separately", async () => {
  const servers: ReturnType<typeof createServer>[] = [];
  let agent: Agent | undefined;
  try {
    const browserTls = syntheticTlsCertificate();
    const ingressTls = syntheticTlsCertificate();
    const gatewayTls = syntheticTlsCertificate();
    const paths: string[] = [];
    const ingressSockets = new Set<number | undefined>();
    const receipt = "00000000-0000-0000-0000-000000000001.r1";
    const ingress = createServer({ ...ingressTls, ca: gatewayTls.cert, requestCert: true, rejectUnauthorized: true }, (req, res) => {
      paths.push(req.url!);
      ingressSockets.add(req.socket.remotePort);
      assert.deepEqual(req.headers, { host: "127.0.0.1:" + ingressPort, connection: "keep-alive" });
      res.writeHead(req.url === "/admin" ? 404 : 200, {
        "content-type": "text/plain", "cache-control": "public, max-age=3600", etag: '"private"',
        "x-limitmark-receipt": receipt,
      });
      res.end(req.url === "/admin" ? "" : "guarded content");
    });
    async function listen(server: typeof ingress, port = 0) {
      servers.push(server);
      server.listen(port, "127.0.0.1");
      await once(server, "listening");
      const address = server.address();
      assert(address && typeof address !== "string");
      return address.port;
    }
    const ingressPort = await listen(ingress);
    const token = randomBytes(32).toString("base64url");
    const otherToken = randomBytes(32).toString("base64url");
    const credentials = visitorCredentials(JSON.stringify({
      reviewer: createHash("sha256").update(token).digest("hex"),
      second: createHash("sha256").update(otherToken).digest("hex"),
    }));
    const authorization = "Basic " + Buffer.from("reviewer:" + token).toString("base64");
    const audit: Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0][] = [];
    let auditFailure = false;
    // Bind the test server on an OS-assigned port without reserving a second listener.
    const gateway = createStagingGateway({
      ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials,
      audit(event) {
        if (auditFailure) throw new Error("test audit unavailable");
        audit.push(event);
      },
    });
    const port = await listen(gateway);
    agent = new Agent({ ca: browserTls.cert, keepAlive: true, maxSockets: 1 });
    function get(path: string, authorized: boolean | string = false, method = "GET", pool: Agent | false = false) {
      return new Promise<{ status: number; body: string; headers: Record<string, unknown>; reused: boolean }>((resolve, reject) => {
        const req = request({
          ca: browserTls.cert, hostname: "127.0.0.1", port, path, method, agent: pool,
          headers: authorized ? { authorization: authorized === true ? authorization : authorized,
            "x-forwarded-for": "ignored", "if-none-match": '"private"' } : {},
        }, res => {
          let body = "";
          res.setEncoding("utf8").on("data", chunk => { body += chunk; });
          res.on("end", () => resolve({ status: res.statusCode!, body, headers: res.headers, reused: req.reusedSocket }));
          res.on("error", reject);
        });
        req.on("error", reject);
        req.useChunkedEncodingByDefault = false;
        req.end();
      });
    }
    for (const path of ["/", "/_next/static/site.css", "/_next/data/build/index.json", "/?_rsc=test", "/admin"]) {
      const denied = await get(path);
      assert.equal(denied.status, 401);
      assert.equal(denied.body, "");
      assert.equal(denied.headers["x-limitmark-receipt"], undefined);
      assert.equal(denied.headers["cache-control"], "private, no-store");
      assert.match(String(denied.headers["www-authenticate"]), /^Basic /);
    }
    assert.deepEqual(paths, []);
    const read = await get("/", true, "GET", agent);
    assert.equal(read.status, 200);
    assert.equal(read.body, "guarded content");
    assert.equal(read.headers["x-limitmark-receipt"], receipt);
    assert.equal(read.headers.etag, undefined);
    assert.equal(read.headers["cache-control"], "private, no-store");
    const other = "Basic " + Buffer.from("second:" + otherToken).toString("base64");
    const admin = await get("/admin", other, "GET", agent);
    assert.equal(admin.status, 404);
    assert.equal(admin.reused, true);
    // A connection which has already authenticated two requests still refuses a request without credentials.
    const anonymous = await get("/", false, "GET", agent);
    assert.equal(anonymous.status, 401);
    assert.equal(anonymous.reused, true);
    assert.equal(ingressSockets.size, 1);
    assert.equal((await get("/", true, "POST")).status, 405);
    assert.deepEqual(paths, ["/", "/admin"]);
    assert.equal(audit.filter(e => e.kind === "visitor_denied").length, 6);
    const refusal = audit.find(e => e.kind === "ingress_response" && e.status === 404);
    assert(refusal);
    assert.equal(refusal.receipt, receipt);
    assert(audit.some(e => e.id === refusal.id && e.kind === "visitor_authorized" && e.visitor === "second"));
    assert(audit.some(e => e.id === refusal.id && e.kind === "delivery_finished"));
    assert(!JSON.stringify(audit).includes(token));
    auditFailure = true;
    assert.equal((await get("/", true)).status, 503);
    assert.deepEqual(paths, ["/", "/admin"]);
  } finally {
    agent?.destroy();
    await Promise.all(servers.map(server => new Promise<void>(resolve => server.close(() => resolve()))));
  }
});

type Audit = Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0];

async function startStaging(handler: RequestListener, onAudit?: (event: Audit) => void) {
  const servers: ReturnType<typeof createServer>[] = [];
  const browserTls = syntheticTlsCertificate();
  const ingressTls = syntheticTlsCertificate();
  const gatewayTls = syntheticTlsCertificate();
  const ingress = createServer({ ...ingressTls, ca: gatewayTls.cert, requestCert: true, rejectUnauthorized: true }, handler);
  async function listen(server: typeof ingress) {
    servers.push(server);
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    return (server.address() as { port: number }).port;
  }
  const ingressPort = await listen(ingress);
  const token = randomBytes(32).toString("base64url");
  const credentials = visitorCredentials(JSON.stringify({ reviewer: createHash("sha256").update(token).digest("hex") }));
  const audit: Audit[] = [];
  const gateway = createStagingGateway({
    ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials,
    audit: event => { audit.push(event); onAudit?.(event); },
  });
  const port = await listen(gateway);
  const authorization = "Basic " + Buffer.from("reviewer:" + token).toString("base64");
  /** One TLS connection that writes `payload` and collects what comes back until the server closes it or `ms` pass. */
  function exchange(payload: string, ms = 2000) {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: browserTls.cert });
    const response = new Promise<string>(resolve => {
      let data = "";
      socket.setEncoding("utf8").on("data", chunk => { data += chunk; }).on("error", () => {}).on("close", () => { clearTimeout(timer); resolve(data); });
      socket.on("secureConnect", () => socket.write(payload));
      const timer = setTimeout(() => socket.destroy(), ms);
    });
    return { socket, response };
  }
  const raw = (payload: string, ms?: number) => exchange(payload, ms).response;
  const get = (path: string, tail = "") => `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: ${authorization}\r\n${tail}\r\n`;
  const statuses = (data: string) => [...data.matchAll(/HTTP\/1\.1 (\d{3})/g)].map(match => Number(match[1]));
  return {
    port, audit, raw, exchange, get, statuses, browserTls,
    close: () => Promise.all(servers.map(server => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); }))),
  };
}

test("private staging queues bounded reads, removes cancelled work and expires waiting reads without forwarding", async () => {
  const events = new EventEmitter();
  const held = new Map<string, import("node:http").ServerResponse>();
  const seen: string[] = [];
  const staging = await startStaging((req, res) => {
    seen.push(req.url!);
    if (req.url?.startsWith("/held")) {
      held.set(req.url, res);
      if (held.size === 12) events.emit("saturated");
    } else res.end("ok");
  }, event => events.emit(event.kind));
  const end = "Connection: close\r\n";
  try {
    const saturated = once(events, "saturated", { signal: AbortSignal.timeout(5000) });
    const reusable = staging.exchange(staging.get("/held-reused"), 8000);
    const active = Array.from({ length: 11 }, (_, i) => staging.raw(staging.get("/held" + i, end), 8000));
    await saturated;

    const queued = once(events, "gateway_queued", { signal: AbortSignal.timeout(5000) });
    const abandoned = staging.exchange(staging.get("/cancelled", end));
    await queued;
    const cancelled = once(events, "gateway_cancelled", { signal: AbortSignal.timeout(5000) });
    abandoned.socket.destroy();
    await cancelled;

    const waitForRead = once(events, "gateway_queued", { signal: AbortSignal.timeout(5000) });
    reusable.socket.write(staging.get("/after-slot", end));
    await waitForRead;
    assert.equal(seen.includes("/after-slot"), false);
    held.get("/held-reused")!.end("ok");
    held.delete("/held-reused");
    assert.deepEqual(staging.statuses(await reusable.response), [200, 200]);

    // Refill the freed slot. Pending responses must not extend their own deadline or dispatch after expiration.
    const nextHeld = once(events, "saturated", { signal: AbortSignal.timeout(5000) });
    const replacement = staging.raw(staging.get("/held-replacement", end), 8000);
    await nextHeld;
    const expired = await staging.raw(staging.get("/expired", end));
    assert.deepEqual(staging.statuses(expired), [503]);
    assert.match(expired, /retry-after: 1/i);
    assert(staging.audit.some(event => event.kind === "gateway_refused" && event.admissionRefusal === "queue-deadline"));
    for (const response of held.values()) response.end("ok");
    await Promise.all([...active, replacement]);
    assert.deepEqual(staging.statuses(await staging.raw(staging.get("/recovered", end))), [200]);
    assert.deepEqual(seen.filter(path => path === "/cancelled" || path === "/expired"), []);
    const cancel = staging.audit.find(event => event.kind === "gateway_cancelled");
    assert(cancel && staging.audit.some(event => event.id === cancel.id && event.kind === "visitor_authorized"));
    assert.equal(cancel.cancellation, "connection-closed");
    assert(!staging.audit.some(event => event.id === cancel.id && event.kind === "ingress_response"));
  } finally {
    await staging.close();
  }
});

test("private staging attributes a wait cancelled by an earlier failed response on its connection", async () => {
  const events = new EventEmitter();
  const held = new Map<string, import("node:http").ServerResponse>();
  const seen: string[] = [];
  const staging = await startStaging((req, res) => {
    seen.push(req.url!);
    if (req.url?.startsWith("/held")) {
      held.set(req.url, res);
      events.emit("held");
    } else res.end("ok");
  }, event => events.emit(event.kind));
  const end = "Connection: close\r\n";
  try {
    const active = Array.from({ length: 11 }, (_, i) => staging.raw(staging.get("/held" + i, end), 8000));
    while (held.size < 11) await once(events, "held", { signal: AbortSignal.timeout(5000) });
    // The twelfth slot fails at the ingress while a second read waits behind it on the same keep-alive connection.
    const queued = once(events, "gateway_queued", { signal: AbortSignal.timeout(5000) });
    const shared = staging.raw(staging.get("/held-fail") + staging.get("/behind"), 8000);
    await queued;
    while (!held.has("/held-fail")) await once(events, "held", { signal: AbortSignal.timeout(5000) });
    held.get("/held-fail")!.socket!.destroy();
    held.delete("/held-fail");
    assert.deepEqual(staging.statuses(await shared), [502]);
    const cancel = staging.audit.find(event => event.kind === "gateway_cancelled");
    assert(cancel && staging.audit.some(event => event.id === cancel.id && event.kind === "gateway_queued"));
    assert.equal(cancel.cancellation, "earlier-response-failed");
    assert(!staging.audit.some(event => event.id === cancel.id && event.kind === "ingress_response"));
    assert(!seen.includes("/behind"));
    for (const response of held.values()) response.end("ok");
    await Promise.all(active);
    assert.deepEqual(staging.statuses(await staging.raw(staging.get("/recovered", end))), [200]);
  } finally {
    await staging.close();
  }
});

test("private staging releases its admission slots when requests are pipelined behind a closing response or abandoned", async () => {
  const seen: string[] = [];
  const staging = await startStaging((req, res) => {
    seen.push(req.url!);
    setTimeout(() => {
      res.writeHead(200, { "x-limitmark-receipt": "00000000-0000-0000-0000-000000000001.r" + seen.length });
      res.end("ok");
    }, 100);
  });
  try {
    // A request that ends the connection, with an authorized read pipelined behind it. The read can never be answered.
    for (let i = 0; i < 14; i++) {
      const data = await staging.raw(staging.get("/", "Content-Length: 0\r\n") + staging.get("/pipelined" + i));
      assert.deepEqual(staging.statuses(data), [400]);
    }
    assert.deepEqual(seen, []);
    // Visitors that vanish with several keep-alive reads queued on one connection.
    for (let i = 0; i < 4; i++) {
      await staging.raw(["/a", "/b", "/c", "/d"].map(path => staging.get(path + i)).join(""), 40);
    }
    // The ingress outcome of every abandoned read is still attributed to the visitor.
    for (let wait = 0; wait < 50 && staging.audit.filter(e => e.kind === "delivery_reset").length < 16; wait++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const resets = staging.audit.filter(e => e.kind === "delivery_reset");
    assert.equal(resets.length, 16);
    for (const reset of resets) {
      assert(staging.audit.some(e => e.id === reset.id && e.kind === "ingress_response" && e.receipt));
      assert(staging.audit.some(e => e.id === reset.id && e.kind === "visitor_authorized" && e.visitor === "reviewer"));
    }
    assert(!staging.audit.some(e => e.kind === "delivery_finished"));
    // Every slot is free again: twelve concurrent reads are admitted.
    const burst = await Promise.all(Array.from({ length: 12 }, (_, i) => staging.raw(staging.get("/burst" + i, "Connection: close\r\n"))));
    assert.deepEqual(burst.map(data => staging.statuses(data)[0]), Array(12).fill(200));
  } finally {
    await staging.close();
  }
});

test("private staging releases and records a queued response that was answered before its visitor left", async () => {
  const staging = await startStaging((req, res) => {
    setTimeout(() => {
      res.writeHead(200, { "x-limitmark-receipt": "00000000-0000-0000-0000-000000000001.r" + (req.url!.length + 1) });
      res.end("ok");
    }, req.url!.startsWith("/slow") ? 600 : 20);
  });
  try {
    // The first response is still pending, so the answered responses behind it never receive the socket.
    await staging.raw(["/slow", "/fast1", "/fast2", "/fast3"].map(path => staging.get(path)).join(""), 250);
    for (let wait = 0; wait < 60 && staging.audit.filter(e => e.kind === "delivery_reset").length < 4; wait++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    assert.equal(staging.audit.filter(e => e.kind === "delivery_reset").length, 4);
    assert.equal(staging.audit.filter(e => e.kind === "ingress_response").length, 4);
    const burst = await Promise.all(Array.from({ length: 12 }, (_, i) => staging.raw(staging.get("/fast" + i, "Connection: close\r\n"))));
    assert.deepEqual(burst.map(data => staging.statuses(data)[0]), Array(12).fill(200));
  } finally {
    await staging.close();
  }
});

test("private staging records an abandoned request's ingress failure and releases it", async () => {
  const staging = await startStaging((req, res) => {
    if (!req.url!.startsWith("/fail")) res.end("ok");
    else setTimeout(() => res.socket!.destroy(), 60);
  });
  try {
    for (let i = 0; i < 14; i++) await staging.raw(staging.get("/fail" + i, "Connection: close\r\n"), 20);
    for (let wait = 0; wait < 60 && staging.audit.filter(e => e.kind === "upstream_failure").length < 14; wait++) {
      await new Promise(resolve => setTimeout(resolve, 50));
    }
    const failures = staging.audit.filter(e => e.kind === "upstream_failure");
    assert.equal(failures.length, 14);
    for (const failure of failures) assert(staging.audit.some(e => e.id === failure.id && e.kind === "visitor_authorized"));
    assert(!staging.audit.some(e => e.kind === "ingress_response" || e.kind.startsWith("delivery_")));
    const burst = await Promise.all(Array.from({ length: 12 }, (_, i) => staging.raw(staging.get("/ok" + i, "Connection: close\r\n"))));
    assert.deepEqual(burst.map(data => staging.statuses(data)[0]), Array(12).fill(200));
  } finally {
    await staging.close();
  }
});

test("private staging does not let silent peers hold its connections", { timeout: 15_000 }, async () => {
  const staging = await startStaging((req, res) => res.end());
  try {
    const started = Date.now();
    const silent = new Promise<number>(resolve => {
      const socket = net.connect(staging.port, "127.0.0.1");
      socket.on("error", () => {}).on("close", () => resolve(Date.now() - started));
    });
    const slow = new Promise<number>(resolve => {
      const socket = tls.connect({ host: "127.0.0.1", port: staging.port, ca: staging.browserTls.cert });
      socket.on("error", () => {}).on("data", () => {}).on("close", () => resolve(Date.now() - started));
      socket.on("secureConnect", () => socket.write("GET / HTTP/1.1\r\nHost: 127.0.0.1:" + staging.port + "\r\nX-Slow: "));
    });
    const [noHandshake, partialHeaders] = await Promise.all([silent, slow]);
    assert(noHandshake < 6000, "TLS handshake held for " + noHandshake + " ms");
    assert(partialHeaders < 9000, "partial request held for " + partialHeaders + " ms");
  } finally {
    await staging.close();
  }
});
