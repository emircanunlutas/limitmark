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
      assert.deepEqual(req.headers, { host: "127.0.0.1:" + ingressPort, "x-limitmark-early-receipt": "1", connection: "keep-alive" });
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
    const delivered = Promise.withResolvers<void>();
    let auditFailure = false;
    // Bind the test server on an OS-assigned port without reserving a second listener.
    const gateway = createStagingGateway({
      ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials,
      audit(event) {
        if (auditFailure) throw new Error("test audit unavailable");
        audit.push(event);
        if (event.kind === "delivery_finished" && audit.filter(e => e.kind === "delivery_finished").length === 2) {
          delivered.resolve();
        }
      },
    });
    const port = await listen(gateway);
    agent = new Agent({ ca: browserTls.cert, keepAlive: true, maxSockets: 1 });
    function get(path: string, authorized: boolean | string = false, method = "GET", pool: Agent | false = false) {
      return new Promise<{ status: number; body: string; headers: Record<string, unknown>; reused: boolean }>((resolve, reject) => {
        const req = request({
          ca: browserTls.cert, hostname: "127.0.0.1", port, path, method, agent: pool,
          headers: authorized ? { authorization: authorized === true ? authorization : authorized,
            "x-forwarded-for": "ignored", "x-limitmark-early-receipt": "spoof", "if-none-match": '"private"' } : {},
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
    await delivered.promise;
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

type GatewayObserve = Parameters<typeof createStagingGateway>[0]["observe"];

async function startStaging(
  handler: RequestListener,
  onAudit?: (event: Audit) => void | Promise<void>,
  observe?: GatewayObserve,
) {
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
    observe,
    audit: event => { audit.push(event); return onAudit?.(event); },
  });
  const port = await listen(gateway);
  const authorization = "Basic " + Buffer.from("reviewer:" + token).toString("base64");
  /** One TLS connection that writes `payload` and collects what comes back until the server closes it or `ms` pass. */
  function exchange(payload: string, ms = 2000) {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: browserTls.cert });
    let data = "";
    const response = new Promise<string>(resolve => {
      socket.setEncoding("utf8").on("data", chunk => { data += chunk; }).on("error", () => {}).on("close", () => { clearTimeout(timer); resolve(data); });
      socket.on("secureConnect", () => socket.write(payload));
      const timer = setTimeout(() => socket.destroy(), ms);
    });
    return { socket, response, received: () => data };
  }
  const raw = (payload: string, ms?: number) => exchange(payload, ms).response;
  const get = (path: string, tail = "") => `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: ${authorization}\r\n${tail}\r\n`;
  const statuses = (data: string) => [...data.matchAll(/HTTP\/1\.1 (\d{3})/g)].map(match => Number(match[1]));
  return {
    port, audit, raw, exchange, get, statuses, browserTls, gateway,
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
  }, event => { events.emit(event.kind); });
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
  }, event => { events.emit(event.kind); });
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

test("a final receipt cannot replace the reservation or deliver another read", async () => {
  const receipt = "00000000-0000-0000-0000-000000000001.r1";
  const staging = await startStaging((_req, res) => {
    res.writeEarlyHints({ link: "</>; rel=canonical", "x-limitmark-receipt": receipt });
    res.writeHead(200, { "x-limitmark-receipt": receipt + "2" });
    res.end("unassociated bytes");
  });
  try {
    const data = await staging.raw(staging.get("/", "Connection: close\r\n"));
    assert.deepEqual(staging.statuses(data), [502]);
    assert(!data.includes("unassociated") && !data.includes(receipt));
    await staging.gateway.drainAudit();
    assert.deepEqual(staging.audit.map(event => event.kind), ["visitor_authorized", "upstream_failure"]);
    assert.equal(staging.audit.at(-1)?.receipt, receipt);
  } finally { await staging.close(); }
});

test("private staging records an abandoned request's ingress failure and releases it", async () => {
  const pending = new Map<string, () => void>();
  const staging = await startStaging((req, res) => {
    if (!req.url!.startsWith("/fail")) res.end("ok");
    else pending.set(req.url!, () => res.socket!.destroy());
  });
  try {
    for (let i = 0; i < 14; i++) {
      const path = "/fail" + i;
      const accepted = once(staging.gateway, "secureConnection");
      const client = staging.exchange(staging.get(path, "Connection: close\r\n"));
      const [socket] = await accepted as [tls.TLSSocket];
      await waitFor(() => pending.has(path), "ingress to receive the request");
      const closed = new Promise<void>(resolve => socket.once("close", resolve));
      client.socket.destroy();
      await closed;
      pending.get(path)!();
      await waitFor(() => staging.audit.filter(event => event.kind === "upstream_failure").length === i + 1, "attributed ingress failure");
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

function pauseAudit(match: (event: Audit) => boolean) {
  const entered = Promise.withResolvers<Audit>();
  const gate = Promise.withResolvers<void>();
  let paused = false;
  let resumed = false;
  return {
    entered: entered.promise,
    record(event: Audit) {
      if (!resumed && !paused && match(event)) {
        paused = true;
        entered.resolve(event);
      }
      // Every later record sees the same outstanding FIFO acknowledgement.
      if (paused && !resumed) return gate.promise;
    },
    resume() {
      resumed = true;
      gate.resolve();
    },
  };
}

async function waitFor(test: () => boolean, description: string) {
  const deadline = performance.now() + 5000;
  while (!test()) {
    assert(performance.now() < deadline, "Timed out waiting for " + description);
    await new Promise(resolve => setTimeout(resolve, 5));
  }
}

test("private staging audit wait leaves TLS, timers and an acknowledged response responsive", { timeout: 10_000 }, async () => {
  const seen: string[] = [];
  const stream = Promise.withResolvers<import("node:http").ServerResponse>();
  let pauseAuthorization = false;
  const pause = pauseAudit(event => pauseAuthorization && event.kind === "visitor_authorized");
  const staging = await startStaging((req, res) => {
    seen.push(req.url!);
    if (req.url === "/stream") {
      res.writeHead(200, { "content-length": "2" });
      res.write("a");
      stream.resolve(res);
    } else res.end("ok");
  }, pause.record);
  let handshakeSocket: tls.TLSSocket | undefined;
  const end = "Connection: close\r\n";
  try {
    const streaming = staging.exchange(staging.get("/stream", end), 8000);
    const upstream = await stream.promise;
    await waitFor(() => streaming.received().endsWith("\r\n\r\na"), "the first acknowledged response byte");
    pauseAuthorization = true;
    const gated = staging.exchange(staging.get("/gated", end), 8000);
    await pause.entered;

    handshakeSocket = tls.connect({ host: "127.0.0.1", port: staging.port, ca: staging.browserTls.cert });
    await once(handshakeSocket, "secureConnect", { signal: AbortSignal.timeout(5000) });
    await new Promise<void>(resolve => setTimeout(resolve, 10));
    upstream.end("b");
    assert((await streaming.response).endsWith("\r\n\r\nab"));
    assert.equal(gated.received(), "");
    assert.deepEqual(seen, ["/stream"]);

    pause.resume();
    assert.deepEqual(staging.statuses(await gated.response), [200]);
    assert.deepEqual(seen, ["/stream", "/gated"]);
  } finally {
    pause.resume();
    handshakeSocket?.destroy();
    await staging.close();
  }
});

test("private staging serializes authorization decisions on a socket while the first record awaits acknowledgement", { timeout: 10_000 }, async () => {
  const seen: string[] = [];
  const pause = pauseAudit(event => event.kind === "visitor_authorized");
  const staging = await startStaging((req, res) => {
    seen.push(req.url!);
    res.end("ok");
  }, pause.record);
  try {
    const result = staging.exchange(staging.get("/first", "Content-Length: 0\r\n") + staging.get("/behind"));
    const first = await pause.entered;
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.deepEqual(staging.audit.map(event => event.id), [first.id]);
    assert.equal(result.received(), "");
    assert.deepEqual(seen, []);
    pause.resume();
    assert.deepEqual(staging.statuses(await result.response), [400]);
    assert.deepEqual(staging.audit.map(({ kind, id }) => [kind, id]), [
      ["visitor_authorized", first.id],
      ["gateway_refused", first.id],
    ]);
    assert.deepEqual(seen, []);
  } finally {
    pause.resume();
    await staging.close();
  }
});

test("private staging records one reset if an attributed response is abandoned during its ingress acknowledgement", { timeout: 15_000 }, async t => {
  for (const reason of ["client close", "relay deadline"]) {
    await t.test(reason, { timeout: 7000 }, async tt => {
      const pause = pauseAudit(event => event.kind === "ingress_response");
      const receipt = "00000000-0000-0000-0000-000000000001.r1";
      const staging = await startStaging((req, res) => {
        res.writeHead(200, { "x-limitmark-receipt": receipt });
        res.end("ok");
      }, pause.record);
      try {
        if (reason === "relay deadline") tt.mock.timers.enable({ apis: ["setTimeout"] });
        const acceptedSocket = once(staging.gateway, "secureConnection");
        const request = staging.exchange(staging.get("/pending", "Connection: close\r\n"), 30_000);
        const [serverSocket] = await acceptedSocket as [tls.TLSSocket];
        const ingress = await pause.entered;
        assert.equal(ingress.receipt, receipt);
        assert.equal(request.received(), "");
        if (reason === "relay deadline") {
          tt.mock.timers.tick(12_000);
          tt.mock.timers.reset();
        } else {
          const serverClosed = new Promise<void>(resolve => serverSocket.once("close", resolve));
          request.socket.destroy();
          await serverClosed;
        }
        pause.resume();
        assert.equal(await request.response, "");
        await waitFor(() => staging.audit.some(event => event.kind === "delivery_reset"), "delivery reset");
        assert.deepEqual(staging.audit.filter(event => event.id === ingress.id).map(event => event.kind), [
          "visitor_authorized", "ingress_response", "delivery_reset",
        ]);
      } finally {
        tt.mock.timers.reset();
        pause.resume();
        await staging.close();
      }
    });
  }
});

test("private staging owns no more than 76 pending decision tokens and resumes admission after acknowledgements", { timeout: 20_000 }, async () => {
  const pause = pauseAudit(event => event.kind === "visitor_denied");
  const observed: number[] = [];
  const staging = await startStaging((req, res) => res.end("ok"), pause.record, sample => observed.push(sample.tokens));
  try {
    const get = "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + staging.port + "\r\nConnection: close\r\n\r\n";
    for (let i = 0; i < 76; i++) {
      const denied = staging.exchange(get, 8000);
      await waitFor(() => staging.audit.length === i + 1, "the next denied decision to acquire its token");
      assert.equal(denied.received(), "");
      denied.socket.destroy();
      assert.equal(await denied.response, "");
    }
    assert.equal(staging.audit.filter(event => event.kind === "visitor_denied").length, 76);
    assert.equal(Math.max(...observed), 76);
    const parsed = once(staging.gateway, "request", { signal: AbortSignal.timeout(5000) });
    const disconnected = staging.exchange(get, 8000);
    await parsed;
    disconnected.socket.destroy();
    assert.equal(await disconnected.response, "");
    assert.equal(staging.audit.length, 76);
    const next = staging.exchange(get, 8000);
    await once(next.socket, "secureConnect", { signal: AbortSignal.timeout(5000) });
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.equal(next.received(), "");
    assert.equal(staging.audit.length, 76);
    pause.resume();

    assert.deepEqual(staging.statuses(await next.response), [401]);
    assert.equal(staging.audit.filter(event => event.kind === "visitor_denied").length, 77);
    assert.equal(Math.max(...observed), 76);
    assert.deepEqual(staging.statuses(await staging.raw(staging.get("/recovered", "Connection: close\r\n"))), [200]);
  } finally {
    pause.resume();
    await staging.close();
  }
});


test("private staging fails closed at each decision acknowledgement", { timeout: 20_000 }, async t => {
  const outcomes: [Audit["kind"], string | undefined, number, boolean][] = [
    ["visitor_denied", undefined, 503, false],
    ["visitor_authorized", "/ordinary", 503, false],
    ["gateway_refused", "/refused", 503, false],
    ["ingress_response", "/ordinary", 503, true],
    ["upstream_failure", "/upstream-failure", 503, true],
    ["delivery_finished", "/ordinary", 200, true],
  ];
  for (const [kind, path, status, forwarded] of outcomes) {
    await t.test(kind, { timeout: 5000 }, async () => {
      const entered = Promise.withResolvers<Audit>();
      const acknowledgement = Promise.withResolvers<void>();
      const seen: string[] = [];
      const staging = await startStaging((req, res) => {
        seen.push(req.url!);
        if (req.url === "/upstream-failure") res.socket!.destroy();
        else res.end("ok");
      }, event => {
        if (event.kind !== kind) return;
        entered.resolve(event);
        return acknowledgement.promise;
      });
      try {
        const end = "Connection: close\r\n";
        const payload = path === undefined ?
          "GET / HTTP/1.1\r\nHost: 127.0.0.1:" + staging.port + "\r\n" + end + "\r\n" :
          staging.get(path, (kind === "gateway_refused" ? "Content-Length: 0\r\n" : "") + end);
        const client = staging.exchange(payload);
        const event = await entered.promise;
        if (kind !== "delivery_finished") assert.equal(client.received(), "");
        acknowledgement.reject(new Error("expected test persistence failure"));
        assert.deepEqual(staging.statuses(await client.response), [status]);
        assert.deepEqual(seen, forwarded ? [path] : []);
        const auditLength = staging.audit.length;
        assert.deepEqual(staging.statuses(await staging.raw(staging.get("/after-failure", end))), [503]);
        assert.equal(staging.audit.length, auditLength);
        assert.equal(staging.audit.filter(row => row.id === event.id && row.kind === kind).length, 1);
      } finally {
        acknowledgement.resolve();
        await staging.close();
      }
    });
  }
});

test("private staging holds ownership when the connection and relay deadline pass before terminal acknowledgement", { timeout: 10_000 }, async t => {
  const pause = pauseAudit(event => event.kind === "delivery_finished");
  let tokens = 0;
  const staging = await startStaging((req, res) => res.end("ok"), pause.record, sample => { tokens = sample.tokens; });
  try {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    const client = staging.exchange(staging.get("/terminal", "Connection: close\r\n"), 30_000);
    const terminal = await pause.entered;
    assert.deepEqual(staging.statuses(await client.response), [200]);
    assert.equal(tokens, 1);
    t.mock.timers.tick(12_000);
    t.mock.timers.reset();
    assert.equal(tokens, 1);
    assert.deepEqual(staging.audit.filter(event => event.id === terminal.id).map(event => event.kind), [
      "visitor_authorized", "ingress_response", "delivery_finished",
    ]);
    pause.resume();
    await waitFor(() => tokens === 0, "terminal acknowledgement to return the token");
  } finally {
    t.mock.timers.reset();
    pause.resume();
    await staging.close();
  }
});

test("private staging keeps a disconnected authorization's token through cancellation acknowledgement", { timeout: 10_000 }, async () => {
  const authorization = Promise.withResolvers<void>();
  const cancellation = Promise.withResolvers<void>();
  const enqueued = new Set<Audit["kind"]>();
  let tokens = 0;
  let forwarded = 0;
  const staging = await startStaging((req, res) => {
    forwarded++;
    res.end("ok");
  }, event => {
    enqueued.add(event.kind);
    if (event.kind === "visitor_authorized") return authorization.promise;
    if (event.kind === "gateway_cancelled") return cancellation.promise;
  }, sample => { tokens = sample.tokens; });
  try {
    const accepted = once(staging.gateway, "secureConnection");
    const client = staging.exchange(staging.get("/cancel-before-dispatch", "Connection: close\r\n"));
    const [socket] = await accepted as [tls.TLSSocket];
    await waitFor(() => enqueued.has("visitor_authorized"), "authorization enqueued");
    const closed = new Promise<void>(resolve => socket.once("close", resolve));
    client.socket.destroy();
    await closed;
    assert.equal(await client.response, "");
    assert.equal(tokens, 1);
    authorization.resolve();
    await waitFor(() => enqueued.has("gateway_cancelled"), "cancellation enqueued");
    assert.equal(tokens, 1);
    assert.equal(forwarded, 0);
    cancellation.resolve();
    await waitFor(() => tokens === 0, "cancellation acknowledgement to return the token");
    assert.deepEqual(staging.audit.map(event => event.kind), ["visitor_authorized", "gateway_cancelled"]);
    assert.equal(staging.audit[1].id, staging.audit[0].id);
  } finally {
    authorization.resolve();
    cancellation.resolve();
    await staging.close();
  }
});

test("private staging rechecks an earlier response closing the socket before forwarding an authorized read", { timeout: 10_000 }, async () => {
  const seen: string[] = [];
  const pause = pauseAudit(event => event.kind === "upstream_failure");
  const staging = await startStaging((req, res) => {
    seen.push(req.url!);
    if (req.url === "/earlier") res.socket!.destroy();
    else res.end("ok");
  }, pause.record);
  try {
    const shared = staging.exchange(staging.get("/earlier"), 8000);
    const failure = await pause.entered;
    const later = once(staging.gateway, "request", { signal: AbortSignal.timeout(5000) });
    shared.socket.write(staging.get("/behind"));
    await later;
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.equal(shared.received(), "");
    assert.deepEqual(staging.audit.map(event => [event.id, event.kind]), [
      [failure.id, "visitor_authorized"], [failure.id, "upstream_failure"],
    ]);
    pause.resume();
    assert.deepEqual(staging.statuses(await shared.response), [502]);
    await staging.gateway.drainAudit();
    assert.deepEqual(seen, ["/earlier"]);
  } finally {
    pause.resume();
    await staging.close();
  }
});
