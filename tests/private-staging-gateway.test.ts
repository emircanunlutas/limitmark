import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import net from "node:net";
import type { RequestListener } from "node:http";
import { createServer, request } from "node:https";
import { test } from "node:test";
import tls from "node:tls";
import { createStagingGateway, visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

test("private staging gates the complete origin and records ingress outcomes separately", async () => {
  const servers: ReturnType<typeof createServer>[] = [];
  try {
    const browserTls = syntheticTlsCertificate();
    const ingressTls = syntheticTlsCertificate();
    const gatewayTls = syntheticTlsCertificate();
    const paths: string[] = [];
    const receipt = "00000000-0000-0000-0000-000000000001.r1";
    const ingress = createServer({ ...ingressTls, ca: gatewayTls.cert, requestCert: true, rejectUnauthorized: true }, (req, res) => {
      paths.push(req.url!);
      assert.deepEqual(req.headers, { host: "127.0.0.1:" + ingressPort, connection: "close" });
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
    const credentials = visitorCredentials(JSON.stringify({ reviewer: createHash("sha256").update(token).digest("hex") }));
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
    function get(path: string, authorized = false, method = "GET") {
      return new Promise<{ status: number; body: string; headers: Record<string, unknown> }>((resolve, reject) => {
        const req = request({
          ca: browserTls.cert, hostname: "127.0.0.1", port, path, method, agent: false,
          headers: authorized ? { authorization, "x-forwarded-for": "ignored", "if-none-match": '"private"' } : {},
        }, res => {
          let body = "";
          res.setEncoding("utf8").on("data", chunk => { body += chunk; });
          res.on("end", () => resolve({ status: res.statusCode!, body, headers: res.headers }));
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
    const read = await get("/", true);
    assert.equal(read.status, 200);
    assert.equal(read.body, "guarded content");
    assert.equal(read.headers["x-limitmark-receipt"], receipt);
    assert.equal(read.headers.etag, undefined);
    assert.equal(read.headers["cache-control"], "private, no-store");
    assert.equal((await get("/admin", true)).status, 404);
    assert.equal((await get("/", true, "POST")).status, 405);
    assert.deepEqual(paths, ["/", "/admin"]);
    assert.equal(audit.filter(e => e.kind === "visitor_denied").length, 5);
    const refusal = audit.find(e => e.kind === "ingress_response" && e.status === 404);
    assert(refusal);
    assert.equal(refusal.receipt, receipt);
    assert(audit.some(e => e.id === refusal.id && e.kind === "visitor_authorized" && e.visitor === "reviewer"));
    assert(audit.some(e => e.id === refusal.id && e.kind === "delivery_finished"));
    assert(!JSON.stringify(audit).includes(token));
    auditFailure = true;
    assert.equal((await get("/", true)).status, 503);
    assert.deepEqual(paths, ["/", "/admin"]);
  } finally {
    await Promise.all(servers.map(server => new Promise<void>(resolve => server.close(() => resolve()))));
  }
});

type Audit = Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0];

async function startStaging(handler: RequestListener) {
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
    ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials, audit: event => { audit.push(event); },
  });
  const port = await listen(gateway);
  const authorization = "Basic " + Buffer.from("reviewer:" + token).toString("base64");
  /** One TLS connection that writes `payload` and collects what comes back until the server closes it or `ms` pass. */
  function raw(payload: string, ms = 2000) {
    return new Promise<string>(resolve => {
      let data = "";
      const socket = tls.connect({ host: "127.0.0.1", port, ca: browserTls.cert });
      socket.setEncoding("utf8").on("data", chunk => { data += chunk; }).on("error", () => {}).on("close", () => { clearTimeout(timer); resolve(data); });
      socket.on("secureConnect", () => socket.write(payload));
      const timer = setTimeout(() => socket.destroy(), ms);
    });
  }
  const get = (path: string, tail = "") => `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: ${authorization}\r\n${tail}\r\n`;
  const statuses = (data: string) => [...data.matchAll(/HTTP\/1\.1 (\d{3})/g)].map(match => Number(match[1]));
  return {
    port, audit, raw, get, statuses, browserTls,
    close: () => Promise.all(servers.map(server => new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()); }))),
  };
}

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
