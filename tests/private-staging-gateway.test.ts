import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer, request } from "node:https";
import { test } from "node:test";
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
