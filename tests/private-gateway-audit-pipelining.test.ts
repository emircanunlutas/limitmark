// CR1 acceptance test for bounded per-socket parsing while an audit acknowledgement is pending (contract C-4).
// Node 22 resumes a socket after every parsed request (parserOnMessageComplete -> readStart), so socket.pause()
// alone cannot hold pipelined requests unparsed. A flood behind one pending record must stay bounded, end the
// connection, and leave the undecided requests unrecorded.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import type { AddressInfo } from "node:net";
import { createServer } from "node:https";
import { test } from "node:test";
import tls from "node:tls";
import { createStagingGateway, visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

type Audit = Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0];
const HOLD_MS = 400;
// Generous: one bounded backlog plus whatever Node parses from the chunks already read when the socket ends.
const MAX_PARSED = 5_000;

for (const first of ["authorized", "denied"] as const) {
  test(`CR1 acceptance P1: a pipelined flood behind a pending ${first} record is bounded and unrecorded`, { timeout: 20_000 }, async () => {
    const browserTls = syntheticTlsCertificate();
    const ingressTls = syntheticTlsCertificate();
    const gatewayTls = syntheticTlsCertificate();
    const ingress = createServer({ ...ingressTls, ca: gatewayTls.cert, requestCert: true, rejectUnauthorized: true }, (req, res) => res.end("ok"));
    ingress.listen(0, "127.0.0.1");
    await once(ingress, "listening");
    const token = randomBytes(32).toString("base64url");
    const credentials = visitorCredentials(JSON.stringify({ reviewer: createHash("sha256").update(token).digest("hex") }));
    const held = first === "authorized" ? "visitor_authorized" : "visitor_denied";
    const gate = Promise.withResolvers<void>();
    const audit: Audit[] = [];
    const gateway = createStagingGateway({
      ingressPort: (ingress.address() as AddressInfo).port, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert }, credentials,
      audit(event) {
        audit.push(event);
        if (event.kind === held && audit.filter(row => row.kind === held).length === 1) return gate.promise;
      },
    });
    let parsed = 0;
    gateway.on("request", () => { parsed++; });
    gateway.listen(0, "127.0.0.1");
    await once(gateway, "listening");
    const port = (gateway.address() as AddressInfo).port;
    const client = tls.connect({ host: "127.0.0.1", port, ca: browserTls.cert });
    client.on("error", () => {});
    let closed = false;
    client.on("close", () => { closed = true; });
    try {
      await once(client, "secureConnect");
      const authorization = first === "authorized" ? "Authorization: Basic " + Buffer.from("reviewer:" + token).toString("base64") + "\r\n" : "";
      client.write(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${authorization}\r\n`);
      await new Promise(resolve => setImmediate(resolve));
      const block = `GET /x HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`.repeat(1000);
      const until = performance.now() + HOLD_MS;
      while (!closed && performance.now() < until) {
        // The gateway resets the connection on overflow; once() rejects on that error.
        if (!client.write(block)) await Promise.race([once(client, "drain").catch(() => {}), new Promise(resolve => setTimeout(resolve, 20))]);
        await new Promise(resolve => setImmediate(resolve));
      }
      assert(parsed <= MAX_PARSED, `parsed ${parsed} pipelined requests while one ${held} acknowledgement was pending`);
      assert(closed, "the flooding connection was not ended while the acknowledgement was pending");
      gate.resolve();
      await new Promise(resolve => setTimeout(resolve, 100));
      const id = audit[0].id;
      assert(audit.every(row => row.id === id), "an undecided pipelined request was recorded");
      assert.deepEqual(audit.map(row => row.kind),
        first === "authorized" ? ["visitor_authorized", "gateway_cancelled"] : ["visitor_denied"]);
      await gateway.drainAudit();
    } finally {
      gate.resolve();
      client.destroy();
      gateway.closeAllConnections();
      if (gateway.listening) await new Promise<void>(resolve => gateway.close(() => resolve()));
      ingress.closeAllConnections();
      await new Promise<void>(resolve => ingress.close(() => resolve()));
    }
  });
}
