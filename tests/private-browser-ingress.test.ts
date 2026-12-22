import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { channel } from "node:diagnostics_channel";
import { once } from "node:events";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import tls from "node:tls";
import test from "node:test";
import { NONCE_HEADER, OUTCOME_HEADER, RESPONSE_RELAY_HEADERS } from "../defense/core/types";
import { Collector } from "../lab/defense/collector";
import { createPrivateBrowserIngress, RECEIPT_HEADER, runLedger } from "../lab/defense/private-browser/ingress";
import { createStagingGateway } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const runId = "6924111b-0e3f-42da-b5c1-0ffbbb517462";
const server = syntheticTlsCertificate();
const client = syntheticTlsCertificate();
const stranger = syntheticTlsCertificate();

async function freePort(): Promise<number> {
  const probe = net.createServer().listen(0, "127.0.0.1");
  await once(probe, "listening");
  const { port } = probe.address() as net.AddressInfo;
  probe.close();
  await once(probe, "close");
  return port;
}

/** A fake Plane that records what crosses the ingress and answers with every relayable header plus some that must not pass. */
async function withIngress(run: (context: { port: number; collector: Collector; seen: http.IncomingHttpHeaders[]; peers: Set<net.Socket>; counts: ReturnType<typeof createPrivateBrowserIngress>["counts"]; inFlight: () => number }) => Promise<void>, hold?: () => Promise<void>) {
  const seen: http.IncomingHttpHeaders[] = [];
  const peers = new Set<net.Socket>();
  const plane = http.createServer(async (req, res) => {
    peers.add(req.socket);
    seen.push(req.headers);
    if (req.url === "/held") await hold?.();
    const headers: http.OutgoingHttpHeaders = { [OUTCOME_HEADER]: "proxied", "set-cookie": "session=1", server: "upstream", "x-powered-by": "upstream" };
    for (const name of RESPONSE_RELAY_HEADERS) headers[name] = name === "content-type" ? "text/plain" : `value-of-${name}`;
    res.writeHead(200, headers);
    res.end("read");
  }).listen(0, "127.0.0.1");
  await once(plane, "listening");
  const port = await freePort();
  const collector = new Collector(null);
  const ingress = createPrivateBrowserIngress({
    port, planePort: (plane.address() as net.AddressInfo).port, ledger: runLedger(collector, runId), assets: new Set<string>(),
    tls: { ca: client.cert, cert: server.cert, key: server.key },
  });
  await ingress.listen();
  try {
    await run({ port, collector, seen, peers, counts: ingress.counts, inFlight: ingress.inFlight });
  } finally {
    await ingress.close();
    plane.close();
  }
}

function exchange(port: number, request: string, identity: { cert: string; key: string } | null = client) {
  return new Promise<{ status: number | null; headers: Record<string, string> }>(resolve => {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: server.cert, minVersion: "TLSv1.3", ...(identity ?? {}) });
    const chunks: Buffer[] = [];
    socket.on("secureConnect", () => socket.write(request));
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("error", () => undefined);
    socket.on("close", () => {
      const [head] = Buffer.concat(chunks).toString("latin1").split("\r\n\r\n");
      const status = /^HTTP\/1\.1 (\d{3})/.exec(head)?.[1];
      const headers = Object.fromEntries(head.split("\r\n").slice(1).map(line => [line.slice(0, line.indexOf(":")).toLowerCase(), line.slice(line.indexOf(":") + 1).trim()]));
      resolve({ status: status === undefined ? null : Number(status), headers });
    });
  });
}

test("owns the upstream request metadata and relays exactly the Plane's response headers", async () => {
  await withIngress(async ({ port, collector, seen }) => {
    const { status, headers } = await exchange(port, `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n`
      + `X-Forwarded-For: 203.0.113.7\r\nForwarded: for=203.0.113.7\r\nX-Request-Id: caller\r\n${NONCE_HEADER}: callerchosennonce00000\r\n${OUTCOME_HEADER}: proxied\r\nCookie: a=b\r\n\r\n`);
    assert.equal(status, 200);
    assert.equal(seen.length, 1);
    assert.deepEqual(Object.keys(seen[0]).sort(), ["connection", "host", NONCE_HEADER]);
    assert.equal(seen[0].host, `127.0.0.1:${port}`);
    assert.notEqual(seen[0][NONCE_HEADER], "callerchosennonce00000");
    assert.equal(headers[RECEIPT_HEADER], runId + ".r1");
    for (const name of RESPONSE_RELAY_HEADERS) assert.equal(headers[name], name === "content-type" ? "text/plain" : `value-of-${name}`, name);
    for (const name of [OUTCOME_HEADER, "set-cookie", "server", "x-powered-by"]) assert.equal(headers[name], undefined, name);
    const record = collector.recordFor(seen[0][NONCE_HEADER] as string);
    assert.deepEqual(record?.harness, [{ kind: "SENT" }, { kind: "CLIENT_COMPLETED", result: "response", status: 200, outcomeHeader: "proxied" }]);
  });
});

test("a request without an evidence record is refused before the Plane and counted apart from busy refusals", async () => {
  const seen: string[] = [];
  const plane = http.createServer((req, res) => { seen.push(req.url ?? ""); res.end(); }).listen(0, "127.0.0.1");
  await once(plane, "listening");
  const port = await freePort();
  const completed: string[] = [];
  let open = false;
  const ingress = createPrivateBrowserIngress({
    port, planePort: (plane.address() as net.AddressInfo).port, assets: new Set<string>(),
    ledger: { reserve: () => (open ? { nonce: "AAAAAAAB" + "a".repeat(14), receipt: runId + ".r1" } : null), completed: nonce => { completed.push(nonce); } },
    tls: { ca: client.cert, cert: server.cert, key: server.key },
  });
  await ingress.listen();
  try {
    const read = `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`;
    const refused = await exchange(port, read);
    assert.equal(refused.status, 503);
    assert.equal(refused.headers[RECEIPT_HEADER], undefined);
    assert.deepEqual([seen.length, completed.length], [0, 0]);
    assert.deepEqual(ingress.counts(), { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 1, admitted: 0 });
    open = true;
    assert.equal((await exchange(port, read)).status, 200);
    assert.deepEqual([seen.length, completed.length, ingress.counts().admitted, ingress.inFlight()], [1, 1, 1, 0]);
  } finally {
    await ingress.close();
    plane.close();
  }
});

test("refuses unauthenticated clients and non-read requests before the Plane", async () => {
  await withIngress(async ({ port, collector, seen }) => {
    const read = `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`;
    assert.equal((await exchange(port, read, null)).status, null);
    assert.equal((await exchange(port, read, stranger)).status, null);
    const refused = {
      [`POST / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`]: 405,
      [`GET / HTTP/1.1\r\nHost: localhost:${port}\r\nConnection: close\r\n\r\n`]: 400,
      [`GET https://127.0.0.1:${port}/ HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`]: 400,
      [`GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`]: 400,
      [`GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n`]: 400,
    };
    for (const [request, expected] of Object.entries(refused)) assert.equal((await exchange(port, request)).status, expected, request.split("\r\n")[0]);
    assert.equal(seen.length, 0);
    assert.equal(collector.size, 0);
  });
});

test("accounts once for a missing HTTP/1.1 Host without forwarding or issuing a receipt", async () => {
  await withIngress(async ({ port, collector, seen, counts }) => {
    const response = await exchange(port, "GET / HTTP/1.1\r\nConnection: close\r\n\r\n");
    assert.equal(response.status, 400);
    assert.equal(response.headers[RECEIPT_HEADER], undefined);
    assert.deepEqual(counts(), { tlsErrors: 0, httpRefusals: 1, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 });
    assert.equal(seen.length, 0);
    assert.equal(collector.size, 0);
  });
});

test("counts each absent or unusable Host refusal exactly once, whatever the method or HTTP version, without forwarding it", async () => {
  await withIngress(async ({ port, collector, seen, counts }) => {
    // The first four never reach the request handler (Node answers 400 itself). HTTP/1.0 without a Host and an empty Host do reach it
    // and are counted there, so also counting them in the response constructor would count them twice.
    const refused: [string, string][] = [
      ["POST without a Host", "POST / HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"],
      ["Upgrade without a Host", "GET / HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"],
      ["Expect without a Host", "GET / HTTP/1.1\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"],
      ["absolute-form target without a Host", `GET https://127.0.0.1:${port}/ HTTP/1.1\r\nConnection: close\r\n\r\n`],
      ["HTTP/1.0 without a Host", "GET / HTTP/1.0\r\n\r\n"],
      ["an empty Host", "GET / HTTP/1.1\r\nHost:\r\nConnection: close\r\n\r\n"],
    ];
    let expected = 0;
    for (const [label, request] of refused) {
      const response = await exchange(port, request);
      assert.equal(response.status, 400, label);
      assert.equal(response.headers[RECEIPT_HEADER], undefined, label);
      assert.equal(counts().httpRefusals, ++expected, label);
    }
    assert.deepEqual(counts(), { tlsErrors: 0, httpRefusals: refused.length, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 });
    assert.equal(seen.length, 0);
    assert.equal(collector.size, 0);
  });
});

/** Writes one raw request stream, collects what comes back until the server closes the connection. */
function rawExchange(port: number, request: string) {
  return new Promise<string>(resolve => {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: server.cert, minVersion: "TLSv1.3", ...client });
    const chunks: Buffer[] = [];
    socket.on("secureConnect", () => socket.write(request));
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("error", () => undefined);
    socket.on("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
  });
}

async function settled(ingress: { inFlight(): number }, limitMs = 2_000) {
  const end = Date.now() + limitMs;
  while (ingress.inFlight() !== 0 && Date.now() < end) await new Promise(resolve => setTimeout(resolve, 20));
  return ingress.inFlight();
}

test("a read pipelined behind a connection-closing response is not admitted, forwarded or left in flight", async () => {
  await withIngress(async ({ port, collector, seen, counts, inFlight }) => {
    const valid = (extra = "") => `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${extra}\r\n`;
    const cases: [string, string][] = [
      ["wrong Host", `GET / HTTP/1.1\r\nHost: localhost:1\r\n\r\n${valid("Connection: close\r\n")}`],
      ["405", `POST / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n${valid("Connection: close\r\n")}`],
      ["missing Host", `GET / HTTP/1.1\r\n\r\n${valid("Connection: close\r\n")}`],
    ];
    for (const [label, request] of cases) {
      const before = counts();
      const response = await rawExchange(port, request);
      assert.equal(response.match(/^HTTP\/1\.1 /gm)?.length, 1, `${label}: only the refusal is answered`);
      assert.equal(await settled({ inFlight }), 0, `${label}: no slot is left occupied`);
      assert.equal(counts().admitted, before.admitted, `${label}: the pipelined read is not admitted`);
      assert.equal(counts().busyRefusals, before.busyRefusals + 1, `${label}: it is counted once as a closing-connection refusal`);
    }
    assert.equal(seen.length, 0);
    assert.equal(collector.size, 0);
  });
});

test("a read pipelined behind an admitted request, with its connection lost, releases both slots and ends both reset", async () => {
  const sockets = new Set<net.Socket>();
  const plane = http.createServer(() => undefined).listen(0, "127.0.0.1");
  plane.on("connection", socket => { sockets.add(socket); });
  await once(plane, "listening");
  const port = await freePort();
  const collector = new Collector(null);
  const nonces: string[] = [];
  const base = runLedger(collector, runId);
  const ingress = createPrivateBrowserIngress({
    port, planePort: (plane.address() as net.AddressInfo).port, assets: new Set<string>(),
    ledger: { reserve: meta => { const reserved = base.reserve(meta); if (reserved) nonces.push(reserved.nonce); return reserved; }, completed: base.completed },
    tls: { ca: client.cert, cert: server.cert, key: server.key },
  });
  await ingress.listen();
  try {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: server.cert, minVersion: "TLSv1.3", ...client });
    socket.on("error", () => undefined);
    await once(socket, "secureConnect");
    const read = `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`;
    socket.write(read + read);
    for (let n = 0; ingress.inFlight() < 2 && n < 100; n++) await new Promise(resolve => setTimeout(resolve, 10));
    assert.equal(ingress.inFlight(), 2);
    socket.destroy();
    assert.equal(await settled(ingress), 0);
    assert.deepEqual(nonces.map(nonce => collector.recordFor(nonce)?.harness.at(-1)), [{ kind: "CLIENT_COMPLETED", result: "reset", status: undefined, outcomeHeader: undefined }, { kind: "CLIENT_COMPLETED", result: "reset", status: undefined, outcomeHeader: undefined }]);
  } finally {
    await ingress.close();
    for (const socket of sockets) socket.destroy();
    plane.close();
  }
});

test("a connection that dies while its request is in flight releases the slot and records a reset", async () => {
  const sockets = new Set<net.Socket>();
  const plane = http.createServer(() => undefined).listen(0, "127.0.0.1");
  plane.on("connection", socket => { sockets.add(socket); });
  await once(plane, "listening");
  const port = await freePort();
  const collector = new Collector(null);
  const nonces: string[] = [];
  const ingress = createPrivateBrowserIngress({
    port, planePort: (plane.address() as net.AddressInfo).port, assets: new Set<string>(), ledger: { reserve: meta => { const reserved = runLedger(collector, runId).reserve(meta); if (reserved) nonces.push(reserved.nonce); return reserved; }, completed: (nonce, outcome) => collector.clientCompleted(nonce, outcome) },
    tls: { ca: client.cert, cert: server.cert, key: server.key },
  });
  await ingress.listen();
  try {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: server.cert, minVersion: "TLSv1.3", ...client });
    socket.on("error", () => undefined);
    await once(socket, "secureConnect");
    socket.write(`GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`);
    while (ingress.inFlight() === 0) await new Promise(resolve => setTimeout(resolve, 10));
    socket.destroy();
    assert.equal(await settled(ingress), 0);
    assert.equal(JSON.stringify(collector.recordFor(nonces[0])?.harness.at(-1)), JSON.stringify({ kind: "CLIENT_COMPLETED", result: "reset" }));
  } finally {
    await ingress.close();
    for (const socket of sockets) socket.destroy();
    plane.close();
  }
});

test("pipelined reads on a keep-alive connection are all admitted and answered", async () => {
  await withIngress(async ({ port, counts, inFlight }) => {
    const read = (extra = "") => `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n${extra}\r\n`;
    const answered = await rawExchange(port, read() + read() + read("Connection: close\r\n"));
    assert.equal(answered.match(/HTTP\/1\.1 200 /g)?.length, 3);
    assert.equal(await settled({ inFlight }), 0);
    assert.deepEqual(counts(), { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 3 });
  });
});

test("the real gateway never gets a 502 when a pooled read crosses the ingress age limit", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  function advance(ms: number) { now += ms; t.mock.timers.tick(ms); }
  await withIngress(async ({ port, counts, seen }) => {
    const browser = syntheticTlsCertificate();
    const token = randomBytes(32).toString("base64url");
    const audit: string[] = [];
    const gateway = createStagingGateway({
      ingressPort: port, browserTls: browser, ingressTls: { ...client, ca: server.cert },
      credentials: new Map([["reviewer", createHash("sha256").update(token).digest()]]),
      audit: event => { audit.push(event.kind); },
    });
    gateway.listen(0, "127.0.0.1");
    await once(gateway, "listening");
    const gatewayPort = (gateway.address() as net.AddressInfo).port;
    const issued = channel("http.client.request.start");
    const reuse: boolean[] = [];
    const connections: (string | undefined)[] = [];
    function assigned(message: unknown) {
      const { request } = message as { request: http.ClientRequest };
      if (!(request.socket instanceof tls.TLSSocket) || request.getHeader("host") !== "127.0.0.1:" + port) return;
      reuse.push(request.reusedSocket);
      request.once("response", response => connections.push(response.headers.connection));
      // Deliver expiry after the agent has picked a socket, before ingress can handle this read.
      if (request.path === "/boundary") advance(1);
    }
    async function read(path: string) {
      const req = https.get({ host: "127.0.0.1", port: gatewayPort, ca: browser.cert, agent: false, auth: "reviewer:" + token, path });
      const [res] = await once(req, "response") as [http.IncomingMessage];
      await once(res.resume(), "end");
      return res.statusCode;
    }
    issued.subscribe(assigned);
    try {
      const statuses = [await read("/prime")];
      // Shorten the remaining lifetime to six seconds without a configurable production limit.
      advance(60_000 - 6_000);
      statuses.push(await read("/before"));
      advance(3_000);
      statuses.push(await read("/close"));
      advance(2_999);
      statuses.push(await read("/boundary"));
      assert.deepEqual(statuses, [200, 200, 200, 200]);
      assert.equal(now, 60_000);
      assert.deepEqual(reuse, [false, true, true, false]);
      assert.deepEqual(connections, ["keep-alive", "keep-alive", "close", "keep-alive"]);
      assert.equal(audit.includes("upstream_failure"), false);
      assert.equal(seen.length, 4);
      assert.equal(counts().admitted, 4);
    } finally {
      issued.unsubscribe(assigned);
      gateway.closeAllConnections();
      await new Promise<void>(resolve => gateway.close(() => resolve()));
    }
  });
});

test("an expired socket releases its ingress slot even if the late peer keeps its side open", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  await withIngress(async ({ port, counts, seen }) => {
    const incoming = channel("http.server.request.start");
    let ingress!: https.Server;
    function observe(message: unknown) {
      const event = message as { request: http.IncomingMessage; server: https.Server };
      if (event.request.socket.localPort === port) ingress = event.server;
    }
    incoming.subscribe(observe);
    const options: tls.ConnectionOptions & net.SocketConstructorOpts = {
      host: "127.0.0.1", port, ...client, ca: server.cert, allowHalfOpen: true,
    };
    const socket = tls.connect(options);
    const slots = () => new Promise<number>((resolve, reject) => ingress.getConnections((err, n) => err ? reject(err) : resolve(n)));
    const read = `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n\r\n`;
    try {
      await once(socket, "secureConnect");
      socket.write(read);
      await once(socket, "data");
      now = 60_000; // Force a late arrival before the expiry timer runs.
      socket.write(read);
      await once(socket, "end", { signal: AbortSignal.timeout(3_000) });
      assert.equal(counts().busyRefusals, 1);
      assert.equal(counts().admitted, 1);
      assert.equal(seen.length, 1);
      assert.equal(socket.writableEnded, false);
      t.mock.timers.tick(999);
      assert.equal(await slots(), 1);
      t.mock.timers.tick(1);
      assert.equal(await slots(), 0);
    } finally {
      incoming.unsubscribe(observe);
      socket.destroy();
    }
  });
});

test("an mTLS read spanning 60 seconds succeeds with Connection close, then a fresh verified handshake", async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const arrived = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  await withIngress(async ({ port, inFlight, counts }) => {
    const agent = new https.Agent({ ...client, ca: server.cert, keepAlive: true, maxSockets: 1, maxCachedSessions: 0 });
    async function read(path: string, i: number) {
      const req = https.get({ host: "127.0.0.1", port, path, agent });
      const [res] = await once(req, "response") as [http.IncomingMessage];
      const socket = res.socket as tls.TLSSocket;
      assert.ok(socket.authorized && socket.getProtocol() === "TLSv1.3" && !socket.isSessionReused());
      assert.equal(res.statusCode, 200);
      assert.equal(res.headers[RECEIPT_HEADER], runId + ".r" + i);
      assert.equal(res.headers.connection, i === 2 ? "close" : "keep-alive");
      let body = "";
      for await (const chunk of res) body += chunk;
      assert.equal(body, "read");
      return socket;
    }
    try {
      const first = await read("/", 1);
      now = 59_999;
      t.mock.timers.tick(now);
      const held = read("/held", 2);
      await Promise.race([arrived.promise, held.then(() => assert.fail("held response completed before release"))]);
      now += 2;
      t.mock.timers.tick(2);
      release.resolve();
      assert.equal(await held, first);
      assert.notEqual(await read("/", 3), first);
      assert.equal(inFlight(), 0);
      assert.deepEqual(counts(), { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 3 });
    } finally {
      release.resolve();
      agent.destroy();
    }
  }, () => { arrived.resolve(); return release.promise; });
});

test("the private ingress closes a pooled mTLS connection at its jittered limit and the next read starts fresh", async () => {
  await withIngress(async ({ port }) => {
    const agent = new https.Agent({ ...client, ca: server.cert, keepAlive: true, maxSockets: 1, maxCachedSessions: 0 });
    try {
      let retired = false;
      for (let i = 1; i <= 1_101; i++) {
        const req = https.get({ host: "127.0.0.1", port, agent });
        const [res] = await once(req, "response") as [http.IncomingMessage];
        const socket = res.socket as tls.TLSSocket;
        assert.ok(socket.authorized && socket.getProtocol() === "TLSv1.3" && !socket.isSessionReused());
        await once(res.resume(), "end");
        assert.equal(res.statusCode, 200);
        assert.equal(res.headers[RECEIPT_HEADER], runId + ".r" + i);
        assert.equal(req.reusedSocket, i > 1 && !retired);
        if (res.headers.connection === "close") {
          assert.ok(!retired && i >= 900 && i <= 1_100);
          retired = true;
        } else {
          assert.equal(res.headers.connection, "keep-alive");
          // Leave a second beyond the gateway's four-second idle timeout.
          assert.equal(res.headers["keep-alive"], "timeout=5, max=1100");
          if (retired) return;
        }
      }
      assert.fail("expected retirement and a fresh socket by request 1,101");
    } finally {
      agent.destroy();
    }
  });
});

test("distinct TLS connections reuse one Plane socket with fresh tags and receipts", async () => {
  await withIngress(async ({ port, seen, peers }) => {
    for (const i of [1, 2, 3]) {
      const reply = await exchange(port, `GET / HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
      assert.equal(reply.status, 200);
      assert.equal(reply.headers[RECEIPT_HEADER], runId + ".r" + i);
    }
    assert.equal(peers.size, 1);
    assert.equal(new Set(seen.map(headers => headers[NONCE_HEADER])).size, 3);
  });
});
