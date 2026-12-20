import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import net from "node:net";
import path from "node:path";
import { test } from "node:test";
import { createBoundary } from "../defense/boundary/boundary";
import { BOUNDARY_FINALITY_KINDS, ProducerFinality, segmentNonce } from "../defense/core/finality";
import { importPrivateKey, importPublicKey, issuePb } from "../defense/core/hop-proof";
import type { BoundaryEvent, EventFrame } from "../defense/core/ledger";
import { buildApprovedRequest, HOP_PB_HEADER } from "../defense/core/semantic-request";
import type { CollectorSink } from "../lab/defense/collector";
import { ChainBoundaryProcess } from "../lab/defense/field-processes";
import { HopTrustRoot } from "../lab/defense/hop-keys";

/**
 * Independent acceptance regressions for the private read scope at the Origin Boundary (PR #89). App contact is observed by a raw TCP
 * server that shares no code with the defense chain: a request that never reached its socket was never forwarded.
 */
const HOST = "127.0.0.1:18443";
const ASSET = "/_next/static/chunks/app-1.js";
const FORM = "name=a&email=b&company=c";
const LIMITS = { replayCapacity: 4_096, bodyDeadlineMs: 2_000, forwardTimeoutMs: 2_000, baLifetimeMs: 1_500 };
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

async function instrumentedApp() {
  const lines: string[] = [];
  const server = net.createServer((socket) => {
    let head = "";
    socket.on("data", (chunk) => {
      if (head === null) return;
      head += chunk.toString("latin1");
      if (!head.includes("\r\n\r\n")) return;
      lines.push(head.slice(0, head.indexOf("\r\n")));
      head = null as unknown as string;
      socket.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok");
    });
    socket.on("error", () => undefined);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return { lines, port: (server.address() as net.AddressInfo).port, close: () => new Promise<void>((resolve) => server.close(() => resolve())) };
}

function planeIssuer(trust: HopTrustRoot) {
  const issuer = { kid: trust.kidP, privateKey: importPrivateKey(trust.keyMaterial().privateP), boundaryId: trust.boundaryId, lifetimeMs: 4_000, now: () => Date.now() };
  let hop = 0;
  return (method: "GET" | "POST", target: string) => {
    const headers: [string, string][] = [["host", HOST]];
    if (method === "POST") headers.push(["content-type", "application/x-www-form-urlencoded"], ["content-length", String(FORM.length)]);
    const approved = buildApprovedRequest({ method, target, headers, bodyStatus: method === "POST" ? "complete" : "none", body: method === "POST" ? Buffer.from(FORM) : null });
    assert.ok(approved.ok);
    const nonce = segmentNonce(1, randomBytes(10));
    const issued = issuePb(issuer, approved.approved, { hop: ++hop, corr: nonce });
    return { nonce, hop, header: issued.header, tag: issued.tag };
  };
}

/** One raw request; `vanishAfterMs` sends only part of a POST body and then destroys the connection. */
function send(port: number, method: string, target: string, proof: string, options: { vanishAfterMs?: number } = {}): Promise<{ status: number | null; body: string }> {
  return new Promise((resolve) => {
    let data = "";
    const socket = net.connect(port, "127.0.0.1", () => {
      const lines = [`${method} ${target} HTTP/1.1`, `host: ${HOST}`, "connection: close", `${HOP_PB_HEADER}: ${proof}`];
      if (method === "POST") lines.push("content-type: application/x-www-form-urlencoded", `content-length: ${FORM.length}`);
      socket.write(lines.join("\r\n") + "\r\n\r\n" + (method === "POST" ? (options.vanishAfterMs === undefined ? FORM : FORM.slice(0, 5)) : ""));
      if (options.vanishAfterMs !== undefined) setTimeout(() => socket.destroy(), options.vanishAfterMs);
    });
    const done = () => {
      const status = /^HTTP\/1\.1 (\d{3})/.exec(data);
      resolve({ status: status ? Number(status[1]) : null, body: data.includes("\r\n\r\n") ? data.slice(data.indexOf("\r\n\r\n") + 4) : "" });
    };
    socket.on("data", (chunk) => { data += chunk.toString("latin1"); });
    socket.on("close", done);
    socket.on("error", () => undefined);
  });
}

function boundarySink() {
  const events: BoundaryEvent[] = [];
  const sink = {
    ingestBoundaryFrame: (frame: EventFrame<BoundaryEvent>) => { events.push(...frame.events); return events.length; },
    boundaryFinished: () => undefined,
    boundaryExited: () => undefined,
  } as unknown as CollectorSink;
  return { events, sink };
}

test("the Boundary process enforces the private read scope delivered in its startup message, and only that profile", async () => {
  const trust = new HopTrustRoot();
  const sign = planeIssuer(trust);
  const app = await instrumentedApp();
  const scopedSink = boundarySink();
  const otherSink = boundarySink();
  const scoped = await ChainBoundaryProcess.start(scopedSink.sink, { ...trust.boundaryInit(app.port, LIMITS), readOnlyAssets: [ASSET] });
  const other = await ChainBoundaryProcess.start(otherSink.sink, trust.boundaryInit(app.port, LIMITS));
  try {
    const page = sign("GET", "/gizlilik");
    const asset = sign("GET", ASSET);
    const denied = sign("GET", "/scope-fixture");
    assert.equal((await send(scoped.port, "GET", "/gizlilik", page.header)).status, 200);
    assert.equal((await send(scoped.port, "GET", ASSET, asset.header)).status, 200);
    const refusal = await send(scoped.port, "GET", "/scope-fixture", denied.header);
    assert.equal(refusal.status, 403);
    assert.equal(refusal.body, "");
    assert.deepEqual(app.lines, ["GET /gizlilik HTTP/1.1", `GET ${ASSET} HTTP/1.1`], "the authenticated out-of-scope request never reached the app");

    // A composition without the private read profile keeps its previous admission policy for the same authenticated request.
    const unscoped = sign("GET", "/scope-fixture");
    assert.equal((await send(other.port, "GET", "/scope-fixture", unscoped.header)).status, 200);
    assert.equal(app.lines.at(-1), "GET /scope-fixture HTTP/1.1");

    await scoped.finish(3_000);
    const mine = scopedSink.events.filter((event) => event.nonce === denied.nonce);
    assert.deepEqual(mine.map((event) => event.kind), ["BOUNDARY_ARRIVED", "BOUNDARY_REJECTED", "BOUNDARY_RESPONDED"]);
    assert.equal(mine[1].reason, "ob.read_scope_denied");
    assert.equal(mine[1].hop, denied.hop);
    assert.equal(mine[1].pbTag, denied.tag);
    assert.equal(mine[2].status, 403);
    assert.equal(scopedSink.events.some((event) => event.nonce === denied.nonce && (event.kind === "APP_PROOF_ISSUED" || event.kind === "BOUNDARY_FORWARDED")), false);
  } finally {
    await scoped.stop();
    await other.stop();
    await app.close();
  }
});

test("the inquiry profile adds one proof-bound POST to the closed read scope", async () => {
  const trust = new HopTrustRoot();
  const sign = planeIssuer(trust);
  const app = await instrumentedApp();
  const scoped = await ChainBoundaryProcess.start(boundarySink().sink, {
    ...trust.boundaryInit(app.port, LIMITS), readOnlyAssets: [ASSET], privateInquiry: true,
  });
  const closed = await ChainBoundaryProcess.start(boundarySink().sink, {
    ...trust.boundaryInit(app.port, LIMITS), readOnlyAssets: [ASSET],
  });
  try {
    const target = "/api/public-inquiries";
    assert.equal((await send(closed.port, "POST", target, sign("POST", target).header)).status, 403);
    assert.equal((await send(scoped.port, "POST", target, "invalid-proof")).status, 403);
    const alternate = target + "?other=1";
    assert.equal((await send(scoped.port, "POST", alternate, sign("POST", alternate).header)).status, 403);
    assert.equal((await send(scoped.port, "POST", target, sign("POST", target).header)).status, 200);
    assert.deepEqual(app.lines, ["POST /api/public-inquiries HTTP/1.1"]);
  } finally {
    await scoped.stop();
    await closed.stop();
    await app.close();
  }
});

test("the private-browser chain composes its Boundary with the release's read scope", () => {
  const chain = readFileSync(path.join(__dirname, "..", "lab", "defense", "private-browser", "chain.ts"), "utf8");
  const starts = [...chain.matchAll(/ChainBoundaryProcess\.start\(sink, \{([\s\S]*?)\n    \}, 20_000, cohort && launchRole\("pb", cohort\)\);/g)];
  assert.equal(starts.length, 1, "one scoped Boundary launcher, with a PB-only finite endpoint");
  assert.equal((chain.match(/ChainBoundaryProcess\.start\(/g) ?? []).length, 1);
  const start = starts[0][1];
  assert.match(start, /\breadOnlyAssets: assets,/, "a private chain Boundary without its scope would silently forward authenticated out-of-scope requests");
  // One asset list feeds the Plane's static asset gate and the Boundary's scope, so the two layers cannot drift apart.
  assert.match(chain, /\bassets: \[\.\.\.assets\],/);
});

test("a Boundary refusal whose client vanished during the body read records exactly one terminal event, so its segment can be fenced", async () => {
  const trust = new HopTrustRoot();
  const material = trust.keyMaterial();
  const sign = planeIssuer(trust);
  const app = await instrumentedApp();
  const events: Omit<BoundaryEvent, "seq" | "t">[] = [];
  const finality = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
  const boundary = createBoundary({
    appPort: app.port, keyP: importPublicKey(material.publicP), kidP: trust.kidP, boundaryId: trust.boundaryId,
    keyB: importPrivateKey(material.privateB), kidB: trust.kidB, appId: trust.appId, limits: LIMITS,
    emit: (event) => { finality.observe(event); events.push(event); return events.length; },
    admit: (nonce) => finality.admit(nonce),
  });
  const port = await boundary.listen();
  try {
    const vanished = sign("POST", "/api/public-inquiries");
    await send(port, "POST", "/api/public-inquiries", vanished.header, { vanishAfterMs: 100 });
    // The refusal and its terminal event are emitted in the same turn; wait (bounded) only for the refusal itself.
    for (let waited = 0; waited < 3_000 && !events.some((event) => event.nonce === vanished.nonce && event.kind === "BOUNDARY_REJECTED"); waited += 20) await sleep(20);
    const mine = events.filter((event) => event.nonce === vanished.nonce);
    assert.deepEqual(mine.map((event) => event.kind), ["BOUNDARY_ARRIVED", "BOUNDARY_REJECTED", "BOUNDARY_ABORTED"]);
    assert.equal(mine[1].reason, "ob.content_incomplete");
    const stats = boundary.stats();
    assert.equal(stats.arrived, stats.responded + stats.aborted);
    assert.equal(finality.fence({ segment: 1, id: 1 }).open, 0, "an arrival without a terminal event would hold the segment's producer fence open forever");
    assert.deepEqual(app.lines, []);
  } finally {
    await boundary.close();
    await app.close();
  }
});
