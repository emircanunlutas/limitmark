import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import http from "node:http";
import net from "node:net";
import { test } from "node:test";
import { createBoundary } from "../defense/boundary/boundary";
import {
  APP_FINALITY_KINDS, BOUNDARY_FINALITY_KINDS, FINALITY_CONTRACT, MAX_SEGMENT, PLANE_FINALITY_KINDS, ProducerFinality, nonceSegment, parseFence, parseFinalityReport, segmentNonce,
} from "../defense/core/finality";
import { importPrivateKey, importPublicKey, issuePb } from "../defense/core/hop-proof";
import type { AppEvent, BoundaryEvent, EventFrame, PlaneEvent } from "../defense/core/ledger";
import { MEASUREMENT_PATTERN } from "../defense/core/semantic-request";
import { NONCE_PATTERN } from "../defense/core/types";
import { ShapeGate } from "../defense/layers/a7-shape-gate";
import { createAppGuard } from "../defense/origin/app-guard";
import { createSyntheticOrigin } from "../defense/origin/synthetic-origin";
import { createFront } from "../defense/plane/front";
import { SemanticGate } from "../defense/plane/semantic-gate";
import { BA0_COLLAPSE_LOCAL_V1 } from "../lab/defense/collapse-thresholds";
import type { CollectorSink, PlaneFin } from "../lab/defense/collector";
import { HopTrustRoot } from "../lab/defense/hop-keys";
import { PLANE_L2_ENTRY, PlaneProcess } from "../lab/defense/plane-process";

const id = (segment: number) => segmentNonce(segment, randomBytes(10));
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

// ------------------------------------------------------------------------------------------------ the id format and the fence message

test("a correlation id carries its segment in the shared 22-character id format; anything else names no segment", () => {
  for (const segment of [1, 2, 255, 65_536, 2 ** 32 + 7, MAX_SEGMENT]) {
    const nonce = id(segment);
    assert.match(nonce, NONCE_PATTERN);
    assert.match(nonce, MEASUREMENT_PATTERN);
    assert.equal(nonceSegment(nonce), segment);
  }
  for (const bad of [0, -1, 1.5, MAX_SEGMENT + 1, Number.NaN]) assert.throws(() => segmentNonce(bad, randomBytes(10)), String(bad));
  assert.throws(() => segmentNonce(1, randomBytes(9)));
  for (const bad of ["", "short", "A".repeat(21), "A".repeat(23), "AAAAAAAAAAAAAAAAAAAAA+", "AAAAAAAAAAAAAAAAAAAAA="]) assert.equal(nonceSegment(bad), null, bad);
  // Two ids of one segment differ in their 80 random bits.
  assert.notEqual(id(7), id(7));
});

test("a fence from the IPC pipe is accepted only with a positive safe segment and attempt id", () => {
  assert.deepEqual(parseFence({ segment: 3, id: 9 }), { segment: 3, id: 9 });
  for (const bad of [undefined, null, 3, "x", {}, { segment: 0, id: 1 }, { segment: 1, id: 0 }, { segment: 1.5, id: 1 }, { segment: MAX_SEGMENT + 1, id: 1 },
    { segment: "1", id: 1 }, { segment: 1, id: Number.MAX_SAFE_INTEGER + 1 }]) {
    assert.equal(parseFence(bad), null, JSON.stringify(bad));
  }
});

test("a producer report requires every field with bounded integer counters and a boolean overflow latch", () => {
  const valid = new ProducerFinality(PLANE_FINALITY_KINDS).fence({ segment: 1, id: 1 });
  assert.deepEqual(parseFinalityReport(valid), valid);
  for (const field of Object.keys(valid)) {
    const missing = { ...valid } as Record<string, unknown>;
    delete missing[field];
    assert.equal(parseFinalityReport(missing), null, `missing ${field}`);
  }
  for (const field of ["open", "openEarlier", "fenced", "violations"] as const) {
    for (const bad of [-1, 0.5, Number.NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, "0", null]) {
      assert.equal(parseFinalityReport({ ...valid, [field]: bad }), null, `${field}: ${String(bad)}`);
    }
  }
  for (const bad of [0, MAX_SEGMENT + 1, Number.NaN, undefined]) assert.equal(parseFinalityReport({ ...valid, watermark: bad }), null);
  for (const bad of [0, "false", null]) assert.equal(parseFinalityReport({ ...valid, overflow: bad }), null);
});

// ------------------------------------------------------------------------------------------------ the producer bookkeeping

test("before any fence a producer admits everything; a fence refuses only requests of fenced segments that are not in progress", () => {
  const finality = new ProducerFinality(PLANE_FINALITY_KINDS);
  const [a, b, c] = [id(1), id(1), id(2)];
  assert.equal(finality.admit(a), true);
  finality.observe({ nonce: a, kind: "INGRESS_ACCEPTED" });
  finality.observe({ nonce: a, kind: "L1_ENTERED" });
  assert.deepEqual(finality.fence({ segment: 1, id: 1 }), {
    contract: FINALITY_CONTRACT, segment: 1, id: 1, watermark: 1, open: 1, openEarlier: 0, fenced: 0, violations: 0, overflow: false,
  });
  // `a` is in progress: its own processing continues. `b` of the same segment had not arrived: refused, counted, no event.
  assert.equal(finality.admit(a), true);
  assert.equal(finality.admit(b), false);
  assert.equal(finality.admit(c), true, "a later segment is never fenced by an earlier fence");
  finality.observe({ nonce: a, kind: "INGRESS_RESPONDED" });
  assert.deepEqual(finality.fence({ segment: 1, id: 2 }), { ...finality.fence({ segment: 1, id: 2 }), open: 0, fenced: 1, violations: 0 });
  // After its terminal event `a` is final here too.
  assert.equal(finality.admit(a), false);
  // The watermark never decreases.
  finality.fence({ segment: 3, id: 3 });
  assert.equal(finality.fence({ segment: 2, id: 4 }).watermark, 3);
  assert.equal(finality.admit(c), false);
});

test("in-progress requests are counted per handling, by their own segment, and anything attributed to a fenced finished request is a violation", () => {
  const boundary = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
  const [old, current] = [id(4), id(5)];
  boundary.observe({ nonce: old, kind: "BOUNDARY_ARRIVED" });
  boundary.observe({ nonce: current, kind: "BOUNDARY_ARRIVED" });
  // A second handling of an in-progress id (a replay refusal) needs its own terminal before the id is finished.
  boundary.observe({ nonce: current, kind: "BOUNDARY_ARRIVED" });
  boundary.observe({ nonce: current, kind: "BOUNDARY_REJECTED" });
  boundary.observe({ nonce: current, kind: "BOUNDARY_RESPONDED" });
  assert.deepEqual([boundary.fence({ segment: 5, id: 1 }).open, boundary.fence({ segment: 5, id: 2 }).openEarlier], [1, 1]);
  boundary.observe({ nonce: current, kind: "BOUNDARY_RESPONDED" });
  boundary.observe({ nonce: old, kind: "BOUNDARY_ABORTED" });
  assert.deepEqual([boundary.fence({ segment: 5, id: 3 }).open, boundary.fence({ segment: 5, id: 4 }).openEarlier], [0, 0]);
  // A producer that breaks the contract: a first event and a late terminal for fenced, finished ids.
  boundary.observe({ nonce: id(2), kind: "BOUNDARY_ARRIVED" });
  boundary.observe({ nonce: current, kind: "BOUNDARY_RESPONDED" });
  boundary.observe({ nonce: null, kind: "BOUNDARY_PARSER_REJECTED" });
  assert.equal(boundary.fence({ segment: 5, id: 5 }).violations, 2);

  const app = new ProducerFinality(APP_FINALITY_KINDS);
  const refused = id(1);
  app.observe({ nonce: refused, kind: "APP_REFUSED" });
  assert.equal(app.fence({ segment: 1, id: 1 }).open, 0, "a refusal is a first and a terminal event at once");
});

test("an overflowed in-progress table is reported and stays reported", () => {
  const finality = new ProducerFinality(PLANE_FINALITY_KINDS, 2);
  for (const nonce of [id(1), id(1), id(1)]) finality.observe({ nonce, kind: "INGRESS_ACCEPTED" });
  assert.equal(finality.fence({ segment: 1, id: 1 }).overflow, true);
  assert.equal(finality.fence({ segment: 2, id: 2 }).overflow, true);
});

// ------------------------------------------------------------------------------------------------ the real Boundary, in process

/** A Plane front, a TCP hold, the real Boundary and the synthetic App guard, each producer with its own finality bookkeeping. */
async function heldChain() {
  const root = new HopTrustRoot();
  const material = root.keyMaterial();
  const planeFinality = new ProducerFinality(PLANE_FINALITY_KINDS);
  const boundaryFinality = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
  const plane: PlaneEvent[] = []; const boundaryEvents: BoundaryEvent[] = []; const app: AppEvent[] = [];
  const built = createAppGuard({
    keyB: importPublicKey(material.publicB), kidB: root.kidB, keyP: importPublicKey(material.publicP), kidP: root.kidP, appId: root.appId, boundaryId: root.boundaryId,
    replayCapacity: 4_096, bodyDeadlineMs: 2_000,
  });
  const origin = createSyntheticOrigin({ instance: "protected", onObservation: () => undefined, guard: built.guard, onApp: (event) => { app.push({ ...event, seq: app.length + 1, t: 0 }); } });
  const appPort = await origin.listen();
  const boundary = createBoundary({
    appPort, keyP: importPublicKey(material.publicP), kidP: root.kidP, boundaryId: root.boundaryId, keyB: importPrivateKey(material.privateB), kidB: root.kidB, appId: root.appId,
    limits: { replayCapacity: 4_096, bodyDeadlineMs: 2_000, forwardTimeoutMs: 2_000, baLifetimeMs: 1_500 },
    emit: (event) => { boundaryFinality.observe(event); boundaryEvents.push({ ...event, seq: boundaryEvents.length + 1, t: 0 }); return boundaryEvents.length; },
    admit: (nonce) => boundaryFinality.admit(nonce),
  });
  const boundaryPort = await boundary.listen();
  // The hold accepts the Plane's egress and keeps its bytes until released (a stalled Boundary or a delayed transport).
  const held: Buffer[] = [];
  const hold = net.createServer((socket) => { socket.on("data", (chunk) => held.push(chunk)); socket.on("error", () => undefined); });
  await new Promise<void>((resolve) => hold.listen(0, "127.0.0.1", () => resolve()));
  const issuer = { kid: root.kidP, privateKey: importPrivateKey(material.privateP), boundaryId: root.boundaryId, lifetimeMs: 4_000, now: () => Date.now() };
  const front = createFront({
    upstream: { host: "127.0.0.1", port: (hold.address() as net.AddressInfo).port },
    emit: (event) => { planeFinality.observe(event); plane.push({ ...event, seq: plane.length + 1, t: 0 }); return plane.length; },
    admit: (nonce) => planeFinality.admit(nonce),
    layer: new SemanticGate(new ShapeGate()),
    hop: { issue: (approved, context) => issuePb(issuer, approved, context) },
    egressTimeoutMs: 200,
  });
  const frontPort = await front.listen();
  const deliver = (bytes: Buffer): Promise<string> => new Promise((resolve) => {
    const socket = net.connect(boundaryPort, "127.0.0.1", () => socket.write(bytes));
    let answer = "";
    socket.on("data", (chunk) => { answer += chunk.toString("latin1"); });
    socket.on("close", () => resolve(answer.split("\r\n")[0]));
    socket.on("error", () => resolve(answer.split("\r\n")[0]));
  });
  return {
    frontPort, plane, boundaryEvents, app, planeFinality, boundaryFinality, origin,
    held: () => Buffer.concat(held),
    deliver,
    async close() { await front.close(); await boundary.close(); await origin.close(); hold.close(); },
  };
}

function get(port: number, target: string, nonce: string): Promise<number> {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port, method: "GET", path: target, agent: false, headers: { "x-ba0-nonce": nonce, accept: "text/html" } }, (response) => {
      response.resume();
      response.once("end", () => resolve(response.statusCode ?? 0));
    });
    request.once("error", reject);
    request.end();
  });
}

test("REAL BOUNDARY: a validly signed request delivered after its segment was fenced is refused, never forwarded and never attributed", async () => {
  // Without the fence (control): the same late delivery is admitted, forwarded and executed with events attributed to the request.
  for (const fenced of [false, true]) {
    const chain = await heldChain();
    try {
      const nonce = id(1);
      assert.equal(await get(chain.frontPort, "/gizlilik", nonce), 504, "the Plane's egress to the held Boundary times out");
      assert.deepEqual(chain.plane.map((event) => event.kind).slice(-2), ["EGRESS_FAILED", "INGRESS_RESPONDED"]);
      await sleep(20);
      if (fenced) {
        // The router fences segment 1 at both producers: nothing of it is in progress anywhere.
        assert.equal(chain.planeFinality.fence({ segment: 1, id: 1 }).open, 0);
        assert.equal(chain.boundaryFinality.fence({ segment: 1, id: 1 }).open, 0);
      }
      const status = await chain.deliver(chain.held());
      await sleep(50);
      if (fenced) {
        assert.equal(status, "HTTP/1.1 403 Forbidden");
        assert.deepEqual([chain.boundaryEvents.length, chain.app.length, chain.origin.stats().received], [0, 0, 0]);
        assert.deepEqual([chain.boundaryFinality.fence({ segment: 1, id: 2 }).fenced, chain.boundaryFinality.fence({ segment: 1, id: 3 }).violations], [1, 0]);
      } else {
        assert.match(status, /^HTTP\/1\.1 200/);
        assert.deepEqual(chain.boundaryEvents.map((event) => [event.kind, event.nonce === nonce]).slice(0, 2), [["BOUNDARY_ARRIVED", true], ["BOUNDARY_ADMITTED", true]]);
        assert.ok(chain.app.some((event) => event.kind === "APP_EXECUTED" && event.nonce === nonce), "the App executed the late request");
      }
    } finally { await chain.close(); }
  }
});

test("REAL BOUNDARY: a duplicate delivery of an already answered request is refused unattributed once its segment is fenced", async () => {
  const chain = await heldChain();
  try {
    const nonce = id(2);
    await get(chain.frontPort, "/gizlilik", nonce);
    const bytes = chain.held();
    assert.match(await chain.deliver(bytes), /^HTTP\/1\.1 200/);
    await sleep(50);
    const before = chain.boundaryEvents.length;
    assert.equal(chain.boundaryFinality.fence({ segment: 2, id: 1 }).open, 0);
    // Unfenced, a replay is refused as ob.replayed and ATTRIBUTED to the original request. Fenced, it produces nothing at all.
    assert.equal(await chain.deliver(bytes), "HTTP/1.1 403 Forbidden");
    await sleep(20);
    assert.equal(chain.boundaryEvents.length, before);
    assert.equal(chain.boundaryFinality.fence({ segment: 2, id: 2 }).fenced, 1);
  } finally { await chain.close(); }
});

// ------------------------------------------------------------------------------------------------ the real Plane process

/** Real Boundary request handling, with an app whose response the fixture can hold across a fence. */
async function boundaryAsyncFixture(onApp: (req: http.IncomingMessage, res: http.ServerResponse) => void) {
  const root = new HopTrustRoot();
  const keys = root.keyMaterial();
  const app = http.createServer(onApp);
  await new Promise<void>(resolve => app.listen(0, "127.0.0.1", resolve));
  const finality = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
  const events: BoundaryEvent[] = [];
  const boundary = createBoundary({
    appPort: (app.address() as net.AddressInfo).port,
    keyP: importPublicKey(keys.publicP), kidP: root.kidP, boundaryId: root.boundaryId,
    keyB: importPrivateKey(keys.privateB), kidB: root.kidB, appId: root.appId,
    limits: { replayCapacity: 64, bodyDeadlineMs: 2_000, forwardTimeoutMs: 2_000, baLifetimeMs: 1_500 },
    emit: event => { finality.observe(event); events.push({ ...event, seq: events.length + 1, t: 0 }); return events.length; },
    admit: nonce => finality.admit(nonce),
  });
  const port = await boundary.listen();
  return {
    root, boundary, finality, events, port,
    async close() {
      await boundary.close();
      app.closeAllConnections();
      await new Promise<void>(resolve => app.close(() => resolve()));
    },
  };
}

async function waitFor(condition: () => boolean): Promise<void> {
  const deadline = performance.now() + 2_000;
  while (!condition()) {
    assert.ok(performance.now() < deadline, "fixture condition did not become true");
    await sleep(5);
  }
}

test("REAL BOUNDARY: a proof/body admission already waiting at a fence cannot resume into forwarding", async () => {
  let forwarded = 0;
  const rt = await boundaryAsyncFixture((_req, res) => { forwarded++; res.end(); });
  const nonce = id(1);
  const body = Buffer.from("name=A");
  const facts = { method: "POST" as const, target: "/api/public-inquiries", host: "limitmark.test", origin: "http://limitmark.test", contentType: "application/x-www-form-urlencoded", body };
  const pb = rt.root.mintPb({ request: facts, corr: nonce });
  const socket = net.connect(rt.port, "127.0.0.1");
  let response = "";
  socket.on("data", chunk => { response += chunk.toString("latin1"); });
  socket.on("error", () => undefined);
  try {
    socket.write(`POST ${facts.target} HTTP/1.1\r\nhost: ${facts.host}\r\norigin: ${facts.origin}\r\ncontent-type: ${facts.contentType}\r\ncontent-length: ${body.length}\r\nx-ba0-hop-pb: ${pb.header}\r\nconnection: close\r\n\r\n`);
    await waitFor(() => rt.boundary.stats().contentReadsStarted === 1);
    assert.equal(rt.finality.fence({ segment: 1, id: 1 }).open, 0, "authentication body wait has emitted no first event");
    socket.write(body);
    await waitFor(() => response.includes("\r\n\r\n"));
    assert.match(response, /^HTTP\/1\.1 403/);
    assert.deepEqual([rt.events.length, forwarded, rt.finality.fence({ segment: 1, id: 2 }).fenced], [0, 0, 1]);
  } finally { socket.destroy(); await rt.close(); }
});

test("REAL BOUNDARY: admitted forwarding stays open after client abort and replay refusal until its asynchronous work settles", async () => {
  let held: http.ServerResponse | undefined;
  const rt = await boundaryAsyncFixture((_req, res) => { held = res; });
  const nonce = id(1);
  const facts = { method: "GET" as const, target: "/gizlilik", host: "limitmark.test", body: Buffer.alloc(0) };
  const pb = rt.root.mintPb({ request: facts, corr: nonce });
  const bytes = `GET ${facts.target} HTTP/1.1\r\nhost: ${facts.host}\r\nx-ba0-hop-pb: ${pb.header}\r\nconnection: close\r\n\r\n`;
  const original = net.connect(rt.port, "127.0.0.1", () => original.write(bytes));
  original.on("error", () => undefined);
  try {
    await waitFor(() => held !== undefined);
    original.destroy();
    await sleep(10);
    assert.equal(rt.finality.fence({ segment: 1, id: 1 }).open, 1, "client closure cannot finish ongoing forwarding");
    const replay = net.connect(rt.port, "127.0.0.1", () => replay.write(bytes));
    let answer = "";
    replay.on("data", chunk => { answer += chunk.toString("latin1"); });
    replay.on("error", () => undefined);
    await waitFor(() => answer.includes("\r\n\r\n"));
    replay.destroy();
    await waitFor(() => rt.events.filter(event => event.kind === "BOUNDARY_RESPONDED").length === 1);
    assert.equal(rt.finality.fence({ segment: 1, id: 2 }).open, 1, "the replay's terminal cannot finish the original handling");
    held!.end("done");
    await waitFor(() => rt.events.some(event => event.kind === "BOUNDARY_ABORTED"));
    const final = rt.finality.fence({ segment: 1, id: 3 });
    assert.deepEqual([final.open, final.violations], [0, 0]);
    assert.equal(rt.finality.admit(nonce), false);
  } finally { original.destroy(); held?.end(); await rt.close(); }
});

class Sink implements CollectorSink {
  readonly plane: PlaneEvent[] = [];
  fins: PlaneFin[] = [];
  ingestFrame(frame: EventFrame): number { this.plane.push(...frame.events); return this.plane.length; }
  planeFinished(fin: PlaneFin): void { this.fins.push(fin); }
  planeExited(): void { /* observed by the test through the handle */ }
  ingestBoundaryFrame(): number { return 0; }
  boundaryFinished(): void { /* unused */ }
  boundaryExited(): void { /* unused */ }
  ingestAppFrame(): number { return 0; }
  appFinished(): void { /* unused */ }
  appExited(): void { /* unused */ }
}

test("REAL PLANE PROCESS: a fenced FIN reports finality and the Plane then refuses fenced requests before any event; an unfenced FIN is unchanged", async () => {
  const sink = new Sink();
  const upstream = net.createServer((socket) => socket.destroy());
  await new Promise<void>((resolve) => upstream.listen(0, "127.0.0.1", () => resolve()));
  const trust = new HopTrustRoot();
  const plane = await PlaneProcess.start(sink, {
    upstreamPort: (upstream.address() as net.AddressInfo).port, hop: trust.planeInit(BA0_COLLAPSE_LOCAL_V1.hop.pbLifetimeMs), l2: BA0_COLLAPSE_LOCAL_V1.l2,
    egressTimeoutMs: 1_000, assets: [], authorizationPage: true,
  }, 20_000, PLANE_L2_ENTRY);
  try {
    const first = id(1);
    assert.equal(await get(plane.port, "/admin", first), 404);
    const plain = await plane.finish(5_000);
    assert.equal(plain?.drained, true);
    assert.equal(plain?.finality, undefined, "the finite run's FIN is answered exactly as before");
    const fenced = await plane.finish(5_000, { segment: 1, id: 7 });
    assert.deepEqual(fenced?.finality, { contract: FINALITY_CONTRACT, segment: 1, id: 7, watermark: 1, open: 0, openEarlier: 0, fenced: 0, violations: 0, overflow: false });
    const events = sink.plane.length;
    // A delayed or duplicated delivery of segment 1 (here a new request carrying a segment-1 id) is refused before any event.
    assert.equal(await get(plane.port, "/admin", id(1)), 503);
    assert.equal(await get(plane.port, "/admin", first), 503);
    // A request of a later segment is processed normally.
    const later = id(2);
    assert.equal(await get(plane.port, "/admin", later), 404);
    const after = await plane.finish(5_000, { segment: 2, id: 8 });
    assert.deepEqual([after?.finality?.fenced, after?.finality?.violations, after?.finality?.open], [2, 0, 0]);
    assert.deepEqual(sink.plane.slice(events).map((event) => [event.kind, event.nonce === later]), [
      ["INGRESS_ACCEPTED", true], ["L1_ENTERED", true], ["L1_REJECTED", true], ["INGRESS_RESPONDED", true],
    ]);
    // A malformed fence is not a fence: no report, no watermark change.
    const malformed = await (plane as unknown as { finish(timeoutMs: number, fence: unknown): Promise<PlaneFin | null> }).finish(5_000, { segment: 0, id: 1 });
    assert.equal(malformed?.finality, undefined);
  } finally {
    await plane.stop();
    upstream.close();
  }
});
