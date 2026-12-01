/**
 * Producer finality with the REAL producers: the Plane (main-l2), the Origin Boundary (defense/boundary/main.ts) and the guarded Next
 * app (lab/defense/next-app-main.ts), keys from HopTrustRoot and the real SegmentRouter. Requires a production build (`npm run build`).
 *
 *   node --import tsx --test tests/private-continuous-finality.integration.ts
 *
 * The only test-only element is a switchable TCP relay in front of the Boundary and in front of the app: when armed it keeps the next
 * connection's bytes and delivers them later (a stalled producer or a delayed transport). Everything else is the runtime's own code.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { nonceSegment } from "../defense/core/finality";
import type { RequestMeta } from "../lab/defense/collector";
import { BA0_COLLAPSE_LOCAL_V1 } from "../lab/defense/collapse-thresholds";
import { staticAssetTargets } from "../lab/defense/browser-scope";
import { ChainBoundaryProcess, NextAppProcess } from "../lab/defense/field-processes";
import { HopTrustRoot } from "../lab/defense/hop-keys";
import { PLANE_L2_ENTRY, PlaneProcess } from "../lab/defense/plane-process";
import { reconcilePrivateBrowser } from "../lab/defense/private-browser/reconcile";
import { DEFAULT_SEGMENT_LIMITS, SegmentRouter, type SealedIdentity } from "../lab/defense/private-browser/segments";
import { REPOSITORY_ROOT } from "../lab/evidence/manifest";

const built = existsSync(path.join(REPOSITORY_ROOT, ".next", "BUILD_ID"));
const skip = built ? false : "requires a production build (npm run build)";
const AUTHORITY = "127.0.0.1:18443";
const meta = (scenario: string): RequestMeta => ({ lane: "protected", phase: "private-browser", cls: "canary", scenario, journey: null, step: null, method: "GET" });
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Pipes every connection to `target`, except that, once armed, the next connection's bytes are kept until `deliver`. */
async function relay(target: () => number) {
  const sockets = new Set<net.Socket>();
  let armed = false;
  const held: Buffer[] = [];
  const server = net.createServer((client) => {
    sockets.add(client);
    client.on("error", () => undefined);
    if (armed) {
      armed = false;
      client.on("data", (chunk) => held.push(chunk));
      return;
    }
    const upstream = net.connect(target(), "127.0.0.1");
    sockets.add(upstream);
    upstream.on("error", () => client.destroy());
    client.on("close", () => upstream.destroy());
    client.pipe(upstream).pipe(client);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
  return {
    port: (server.address() as net.AddressInfo).port,
    arm() { armed = true; held.length = 0; },
    /** Delivers the kept bytes to the real target on a fresh connection; resolves with the target's status line. */
    deliver(): Promise<string> {
      return new Promise((resolve) => {
        const upstream = net.connect(target(), "127.0.0.1", () => { for (const chunk of held) upstream.write(chunk); });
        let answer = "";
        upstream.on("data", (chunk) => { answer += chunk.toString("latin1"); });
        upstream.on("close", () => resolve(answer.split("\r\n")[0]));
        upstream.on("error", () => resolve(answer.split("\r\n")[0]));
      });
    },
    close() { for (const socket of sockets) socket.destroy(); server.close(); },
  };
}

function get(port: number, target: string, nonce: string): Promise<{ status: number; outcome: string | undefined }> {
  return new Promise((resolve, reject) => {
    const request = http.request({ host: "127.0.0.1", port, path: target, method: "GET", agent: false, headers: { host: AUTHORITY, "x-ba0-nonce": nonce } }, (response) => {
      response.resume();
      response.once("end", () => resolve({ status: response.statusCode ?? 0, outcome: response.headers["x-ba0-outcome"] as string | undefined }));
    });
    request.once("error", reject);
    request.end();
  });
}

/** The private-browser chain of chain.ts with relays in front of the Boundary and the app, and the router of continuous.ts. */
async function runtime(limits: { planeEgressMs: number; boundaryForwardMs: number; maxRecords: number }) {
  const root = mkdtempSync(path.join(tmpdir(), "lm-finality-"));
  const trust = new HopTrustRoot();
  const { hop, l2 } = BA0_COLLAPSE_LOCAL_V1;
  const keys = { replayCapacity: hop.replayCapacity, bodyDeadlineMs: hop.bodyDeadlineMs };
  const failures: string[] = [];
  const violations: SealedIdentity[] = [];
  const late: string[] = [];
  const chain: { processes?: { plane: PlaneProcess; boundary: ChainBoundaryProcess; app: NextAppProcess } } = {};
  const router: SegmentRouter = new SegmentRouter({
    root, gitSha: "0".repeat(40), runtimeId: "00000000-0000-4000-8000-0000000f1a11",
    limits: { ...DEFAULT_SEGMENT_LIMITS, maxRecords: limits.maxRecords },
    checkpoint: async (timeoutMs, fence) => {
      const processes = chain.processes;
      if (!processes) return;
      await Promise.all([processes.plane.finish(timeoutMs, fence), processes.boundary.finish(timeoutMs, fence), processes.app.finish(timeoutMs, fence)]);
    },
    store: () => ({ ok: true }),
    edge: () => ({ tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 }),
    onFailure: (detail) => failures.push(detail),
    onViolation: (violated) => violations.push(violated),
  });
  // Observe every frame (passed through unchanged) to name what arrives for requests of already sealed segments.
  const sink = Object.create(router) as SegmentRouter;
  const watch = (name: string, events: { nonce: string | null; kind: string }[]) => {
    for (const event of events) {
      const segment = event.nonce === null ? null : nonceSegment(event.nonce);
      if (segment !== null && segment <= router.status().finality.sealedThrough) late.push(`${name}:${event.kind}`);
    }
  };
  sink.ingestFrame = (frame) => { watch("plane", frame.events); return router.ingestFrame(frame); };
  sink.ingestBoundaryFrame = (frame) => { watch("boundary", frame.events); return router.ingestBoundaryFrame(frame); };
  sink.ingestAppFrame = (frame) => { watch("app", frame.events); return router.ingestAppFrame(frame); };

  const app = await NextAppProcess.start(sink, trust.appInit(keys));
  const toApp = await relay(() => app.port);
  const boundary = await ChainBoundaryProcess.start(sink, trust.boundaryInit(toApp.port, { ...keys, forwardTimeoutMs: limits.boundaryForwardMs, baLifetimeMs: hop.baLifetimeMs }));
  const toBoundary = await relay(() => boundary.port);
  const plane = await PlaneProcess.start(sink, {
    upstreamPort: toBoundary.port, hop: trust.planeInit(hop.pbLifetimeMs), l2, egressTimeoutMs: limits.planeEgressMs,
    assets: [...staticAssetTargets(REPOSITORY_ROOT)], authorizationPage: true,
  }, 20_000, PLANE_L2_ENTRY);
  chain.processes = { plane, boundary, app };
  router.start();
  return {
    root, router, failures, violations, late, plane, boundary, app, toApp, toBoundary,
    /** One request the way the ingress sends it: reserve (segment-bearing id), forward to the Plane, record the completion. */
    async request(target: string, scenario = "document") {
      const reserved = router.reserve(meta(scenario));
      assert.ok(reserved, "admission is open");
      const started = performance.now();
      const answer = await get(plane.port, target, reserved.nonce);
      router.completed(reserved.nonce, { result: "response", status: answer.status, outcomeHeader: answer.outcome, latencyMs: performance.now() - started });
      return { ...reserved, ...answer };
    },
    async sealed(count: number) { while (router.totals.sealed < count) await sleep(10); },
    summaries() {
      return readdirSync(path.join(root, "segments")).sort().map((name) => {
        const dir = path.join(root, "segments", name);
        return { ...JSON.parse(readFileSync(path.join(dir, "summary.json"), "utf8")), dir, bytes: readFileSync(path.join(dir, "journal.jsonl")) };
      });
    },
    async close() {
      await router.shutdown("operator");
      await plane.stop();
      await boundary.stop();
      await app.stop();
      toApp.close();
      toBoundary.close();
      rmSync(root, { recursive: true, force: true });
    },
  };
}

test("REAL PRODUCERS: a request delivered to the Boundary after its segment was sealed is refused there, never executed, and nothing contradicts the seal", { skip, timeout: 120_000 }, async () => {
  const rt = await runtime({ planeEgressMs: 400, boundaryForwardMs: 5_000, maxRecords: 1 });
  try {
    rt.toBoundary.arm();
    const r1 = await rt.request("/");
    assert.deepEqual([r1.status, r1.outcome], [504, "egress_failed"], "the Plane's egress to the held Boundary timed out");
    const r2 = await rt.request("/admin", "other-read"); // closes segment 1
    await rt.sealed(1);
    // The reproduced blocker: before the fence contract, the Boundary admitted this delivery and the app executed it.
    const delivered = await rt.toBoundary.deliver();
    await sleep(1_000);
    await rt.router.shutdown("operator");
    const [one, two] = rt.summaries();
    const result = {
      probe: "real-producer-late-delivery", r1: r1.status, r2: r2.status,
      segment1: { complete: one.complete, final: one.finality.established, anomalyCodes: one.anomalyCodes },
      segment2: { complete: two.complete, final: two.finality.established, anomalyCodes: two.anomalyCodes, fenced: two.finality.producers },
      boundaryAnswer: delivered, lateEventsAfterSeal: rt.late, violations: rt.violations.length, failures: rt.failures,
    };
    console.log(JSON.stringify(result));
    assert.deepEqual([one.complete, one.finality.established], [true, true]);
    assert.equal(delivered, "HTTP/1.1 403 Forbidden");
    assert.deepEqual(rt.late, [], "no producer attributed anything to the sealed request");
    assert.deepEqual([two.complete, two.finality.established, two.anomalyTotal], [true, true, 0]);
    // The Boundary's refusal is counted in the next segment's finality record (its fence reply came after the delivery).
    assert.equal(rt.router.totals.fencedArrivals, 1);
    assert.deepEqual([rt.violations.length, rt.failures.length], [0, 0]);
    assert.equal(reconcilePrivateBrowser(one, one.bytes, [{ receipt: r1.receipt, status: 504 }]).matches[0].decision, "other-plane-response");
  } finally { await rt.close(); }
});

test("REAL PRODUCERS: a request delivered to the guarded app after its segment was sealed is refused by the app before any event", { skip, timeout: 120_000 }, async () => {
  const rt = await runtime({ planeEgressMs: 6_000, boundaryForwardMs: 400, maxRecords: 1 });
  try {
    rt.toApp.arm();
    const r1 = await rt.request("/");
    assert.equal(r1.status, 504, "the Boundary's forward to the held app timed out");
    await rt.request("/admin", "other-read");
    await rt.sealed(1);
    const delivered = await rt.toApp.deliver();
    await sleep(1_000);
    await rt.router.shutdown("operator");
    const [one, two] = rt.summaries();
    console.log(JSON.stringify({ probe: "real-app-late-delivery", appAnswer: delivered, segment1: { final: one.finality.established, anomalyCodes: one.anomalyCodes }, segment2: { complete: two.complete }, late: rt.late }));
    // Segment 1 is final, and honestly incomplete: the Boundary forwarded the request and the app's record of it is missing.
    assert.deepEqual([one.complete, one.finality.established], [false, true]);
    assert.ok(one.anomalyCodes.includes("missing_transition"));
    // The late delivery carries a still-valid Boundary-to-App proof, and is refused before admission: no event, no execution.
    assert.equal(delivered, "HTTP/1.1 403 Forbidden");
    assert.deepEqual(rt.late, []);
    assert.deepEqual([two.complete, rt.router.totals.fencedArrivals, rt.violations.length], [true, 1, 0]);
  } finally { await rt.close(); }
});

test("REAL PRODUCERS: a duplicate delivery of a sealed request to the Plane is refused before any event; ordinary rotations keep the same processes", { skip, timeout: 120_000 }, async () => {
  const rt = await runtime({ planeEgressMs: 6_000, boundaryForwardMs: 5_000, maxRecords: 2 });
  try {
    const pids = [rt.plane.pid, rt.boundary.pid, rt.app.pid];
    const first = await rt.request("/");
    assert.equal(first.status, 200);
    await rt.request("/admin", "other-read");
    for (let index = 0; index < 4; index++) await rt.request(index % 2 === 0 ? "/" : "/admin", index % 2 === 0 ? "document" : "other-read");
    await rt.sealed(2);
    // The probe's scenario with real producers: the same request id reaches the Plane again after its segment was sealed.
    const duplicate = await get(rt.plane.port, "/", first.nonce);
    assert.equal(duplicate.status, 503);
    await rt.request("/admin", "other-read");
    await rt.router.shutdown("operator");
    const summaries = rt.summaries();
    console.log(JSON.stringify({ probe: "real-plane-duplicate", segments: summaries.map((s) => [s.continuous.segment, s.complete, s.finality.established, s.requests]), late: rt.late, fenced: rt.router.totals.fencedArrivals }));
    assert.ok(summaries.length >= 4);
    for (const summary of summaries) assert.deepEqual([summary.complete, summary.finality.established, summary.finality.fence], [true, true, summary.continuous.segment]);
    assert.deepEqual(rt.late, []);
    assert.deepEqual([rt.router.totals.fencedArrivals, rt.violations.length, rt.failures.length], [1, 0, 0]);
    assert.deepEqual([rt.plane.pid, rt.boundary.pid, rt.app.pid], pids, "rotation never restarts a producer");
    assert.equal(reconcilePrivateBrowser(summaries[0], summaries[0].bytes, [{ receipt: first.receipt, status: 200 }]).matches[0].decision, "application-response");
  } finally { await rt.close(); }
});
