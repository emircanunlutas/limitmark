import assert from "node:assert/strict";
import { once } from "node:events";
import { readdirSync, readFileSync } from "node:fs";
import http from "node:http";
import net, { type AddressInfo } from "node:net";
import path from "node:path";
import { test } from "node:test";
import { FORM_ROUTE_TARGETS } from "../defense/core/enrollment";
import type { PlaneEvent } from "../defense/core/ledger";
import { NONCE_HEADER } from "../defense/core/types";
import { newNonce } from "../lab/defense/client";
import { BA0_COLLAPSE_LOCAL_V1 } from "../lab/defense/collapse-thresholds";
import type { CollectorSink } from "../lab/defense/collector";
import { CollapseController } from "../lab/defense/collapse/controller";
import { NextAppProcess } from "../lab/defense/field-processes";
import { HopTrustRoot } from "../lab/defense/hop-keys";
import { PLANE_L2_ENTRY, PlaneProcess, type PlaneStartOptions } from "../lab/defense/plane-process";
import { startDefenseChain } from "../lab/defense/private-browser/chain";

const ASSET = "/_next/static/chunks/continuity.js";
const FORM = FORM_ROUTE_TARGETS[0];

function get(port: number, target: string): Promise<{ status: number | undefined; nonce: string; body: string }> {
  const nonce = newNonce();
  return new Promise((resolve, reject) => {
    const request = http.get({ host: "127.0.0.1", port, path: target, agent: false, headers: { [NONCE_HEADER]: nonce } }, response => {
      response.setEncoding("utf8");
      let body = "";
      response.on("data", part => { body += part; });
      response.once("end", () => resolve({ status: response.statusCode, nonce, body }));
      response.once("error", reject);
    });
    request.once("error", reject);
    request.setTimeout(5_000, () => request.destroy(new Error("private read did not complete")));
  });
}

test("continuous private open reads retain local enforcement while the journey evaluator times out", { timeout: 30_000 }, async t => {
  // Independent downstream observation. The real Plane and Boundary do the routing, proof checks and forwarding.
  const contacted: string[] = [];
  const app = http.createServer((req, res) => { contacted.push(req.url ?? ""); res.end("served"); });
  app.listen(0, "127.0.0.1");
  await once(app, "listening");
  t.after(() => new Promise<void>(resolve => app.close(() => resolve())));
  t.mock.method(NextAppProcess, "start", async () => ({
    port: (app.address() as AddressInfo).port, hasExited: false, stop: async () => {},
  }));

  const startPlane = PlaneProcess.start;
  t.mock.method(PlaneProcess, "start", (sink: CollectorSink, options: Parameters<typeof startPlane>[1], timeoutMs: number, entry: string) => {
    assert.equal(entry, PLANE_L2_ENTRY);
    assert.ok(options.l2);
    assert.equal(options.privateInquiryKey, undefined);
    assert.deepEqual(options.l2, BA0_COLLAPSE_LOCAL_V1.l2, "Both read-only modes retain the original L2 policy");
    // Only supply the existing IPC evaluator-fault wrapper, with a deadline tolerant of a loaded test runner.
    const fixture = path.join(path.dirname(entry), "../../lab/defense/collapse/plane-collapse-main.ts");
    return startPlane(sink, { ...options, l2: { ...options.l2, stage: { ...options.l2.stage, timeoutMs: 200 } } }, timeoutMs, fixture);
  });

  function trackedPlane() {
    const events: PlaneEvent[] = [];
    let boundaryEvents = 0;
    const sink: CollectorSink = {
      ingestFrame: frame => { events.push(...frame.events); return events.length; },
      ingestBoundaryFrame: frame => { boundaryEvents += frame.events.length; return boundaryEvents; },
      planeFinished: () => {}, boundaryFinished: () => {}, appFinished: () => {},
      planeExited: () => {}, boundaryExited: () => {}, appExited: () => {},
      ingestAppFrame: () => 0,
    };
    return { sink, outcome: (nonce: string) => events.find(event => event.nonce === nonce && event.kind === "L2_DECIDED")?.outcome };
  }
  const observed = trackedPlane();
  const finiteObserved = trackedPlane();
  const continuous = await startDefenseChain(observed.sink, [ASSET], undefined, "continuous");
  const finite = await startDefenseChain(finiteObserved.sink, [ASSET], undefined, "finite").catch(async error => {
    await continuous.stop();
    throw error;
  });
  try {
    const controls = new CollapseController(continuous.plane);
    controls.fault("l2", "hang", 3);
    assert.ok(await controls.probe()); // IPC order ensures the fault is active before HTTP requests.
    const before = continuous.plane.pid;
    const reads = await Promise.all(["/", ASSET, FORM, ASSET + "?other=1", "/admin"].map(target => get(continuous.plane.port, target)));
    assert.deepEqual(reads.map(read => read.status), [200, 200, 200, 404, 404]);
    assert.ok(reads.slice(0, 3).every(read => read.body === "served"));
    assert.deepEqual(contacted.toSorted(), ["/", ASSET, FORM].toSorted());
    const fin = await continuous.plane.finish(3_000);
    assert.ok(fin?.drained && fin.advisory.l2);
    const decisions = reads.map(read => observed.outcome(read.nonce));
    assert.deepEqual(decisions, ["admitted", "admitted", "degraded", undefined, undefined]);
    assert.equal(fin.advisory.l2.localOpenReads, 2);
    assert.equal(fin.advisory.l2.composer.evaluated, 1);
    assert.equal(fin.advisory.l2.composer.error.timeout, 1);

    controls.fault("l2", "throw", 0);
    assert.ok(await controls.probe());
    const recovered = await get(continuous.plane.port, FORM);
    assert.equal(recovered.status, 200);
    assert.ok((await continuous.plane.finish(3_000))?.drained);
    assert.equal(observed.outcome(recovered.nonce), "admitted");
    assert.equal(continuous.plane.pid, before);

    // Finite keeps its established evaluator path for the same exact asset.
    const finiteControls = new CollapseController(finite.plane);
    finiteControls.fault("l2", "throw", 1);
    assert.ok(await finiteControls.probe());
    const finiteRead = await get(finite.plane.port, ASSET);
    assert.equal(finiteRead.status, 200);
    const finiteFin = await finite.plane.finish(3_000);
    assert.ok(finiteFin?.drained && finiteFin.advisory.l2);
    assert.equal(finiteObserved.outcome(finiteRead.nonce), "degraded");
    assert.equal(finiteFin.advisory.l2.localOpenReads, undefined);
  } finally {
    await Promise.all([continuous.stop(), finite.stop()]);
  }
});

const quietSink = (): CollectorSink => ({
  ingestFrame: () => 0, ingestBoundaryFrame: () => 0, ingestAppFrame: () => 0,
  planeFinished: () => {}, boundaryFinished: () => {}, appFinished: () => {}, planeExited: () => {}, boundaryExited: () => {}, appExited: () => {},
});

test("the real Plane accepts the continuous private read mode only as exactly true and never beside a public ingress bind", { timeout: 60_000 }, async t => {
  const upstream = net.createServer(socket => socket.destroy());
  upstream.listen(0, "127.0.0.1");
  await once(upstream, "listening");
  t.after(() => new Promise<void>(resolve => upstream.close(() => resolve())));
  const probe = net.createServer();
  probe.listen(0, "127.0.0.1");
  await once(probe, "listening");
  const ingress = { ip: "127.0.0.1", port: (probe.address() as AddressInfo).port };
  await new Promise<void>(resolve => probe.close(() => resolve()));
  const base: PlaneStartOptions = {
    upstreamPort: (upstream.address() as AddressInfo).port, hop: new HopTrustRoot().planeInit(BA0_COLLAPSE_LOCAL_V1.hop.pbLifetimeMs),
    l2: BA0_COLLAPSE_LOCAL_V1.l2, egressTimeoutMs: 1_000, assets: [ASSET],
  };
  for (const invalid of [{ localOpenReads: true, ingress }, { localOpenReads: false }, { localOpenReads: "true" }, { localOpenReads: 1 }]) {
    const started = await PlaneProcess.start(quietSink(), { ...base, ...invalid } as never, 20_000, PLANE_L2_ENTRY).catch((error: unknown) => error);
    if (started instanceof PlaneProcess) await started.stop(); // a regression must fail this test, never leave a Plane running
    assert.match(started instanceof Error ? started.message : "started", /exited before it was ready|did not become ready/,
      `the init ${JSON.stringify(invalid)} must fail closed before any listener exists`);
  }
  // The same bind without the mode starts, so the refusal above is the mode guard and not the bind.
  const bound = await PlaneProcess.start(quietSink(), { ...base, ingress }, 20_000, PLANE_L2_ENTRY);
  try {
    const fin = await bound.finish(3_000);
    assert.ok(fin?.advisory.l2);
    assert.equal(fin.advisory.l2.localOpenReads, undefined);
  } finally { await bound.stop(); }
  const local = await PlaneProcess.start(quietSink(), { ...base, localOpenReads: true }, 20_000, PLANE_L2_ENTRY);
  try {
    assert.equal((await local.finish(3_000))?.advisory.l2?.localOpenReads, 0);
  } finally { await local.stop(); }
});

test("each private-browser launcher composes its own mode exactly once, and only the continuous chain sets the local read mode", () => {
  const root = path.join(__dirname, "..");
  const code = (file: string) => readFileSync(file, "utf8").replace(/\r\n/g, "\n").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/.*$/gm, "$1");
  const modes = (file: string) => [...code(path.join(root, file)).matchAll(/\bstartDefenseChain\(([^)]*)\)/g)].map(call => call[1].split(",").at(-1)!.trim());
  assert.deepEqual(modes("lab/defense/private-browser/continuous.ts"), ["\"continuous\""]);
  assert.deepEqual(modes("lab/defense/private-browser/run.ts"), ["\"finite\""]);
  const sources = (directory: string): string[] => readdirSync(directory, { withFileTypes: true }).flatMap(entry => {
    const full = path.join(directory, entry.name);
    return entry.isDirectory() ? sources(full) : /\.[cm]?[jt]s$/.test(entry.name) ? [full] : [];
  });
  const setters = ["defense", "lab"].flatMap(directory => sources(path.join(root, directory)))
    .filter(file => /\blocalOpenReads\s*:\s*true\b/.test(code(file))).map(file => path.relative(root, file).replace(/\\/g, "/"));
  assert.deepEqual(setters, ["lab/defense/private-browser/chain.ts"]);
});
