import assert from "node:assert/strict";
import { once } from "node:events";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { test } from "node:test";
import { FORM_ROUTE_TARGETS } from "../defense/core/enrollment";
import type { PlaneEvent } from "../defense/core/ledger";
import { NONCE_HEADER } from "../defense/core/types";
import { newNonce } from "../lab/defense/client";
import type { CollectorSink } from "../lab/defense/collector";
import { CollapseController } from "../lab/defense/collapse/controller";
import { NextAppProcess } from "../lab/defense/field-processes";
import { PLANE_L2_ENTRY, PlaneProcess } from "../lab/defense/plane-process";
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
