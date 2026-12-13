import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { createHash, randomBytes, randomUUID } from "node:crypto";
import { channel } from "node:diagnostics_channel";
import { once } from "node:events";
import { readFileSync, writeFileSync } from "node:fs";
import type { ClientRequest } from "node:http";
import { Agent, request } from "node:https";
import { createServer } from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { staticAssetTargets } from "../lab/defense/browser-scope";
import { Collector, DEFAULT_COLLECTOR_LIMITS } from "../lab/defense/collector";
import { startDefenseChain } from "../lab/defense/private-browser/chain";
import { createPrivateBrowserIngress, RECEIPT_HEADER, runLedger } from "../lab/defense/private-browser/ingress";
import { createStagingGateway } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

type Mode = "fresh" | "reuse";
type Work = { ca: string; port: number; authorization: string; targets: string[]; mode: Mode; count: number };
const HOST = "127.0.0.1";

async function generate({ ca, port, authorization, targets, mode, count }: Work) {
  const agent = mode === "reuse"
    ? new Agent({ ca, keepAlive: true, maxSockets: 1, maxFreeSockets: 1, maxCachedSessions: 0 })
    : false;
  const cpuStart = process.cpuUsage();
  const start = performance.now();
  const rows = [];
  try {
    for (let i = 0; i < count; i++) {
      const due = start + i * 40;
      const wait = due - performance.now();
      if (wait > 0) await sleep(wait);
      const began = performance.now();
      const path = targets[i % targets.length];
      rows.push(await new Promise<{ status: number; receipt?: string; reused: boolean; ms: number; dispatchLagMs: number }>((resolve, reject) => {
        const req = request({ ca, hostname: HOST, port, path, agent, headers: { authorization } }, res => {
          res.resume().once("error", reject).once("end", () => resolve({
            status: res.statusCode!, receipt: res.headers[RECEIPT_HEADER] as string | undefined,
            reused: req.reusedSocket, ms: performance.now() - began, dispatchLagMs: began - due,
          }));
        });
        req.once("error", reject);
        req.setTimeout(2_000, () => req.destroy(new Error("Performance probe timed out")));
        req.end();
      }));
    }
    return { rows, cpuUs: process.cpuUsage(cpuStart), elapsedMs: performance.now() - start };
  } finally {
    if (agent) agent.destroy();
  }
}

async function unusedPort() {
  const socket = createServer().listen(0, HOST);
  await once(socket, "listening");
  const address = socket.address();
  assert(address && typeof address !== "string");
  await new Promise<void>(resolve => socket.close(() => resolve()));
  return address.port;
}

function cpuTicks(pid: number) {
  const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
  const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return Number(fields[11]) + Number(fields[12]);
}

async function main() {
  const file = process.argv[2];
  assert(file && process.platform === "linux", "Pass a new JSON path and run on isolated Linux with a production build");
  const assets = staticAssetTargets(process.cwd()).sort();
  const targets = ["/", "/gizlilik", "/test-yetkilendirmesi", "/test-talep-et", ...[".css", ".js", ".woff2"].map(ext =>
    assets.find(asset => asset.endsWith(ext))!)];
  assert(targets.every(Boolean));
  const collector = new Collector(null, { ...DEFAULT_COLLECTOR_LIMITS, maxRequests: 512 });
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  const runId = randomUUID();
  const browserTls = syntheticTlsCertificate();
  const ingressTls = syntheticTlsCertificate();
  const gatewayTls = syntheticTlsCertificate();
  const password = randomBytes(32).toString("base64url");
  const authorization = "Basic " + Buffer.from("profile:" + password).toString("base64");
  const ingressPort = await unusedPort();
  const port = await unusedPort();
  const chain = await startDefenseChain(collector, assets, undefined, "finite");
  const ingress = createPrivateBrowserIngress({
    port: ingressPort, planePort: chain.plane.port, tls: { ...ingressTls, ca: gatewayTls.cert },
    ledger: runLedger(collector, runId), assets: new Set(assets),
  });
  const audit: Parameters<Parameters<typeof createStagingGateway>[0]["audit"]>[0][] = [];
  const gateway = createStagingGateway({
    ingressPort, browserTls, ingressTls: { ...gatewayTls, ca: ingressTls.cert },
    credentials: new Map([["profile", createHash("sha256").update(password).digest()]]),
    audit: event => { audit.push(event); },
  });
  let browserTlsConnections = 0;
  gateway.on("secureConnection", () => browserTlsConnections++);
  let gatewayRequests = 0, gatewayReuses = 0, ingressRequests = 0, ingressReuses = 0;
  const observe = (message: unknown) => {
    const { request: req } = message as { request: ClientRequest };
    const gatewayHop = req.getHeader("host") === HOST + ":" + ingressPort && req.protocol === "https:";
    req.once("response", () => {
      if (gatewayHop) {
        gatewayRequests++;
        if (req.reusedSocket) gatewayReuses++;
      } else if (req.socket?.remotePort === chain.plane.port) {
        ingressRequests++;
        if (req.reusedSocket) ingressReuses++;
      }
    });
  };
  const requests = channel("http.client.request.start");
  requests.subscribe(observe);
  const client = fork(process.argv[1], ["--client"]);
  const exited = once(client, "exit");
  const parts = { plane: chain.plane.pid!, boundary: chain.boundary.pid!, app: chain.app.pid! };
  const sample = () => Object.fromEntries(Object.entries(parts).map(([name, pid]) => [name, cpuTicks(pid)]));
  async function window(mode: Mode, count: number) {
    const result = once(client, "message", { signal: AbortSignal.timeout(10_000) });
    const before = sample();
    const cpuStart = process.cpuUsage();
    const previous = { browserTlsConnections, gatewayRequests, gatewayReuses, ingressRequests, ingressReuses };
    client.send({ ca: browserTls.cert, port, authorization, targets, mode, count } satisfies Work);
    const [out] = (await result) as [Awaited<ReturnType<typeof generate>>];
    const cpuUs = process.cpuUsage(cpuStart);
    const cpuAfter = sample();
    const connections = { browserTlsConnections, gatewayRequests, gatewayReuses, ingressRequests, ingressReuses };
    return {
      mode, ...out, gatewayIngressCollectorCpuUs: cpuUs,
      cpuTicks: Object.fromEntries(Object.entries(cpuAfter).map(([name, ticks]) => [name, ticks - before[name]])),
      connections: Object.fromEntries(Object.entries(connections).map(([name, n]) => [name, n - previous[name as keyof typeof previous]])),
    };
  }
  try {
    await ingress.listen();
    gateway.listen(port, HOST);
    await once(gateway, "listening");
    const warmup = await window("fresh", 14);
    const measured = [];
    for (const mode of ["fresh", "reuse", "reuse", "fresh"] as const) measured.push(await window(mode, 70));
    const fin = await chain.finish(5_000);
    const verdict = collector.finalize();
    const observations = [warmup, ...measured].flatMap(trial => trial.rows);
    const chainReceipts = new Map([...collector.allRecords()].map(row => [runId + "." + row.rid, row.harness.at(-1)?.status]));
    const gatewayReceipts = new Map(audit.filter(event => event.kind === "ingress_response").map(event => [event.receipt, event]));
    const missing = observations.filter(row => {
      const gate = gatewayReceipts.get(row.receipt);
      return row.status !== 200 || !row.receipt || chainReceipts.get(row.receipt) !== row.status || gate?.status !== row.status
        || !audit.some(event => event.id === gate.id && event.kind === "delivery_finished")
        || !audit.some(event => event.id === gate.id && event.kind === "visitor_authorized" && event.visitor === "profile");
    }).length;
    writeFileSync(file, JSON.stringify({ targets, warmup, measured, verdict, missing }, null, 2) + "\n", { flag: "wx" });
    assert(fin.app?.drained && fin.boundary?.drained && fin.plane?.drained);
    assert.equal(verdict.anomalyTotal, 0);
    assert.equal(missing, 0);
    assert.equal(new Set(observations.map(row => row.receipt)).size, collector.size);
  } finally {
    requests.unsubscribe(observe);
    client.kill();
    await exited;
    if (gateway.listening) await new Promise<void>(resolve => gateway.close(() => resolve()));
    await ingress.close();
    await chain.stop();
  }
}

if (process.argv[2] === "--client") {
  process.on("message", (work: Work) => { void generate(work).then(result => process.send!(result)).catch(error => {
    console.error(error);
    process.exit(1);
  }); });
} else void main().catch(error => { console.error(error); process.exitCode = 1; });
