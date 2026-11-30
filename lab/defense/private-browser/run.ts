import net from "node:net";
import { once } from "node:events";
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { closeSync, constants, fstatSync, openSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { REPOSITORY_ROOT } from "../../evidence/manifest";
import { assertEvidenceSafe } from "../../evidence/redact";
import { staticAssetTargets } from "../browser-scope";
import { Collector, DEFAULT_COLLECTOR_LIMITS } from "../collector";
import { BA0_COLLAPSE_LOCAL_V1 } from "../collapse-thresholds";
import { NextAppProcess } from "../field-processes";
import { HopTrustRoot } from "../hop-keys";
import { BoundaryProcess } from "../origin-processes";
import { PLANE_L2_ENTRY, PlaneProcess } from "../plane-process";
import { createPrivateBrowserIngress, type IngressCounts } from "./ingress";

const WINDOW_MS = 5 * 60_000;
const MAX_REQUESTS = 512;

async function run(port: number, tlsDir: string, evidenceDir: string, appSlot?: string) {
  const git = (args: string[]) => execFileSync("git", args, { cwd: REPOSITORY_ROOT, encoding: "utf8" }).trim();
  const gitSha = git(["rev-parse", "HEAD"]);
  if (git(["status", "--porcelain"])) throw new Error("Expected a clean checkout");
  const tls = {
    ca: readFileSync(path.join(tlsDir, "client-ca.crt")),
    cert: readFileSync(path.join(tlsDir, "server.crt")),
    key: readFileSync(path.join(tlsDir, "server.key")),
  };
  const assets = staticAssetTargets(REPOSITORY_ROOT);
  mkdirSync(evidenceDir, { mode: 0o700 });
  const collector = new Collector(path.join(evidenceDir, "journal.jsonl"), { ...DEFAULT_COLLECTOR_LIMITS, maxRequests: MAX_REQUESTS });
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  const runId = randomUUID();
  const trust = new HopTrustRoot();
  const { hop, l2 } = BA0_COLLAPSE_LOCAL_V1;
  const limits = { replayCapacity: hop.replayCapacity, bodyDeadlineMs: hop.bodyDeadlineMs };

  let app: NextAppProcess | undefined;
  let endpointFd: number | undefined;
  let relay: net.Server | undefined;
  const connections = new Set<net.Socket>();
  let boundary: BoundaryProcess | undefined;
  let plane: PlaneProcess | undefined;
  let ingress: ReturnType<typeof createPrivateBrowserIngress> | undefined;
  let watcher: NodeJS.Timeout | undefined;
  let timer: NodeJS.Timeout | undefined;
  type StopReason = "operator" | "window-ended" | "service-exited";
  let stop: (reason: StopReason) => void;
  const stopped = new Promise<StopReason>(resolve => { stop = resolve; });
  const onSignal = () => stop("operator");
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  let result: { reason: StopReason; drained: boolean; mutations: number | null; edge: IngressCounts } | undefined;
  let journal: Awaited<ReturnType<Collector["closeJournal"]>>;
  try {
    app = await NextAppProcess.start(collector, trust.appInit(limits), undefined, appSlot);
    let appPort = app.port;
    if (appSlot) {
      // Pin the inode before serving. A later rename in the shared slot cannot
      // redirect the relay. Linux O_PATH opens the socket without connecting.
      const O_PATH = 0o10000000;
      endpointFd = openSync(path.join(appSlot, "http.sock"), O_PATH | constants.O_NOFOLLOW);
      if (!fstatSync(endpointFd).isSocket()) throw new Error("Expected a Unix socket in the private slot");
      const socketPath = `/proc/self/fd/${endpointFd}`;
      relay = net.createServer(client => {
        const upstream = net.connect(socketPath);
        connections.add(client);
        const close = () => {
          client.destroy();
          upstream.destroy();
          connections.delete(client);
        };
        client.on("error", close).once("close", close);
        upstream.on("error", close).once("close", close);
        client.setTimeout(8_000, close);
        client.pipe(upstream).pipe(client);
      });
      relay.maxConnections = 256;
      relay.listen(0, "127.0.0.1");
      await once(relay, "listening");
      appPort = (relay.address() as net.AddressInfo).port;
    }
    boundary = await BoundaryProcess.start(collector, trust.boundaryInit(appPort, {
      ...limits, forwardTimeoutMs: 5_000, baLifetimeMs: hop.baLifetimeMs,
    }));
    plane = await PlaneProcess.start(collector, {
      upstreamPort: boundary.port, hop: trust.planeInit(hop.pbLifetimeMs), l2, egressTimeoutMs: 6_000, assets, authorizationPage: true,
    }, 20_000, PLANE_L2_ENTRY);
    ingress = createPrivateBrowserIngress({ port, planePort: plane.port, tls, runId, collector, assets: new Set(assets) });
    await ingress.listen();
    console.log(JSON.stringify({ ready: true, runId, port, windowMs: WINDOW_MS, maxRequests: MAX_REQUESTS }));
    timer = setTimeout(() => stop("window-ended"), WINDOW_MS);
    watcher = setInterval(() => {
      if (app?.hasExited || boundary?.hasExited || plane?.hasExited) stop("service-exited");
    }, 100);
    const reason = await stopped;
    await ingress.close();
    const edge = ingress.counts();
    ingress = undefined;
    const [planeFin, boundaryFin, appFin] = await Promise.all([plane.finish(5_000), boundary.finish(5_000), app.finish(5_000)]);
    result = {
      reason, edge, drained: !!(planeFin?.drained && boundaryFin?.drained && appFin?.drained),
      mutations: appFin?.stats.counters.stateMutations ?? null,
    };
  } finally {
    clearTimeout(timer);
    clearInterval(watcher);
    await ingress?.close();
    await plane?.stop();
    await boundary?.stop();
    for (const socket of connections) socket.destroy();
    if (relay?.listening) await new Promise<void>(resolve => relay!.close(() => resolve()));
    if (endpointFd !== undefined) closeSync(endpointFd);
    await app?.stop();
    collector.freeze();
    journal = await collector.closeJournal();
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
  }
  if (!result || !journal) throw new Error("Expected private browser run evidence");
  const { anomalies, anomalyTotal } = collector.finalize();
  const complete = result.reason !== "service-exited" && result.drained && result.mutations === 0
    && collector.size > 0 && anomalyTotal === 0;
  const summary = {
    schema: "private-browser-v1", runId, gitSha, ...(appSlot && { appPlacement: "isolated-linux-slot" }), complete, ...result, requests: collector.size, anomalyTotal,
    anomalyCodes: [...new Set(anomalies.map(anomaly => anomaly.code))], journal,
  };
  assertEvidenceSafe(summary);
  const staged = path.join(evidenceDir, "summary.json.partial");
  writeFileSync(staged, JSON.stringify(summary, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  renameSync(staged, path.join(evidenceDir, "summary.json"));
  if (!complete) process.exitCode = 1;
}

const [rawPort, tlsDir, evidenceDir, appSlot, ...extra] = process.argv.slice(2);
if (!rawPort || !/^[1-9]\d{0,4}$/.test(rawPort) || Number(rawPort) > 65_535 || !tlsDir || !evidenceDir || (appSlot !== undefined && (!path.isAbsolute(appSlot) || process.platform !== "linux")) || extra.length > 0) {
  console.error("Usage: node --import tsx lab/defense/private-browser/run.ts PORT TLS_DIRECTORY NEW_EVIDENCE_DIRECTORY [PRIVATE_APP_SLOT_DIRECTORY]");
  process.exitCode = 1;
} else {
  void run(Number(rawPort), tlsDir, evidenceDir, appSlot).catch(() => {
    console.error("Private browser integration could not start or finalize. Inspect the runtime and evidence directory.");
    process.exitCode = 1;
  });
}
