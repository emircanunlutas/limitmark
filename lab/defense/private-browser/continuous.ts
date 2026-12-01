/**
 * Continuous private-browser runtime: the same mTLS ingress, Plane, Boundary and guarded Next app as run.ts, started ONCE and kept
 * running, with evidence recorded in consecutive bounded segments (segments.ts) instead of one finite window.
 *
 *   node --import tsx lab/defense/private-browser/continuous.ts PORT TLS_DIRECTORY EVIDENCE_ROOT [PRIVATE_APP_SLOT_DIRECTORY] [--name=value ...]
 *
 * Resource boundaries (all explicit, all reported in status.json and in every segment summary):
 *  - per segment: --segment-seconds (300), --segment-records (1024), a 6 MiB soft and 8 MiB hard journal cap;
 *  - evidence store (every segment under EVIDENCE_ROOT/segments, any runtime): --store-mib (1015), --store-segments (4032) and
 *    --min-free-mib (5120) on the store's filesystem. At the bound, admission is suspended: the ingress refuses with an empty 503 and
 *    counts an evidence refusal; nothing is forwarded unrecorded. Admission resumes on its own once the store is back under every bound
 *    (pruning of deposited segments happens outside this process; incomplete evidence is never deleted here);
 *  - ingress: 16 requests in flight, 32 connections, 16 requests per connection, 8 s response deadline (ingress.ts).
 *
 * Lifecycle: SIGTERM or SIGINT closes the ingress, seals every segment (reason "operator") and exits 0. If any defensive process exits,
 * a summary cannot be written or a producer breaks a finality fence, the runtime closes the ingress, seals what it has (reason
 * "service-exited", never complete) and exits 1 so that the supervisor starts a fresh runtime (new keys, new runtime id). There is no
 * in-process restart of a defensive process. Usage errors exit 64; a runtime that could not start exits 70.
 *
 * Producer finality: every segment is fenced at the Plane, Boundary and app before its summary is written (segments.ts,
 * defense/core/finality.ts), so ordinary rotation never restarts a process. A segment that a later event contradicts despite its fence
 * gets a `finality-violation.json` marker in its directory (host retention then holds it; the marker can never authorize a deletion).
 */
import { execFileSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { existsSync, lstatSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { REPOSITORY_ROOT } from "../../evidence/manifest";
import { staticAssetTargets } from "../browser-scope";
import { startDefenseChain, type DefenseChain } from "./chain";
import { createPrivateBrowserIngress } from "./ingress";
import { DEFAULT_SEGMENT_LIMITS, SegmentRouter, type StoreVerdict } from "./segments";
import { scanStore, storeVerdict, type StoreLimits, type StoreUsage } from "./store";

const MIB = 1_048_576;
const STATUS_INTERVAL_MS = 5_000;
const USAGE = "Usage: node --import tsx lab/defense/private-browser/continuous.ts PORT TLS_DIRECTORY EVIDENCE_ROOT [PRIVATE_APP_SLOT_DIRECTORY]"
  + " [--segment-seconds=10..3600] [--segment-records=16..4096] [--store-mib=64..65536] [--store-segments=16..100000] [--min-free-mib=0..1048576]";

const OPTIONS = {
  "segment-seconds": { min: 10, max: 3_600, fallback: DEFAULT_SEGMENT_LIMITS.segmentMs / 1_000 },
  "segment-records": { min: 16, max: 4_096, fallback: DEFAULT_SEGMENT_LIMITS.maxRecords },
  "store-mib": { min: 64, max: 65_536, fallback: 1_015 },
  "store-segments": { min: 16, max: 100_000, fallback: 4_032 },
  "min-free-mib": { min: 0, max: 1_048_576, fallback: 5_120 },
} as const;
type OptionName = keyof typeof OPTIONS;

function parseOptions(flags: string[]): Record<OptionName, number> | null {
  const values = Object.fromEntries(Object.entries(OPTIONS).map(([name, spec]) => [name, spec.fallback])) as Record<OptionName, number>;
  const seen = new Set<string>();
  for (const flag of flags) {
    const match = /^--([a-z-]+)=([0-9]{1,7})$/.exec(flag);
    if (!match || !(match[1] in OPTIONS) || seen.has(match[1])) return null;
    const name = match[1] as OptionName;
    const value = Number(match[2]);
    if (value < OPTIONS[name].min || value > OPTIONS[name].max) return null;
    seen.add(name);
    values[name] = value;
  }
  return values;
}

async function main(port: number, tlsDir: string, root: string, appSlot: string | undefined, options: Record<OptionName, number>): Promise<number> {
  const git = (args: string[]) => execFileSync("git", args, { cwd: REPOSITORY_ROOT, encoding: "utf8" }).trim();
  const gitSha = git(["rev-parse", "HEAD"]);
  if (git(["status", "--porcelain"])) throw new Error("Expected a clean checkout");
  if (!lstatSync(root).isDirectory()) throw new Error("Expected an existing evidence root directory");
  const tls = {
    ca: readFileSync(path.join(tlsDir, "client-ca.crt")),
    cert: readFileSync(path.join(tlsDir, "server.crt")),
    key: readFileSync(path.join(tlsDir, "server.key")),
  };
  const assets = staticAssetTargets(REPOSITORY_ROOT);
  const runtimeId = randomUUID();
  const startedAt = new Date().toISOString();
  const storeLimits: StoreLimits = { maxBytes: options["store-mib"] * MIB, maxSegments: options["store-segments"], minFreeBytes: options["min-free-mib"] * MIB };
  const limits = { ...DEFAULT_SEGMENT_LIMITS, segmentMs: options["segment-seconds"] * 1_000, maxRecords: options["segment-records"] };

  let state: "starting" | "running" | "stopping" | "stopped" = "starting";
  let stopReason: "operator" | "service-exited" | null = null;
  let stop: (reason: "operator" | "service-exited") => void = () => undefined;
  const stopped = new Promise<"operator" | "service-exited">(resolve => {
    stop = reason => {
      // A failure during an operator-initiated seal still requires a failed exit and supervisor recovery.
      if (stopReason === null || reason === "service-exited") stopReason = reason;
      resolve(stopReason);
    };
  });
  const onSignal = () => stop("operator");
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  let usage: StoreUsage | null = null;
  let verdict: StoreVerdict = { ok: false, reason: "not-scanned" };
  let chain: DefenseChain | undefined;
  let ingress: ReturnType<typeof createPrivateBrowserIngress> | undefined;
  const log = (event: Record<string, unknown>) => console.log(JSON.stringify({ at: new Date().toISOString(), ...event }));
  const router = new SegmentRouter({
    root, gitSha, runtimeId, ...(appSlot && { appPlacement: "isolated-linux-slot" as const }), limits,
    checkpoint: (timeoutMs, fence) => chain ? chain.finish(timeoutMs, fence) : Promise.resolve(),
    store: () => verdict,
    edge: () => ingress?.counts() ?? { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 },
    onFailure: detail => { log({ event: "runtime-failure", detail: detail.slice(0, 120) }); stop("service-exited"); },
    onViolation: violated => markViolation(violated),
    log: event => { log(event); writeStatus(); },
  });

  /** Best effort: a violated segment still on local disk is marked for retention (and the status lists it in any case). */
  function markViolation(violated: { seq: number; name: string; runId: string }) {
    if (!/^\d{8}T\d{6}Z-[0-9a-f]{8}-\d{6}$/.test(violated.name)) return;
    const dir = path.join(root, "segments", violated.name);
    try {
      if (!existsSync(dir)) return;
      const marker = { schema: "private-browser-finality-violation-v1", runId: violated.runId, segment: violated.seq, runtime: { runId: runtimeId }, detectedAt: new Date().toISOString() };
      writeFileSync(path.join(dir, "finality-violation.json"), JSON.stringify(marker) + "\n", { mode: 0o600, flag: "wx" });
    } catch { /* the violation is also in the status, every live segment and the runtime's exit status */ }
  }

  function writeStatus() {
    const status = {
      schema: "private-browser-continuous-status-v1",
      runtime: { runId: runtimeId, gitSha, startedAt, ...(appSlot && { appPlacement: "isolated-linux-slot" }) },
      updatedAt: new Date().toISOString(),
      state, stopReason,
      ingress: ingress ? { ...ingress.counts(), inFlight: ingress.inFlight() } : null,
      evidence: router.status(),
      store: { ...usage, verdict, limits: storeLimits },
    };
    try {
      const staged = path.join(root, "status.json.partial");
      writeFileSync(staged, JSON.stringify(status) + "\n", { mode: 0o644 });
      renameSync(staged, path.join(root, "status.json"));
    } catch { /* status is an operational convenience; evidence never depends on it */ }
  }

  let scanning = false;
  async function refreshStore() {
    if (scanning) return;
    scanning = true;
    try {
      usage = await scanStore(root);
      verdict = storeVerdict(usage, storeLimits);
    } catch {
      usage = null;
      verdict = { ok: false, reason: "store-unreadable" };
    } finally {
      scanning = false;
    }
    router.storeChanged();
  }

  let ticker: NodeJS.Timeout | undefined;
  let watcher: NodeJS.Timeout | undefined;
  try {
    writeStatus();
    chain = await startDefenseChain(router, assets, appSlot);
    ingress = createPrivateBrowserIngress({ port, planePort: chain.plane.port, tls, ledger: router, assets: new Set(assets) });
    await refreshStore();
    router.start();
    await ingress.listen();
    state = "running";
    log({ ready: true, runtimeId, port, segmentMs: limits.segmentMs, maxRecords: limits.maxRecords, store: storeLimits });
    writeStatus();
    ticker = setInterval(() => { void refreshStore().then(writeStatus); }, STATUS_INTERVAL_MS);
    watcher = setInterval(() => { if (chain?.exited) stop("service-exited"); }, 100);
  } catch (error) {
    log({ event: "runtime-start-failed", error: (error as Error).name });
    state = "stopped";
    await ingress?.close();
    await chain?.stop();
    writeStatus();
    return 70;
  }

  const reason = await stopped;
  state = "stopping";
  log({ event: "runtime-stopping", reason });
  writeStatus();
  clearInterval(ticker);
  clearInterval(watcher);
  await ingress.close();
  await router.shutdown(reason);
  await chain.stop();
  state = "stopped";
  writeStatus();
  process.off("SIGINT", onSignal);
  process.off("SIGTERM", onSignal);
  log({ event: "runtime-stopped", reason: stopReason, totals: router.totals });
  return stopReason === "operator" ? 0 : 1;
}

const positional = process.argv.slice(2).filter(argument => !argument.startsWith("--"));
const flags = process.argv.slice(2).filter(argument => argument.startsWith("--"));
const [rawPort, tlsDir, root, appSlot, ...extra] = positional;
const options = parseOptions(flags);
if (!rawPort || !/^[1-9]\d{0,4}$/.test(rawPort) || Number(rawPort) > 65_535 || !tlsDir || !root || !path.isAbsolute(root) || !options
    || (appSlot !== undefined && (!path.isAbsolute(appSlot) || process.platform !== "linux")) || extra.length > 0) {
  console.error(USAGE);
  process.exitCode = 64;
} else {
  main(Number(rawPort), tlsDir, root, appSlot, options).then(code => { process.exitCode = code; }, () => {
    console.error("Continuous private browser runtime failed. Inspect the runtime status and evidence root.");
    process.exitCode = 1;
  });
}
