// Fixed loopback HTTPS gateway, ordinary GETs, one observation per scheduled item.
import { createWriteStream, readFileSync } from "node:fs";
import { Agent, request } from "node:https";
import { once } from "node:events";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { setTimeout as sleep } from "node:timers/promises";
import assert from "node:assert/strict";

const [filename, configPath, certPath, secretsPath] = process.argv.slice(2);
const conf = JSON.parse(readFileSync(configPath, "utf8"));
const { seconds, rate, maxInFlight, mode, traffic, overload = false } = conf;
const visitorSecrets = JSON.parse(readFileSync(secretsPath, "utf8"));
const ca = readFileSync(certPath);
assert(Number.isInteger(seconds) && seconds >= 1 && seconds <= 5400);
// 300 permits the METHOD's >=1.3x reference headroom check above a 200 requests/s sweep point.
assert(Number.isInteger(rate) && rate >= 1 && rate <= 300);
assert(Number.isInteger(maxInFlight) && maxInFlight >= 1 && maxInFlight <= 64);
assert(seconds * rate <= 500_000);
assert(["reuse", "fresh"].includes(mode));
// Only a prespecified overload window may sustain refusals (METHOD stop conditions).
assert(typeof overload === "boolean");
assert(Array.isArray(traffic) && traffic.length >= 1 && traffic.length <= 64);
const routes = new Set(["/", "/gizlilik", "/test-yetkilendirmesi", "/test-talep-et"]);
for (const { visitor, route } of traffic) {
  assert(/^visitor-[1-9]$/.test(visitor) && /^[\w-]{43}$/.test(visitorSecrets[visitor]));
  assert(routes.has(route) || /^\/_next\/static\/[A-Za-z0-9_/-]+\.(css|js|woff2)$/.test(route));
  assert(!route.includes("//"));
}

const output = createWriteStream(filename, { flags: "wx", mode: 0o600 });
await once(output, "open");
const agent = new Agent({ keepAlive: mode === "reuse", maxSockets: maxInFlight,
  maxFreeSockets: Math.min(8, maxInFlight), maxCachedSessions: 0 });
const delay = monitorEventLoopDelay({ resolution: 5 });
delay.enable();
const timer = performance.now();
const cpu = process.cpuUsage();
const jobs = new Set();
const sockets = new WeakMap();
let serial = 0;
let issued = 0;
let skipped = 0;
let errors = 0;
let refused = 0;
let unexpected = 0;
let observed = 0;
let maxPending = 0;
let stopReason;
let outputBlocked = false;
output.on("drain", () => { outputBlocked = false; });
output.on("error", () => { agent.destroy(); process.exit(1); });
function emit(row) {
  if (!output.write(JSON.stringify(row) + "\n")) outputBlocked = true;
}
function stop(reason) {
  stopReason ??= reason;
}
process.on("SIGINT", () => stop("operator"));
process.on("SIGTERM", () => stop("operator"));
// Loss of the controlling session: stop issuing, settle in-flight requests (5 s deadline) and write the closing row.
process.on("SIGHUP", () => stop("operator-hangup"));

function one(sequence, lagMs, { route, visitor }) {
  const base = { kind: "request", sequence, route, visitor, atMs: Date.now(), lagMs };
  const begin = performance.now();
  const elapsed = () => performance.now() - begin;
  return new Promise(resolve => {
    let connection, reused, sessionResumed, tlsMs, ttfbMs, status, receipt, retryAfter;
    let bytes = 0;
    function finish(error) {
      if (done) return;
      done = true;
      clearTimeout(deadline);
      observed++;
      if (error) errors++;
      if (status === 503) refused++;
      else if (status !== undefined && status !== 200) unexpected++;
      emit({ ...base, connection, reused, sessionResumed, tlsMs, ttfbMs, status, receipt, retryAfter,
        bytes, fullMs: elapsed(), error: error?.code ?? error?.name });
      resolve();
    }
    let done = false;
    const req = request({ hostname: "127.0.0.1", port: 18643, path: route, method: "GET", ca, agent,
      headers: { Authorization: "Basic " + Buffer.from(visitor + ":" + visitorSecrets[visitor]).toString("base64"),
        ...(mode === "fresh" ? { Connection: "close" } : {}) } }, res => {
      status = res.statusCode;
      receipt = res.headers["x-limitmark-receipt"];
      retryAfter = res.headers["retry-after"];
      ttfbMs = elapsed();
      res.on("data", chunk => {
        bytes += chunk.length;
        if (bytes > 4 * 1024 * 1024) req.destroy(Object.assign(new Error(), { code: "body-cap" }));
      });
      res.on("error", finish);
      res.on("end", () => finish());
    });
    const deadline = setTimeout(() => req.destroy(Object.assign(new Error(), { code: "deadline" })), 5000);
    req.on("socket", socket => {
      reused = req.reusedSocket;
      if (!sockets.has(socket)) sockets.set(socket, ++serial);
      connection = sockets.get(socket);
      if (!reused) socket.once("secureConnect", () => {
        sessionResumed = socket.isSessionReused();
        tlsMs = elapsed();
      });
    });
    req.on("error", finish);
    req.end();
  });
}

emit({ kind: "start", atMs: Date.now(), seconds, rate, maxInFlight, mode, overload, traffic: traffic.map(({visitor, route}) => ({visitor, route})), runtime: process.version,
  ports: { clientForward: 18643 } });
const interval = 1000 / rate;
let checkAt = 1000;
let previousCpu = cpu;
let previousTime = timer;
let highGenerator = 0;
let highRefusal = 0;
let previousObserved = 0;
let previousRefused = 0;
for (let i = 0; i < seconds * rate && !stopReason; i++) {
  const due = timer + i * interval;
  if (performance.now() < due) await sleep(Math.max(1, due - performance.now()));
  if (stopReason) break;
  const now = performance.now();
  const lagMs = now - due;
  const selected = traffic[i % traffic.length];
  if (now - timer >= checkAt) {
    const currentCpu = process.cpuUsage();
    const cpuCores = ((currentCpu.user - previousCpu.user) + (currentCpu.system - previousCpu.system)) /
      ((now - previousTime) * 1000);
    const eventLoopP99Ms = delay.percentile(99) / 1e6;
    const pending = jobs.size;
    emit({ kind: "generator", atMs: Date.now(), cpuCores, eventLoopP99Ms, pending,
      memory: process.memoryUsage(), issued, skipped, errors, refused, unexpected, observed });
    highGenerator = cpuCores > .8 || eventLoopP99Ms > 25 ? highGenerator + 1 : 0;
    if (highGenerator >= 3) stop("generator-headroom");
    // More than 25% refusals among replies in each of 10 consecutive seconds, outside a declared overload window.
    const recent = observed - previousObserved;
    highRefusal = !overload && recent > 0 && (refused - previousRefused) / recent > .25 ? highRefusal + 1 : 0;
    if (highRefusal >= 10) stop("sustained-refusal");
    previousObserved = observed;
    previousRefused = refused;
    previousCpu = currentCpu;
    previousTime = now;
    checkAt = now - timer + 1000;
    delay.reset();
  }
  if (outputBlocked) stop("evidence-backpressure");
  if (observed >= 20 && errors / observed > .05) stop("transport-error-rate");
  // Authenticated fixed routes: any status other than 200 or a 503 refusal (401, 404, 502, ...) is a setup or upstream fault.
  if (observed >= 20 && unexpected / observed > .05) stop("unexpected-status");
  if (stopReason) break;
  if (lagMs >= Math.max(10, interval) || jobs.size >= maxInFlight) {
    skipped++;
    emit({ kind: "skip", sequence: i, atMs: Date.now(), lagMs, reason: jobs.size >= maxInFlight ? "in-flight-cap" : "scheduler-late", ...selected });
  } else {
    issued++;
    const job = one(i, lagMs, selected);
    jobs.add(job);
    maxPending = Math.max(maxPending, jobs.size);
    void job.then(() => jobs.delete(job));
  }
}
await Promise.all(jobs);
agent.destroy();
delay.disable();
emit({ kind: "end", atMs: Date.now(), elapsedMs: performance.now() - timer, planned: seconds * rate,
  issued, skipped, observed, refused, unexpected, errors, maxPending, measuredSockets: serial, stopReason: stopReason ?? "schedule-complete" });
output.end();
await once(output, "finish");
if (stopReason) process.exitCode = 2;
