// Rehearse the new clients using the accepted finite chain and real gateway CLI on this workstation.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdtempSync, mkdirSync, rmSync, rmdirSync, writeFileSync, createWriteStream } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { setTimeout as sleep } from "node:timers/promises";
import { request } from "node:https";
import { syntheticTlsCertificate } from "../src/tests/workers/support/synthetic-tls.ts";

const checkout = process.cwd();
const tools = resolve("../tools");
const out = resolve(process.argv[2]);
const temp = mkdtempSync(join(tmpdir(), "p32r-smoke-"));
const tls = join(temp, "tls");
const secret = join(temp, "visitors-clear.json");
const digests = join(temp, "visitors.json");
const cert = syntheticTlsCertificate();
const passwords = Object.fromEntries(Array.from({ length: 9 }, (_, index) =>
  ["visitor-" + (index + 1), randomBytes(32).toString("base64url")]));
const services = [];
function write(path, content) { writeFileSync(path, content, { flag: "wx", mode: 0o600 }); }
function start(label, args, env = process.env) {
  const child = spawn(process.execPath, args, { cwd: checkout, env, stdio: ["ignore", "pipe", "pipe"] });
  const sink = createWriteStream(join(out, label + ".log"), { flags: "wx" });
  child.stdout.pipe(sink, { end: false });
  child.stderr.pipe(sink, { end: false });
  const ended = once(child, "close").then(([code, signal]) => { sink.end(); return { code, signal }; });
  services.push({ child, ended });
  return { child, ended };
}
function ping(authenticated = false) {
  return new Promise(resolveStatus => {
    const req = request({ hostname: "127.0.0.1", port: 18643, ca: cert.cert, timeout: 1000,
      headers: authenticated ? { Authorization: "Basic " + Buffer.from("visitor-9:" + passwords["visitor-9"]).toString("base64") } : {} },
      res => { res.resume(); resolveStatus(res.statusCode); });
    req.on("error", () => resolveStatus(0));
    req.on("timeout", () => req.destroy());
    req.end();
  });
}
try {
  mkdirSync(out);
  mkdirSync(tls);
  for (const [file, bytes] of Object.entries({ "server.key": cert.key, "server.crt": cert.cert,
    "client-ca.crt": cert.cert, "browser.key": cert.key, "browser.crt": cert.cert,
    "ingress-ca.crt": cert.cert, "gateway.key": cert.key, "gateway.crt": cert.cert })) write(join(tls, file), bytes);
  write(secret, JSON.stringify(passwords));
  write(digests, JSON.stringify(Object.fromEntries(Object.entries(passwords).map(([user, password]) =>
    [user, createHash("sha256").update(password).digest("hex")]))));
  const reference = start("reference-server", [join(tools, "reference.mjs"), join(tls, "browser.crt"),
    join(tls, "browser.key"), secret, "32768"]);
  for (let attempts = 0; attempts < 20 && await ping(true) !== 200; attempts++) await sleep(200);
  assert.equal(await ping(true), 200);
  const referenceConfig = join(out, "reference-plan.json");
  write(referenceConfig, JSON.stringify({ mode: "reuse", seconds: 2, rate: 8, maxInFlight: 16,
    traffic: [{ visitor: "visitor-1", route: "/" }] }));
  const referenceClient = start("reference", [join(tools, "reads.mjs"), join(out, "reference.jsonl"),
    referenceConfig, join(tls, "browser.crt"), secret]);
  assert.equal((await referenceClient.ended).code, 0);
  reference.child.kill("SIGTERM");
  await reference.ended;
  const chain = start("finite-chain", ["--import", "tsx", "lab/defense/private-browser/run.ts",
    "18642", tls, join(out, "chain")]);
  const gate = start("durable-gateway", ["--import", "tsx", "lab/defense/private-browser/staging-gateway.ts",
    "18643", "18642", tls, digests, join(out, "gateway.jsonl")]);
  for (let attempts = 0; attempts < 20 && await ping() !== 401; attempts++) await sleep(300);
  assert.equal(await ping(), 401);
  for (let attempts = 0; attempts < 30 && await ping(true) !== 200; attempts++) await sleep(300);
  assert.equal(await ping(true), 200);
  for (const mode of ["fresh", "reuse"]) {
    const config = join(out, mode + "-plan.json");
    write(config, JSON.stringify({ mode, seconds: 4, rate: 8, maxInFlight: 16,
      traffic: [{ visitor: "visitor-1", route: "/" }, { visitor: "visitor-2", route: "/gizlilik" }] }));
    const client = start(mode, [join(tools, "reads.mjs"), join(out, mode + ".jsonl"), config, join(tls, "browser.crt"), secret]);
    assert.equal((await client.ended).code, 0);
  }
  const browser = start("browser", [join(tools, "browser.mjs"), checkout, join(tls, "browser.crt"), secret,
    join(out, "browser.json"), "2"]);
  assert.equal((await browser.ended).code, 0);
  // The finite process needs a real terminal interrupt for complete finality on Windows.
  assert(!chain.child.killed && !gate.child.killed);
} finally {
  for (const { child } of services.reverse()) {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
  }
  await Promise.all(services.map(({ ended }) => ended));
  for (const file of ["server.key", "server.crt", "client-ca.crt", "browser.key", "browser.crt",
    "ingress-ca.crt", "gateway.key", "gateway.crt"]) rmSync(join(tls, file), { force: true });
  if (existsSync(tls)) rmdirSync(tls);
  for (const file of [secret, digests]) rmSync(file, { force: true });
  rmdirSync(temp);
}
