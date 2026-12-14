// CR1 acceptance tests for the gateway CLI shutdown and failure disclosure (contract C-5, C-6).
// Windows delivers signals to the production handlers with process.emit over IPC; POSIX sends real signals.
import assert from "node:assert/strict";
import { fork, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { EventEmitter, once } from "node:events";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import tls from "node:tls";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const CLI = "lab/defense/private-browser/staging-gateway.ts";
const GATE = [
  'const fs = require("node:fs");',
  'const https = require("node:https");',
  'const { EventEmitter } = require("node:events");',
  'const { syncBuiltinESMExports } = require("node:module");',
  'const { fsync, closeSync } = fs;',
  'let auditFd;',
  'const emit = EventEmitter.prototype.emit;',
  'EventEmitter.prototype.emit = function (name, ...args) {',
  '  if (name === "close" && this instanceof https.Server) process.send("server-close");',
  '  return emit.call(this, name, ...args);',
  '};',
  'for (const signal of ["SIGTERM", "SIGINT"]) process.prependListener(signal, () => process.send(signal));',
  'fs.fsync = (fd, callback) => {',
  '  auditFd = fd;',
  '  process.send("pending");',
  '  function receive(message) {',
  '    if (message === "emit-SIGTERM") process.emit("SIGTERM", "SIGTERM");',
  '    if (message === "emit-SIGINT") process.emit("SIGINT", "SIGINT");',
  '    if (message !== "release") return;',
  '    process.off("message", receive);',
  '    fsync(fd, error => { process.send("synced"); callback(error); });',
  '  }',
  '  process.on("message", receive);',
  '};',
  'fs.closeSync = fd => { closeSync(fd); if (fd === auditFd) process.send("closed"); };',
  'syncBuiltinESMExports();',
].join("\n");

async function openPort() {
  const server = createTcpServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address() as { port: number };
  await new Promise<void>(resolve => server.close(() => resolve()));
  return port;
}

async function startCli(t: TestContext) {
  const directory = mkdtempSync(join(tmpdir(), "cr1-r2-cli-"));
  t.after(() => rmSync(directory, { recursive: true, force: true }));
  const certificate = syntheticTlsCertificate();
  for (const name of ["browser", "gateway"]) {
    writeFileSync(join(directory, name + ".crt"), certificate.cert);
    writeFileSync(join(directory, name + ".key"), certificate.key, { mode: 0o600 });
  }
  writeFileSync(join(directory, "ingress-ca.crt"), certificate.cert);
  const token = randomBytes(32).toString("base64url");
  const visitors = join(directory, "visitors.json");
  writeFileSync(visitors, JSON.stringify({ reviewer: createHash("sha256").update(token).digest("hex") }));
  const gate = join(directory, "gate.cjs");
  writeFileSync(gate, GATE);
  const audit = join(directory, "gateway.jsonl");
  const port = await openPort();
  // Nothing listens on the ingress port, so an authorized read would fail upstream if it were ever dispatched.
  const ingressPort = port === 65535 ? 65534 : port + 1;
  const child: ChildProcess = fork(CLI, [String(port), String(ingressPort), directory, visitors, audit], {
    execArgv: ["--import", "tsx", "--require", gate], stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  t.after(() => { if (child.exitCode === null) child.kill("SIGKILL"); });
  const exit = once(child, "exit") as Promise<[number | null, string | null]>;
  let stderr = "";
  child.stderr!.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
  const messages: string[] = [];
  const inbox = new EventEmitter();
  child.on("message", message => { messages.push(String(message)); inbox.emit("updated"); });
  async function seen(message: string, times = 1) {
    while (messages.filter(entry => entry === message).length < times) await Promise.race([
      once(inbox, "updated"),
      exit.then(() => { throw new Error("gateway exited before " + message + ": " + stderr + " " + messages.join(",")); }),
    ]);
  }
  let stdout = "";
  child.stdout!.setEncoding("utf8");
  await Promise.race([
    new Promise<void>(resolve => child.stdout!.on("data", chunk => { stdout += chunk; if (stdout.includes("Staging gateway ready")) resolve(); })),
    exit.then(() => { throw new Error("gateway failed to listen: " + stderr); }),
  ]);
  function signal(name: "SIGTERM" | "SIGINT") {
    if (process.platform === "win32") child.send("emit-" + name);
    else assert(child.kill(name));
  }
  function connect(payload: string) {
    const socket = tls.connect({ host: "127.0.0.1", port, ca: certificate.cert, rejectUnauthorized: false });
    let data = "";
    const closed = new Promise<string>(resolve => {
      socket.setEncoding("utf8").on("data", chunk => { data += chunk; }).on("error", () => {}).on("close", () => resolve(data));
    });
    socket.once("secureConnect", () => socket.write(payload));
    return { socket, closed };
  }
  const authorization = "Basic " + Buffer.from("reviewer:" + token).toString("base64");
  const get = (path: string, authorized: boolean) => `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\n`
    + (authorized ? `Authorization: ${authorization}\r\n` : "") + "Connection: close\r\n\r\n";
  const rows = () => readFileSync(audit, "utf8").split("\n").filter(Boolean).map(line => JSON.parse(line) as { kind: string; id: string });
  return { child, exit, messages, seen, signal, connect, get, rows, stderr: () => stderr, send: (m: string) => child.send(m) };
}

// Kills G32 (CLI closes the writer before outstanding evidence tokens drain). A disconnected authorization still owes
// a gateway_cancelled record after the listener closes; closing the writer first turns that into "closed" and exit 1.
test("CR1 acceptance C1: CLI shutdown drains an outstanding evidence token before closing the audit writer", { timeout: 20_000 }, async t => {
  const cli = await startCli(t);
  const client = cli.connect(cli.get("/drain", true));
  await cli.seen("pending");
  client.socket.destroy();
  await client.closed;
  cli.signal("SIGTERM");
  await cli.seen("SIGTERM");
  await cli.seen("server-close");
  // A second SIGTERM and a SIGINT during the drain must neither exit early nor disturb the drain.
  cli.signal("SIGTERM");
  cli.signal("SIGINT");
  await cli.seen("SIGTERM", 2);
  await cli.seen("SIGINT");
  assert.equal(cli.child.exitCode, null);
  cli.send("release");
  await cli.seen("pending", 2);
  assert.equal(cli.child.exitCode, null);
  assert(!cli.messages.includes("closed"), "audit descriptor closed before the cancellation was durable");
  cli.send("release");
  assert.deepEqual(await cli.exit, [0, null], cli.stderr());
  assert.equal(cli.messages.at(-1), "closed");
  assert.deepEqual(cli.rows().map(row => row.kind), ["visitor_authorized", "gateway_cancelled"]);
  assert.doesNotMatch(cli.stderr(), /incomplete/);
});

// Covers the C-5/C-6 shutdown path with a stuck fsync: the 10 s acknowledgement deadline latches and logs that
// durability is unknown, the client gets 503, SIGTERM does not close the descriptor under the outstanding fsync,
// and the process exits 1 only after the physical callback returns. Also kills G52 (exit code not set).
test("CR1 acceptance C2: CLI with an fsync stuck past the acknowledgement deadline answers 503, holds the fd and exits 1", { timeout: 30_000 }, async t => {
  const cli = await startCli(t);
  const client = cli.connect(cli.get("/denied", false));
  await cli.seen("pending");
  const started = performance.now();
  const reply = await client.closed;
  assert.match(reply, /^HTTP\/1\.1 503 /);
  assert(performance.now() - started >= 9_000, "503 arrived before the acknowledgement deadline");
  assert.match(cli.stderr(), /Gateway audit incomplete: acknowledgement deadline, durability unknown/);
  cli.signal("SIGTERM");
  await cli.seen("server-close");
  await new Promise(resolve => setTimeout(resolve, 500));
  assert.equal(cli.child.exitCode, null, "process exited while the fsync was outstanding");
  assert(!cli.messages.includes("closed"));
  cli.send("release");
  assert.deepEqual(await cli.exit, [1, null]);
  assert.deepEqual(cli.messages.slice(-2), ["synced", "closed"]);
  // The row's bytes reached the file even though the client was told 503; the run must be treated as incomplete.
  assert.deepEqual(cli.rows().map(row => row.kind), ["visitor_denied"]);
});

// F-2: listen() resolves the loopback host asynchronously, so a stop signal delivered right after listen() is called
// arrives while server.listening is still false. The gateway must still stop instead of serving until SIGKILL.
for (const name of ["SIGTERM", "SIGINT"] as const) {
  test(`CR1 closure F2: a ${name} delivered before the listener exists stops the gateway cleanly`, { timeout: 20_000 }, async t => {
    const directory = mkdtempSync(join(tmpdir(), "cr1-f2-cli-"));
    t.after(() => rmSync(directory, { recursive: true, force: true }));
    const certificate = syntheticTlsCertificate();
    for (const part of ["browser", "gateway"]) {
      writeFileSync(join(directory, part + ".crt"), certificate.cert);
      writeFileSync(join(directory, part + ".key"), certificate.key, { mode: 0o600 });
    }
    writeFileSync(join(directory, "ingress-ca.crt"), certificate.cert);
    const visitors = join(directory, "visitors.json");
    writeFileSync(visitors, JSON.stringify({ reviewer: createHash("sha256").update("unused").digest("hex") }));
    const early = join(directory, "early-signal.cjs");
    writeFileSync(early, [
      'const https = require("node:https");',
      "const listen = https.Server.prototype.listen;",
      "https.Server.prototype.listen = function (...args) {",
      "  const result = listen.apply(this, args);",
      `  process.send("listening=" + this.listening);`,
      `  process.emit(${JSON.stringify(name)}, ${JSON.stringify(name)});`,
      "  return result;",
      "};",
    ].join("\n"));
    const audit = join(directory, "gateway.jsonl");
    const port = await openPort();
    const child = fork(CLI, [String(port), String(port === 65535 ? 65534 : port + 1), directory, visitors, audit], {
      execArgv: ["--import", "tsx", "--require", early], stdio: ["ignore", "pipe", "pipe", "ipc"],
    });
    t.after(() => { if (child.exitCode === null) child.kill("SIGKILL"); });
    const messages: string[] = [];
    child.on("message", message => messages.push(String(message)));
    let stdout = "";
    let stderr = "";
    child.stdout!.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
    child.stderr!.setEncoding("utf8").on("data", chunk => { stderr += chunk; });
    const exit = once(child, "exit") as Promise<[number | null, string | null]>;
    const outcome = await Promise.race([exit, new Promise<"running">(resolve => setTimeout(() => resolve("running"), 8_000))]);
    assert.notEqual(outcome, "running", `gateway ignored a ${name} delivered before listening and kept serving: ${stdout}`);
    assert.deepEqual(outcome, [0, null], stderr);
    assert.deepEqual(messages, ["listening=false"], "the signal was not delivered before the listener existed");
    assert.doesNotMatch(stdout, /Staging gateway ready/);
    assert.equal(readFileSync(audit, "utf8"), "");
  });
}
