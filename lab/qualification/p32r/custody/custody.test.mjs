import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, link, mkdir, mkdtemp, readdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { exportEvidence, verifyEvidence, verifyGate } from "./custody.mjs";

const custodyCli = fileURLToPath(new URL("./custody.mjs", import.meta.url));
const digest = (value) => createHash("sha256").update(value).digest("hex");
const captures = [
  { category: "dashboards", path: "dashboards" },
  { category: "configuration", path: "inventory.json" },
  { category: "images", path: "images.json" },
  { category: "logs", path: "stop.log" },
  { category: "measurements", path: "samples.ndjson" },
  { category: "prometheus", path: "snapshot" },
];

async function fixture(context) {
  const temporary = await mkdtemp(path.join(os.tmpdir(), "p32r-custody-test-"));
  context.after(() => rm(temporary, { recursive: true, force: true }));
  const source = path.join(temporary, "source");
  const primary = path.join(temporary, "primary");
  const restored = path.join(temporary, "restored");
  const raw = {
    "dashboards/home.json": "{\"title\":\"Fixture\"}\n",
    "images.json": "{\"sha256\":\"fixture\"}\n",
    "inventory.json": "{\"components\":[]}\n",
    "samples.ndjson": "{\"count\":0}\n",
    "snapshot/block/chunks/000001": Buffer.from([0x00, 0x1a, 0x80, 0xff, 0x0d, 0x0a]),
    "stop.log": "watchdog: stopped\n",
  };
  for (const root of [source, primary, restored]) await mkdir(root);
  for (const [relative, bytes] of Object.entries(raw)) {
    const filename = path.join(source, relative);
    await mkdir(path.dirname(filename), { recursive: true });
    await writeFile(filename, bytes, { flag: "wx" });
  }
  const plan = {
    schemaVersion: 1, runId: "benign-run-01", exportId: "initial", scope: "run", disposition: "terminated",
    captures, unavailable: [], databaseNotApplicable: "Read-only scenario with no database arm",
  };
  return { temporary, source, primary, restored, plan, raw };
}

async function transferred(packageDirectory, root, plan) {
  const destination = path.join(root, plan.runId, plan.exportId);
  await mkdir(path.dirname(destination), { recursive: true });
  await cp(packageDirectory, destination, { recursive: true, force: false, errorOnExist: true });
  return destination;
}

async function hardLinked(source, destination) {
  await mkdir(destination, { recursive: true });
  for (const entry of await readdir(source, { withFileTypes: true })) {
    const from = path.join(source, entry.name);
    const to = path.join(destination, entry.name);
    if (entry.isDirectory()) await hardLinked(from, to);
    else await link(from, to);
  }
}

test("a terminated experiment can have complete evidence with anchored transfer verification", async (context) => {
  const { source, primary, restored, plan, raw } = await fixture(context);
  const result = await exportEvidence(plan, source, primary);
  assert.equal(result.status, "complete");
  assert.equal(result.disposition, "terminated");
  assert.equal(result.anchored, false);
  assert.equal(result.checkedFiles, 6);
  const copy = await transferred(result.packageDirectory, restored, plan);
  const report = await verifyEvidence(copy, result.manifestSha256);
  assert.equal(report.status, "complete");
  assert.equal(report.integrity, "verified");
  assert.equal(report.anchored, true);
  assert.deepEqual(await readFile(path.join(copy, "payload/snapshot/block/chunks/000001")), raw["snapshot/block/chunks/000001"]);
  const cli = spawnSync(process.execPath, [custodyCli, "verify", copy, result.manifestSha256], { encoding: "utf8" });
  assert.equal(cli.status, 0, cli.stderr);
  assert.deepEqual(JSON.parse(cli.stdout), report);
  await assert.rejects(transferred(result.packageDirectory, restored, plan), /already exists|EEXIST/i);
});

test("detects altered, extra, missing and unanchored metadata after transfer", async (context) => {
  const { source, primary, restored, plan } = await fixture(context);
  const result = await exportEvidence(plan, source, primary);
  const copy = await transferred(result.packageDirectory, restored, plan);
  const manifest = path.join(copy, "manifest.json");
  const payload = path.join(copy, "payload");
  assert.equal((await verifyEvidence(copy, "0".repeat(64))).status, "invalid");
  await writeFile(path.join(payload, "surprise.log"), "extra");
  assert.match((await verifyEvidence(copy, result.manifestSha256)).reason, /inventory/);
  await rm(path.join(payload, "surprise.log"));
  await rm(path.join(payload, "stop.log"));
  assert.match((await verifyEvidence(copy, result.manifestSha256)).reason, /inventory/);
  await writeFile(path.join(payload, "stop.log"), "altered");
  assert.match((await verifyEvidence(copy, result.manifestSha256)).reason, /bytes differ/);
  await cp(path.join(result.packageDirectory, "payload/stop.log"), path.join(payload, "stop.log"));
  const modifiablePlan = path.join(copy, "plan.json");
  const prior = await readFile(modifiablePlan);
  const changed = prior.toString().replace("terminated", "completed");
  await writeFile(modifiablePlan, changed);
  const sums = path.join(copy, "SHA256SUMS");
  await writeFile(sums, (await readFile(sums, "utf8")).replace(digest(prior), digest(changed)));
  assert.match((await verifyEvidence(copy, result.manifestSha256)).reason, /Invalid export manifest/);
  await writeFile(manifest, "unknown");
  assert.match((await verifyEvidence(copy, result.manifestSha256)).reason, /custody anchor/);
});

test("a killed writer leaves an unsealed package that resumes from the frozen manifest", async (context) => {
  const { source, primary, plan, temporary, raw } = await fixture(context);
  const packageDirectory = path.join(primary, plan.runId, plan.exportId);
  const planFile = path.join(temporary, "plan.json");
  await writeFile(planFile, JSON.stringify(plan));
  const program = [
    "import { readFile } from 'node:fs/promises';",
    "const mod = await import(process.argv[1]);",
    "const plan = JSON.parse(await readFile(process.argv[2]));",
    "await mod.exportEvidence(plan, process.argv[3], process.argv[4], () => process.kill(process.pid, 'SIGKILL'));",
  ].join("\n");
  const result = await new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--input-type=module", "-e", program,
      new URL("./custody.mjs", import.meta.url).href, planFile, source, primary]);
    let errorOutput = "";
    child.stderr.on("data", (chunk) => { errorOutput += chunk; });
    child.once("error", reject);
    child.once("close", (code, signal) => resolve({ code, signal, errorOutput }));
  });
  assert.ok(result.signal === "SIGKILL" ||
    (process.platform === "win32" && result.signal === null && result.code === 1 && result.errorOutput === ""),
  JSON.stringify(result));
  assert.equal(await readFile(path.join(packageDirectory, "payload/dashboards/home.json"), "utf8"), raw["dashboards/home.json"]);
  const unsealed = await verifyEvidence(packageDirectory);
  assert.equal(unsealed.status, "incomplete");
  assert.equal(unsealed.integrity, "unsealed");
  const cli = spawnSync(process.execPath, [custodyCli, "verify", packageDirectory], { encoding: "utf8" });
  assert.equal(cli.status, 2, cli.stderr);
  assert.deepEqual(JSON.parse(cli.stdout), unsealed);
  await rm(path.join(source, "dashboards/home.json"));
  await writeFile(path.join(source, "images.json"), "different pending bytes");
  await assert.rejects(exportEvidence(plan, source, primary), /Evidence bytes differ/);
  assert.equal((await verifyEvidence(packageDirectory)).status, "incomplete");
  await writeFile(path.join(source, "images.json"), raw["images.json"]);
  const recovered = await exportEvidence(plan, source, primary);
  assert.equal(recovered.status, "complete");
  assert.equal((await verifyEvidence(packageDirectory, recovered.manifestSha256)).checkedFiles, 6);
});

test("missing capture waits for recovery and known loss can be sealed as incomplete", async (context) => {
  const { source, primary, plan, raw } = await fixture(context);
  await rm(path.join(source, "samples.ndjson"));
  const incomplete = await exportEvidence(plan, source, primary);
  assert.deepEqual(incomplete.missingCaptures, ["samples.ndjson"]);
  assert.equal((await verifyEvidence(incomplete.packageDirectory)).status, "incomplete");
  const knownLoss = await exportEvidence({
    ...plan, exportId: "known-loss", captures: captures.filter((entry) => entry.category !== "measurements"),
    unavailable: [{ category: "measurements", reason: "Sampler did not flush before interruption" }],
  }, source, primary);
  const report = await verifyEvidence(knownLoss.packageDirectory, knownLoss.manifestSha256);
  assert.equal(report.status, "incomplete");
  assert.equal(report.integrity, "verified");
  assert.equal(report.anchored, true);
  assert.equal(report.checkedFiles, 5);
  await writeFile(path.join(source, "samples.ndjson"), raw["samples.ndjson"]);
  assert.equal((await exportEvidence(plan, source, primary)).status, "complete");
});

test("idempotent and concurrent exports do not overwrite an existing generation", async (context) => {
  const { source, primary, plan } = await fixture(context);
  const [first, second] = await Promise.all([
    exportEvidence(plan, source, primary),
    exportEvidence(plan, source, primary),
  ]);
  assert.equal(first.manifestSha256, second.manifestSha256);
  await writeFile(path.join(source, "stop.log"), "late evidence");
  const repeat = await exportEvidence(plan, source, primary);
  assert.equal(repeat.reused, true);
  assert.equal(repeat.manifestSha256, first.manifestSha256);
  await assert.rejects(exportEvidence({ ...plan, disposition: "completed" }, source, primary), /Existing evidence differs/);
  const next = await exportEvidence({ ...plan, exportId: "post-reconciliation" }, source, primary);
  assert.notEqual(next.manifestSha256, first.manifestSha256);
  assert.equal(await readFile(path.join(first.packageDirectory, "payload/stop.log"), "utf8"), "watchdog: stopped\n");
});

test("custody gate independently rehashes both trees and blocks incomplete or missing final evidence", async (context) => {
  const { source, primary, restored, plan } = await fixture(context);
  const result = await exportEvidence(plan, source, primary);
  const finalPlan = {
    ...plan, scope: "final", runId: "campaign-final", disposition: "completed", databaseNotApplicable: null,
    captures: captures.filter((entry) => ["prometheus", "dashboards", "configuration"].includes(entry.category)),
  };
  const final = await exportEvidence(finalPlan, source, primary);
  const toEntry = (entry) => ({ runId: entry.runId, exportId: entry.exportId, manifestSha256: entry.manifestSha256 });
  const index = {
    schemaVersion: 1, runs: [toEntry(result)], final: { ...toEntry(final), inventoryPath: "inventory.json" },
    secondary: { target: "synthetic independent restore", encryptedArchiveSha256: "e".repeat(64),
      restoreVerifiedAt: "2026-12-13T00:00:00.000Z" },
  };
  assert.equal((await verifyGate(index, primary, primary)).status, "blocked");
  assert.equal((await verifyGate(index, primary, restored)).status, "blocked");
  const copied = await transferred(result.packageDirectory, restored, plan);
  assert.equal((await verifyGate(index, primary, restored)).status, "blocked");
  await transferred(final.packageDirectory, restored, finalPlan);
  const verified = await verifyGate(index, primary, restored);
  assert.equal(verified.status, "custody-verified");
  assert.equal(verified.ownerDeletionApprovalRequired, true);
  assert.equal(verified.verified.length, 2);
  assert.deepEqual(verified.secondary, { ...index.secondary, independence: "operator-attested; not verified by this tool" });
  assert.equal(typeof verified.restoredOnPrimaryVolume, "boolean");
  const future = { ...index.secondary, restoreVerifiedAt: new Date(Date.now() + 86_400_000).toJSON() };
  assert.match((await verifyGate({ ...index, secondary: future }, primary, restored)).reason, /future/);
  const linkedRoot = path.join(path.dirname(restored), "hard-linked-restore");
  for (const entry of [result, final]) {
    await hardLinked(entry.packageDirectory, path.join(linkedRoot, entry.runId, entry.exportId));
  }
  const linkedGate = await verifyGate(index, primary, linkedRoot);
  assert.equal(linkedGate.status, "blocked");
  assert.match(linkedGate.reason, /shares file identity/);
  assert.equal((await verifyGate({ ...index, final: { ...index.final, inventoryPath: "missing.json" } }, primary, restored)).status, "blocked");
  const incompletePlan = {
    ...plan, runId: "partial", unavailable: [{ category: "logs", reason: "Only one component log survived" }],
  };
  const incomplete = await exportEvidence(incompletePlan, source, primary);
  await transferred(incomplete.packageDirectory, restored, incompletePlan);
  assert.equal((await verifyGate({ ...index, runs: [toEntry(incomplete)] }, primary, restored)).status, "blocked");
  await writeFile(path.join(copied, "payload/stop.log"), "altered");
  assert.equal((await verifyGate(index, primary, restored)).status, "blocked");
});

test("paths cannot escape the capture root or use symlinks, credential folders or overlapping entries", async (context) => {
  const { source, primary, plan, temporary } = await fixture(context);
  for (const relative of ["../outside", "secrets", "C:/escape", "ordinary/COM1.log", "snapShot/block"]) {
    await assert.rejects(exportEvidence({ ...plan, captures: [...captures, { category: "logs", path: relative }] }, source, primary));
  }
  const external = path.join(temporary, "external");
  await mkdir(external);
  await writeFile(path.join(external, "private.log"), "must stay out");
  await symlink(external, path.join(source, "outside"), process.platform === "win32" ? "junction" : "dir");
  await assert.rejects(exportEvidence({ ...plan, captures: [...captures, { category: "logs", path: "outside" }] }, source, primary), /regular file/);
  await assert.rejects(exportEvidence(plan, source, source), /disjoint/);
});
