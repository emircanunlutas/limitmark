import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

const script = path.resolve("lab/defense/private-browser/retention.py");
const posixPython = spawnSync("python3", ["-I", "-c", "import os, pwd; os.O_DIRECTORY"], { stdio: "ignore" }).status === 0;
const skip = posixPython ? false : "POSIX python3 not available";
const runtime = "134d71b1-f035-4889-9d29-b09649957a37";

test("retention preserves mutated bytes and resumes interrupted custody transactions without duplicate index entries", { skip }, () => {
  const result = spawnSync("python3", ["-I", path.resolve("tests/private-retention-fixtures.py"), script]);
  assert.equal(result.status, 0, result.stderr.toString());
  assert.match(result.stdout.toString(), /16 retention regression fixtures passed/);
});

function segment(root: string, name: string, files: { summary?: object; custody?: "match" | "mismatch" }) {
  const dir = path.join(root, "segments", name);
  mkdirSync(dir, { recursive: true });
  const journal = Buffer.from('{"src":"h","rid":"r1","k":"SENT"}\n');
  writeFileSync(path.join(dir, "journal.jsonl"), journal);
  if (!files.summary) return dir;
  const summary = Buffer.from(JSON.stringify(files.summary) + "\n");
  writeFileSync(path.join(dir, "summary.json"), summary);
  if (files.custody) {
    const head = Buffer.alloc(4);
    head.writeUInt32BE(summary.length);
    const sha256 = files.custody === "match" ? createHash("sha256").update(Buffer.concat([head, summary, journal])).digest("hex") : "0".repeat(64);
    writeFileSync(path.join(dir, "custody.json"), JSON.stringify({ runId: (files.summary as { runId: string }).runId, sha256 }));
    const receipts = path.join(root + ".retention", "receipts");
    mkdirSync(receipts, { recursive: true, mode: 0o700 });
    writeFileSync(path.join(receipts, (files.summary as { runId: string }).runId + ".json"), JSON.stringify({ runId: (files.summary as { runId: string }).runId, sha256 }));
  }
  return dir;
}

const sealed = (runId: string, extra: object = {}) => ({
  schema: "private-browser-v1", runId, complete: true, requests: 1, anomalyTotal: 0, journal: { overflow: false },
  finality: { contract: "producer-fence-v1", established: true, fence: 1, attempts: 1, ingress: { inFlight: 0 },
    producers: Object.fromEntries(["plane", "boundary", "app"].map(name => [name, { open: 0, openEarlier: 0, fenced: 0 }])), postSeal: 0 },
  continuous: { sealedAt: "2026-11-30T18:00:00.000Z", segment: 1 }, ...extra,
});
const retention = (root: string, ...flags: string[]) => {
  const result = spawnSync("python3", ["-I", script, root, "--inventory", path.join(root, "inventory.json"), ...flags]);
  assert.equal(result.status, 0, result.stderr.toString());
  return JSON.parse(readFileSync(path.join(root, "inventory.json"), "utf8"));
};

test("retention classifies every segment and prunes only deposited ones whose receipt matches the local bytes", { skip }, () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-retention-"));
  try {
    writeFileSync(path.join(root, "status.json"), JSON.stringify({ state: "running", updatedAt: new Date().toISOString(), runtime: { runId: runtime } }));
    const id = (n: number) => `00000000-0000-4000-8000-00000000000${n}`;
    segment(root, "20261130T170000Z-134d71b1-000001", { summary: sealed(id(1)), custody: "match" });
    segment(root, "20261130T170500Z-134d71b1-000002", { summary: sealed(id(2)), custody: "mismatch" });
    segment(root, "20261130T171000Z-134d71b1-000003", { summary: sealed(id(3)) });
    segment(root, "20261130T171500Z-134d71b1-000004", { summary: sealed(id(4), { complete: false, anomalyTotal: 2 }) });
    segment(root, "20261130T172000Z-134d71b1-000005", { summary: sealed(id(5), { complete: false, requests: 0 }) });
    segment(root, "20261130T172500Z-134d71b1-000006", {});
    segment(root, "20261130T160000Z-0badc0de-000009", {});
    segment(root, "20261130T173000Z-134d71b1-000007", { summary: sealed(id(7)), custody: "match" });

    const first = retention(root);
    assert.deepEqual(
      [first.deposited, first.custody_mismatch, first.complete, first.incomplete, first.empty, first.unfinalized, first.abandoned, first.pruned_this_pass],
      [2, 1, 1, 1, 1, 1, 1, 0]);
    assert.equal(first.segments, 8);

    // Over the count high-water mark: only the two verified deposits may go, oldest first, each indexed before removal.
    const second = retention(root, "--high-segments", "3", "--low-segments", "1");
    assert.deepEqual([second.pruned_this_pass, second.deposited, second.segments], [2, 0, 6]);
    const left = readdirSync(path.join(root, "segments")).sort();
    assert.ok(!left.some(name => name.endsWith("-000001") || name.endsWith("-000007")));
    for (const kept of ["-000002", "-000003", "-000004", "-000005", "-000006", "-000009"]) assert.ok(left.some(name => name.endsWith(kept)), kept);
    const index = readFileSync(path.join(root + ".retention", "custody-index.jsonl"), "utf8").trim().split("\n").map(line => JSON.parse(line));
    assert.deepEqual(index.map(entry => entry.runId), [id(1), id(7)]);
    assert.ok(index.every(entry => /^[0-9a-f]{64}$/.test(entry.receiptSha256)));
    assert.ok(existsSync(path.join(root, "segments", "20261130T170500Z-134d71b1-000002", "journal.jsonl")));

    // Once the runtime is stopped, a segment without a summary is abandoned, never unfinalized.
    writeFileSync(path.join(root, "status.json"), JSON.stringify({ state: "stopped", runtime: { runId: runtime } }));
    const third = retention(root);
    assert.deepEqual([third.unfinalized, third.abandoned], [0, 2]);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(root + ".retention", { recursive: true, force: true });
  }
});

test("retention holds unresolved and violated completeness claims, whatever receipt exists, and counts them apart", { skip }, () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-retention-"));
  try {
    writeFileSync(path.join(root, "status.json"), JSON.stringify({ state: "stopped", runtime: { runId: runtime } }));
    const id = (n: number) => `00000000-0000-4000-8000-00000000001${n}`;
    // Deposited before the fence contract (a legacy candidate segment): bytes in custody, completeness unresolved.
    segment(root, "20261130T170000Z-134d71b1-000001", { summary: sealed(id(1), { finality: undefined }), custody: "match" });
    segment(root, "20261130T170500Z-134d71b1-000002", { summary: sealed(id(2), { finality: undefined }) });
    // Final and deposited, but the runtime later reported a contradiction for it.
    const violated = segment(root, "20261130T171000Z-134d71b1-000003", { summary: sealed(id(3)), custody: "match" });
    writeFileSync(path.join(violated, "finality-violation.json"), JSON.stringify({ schema: "private-browser-finality-violation-v1", segment: 1 }));
    segment(root, "20261130T171500Z-134d71b1-000004", { summary: sealed(id(4)), custody: "match" });
    const first = retention(root, "--high-segments", "1", "--low-segments", "1");
    assert.deepEqual([first.unresolved, first.finality_violated, first.deposited, first.complete, first.pruned_this_pass], [2, 1, 0, 0, 1]);
    const left = readdirSync(path.join(root, "segments")).sort();
    assert.deepEqual(left, ["20261130T170000Z-134d71b1-000001", "20261130T170500Z-134d71b1-000002", "20261130T171000Z-134d71b1-000003"]);
    const index = readFileSync(path.join(root + ".retention", "custody-index.jsonl"), "utf8").trim().split("\n").map(line => JSON.parse(line));
    assert.deepEqual(index.map(entry => entry.runId), [id(4)]);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(root + ".retention", { recursive: true, force: true });
  }
});

test("retention refuses inconsistent water marks and deposits without a sender account", { skip }, () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-retention-"));
  try {
    mkdirSync(path.join(root, "segments"));
    for (const flags of [["--low-mib", "900"], ["--low-segments", "0"], ["--deposit", "custodian"]]) {
      const result = spawnSync("python3", ["-I", script, root, "--inventory", path.join(root, "inventory.json"), ...flags]);
      assert.notEqual(result.status, 0, flags.join(" "));
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
