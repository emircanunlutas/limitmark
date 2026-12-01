import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { scanStore, storeVerdict } from "../lab/defense/private-browser/store";

test("a mature store counts all runtimes, current byte sizes and immediate entries across worker batches", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-store-mature-"));
  mkdirSync(path.join(root, "segments"));
  let expected = 0;
  try {
    writeFileSync(path.join(root, "segments", "not-a-segment"), "ignored");
    for (let i = 0; i < 37; i++) {
      const dir = path.join(root, "segments", `runtime-${i}`);
      mkdirSync(dir);
      for (const name of ["summary.json", "journal.jsonl", "unknown-file"]) {
        const file = path.join(dir, name);
        writeFileSync(file, "x".repeat(i + 1));
        expected += lstatSync(file).size;
      }
    }
    const first = await scanStore(root);
    assert.equal(first.segments, 37);
    assert.equal(first.bytes, expected);
    assert.ok(first.freeBytes >= 0);
    assert.deepEqual(storeVerdict(first, { maxBytes: expected, maxSegments: 100, minFreeBytes: 0 }), { ok: false, reason: "store-bytes" });
    writeFileSync(path.join(root, "segments", "runtime-0", "journal.jsonl"), "changed".repeat(100));
    rmSync(path.join(root, "segments", "runtime-36"), { recursive: true });
    const second = await scanStore(root);
    assert.equal(second.segments, 36);
    assert.equal(second.bytes, expected - 1 + 700 - 37 * 3);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("missing store roots fail closed and empty stores retain filesystem usage", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-store-empty-"));
  try {
    await assert.rejects(scanStore(root), { code: "ENOENT" });
    mkdirSync(path.join(root, "segments"));
    const usage = await scanStore(root);
    assert.equal(usage.bytes, 0);
    assert.equal(usage.segments, 0);
    assert.ok(usage.freeBytes >= 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("an unreadable segment fails the store scan rather than undercounting evidence", {
  skip: process.platform === "win32" || process.getuid?.() === 0,
}, async () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-store-permission-"));
  const segment = path.join(root, "segments", "unreadable");
  mkdirSync(segment, { recursive: true });
  chmodSync(segment, 0);
  try {
    await assert.rejects(scanStore(root), { code: "EACCES" });
  } finally {
    chmodSync(segment, 0o700);
    rmSync(root, { recursive: true, force: true });
  }
});
