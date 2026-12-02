import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { scanStore, stopStoreTraversal, storeVerdict } from "../lab/defense/private-browser/store";

const STORE_SOURCE = readFileSync(path.join(__dirname, "..", "lab", "defense", "private-browser", "store.ts"), "utf8");
const TRAVERSAL_SOURCE = readFileSync(path.join(__dirname, "..", "lab", "defense", "private-browser", "store-traversal.mjs"), "utf8");

function storeWith(prefix: string, segments: number, size: (i: number) => number) {
  const root = mkdtempSync(path.join(tmpdir(), prefix));
  mkdirSync(path.join(root, "segments"));
  let bytes = 0;
  for (let i = 0; i < segments; i++) {
    const dir = path.join(root, "segments", `segment-${i}`);
    mkdirSync(dir);
    for (const name of ["summary.json", "journal.jsonl"]) {
      writeFileSync(path.join(dir, name), "y".repeat(size(i)));
      bytes += lstatSync(path.join(dir, name)).size;
    }
  }
  return { root, bytes };
}

test("a mature store counts all runtimes, current byte sizes and immediate entries on every scan", async () => {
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

test("only a segment's immediate entries count, by their own lstat size: nested files and link targets are not followed", async () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-store-immediate-"));
  try {
    const segment = path.join(root, "segments", "segment-1");
    mkdirSync(path.join(segment, "nested"), { recursive: true });
    writeFileSync(path.join(segment, "journal.jsonl"), "j".repeat(300));
    writeFileSync(path.join(segment, "nested", "inner"), "n".repeat(5_000));
    writeFileSync(path.join(root, "outside"), "o".repeat(9_000));
    let expected = lstatSync(path.join(segment, "journal.jsonl")).size + lstatSync(path.join(segment, "nested")).size;
    if (process.platform !== "win32") {
      symlinkSync(path.join(root, "outside"), path.join(segment, "link"));
      expected += lstatSync(path.join(segment, "link")).size;
    }
    const usage = await scanStore(root);
    assert.deepEqual([usage.segments, usage.bytes], [1, expected]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("concurrent scans of different stores each receive their own exact usage", async () => {
  const stores = [storeWith("lm-store-a-", 3, i => i + 10), storeWith("lm-store-b-", 40, i => 2 * i + 1), storeWith("lm-store-c-", 0, () => 0)];
  try {
    const results = await Promise.all([...stores, ...stores].map(store => scanStore(store.root)));
    assert.deepEqual(results.map(r => [r.segments, r.bytes]), [...stores, ...stores].map((s, i) => [[3, 40, 0][i % 3], s.bytes]));
  } finally {
    for (const store of stores) rmSync(store.root, { recursive: true, force: true });
  }
});

test("a lost traversal thread rejects pending scans, never returns a wrong usage, and the next scan starts a fresh thread", async () => {
  const store = storeWith("lm-store-thread-", 300, i => (i % 7) + 1);
  try {
    assert.equal((await scanStore(store.root)).bytes, store.bytes);
    await stopStoreTraversal();
    assert.equal((await scanStore(store.root)).bytes, store.bytes, "an idle stop is followed by a fresh thread");
    let rejected = 0;
    for (let i = 0; i < 20; i++) {
      const pending = scanStore(store.root).then(usage => usage, (error: Error) => error);
      await stopStoreTraversal();
      const outcome = await pending;
      if (outcome instanceof Error) {
        rejected++;
        assert.match(outcome.message, /store traversal thread exited/);
      } else {
        assert.deepEqual([outcome.segments, outcome.bytes], [300, store.bytes], "a scan that completes is exact");
      }
      assert.deepEqual([(await scanStore(store.root)).bytes], [store.bytes]);
    }
    assert.ok(rejected > 0, "at least one stop overtook a pending scan");
  } finally {
    rmSync(store.root, { recursive: true, force: true });
  }
});

test("invalid traversal replies reject pending scans and the next worker can return exact usage", { timeout: 10_000 }, async () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-store-reply-"));
  const driver = path.join(root, "driver.cjs");
  try {
    writeFileSync(path.join(root, "store.ts"), STORE_SOURCE);
    writeFileSync(path.join(root, "real-traversal.mjs"), TRAVERSAL_SOURCE);
    writeFileSync(driver, `
      const assert = require("node:assert/strict");
      const { copyFileSync, mkdirSync, writeFileSync } = require("node:fs");
      const path = require("node:path");
      const { scanStore, stopStoreTraversal } = require("./store.ts");
      const workerFile = path.join(__dirname, "store-traversal.mjs");

      (async () => {
        for (const reply of ["{ id }", "null", "{ id: id + 1, bytes: 0, segments: 0 }", "{ id, bytes: NaN, segments: -1 }"]) {
          writeFileSync(workerFile, 'import { parentPort } from "node:worker_threads";'
            + 'parentPort.on("message", ({ id }) => parentPort.postMessage(' + reply + '));');
          const pending = [scanStore(__dirname), scanStore(__dirname)];
          await Promise.all(pending.map(scan => assert.rejects(scan, /invalid store traversal reply/)));
        }
        copyFileSync(path.join(__dirname, "real-traversal.mjs"), workerFile);
        const segment = path.join(__dirname, "segments", "segment");
        mkdirSync(segment, { recursive: true });
        writeFileSync(path.join(segment, "journal.jsonl"), "evidence");
        const usage = await scanStore(__dirname);
        assert.deepEqual([usage.bytes, usage.segments], [8, 1]);
      })().finally(stopStoreTraversal).catch(error => {
        console.error(error);
        process.exitCode = 1;
      });
    `);
    execFileSync(process.execPath, ["--import", "tsx", driver], { timeout: 9_000, stdio: "pipe" });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("the traversal module only uses read-only filesystem calls and starts without CLI or environment preloads", () => {
  const imports = [...TRAVERSAL_SOURCE.matchAll(/^import\s+(.+?)\s+from\s+"([^"]+)";$/gm)].map(match => [match[1], match[2]]);
  assert.deepEqual(imports, [["{ lstatSync, readdirSync }", "node:fs"], ["{ join }", "node:path"], ["{ parentPort }", "node:worker_threads"]]);
  const code = TRAVERSAL_SOURCE.split("\n").filter(line => !line.trimStart().startsWith("//")).join("\n");
  assert.doesNotMatch(code, /require\(|import\(|process\.|eval|Function\(|write|unlink|\brm|rename|mkdir|chmod|chown|open|symlink|utimes|truncate|copy/i);
  assert.deepEqual([...new Set(code.match(/\b\w+Sync\b/g))].sort(), ["lstatSync", "readdirSync"]);
  assert.match(STORE_SOURCE, /new Worker\(TRAVERSAL_ENTRY, \{ execArgv: \[\], env: \{\}, resourceLimits: TRAVERSAL_LIMITS \}\)/);
  assert.doesNotMatch(STORE_SOURCE, /eval:\s*true/);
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
