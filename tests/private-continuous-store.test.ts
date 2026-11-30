import assert from "node:assert/strict";
import { chmodSync, mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { scanStore } from "../lab/defense/private-browser/store";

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
