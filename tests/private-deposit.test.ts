import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";

const script = path.resolve("lab/defense/private-browser/deposit.py");
const posixPython = spawnSync("python3", ["-I", "-c", "import os; os.O_DIRECTORY"], { stdio: "ignore" }).status === 0;
const skip = posixPython ? false : "POSIX python3 not available";

const runId = "6924111b-0e3f-42da-b5c1-0ffbbb517462";
const journal = Buffer.from('{"src":"h","rid":"r1","k":"SENT"}\n{"src":"p","rid":"r1","seq":1,"k":"INGRESS_ACCEPTED"}\n');
const meta = { lines: 2, bytes: journal.length, sha256: createHash("sha256").update(journal).digest("hex"), overflow: false };
const summaryText = (journalMeta: string = JSON.stringify(meta)) =>
  `{"schema":"private-browser-v1","runId":"${runId}","complete":true,"journal":${journalMeta}}\n`;
const pack = (summary: string | Buffer, body: Buffer = journal) => {
  const head = Buffer.alloc(4);
  const bytes = Buffer.isBuffer(summary) ? summary : Buffer.from(summary);
  head.writeUInt32BE(bytes.length);
  return Buffer.concat([head, bytes, body]);
};
const receive = (store: string, input: Buffer) => spawnSync("python3", ["-I", script, "receive", store], { input });

test("the custodian stores one canonical bundle and resolves retries without changing it", { skip }, () => {
  const store = mkdtempSync(path.join(tmpdir(), "lm-deposit-"));
  try {
    const bundle = pack(summaryText());
    const first = receive(store, bundle);
    assert.equal(first.status, 0, first.stderr.toString());
    assert.deepEqual(JSON.parse(first.stdout.toString()), { runId, sha256: createHash("sha256").update(bundle).digest("hex") });
    assert.equal(receive(store, bundle).stdout.toString(), first.stdout.toString());
    const other = Buffer.from(journal.toString().replace('"k":"SENT"', '"k":"SENX"'));
    const conflict = pack(summaryText(JSON.stringify({ ...meta, sha256: createHash("sha256").update(other).digest("hex") })), other);
    assert.notEqual(receive(store, conflict).status, 0);
    assert.deepEqual(readdirSync(store), [`${runId}.bundle`]);
    assert.deepEqual(readFileSync(path.join(store, `${runId}.bundle`)), bundle);
  } finally {
    rmSync(store, { recursive: true, force: true });
  }
});

test("the custodian refuses truncated, extended, ambiguous or loosely typed bundles", { skip }, () => {
  const good = summaryText();
  const one = Buffer.from('{"src":"h"}\n');
  const refused: [string, Buffer][] = [
    ["empty", Buffer.alloc(0)],
    ["journal byte missing", pack(good).subarray(0, -1)],
    ["trailing byte", Buffer.concat([pack(good), Buffer.from("\n")])],
    ["incomplete run", pack(good.replace('"complete":true', '"complete":false'))],
    ["overflowed journal", pack(good.replace('"overflow":false', '"overflow":true'))],
    ["non-canonical run ID", pack(good.replace(runId, runId.toUpperCase()))],
    ["duplicate key", pack(good.replace('"complete":true', '"complete":false,"complete":true'))],
    ["float count", pack(summaryText(JSON.stringify(meta).replace(`"bytes":${meta.bytes}`, `"bytes":${meta.bytes}.0`)))],
    ["boolean count", pack(summaryText(JSON.stringify({ ...meta, lines: true, bytes: one.length, sha256: createHash("sha256").update(one).digest("hex") })), one)],
    ["non-finite number", pack(good.replace('"complete":true', '"complete":true,"x":NaN'))],
    ["byte-order mark", pack(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(good)]))],
  ];
  for (const [name, input] of refused) {
    const store = mkdtempSync(path.join(tmpdir(), "lm-deposit-"));
    try {
      const result = receive(store, input);
      assert.notEqual(result.status, 0, name);
      assert.equal(result.stdout.length, 0, name);
      assert.deepEqual(readdirSync(store), [], name);
    } finally {
      rmSync(store, { recursive: true, force: true });
    }
  }
});
