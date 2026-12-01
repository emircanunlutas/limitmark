import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { classifyPrivateBrowserEvidence, classifyPrivateBrowserEvidenceDirectory, reconcilePrivateBrowser, reconcilePrivateBrowserFiles } from "../lab/defense/private-browser/reconcile";

const RUN = "9625d95d-659a-4e14-bdf6-414d7426d9aa";
const rows = [
  { src: "h", rid: "r1", k: "SENT", lane: "protected", phase: "private-browser", cls: "canary", scn: "other-read", j: null, st: null, m: "GET" },
  { src: "p", rid: "r1", seq: 1, k: "INGRESS_ACCEPTED" },
  { src: "p", rid: "r1", seq: 2, k: "L1_ENTERED" },
  { src: "p", rid: "r1", seq: 3, k: "L1_REJECTED", reason: "a7.path_not_allowed" },
  { src: "p", rid: "r1", seq: 4, k: "INGRESS_RESPONDED", status: 404 },
  { src: "h", rid: "r1", k: "CLIENT_COMPLETED", result: "response", status: 404, outcome: "rejected" },
];

function bundle(overrides: Record<string, unknown> = {}, journalRows: Record<string, unknown>[] = rows) {
  const journal = Buffer.from(journalRows.map(row => JSON.stringify(row) + "\n").join(""));
  const summary: Record<string, unknown> = {
    schema: "private-browser-v1", runId: RUN, gitSha: "a".repeat(40), complete: true, reason: "segment-ended", drained: true, mutations: 0,
    requests: 1, anomalyTotal: 0, anomalyCodes: [],
    journal: { lines: journalRows.length, bytes: journal.length, sha256: createHash("sha256").update(journal).digest("hex"), overflow: false },
    finality: { contract: "producer-fence-v1", established: true, fence: 3, attempts: 1, ingress: { inFlight: 0 },
      producers: Object.fromEntries(["plane", "boundary", "app"].map(name => [name, { open: 0, openEarlier: 0, fenced: 0 }])), postSeal: 0 },
    continuous: { runtime: { runId: RUN }, segment: 3, previous: null },
    ...overrides,
  };
  return { summary, journal };
}
const receipt = [{ receipt: `${RUN}.r1`, status: 404 }];

test("a continuous segment is final only with an established producer fence for exactly its own segment", () => {
  const final = bundle();
  assert.deepEqual(classifyPrivateBrowserEvidence(final.summary, final.journal), {
    runId: RUN, integrity: "verified", completeness: "complete-final", finality: "producer-fence-v1",
  });
  assert.equal(reconcilePrivateBrowser(final.summary, final.journal, receipt).matches[0].decision, "plane-l1-refusal");
  const unresolved: [string, Record<string, unknown>][] = [
    ["legacy segment without a finality record", { finality: undefined }],
    ["finality not established", { finality: { contract: "producer-fence-v1", established: false, fence: 3 } }],
    ["fence of another segment", { finality: { contract: "producer-fence-v1", established: true, fence: 2 } }],
    ["another contract", { finality: { contract: "drain-only", established: true, fence: 3 } }],
  ];
  for (const [name, override] of unresolved) {
    const { summary, journal } = bundle(override);
    assert.deepEqual(classifyPrivateBrowserEvidence(summary, journal), { runId: RUN, integrity: "verified", completeness: "complete-unfenced", finality: "absent" }, name);
    assert.throws(() => reconcilePrivateBrowser(summary, journal, receipt), /complete-unfenced/, name);
  }
});

test("partial or contradictory producer finality cannot promote byte-verified evidence", () => {
  const valid = bundle().summary.finality as Record<string, unknown>;
  const producer = { open: 0, openEarlier: 0, fenced: 0 };
  const invalid: [string, Record<string, unknown>][] = [
    ["missing producers", { producers: undefined }],
    ["empty producers", { producers: {} }],
    ["missing boundary", { producers: { plane: producer, app: producer } }],
    ["null boundary", { producers: { plane: producer, boundary: null, app: producer } }],
    ["boundary in progress", { producers: { plane: producer, boundary: { ...producer, open: 1 }, app: producer } }],
    ["negative earlier count", { producers: { plane: { ...producer, openEarlier: -1 }, boundary: producer, app: producer } }],
    ["unsafe fenced count", { producers: { plane: producer, boundary: producer, app: { ...producer, fenced: Number.MAX_SAFE_INTEGER + 1 } } }],
    ["ingress in progress", { ingress: { inFlight: 1 } }],
    ["missing ingress", { ingress: undefined }],
    ["missing attempts", { attempts: undefined }],
    ["zero attempts", { attempts: 0 }],
    ["unsafe attempts", { attempts: Number.MAX_SAFE_INTEGER + 1 }],
    ["missing post-seal count", { postSeal: undefined }],
    ["negative post-seal count", { postSeal: -1 }],
    ["unsafe fence", { fence: 2 ** 48 }],
  ];
  for (const [name, change] of invalid) {
    const { summary, journal } = bundle({ finality: { ...valid, ...change } });
    assert.equal(classifyPrivateBrowserEvidence(summary, journal).completeness, "complete-unfenced", name);
    assert.throws(() => reconcilePrivateBrowser(summary, journal, receipt), /complete-unfenced/, name);
  }
  const nullContinuous = bundle({ continuous: null, finality: undefined });
  assert.equal(classifyPrivateBrowserEvidence(nullContinuous.summary, nullContinuous.journal).completeness, "complete-unfenced");
  // Work in an older, explicitly non-final segment does not prevent this segment from becoming final.
  const earlier = bundle({ finality: { ...valid, producers: { plane: { ...producer, openEarlier: 2 }, boundary: producer, app: producer } } });
  assert.equal(classifyPrivateBrowserEvidence(earlier.summary, earlier.journal).completeness, "complete-final");
});

test("a finite run is final by process exit; an incomplete record and changed bytes are distinguished", () => {
  const finite = bundle({ finality: undefined, continuous: undefined, reason: "operator" });
  assert.deepEqual(classifyPrivateBrowserEvidence(finite.summary, finite.journal).finality, "process-exit");
  assert.equal(reconcilePrivateBrowser(finite.summary, finite.journal, receipt).evidence.completeness, "complete-final");
  const incomplete = bundle({ complete: false, anomalyTotal: 1, finality: { contract: "producer-fence-v1", established: false, fence: 3 } });
  assert.equal(classifyPrivateBrowserEvidence(incomplete.summary, incomplete.journal).completeness, "incomplete");
  assert.throws(() => reconcilePrivateBrowser(incomplete.summary, incomplete.journal, receipt), /incomplete/);
  const changed = bundle();
  changed.journal[changed.journal.length - 2] ^= 1;
  assert.throws(() => classifyPrivateBrowserEvidence(changed.summary, changed.journal), /checksum/);
  // A post-seal row (no rid) of an earlier non-final segment is part of the bytes, never of the receipts.
  const withPostSeal = bundle({}, [...rows, { src: "a", k: "APP_ABORTED", post: 2 }]);
  assert.equal(reconcilePrivateBrowser(withPostSeal.summary, withPostSeal.journal, receipt).requests, 1);
});

test("the verifier CLI names the failed question: integrity, or the completeness of byte-verified evidence", () => {
  const root = mkdtempSync(path.join(tmpdir(), "lm-verify-"));
  try {
    const run = (name: string, made: ReturnType<typeof bundle>) => {
      const dir = path.join(root, name);
      mkdirSync(dir);
      writeFileSync(path.join(dir, "summary.json"), JSON.stringify(made.summary));
      writeFileSync(path.join(dir, "journal.jsonl"), made.journal);
      writeFileSync(path.join(root, "observations.json"), JSON.stringify(receipt));
      return spawnSync(process.execPath, ["--import", "tsx", path.join(__dirname, "..", "lab", "defense", "private-browser", "verify.ts"), dir, path.join(root, "observations.json")], { encoding: "utf8" });
    };
    const final = run("final", bundle());
    assert.equal(final.status, 0, final.stderr);
    assert.equal(JSON.parse(final.stdout).evidence.finality, "producer-fence-v1");
    const legacy = run("legacy", bundle({ finality: undefined }));
    assert.equal(legacy.status, 1);
    assert.match(legacy.stderr, /bytes verify, but the record is complete-unfenced/);
    const changed = bundle();
    changed.journal[0] ^= 1;
    const tampered = run("tampered", changed);
    assert.equal(tampered.status, 1);
    assert.match(tampered.stderr, /failed integrity/);
    // A final, complete segment whose directory carries the runtime's violation marker is refused, not joined.
    const dir = path.join(root, "marked");
    mkdirSync(dir);
    const made = bundle();
    writeFileSync(path.join(dir, "summary.json"), JSON.stringify(made.summary));
    writeFileSync(path.join(dir, "journal.jsonl"), made.journal);
    writeFileSync(path.join(dir, "finality-violation.json"), JSON.stringify({ schema: "private-browser-finality-violation-v1" }));
    assert.equal(classifyPrivateBrowserEvidenceDirectory(dir).completeness, "finality-violated");
    assert.throws(() => reconcilePrivateBrowserFiles(dir, path.join(root, "observations.json")), /finality-violated/);
    const marked = spawnSync(process.execPath, ["--import", "tsx", path.join(__dirname, "..", "lab", "defense", "private-browser", "verify.ts"), dir, path.join(root, "observations.json")], { encoding: "utf8" });
    assert.equal(marked.status, 1);
    assert.match(marked.stderr, /the record is finality-violated/);
  } finally { rmSync(root, { recursive: true, force: true }); }
});
