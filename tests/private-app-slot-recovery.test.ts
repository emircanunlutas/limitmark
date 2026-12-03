/**
 * Regression coverage for the stale `app-slot.sock` failure of lab/defense/private-browser/app-slot.py.
 *
 * An app instance killed while it waits for the supervisor (SIGKILL, OOM kill, power loss) leaves its rendezvous endpoint in the
 * run directory. The uncorrected `serve` bound without removing it, so every restart died with EADDRINUSE and the pair never
 * recovered. The corrected `serve` takes an exclusive lock on the run directory, removes only a leftover socket of the service
 * UID that nothing listens on, and refuses (leaving it untouched) anything else.
 *
 * tests/support/app-slot-harness.py runs the real `serve` in child processes against the real kernel (SEQPACKET sockets, flock,
 * SIGKILL). The environment guards that need a container and the Node launch are stubbed there; the container topology is covered
 * by `bash tests/private-app-slot.sh IMAGE OUT stale-slot`. Linux, unprivileged user, python3 required.
 *
 * tests/fixtures/app-slot-4093823.py is the uncorrected module, pinned by git blob id. The same scenarios run against it to show
 * which of them detect the defect: recovery fails with EADDRINUSE there, and passes with the correction.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, test } from "node:test";

const repository = path.join(__dirname, "..");
const harness = path.join(repository, "tests/support/app-slot-harness.py");
const corrected = path.join(repository, "lab/defense/private-browser/app-slot.py");
const uncorrected = path.join(repository, "tests/fixtures/app-slot-4093823.py");
const UNCORRECTED_BLOB = "e618f62ffae57082aa524c529ef45ea76f04f697";

type Scenario = { name: string; ok: boolean; skipped: boolean; detail: string };
const NAMES = [
  "normal-startup", "delayed-supervisor", "stale-endpoint-recovery", "stale-endpoint-delayed-supervisor",
  "live-instance-not-replaced", "live-unlocked-listener-not-replaced", "concurrent-starts-over-stale",
  "non-socket-leftovers", "rendezvous-timeout-rearms", "sigterm-cleanup", "lock-not-inherited",
];

const supported = process.platform === "linux" && process.getuid?.() !== 0
  && spawnSync("python3", ["--version"], { encoding: "utf8" }).status === 0;
const skip = supported ? false : "needs Linux, python3 and an unprivileged user";

function run(module: string, only?: string): Scenario[] {
  const result = spawnSync("python3", ["-I", harness, "--module", module, ...(only ? ["--only", only] : [])], { encoding: "utf8", timeout: 120_000 });
  assert.equal(result.status, 0, `harness failed: ${result.stderr || result.stdout}`);
  return (JSON.parse(result.stdout) as { scenarios: Scenario[] }).scenarios;
}

test("the harness lists exactly the scenarios this test accounts for", { skip }, () => {
  const listed = JSON.parse(spawnSync("python3", ["-I", harness, "--module", corrected, "--list"], { encoding: "utf8" }).stdout) as string[];
  assert.deepEqual(listed, NAMES);
});

test("the uncorrected module is the pinned bytes of master 4093823", () => {
  const bytes = readFileSync(uncorrected);
  const blob = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
  assert.equal(blob, UNCORRECTED_BLOB);
});

describe("corrected app-slot.py", { skip }, () => {
  for (const name of NAMES) {
    test(name, () => {
      const [scenario] = run(corrected, name);
      assert.ok(scenario?.ok, `${name}: ${scenario?.detail}`);
      assert.ok(!scenario.skipped, `${name} was skipped: ${scenario.detail}`);
    });
  }
});

describe("uncorrected app-slot.py (4093823): the scenarios that detect the defect", { skip }, () => {
  const detects = ["stale-endpoint-recovery", "concurrent-starts-over-stale"];
  const control = ["normal-startup", "delayed-supervisor", "sigterm-cleanup"];
  for (const name of detects) {
    test(`${name} fails with EADDRINUSE`, () => {
      const [scenario] = run(uncorrected, name);
      assert.equal(scenario?.ok, false, `${name} did not detect the defect: ${scenario?.detail}`);
      assert.match(scenario.detail, /98|Address already in use/);
    });
  }
  for (const name of control) {
    test(`${name} passes (normal behaviour is unchanged)`, () => {
      const [scenario] = run(uncorrected, name);
      assert.ok(scenario?.ok, `${name}: ${scenario?.detail}`);
    });
  }
});
