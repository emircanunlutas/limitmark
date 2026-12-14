import assert from "node:assert/strict";
import childProcess from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import test from "node:test";
import { NextAppProcess } from "../lab/defense/field-processes";
import { REPOSITORY_ROOT } from "../lab/evidence/manifest";

test("the guarded Next child never inherits the harness's Node flags", (t) => {
  const calls: { entry: string; options: childProcess.ForkOptions }[] = [];
  t.mock.method(childProcess, "fork", (entry: string, _args: string[], options: childProcess.ForkOptions) => {
    calls.push({ entry, options });
    throw new Error("launch captured");
  });
  assert.ok(process.execArgv.length > 0, "the runner must itself carry loader flags for this test to mean anything");
  assert.throws(() => NextAppProcess.start({} as never, {} as never), /launch captured/);
  assert.throws(() => NextAppProcess.start({} as never, {} as never, undefined, "/run/slot"), /launch captured/);
  assert.equal(path.basename(calls[0].entry), "next-app-bootstrap.cjs");
  assert.deepEqual(calls[0].options.execArgv, []);
  assert.equal(calls[1].options.execPath, "/usr/bin/python3");
  assert.deepEqual(calls[1].options.execArgv?.map((arg) => path.basename(arg)), ["app-slot.py"]);
});

test("the isolated slot and the P3.2R sampler name the same bootstrap entry", () => {
  // The slot's launch line is a literal: no loader flag may return there.
  const slot = readFileSync(path.join(REPOSITORY_ROOT, "lab/defense/private-browser/app-slot.py"), "utf8");
  const launch = slot.match(/subprocess\.Popen\((\[[^\]]*\])/)?.[1];
  assert.equal(launch, '["node", str(HERE.parent / "next-app-bootstrap.cjs")]');
  // Workload attribution matches the process argv suffix; a renamed entry would silently drop the app's metrics.
  const sampler = readFileSync(path.join(REPOSITORY_ROOT, "lab/qualification/p32r/tools/sample.py"), "utf8");
  assert.match(sampler, /"\/lab\/defense\/next-app-bootstrap\.cjs": "guarded-next-app"/);
});
