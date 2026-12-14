import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("guarded Next loads its entry graph without retaining TypeScript hooks", () => {
  // A fresh process avoids the test runner's own TS registration. Stop at
  // the IPC handshake, before a build, signing keys or listeners are needed.
  const child = spawnSync(process.execPath, ["--input-type=module", "--eval", `
    import assert from "node:assert/strict";
    import { createRequire } from "node:module";
    const load = createRequire(import.meta.url);
    const original = load.extensions[".ts"];
    process.send = () => { throw new Error("unexpected IPC before init"); };
    await import("./next-app-bootstrap.cjs");
    assert.equal(process.listenerCount("message"), 1);
    assert.equal(load.extensions[".ts"], original);
    // Native type stripping may accept erasable TS. This fixture needs a
    // transform, so loading it after the handshake boundary must fail.
    assert.throws(() => load("../../tests/fixtures/late-transform.cts"),
      error => error.code === "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX" || error instanceof SyntaxError);
  `], {
    cwd: "lab/defense",
    env: { NODE_ENV: "production", NEXT_TELEMETRY_DISABLED: "1", SystemRoot: process.env.SystemRoot },
    encoding: "utf8", timeout: 20_000,
  });
  assert.ifError(child.error);
  assert.equal(child.status, 0, child.stderr);
});
