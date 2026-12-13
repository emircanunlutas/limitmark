// Launch an accepted inquiry command with just its disposable role credentials.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { spawn } from "node:child_process";

const [role, file, ...args] = process.argv.slice(2);
assert(["writer", "operator"].includes(role));
assert(role === "writer" ? args.length === 5 : args.length <= 2);
const state = JSON.parse(readFileSync(file, "utf8"));
assert(state.version === "17" && state.container === "limitmark-lab-pg17" &&
  state.port === 55417 && state.database === "limitmark_lab_pg17",
  "Expected the dedicated local PostgreSQL 17 lab");
const writer = role === "writer";
const password = writer ? state.runtimePassword : state.operatorPassword;
assert(/^[a-f0-9]{48}$/.test(password) && /^[a-f0-9]{64}$/.test(state.proofToken), "Invalid lab state");
const user = writer ? "lab_runtime" : "lab_inquiry_operator";
const env = { ...process.env, TEST_DATABASE_PROOF: state.proofToken };
delete env.LIMITMARK_INQUIRY_RUNTIME_URL;
delete env.LIMITMARK_INQUIRY_OPERATOR_URL;
env[writer ? "LIMITMARK_INQUIRY_RUNTIME_URL" : "LIMITMARK_INQUIRY_OPERATOR_URL"] =
  "postgres://" + user + ":" + password + "@127.0.0.1:55417/limitmark_lab_pg17";
const entry = resolve("lab/defense/private-browser", writer ? "run-customer-journey.ts" : "inquiry-recovery.ts");
const child = spawn(process.execPath, ["--import", "tsx", "--conditions=react-server", entry, ...args],
  { env, stdio: "inherit" });
for (const signal of ["SIGINT", "SIGTERM"]) process.once(signal, () => { child.kill(signal); });
child.once("error", () => { console.error("Could not start the accepted lab command"); process.exitCode = 1; });
child.once("exit", code => { process.exitCode = code ?? 1; });
