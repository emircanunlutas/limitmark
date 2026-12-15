import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { testEnvironment, type PgLabState } from "../../lab/postgres/lab-db";

const demo = "http://127.0.0.1:3271";
const closed = "http://127.0.0.1:3272";
const engines = ["chromium", "firefox", "webkit"];

// Spawn Node directly so each process we stop is the one that owns the listener.
function start(args: string[], env: NodeJS.ProcessEnv) {
  const child = spawn(process.execPath, args, { env, stdio: ["ignore", "pipe", "inherit"], windowsHide: true });
  const done = new Promise<number | null>((resolve, reject) => {
    child.once("error", reject);
    child.once("exit", resolve);
  });
  return { child, done };
}

async function stop({ child, done }: { child: ChildProcess; done: Promise<number | null> }) {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  child.kill("SIGTERM");
  const force = setTimeout(() => child.kill("SIGKILL"), 4_000);
  try { await done; } finally { clearTimeout(force); }
}

export async function runInquiryBrowsers(state: PgLabState, signal: AbortSignal) {
  const children: ReturnType<typeof start>[] = [];
  const failure = Promise.withResolvers<never>();
  const abort = () => failure.reject(signal.reason);
  signal.throwIfAborted();
  signal.addEventListener("abort", abort, { once: true });
  const base = {
    NODE_ENV: "production", PATH: process.env.PATH, HOME: process.env.HOME,
    SystemRoot: process.env.SystemRoot, TEMP: process.env.TEMP, TMP: process.env.TMP,
    NEXT_TELEMETRY_DISABLED: "1",
  } as const;
  async function launch(origin: string) {
    const server = start([join(process.cwd(), "node_modules/next/dist/bin/next"), "start", "--hostname", "127.0.0.1", "--port", new URL(origin).port], {
      ...base, REQUEST_SUBMISSION_MODE: origin === demo ? "demo" : "closed",
      ALLOW_DEMO_SUBMISSIONS: origin === demo ? "true" : "false", PUBLIC_DEMO_ORIGIN: origin,
    });
    children.push(server);
    server.done.then(code => failure.reject(new Error(`Next at ${origin} exited (${code})`)), failure.reject);
    // Require readiness from OUR child before probing. Never adopt an existing listener.
    const ready = Promise.withResolvers<void>();
    let output = "";
    server.child.stdout.on("data", chunk => {
      output = (output + chunk).slice(-4096);
      if (output.includes("Ready in")) ready.resolve();
    });
    await Promise.race([ready.promise, failure.promise, delay(30_000, false, { ref: false })]);
    assert.ok(output.includes("Ready in"), `Next startup timed out at ${origin}`);
    const response = await fetch(origin + "/test-talep-et", { redirect: "error", signal: AbortSignal.any([signal, AbortSignal.timeout(10_000)]) });
    const html = await response.text();
    assert.equal(response.status, 200);
    assert.ok(html.includes(origin === demo ? 'class="demo-notice"' : 'class="closed-intake"'), `Wrong intake mode at ${origin}`);
  }
  try {
    await launch(demo);
    await launch(closed);
    // Only the test driver receives the disposable proof. Neither Next process has a DB role.
    const driver = start(["--import", "tsx", "--conditions=react-server", "tests/public-inquiry-reliability.browser.ts"], {
      ...base, ...testEnvironment(state), PLAYWRIGHT_BROWSERS_PATH: process.env.PLAYWRIGHT_BROWSERS_PATH,
      QA_CROSS_BROWSER: "true", INQUIRY_TEST_DEMO_ORIGIN: demo, INQUIRY_TEST_CLOSED_ORIGIN: closed,
    });
    children.push(driver);
    let report = "";
    const drained = new Promise<void>(resolve => driver.child.stdout.once("end", resolve));
    driver.child.stdout.on("data", chunk => { report += chunk; });
    driver.child.stdout.pipe(process.stdout, { end: false });
    assert.equal(await Promise.race([driver.done, failure.promise]), 0, "Inquiry reliability driver failed");
    // A zero exit status cannot show which engines ran. Require one completion per engine, in order.
    await Promise.race([drained, failure.promise]);
    assert.deepEqual([...report.matchAll(/^Completed inquiry reliability in (\w+)$/gmu)].map(match => match[1]), engines,
      "The driver must complete the inquiry checks in every engine");
  } finally {
    signal.removeEventListener("abort", abort);
    await Promise.all(children.map(stop));
  }
}
