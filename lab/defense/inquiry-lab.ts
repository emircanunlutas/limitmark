import { randomBytes } from "node:crypto";
import { mkdtemp, rmdir } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { chromium, expect, type Locator, type Page } from "@playwright/test";
import type { Sql } from "postgres";
import { MUTATION_TARGET } from "../../defense/core/lanes";
import { disposableTestDatabase } from "../../tests/support/test-database-guard";
import { labDbDown, labDbUp, runtimeUrl, testEnvironment } from "../postgres/lab-db";
import { BrowserRelay } from "./browser-relay";
import { staticAssetTargets } from "./browser-scope";
import { BA0_COLLAPSE_LOCAL_V1 } from "./collapse-thresholds";
import { Collector } from "./collector";
import { NextAppProcess } from "./field-processes";
import { HopTrustRoot } from "./hop-keys";
import { BoundaryProcess } from "./origin-processes";
import { PlaneProcess, PLANE_L2_ENTRY } from "./plane-process";
import { inquiryCapability } from "./protected-inquiry";

export const SYNTHETIC_SYSTEM = "Hazırlık ortamı";

export type InquiryCounts = { inquiries: number; events: number; jobs: number };

export type InquiryLab = {
  postgres: string;
  browserVersion: string;
  guard: ReturnType<typeof disposableTestDatabase>;
  client: Sql;
  collector: Collector;
  relay: BrowserRelay;
  origin: string;
  page: Page;
  submit: Locator;
  confirmation: Locator;
  tokenInput: Locator;
  ingressPorts: number[];
  fill: () => Promise<string>;
  authorize: (lifetimeMs?: number) => Promise<void>;
  waitForSubmitBudget: () => Promise<void>;
  inspect: (token: string) => Promise<InquiryCounts>;
  finish: () => Promise<ReturnType<Collector["finalize"]> & { drained: boolean }>;
};

export async function withInquiryLab<T>(exercise: (lab: InquiryLab) => Promise<T>): Promise<T> {
  const cleanup: (() => Promise<unknown>)[] = [];
  let failure: unknown[] = [];
  try {
    const directory = await mkdtemp(path.join(tmpdir(), "lm-inquiry-"));
    cleanup.push(() => rmdir(directory));
    const state = await labDbUp("16", directory);
    cleanup.push(() => labDbDown("16", directory));
    const guard = disposableTestDatabase(testEnvironment(state));
    const client = guard.connect()!;
    cleanup.push(() => client.end());
    await guard.assertProven(client);
    const collector = new Collector(null);
    collector.enableOriginStreams();
    collector.enableLaneStreams();
    const trust = new HopTrustRoot();
    const { hop, l2 } = BA0_COLLAPSE_LOCAL_V1;
    const limits = { replayCapacity: hop.replayCapacity, bodyDeadlineMs: hop.bodyDeadlineMs };
    const key = randomBytes(32).toString("hex");
    const app = await NextAppProcess.start(collector, trust.appInit(limits), { runtimeUrl: runtimeUrl(state), key });
    cleanup.push(() => app.stop());
    const boundary = await BoundaryProcess.start(collector, trust.boundaryInit(app.port, { ...limits, forwardTimeoutMs: 5000, baLifetimeMs: hop.baLifetimeMs }));
    cleanup.push(() => boundary.stop());
    const plane = await PlaneProcess.start(collector, { upstreamPort: boundary.port, hop: trust.planeInit(hop.pbLifetimeMs), l2,
      egressTimeoutMs: 6000, assets: staticAssetTargets(process.cwd()), authorizationPage: true }, 20000, PLANE_L2_ENTRY);
    cleanup.push(() => plane.stop());
    const relay = new BrowserRelay(collector, plane.port, (method, target) => method === "POST" && target === MUTATION_TARGET ? "inquiry" : "browser");
    const origin = "http://127.0.0.1:" + await relay.listen();
    cleanup.push(() => relay.close());
    const browser = await chromium.launch({ channel: process.env.BROWSER_CHANNEL ?? "chrome", executablePath: process.env.BROWSER_EXECUTABLE,
      args: ["--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--no-proxy-server"] });
    cleanup.push(() => browser.close());
    const page = await browser.newPage({ serviceWorkers: "block" });
    const submit = page.getByRole("button", { name: "Talebi Gönder" });
    const confirmation = page.getByRole("heading", { name: "Talebinizi aldık.", exact: true });
    const tokenInput = page.locator('input[name="submissionToken"]');
    // Space human-form retries by the unverified lane refill interval so rate limiting
    // cannot mask the application outcome under test once journey credits are spent.
    function waitForSubmitBudget() {
      return delay(Math.ceil(1000 / l2.unverified.refillPerSecond) + 100);
    }
    async function fill() {
      await page.goto(origin + "/test-talep-et");
      await expect(page.getByText("Sentetik talepler", { exact: false })).toBeVisible();
      await page.locator("#name").fill("Sentetik Başvuru");
      await page.locator("#email").fill("qa@example.test");
      await page.locator("#system").fill(SYNTHETIC_SYSTEM);
      await page.locator("#objective").fill("Başvuru kaydını doğrulamak");
      await page.locator("#environment").selectOption("staging");
      await page.locator('input[name="authority"][value="owner"]').check();
      return tokenInput.inputValue();
    }
    async function authorize(lifetimeMs = 60_000) {
      const entries = await page.locator("form").evaluate(form => [...new FormData(form as HTMLFormElement)]
        .filter(([name]) => !name.startsWith("$ACTION_")).map(([name, value]) => [name, String(value)] as [string, string]));
      const expires = Date.now() + lifetimeMs;
      const capability = expires + "." + inquiryCapability(key, origin, new URLSearchParams(entries), expires);
      await page.locator("form").evaluate((form, value) => {
        const input = form.querySelector<HTMLInputElement>('[name="cf-turnstile-response"]') ?? document.createElement("input");
        input.type = "hidden"; input.name = "cf-turnstile-response"; input.value = value;
        form.append(input);
      }, capability);
    }
    async function inspect(token: string) {
      const [counts] = await client<InquiryCounts[]>`SELECT
        (SELECT count(*) FROM inquiries WHERE submission_token = ${token})::int AS inquiries,
        (SELECT count(*) FROM inquiry_events e JOIN inquiries i ON i.id=e.inquiry_id WHERE submission_token=${token})::int AS events,
        (SELECT count(*) FROM notification_outbox o JOIN inquiries i ON i.id=o.inquiry_id WHERE submission_token=${token})::int AS jobs`;
      return { ...counts };
    }

    async function finish() {
      await page.close();
      await relay.idle();
      const finishes = await Promise.all([app.finish(5000), boundary.finish(5000), plane.finish(5000)]);
      collector.freeze();
      return { drained: finishes.every(result => result?.drained === true), ...collector.finalize() };
    }

    return await exercise({
      postgres: state.serverVersion, browserVersion: browser.version(), guard, client, collector, relay, origin, page, submit,
      confirmation, tokenInput, ingressPorts: [app.port, boundary.port], fill, authorize, waitForSubmitBudget, inspect, finish,
    });
  } catch (error) {
    failure = [error];
    throw error;
  } finally {
    const failures = [];
    for (const close of cleanup.reverse()) {
      try { await close(); } catch (error) { failures.push(error); }
    }
    if (failures.length) throw new AggregateError([...failure, ...failures], "Inquiry lab cleanup failed");
  }
}
