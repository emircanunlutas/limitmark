// After npm run build: node --import tsx lab/defense/inquiry-journey.ts
// Uses the existing disposable PG16 composition. An already owned container is refused.
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtemp, rmdir } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { chromium, expect } from "@playwright/test";
import { MUTATION_TARGET } from "../../defense/core/lanes";
import { protectedLineageComplete } from "../../defense/core/lineage";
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

async function run() {
  const cleanup: (() => Promise<unknown>)[] = [];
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
    async function clickSubmit() {
      await delay(Math.ceil(1000 / l2.unverified.refillPerSecond) + 100);
      await submit.click();
    }
    async function fill() {
      await page.goto(origin + "/test-talep-et");
      await expect(page.getByText("Sentetik talepler", { exact: false })).toBeVisible();
      await page.locator("#name").fill("Sentetik Başvuru");
      await page.locator("#email").fill("qa@example.test");
      await page.locator("#system").fill("Hazırlık ortamı");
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
    const observations: Record<string, unknown>[] = [];
    async function inspect(phase: string, token: string, expected: number) {
      const [counts] = await client`SELECT
        (SELECT count(*) FROM inquiries WHERE submission_token = ${token})::int AS inquiries,
        (SELECT count(*) FROM inquiry_events e JOIN inquiries i ON i.id=e.inquiry_id WHERE submission_token=${token})::int AS events,
        (SELECT count(*) FROM notification_outbox o JOIN inquiries i ON i.id=o.inquiry_id WHERE submission_token=${token})::int AS jobs`;
      assert.deepEqual({ ...counts }, { inquiries: expected, events: expected, jobs: expected }, phase);
      observations.push({ phase, ...counts });
    }
    const first = await fill();
    for (const port of [app.port, boundary.port]) {
      assert.equal((await page.request.post("http://127.0.0.1:" + port + MUTATION_TARGET)).status(), 403);
    }
    assert.equal((await page.request.get(origin + "/admin")).status(), 404);
    relay.setPhase("unauthorized");
    await clickSubmit();
    await expect(page.getByRole("heading", { name: "Talep gönderilemedi." })).toBeVisible();
    await expect(confirmation).toHaveCount(0);
    await inspect("unauthorized", first, 0);

    await authorize(-1000);
    relay.setPhase("expired");
    const expired = page.waitForResponse(response => response.url() === origin + MUTATION_TARGET);
    await clickSubmit();
    assert.equal((await expired).status(), 403);
    await expect(submit).toBeEnabled();
    await inspect("expired", first, 0);
    await authorize();
    await page.locator("#system").fill("Changed after signing");
    relay.setPhase("altered-payload");
    const altered = page.waitForResponse(response => response.url() === origin + MUTATION_TARGET);
    await clickSubmit();
    assert.equal((await altered).status(), 403);
    await expect(submit).toBeEnabled();
    await inspect("altered-payload", first, 0);
    // Restore the signed value so the refused alteration never reaches a later, re-signed submission.
    await page.locator("#system").fill("Hazırlık ortamı");
    await authorize();
    relay.setPhase("database-failure");
    await guard.destructive(client, async tx => { await tx`REVOKE INSERT ON notification_outbox FROM lab_runtime`; });
    await clickSubmit();
    await expect(page.getByRole("heading", { name: "Gönderim sonucu belirsiz." })).toBeVisible();
    await expect(confirmation).toHaveCount(0);
    await inspect("database-failure", first, 0);
    await guard.destructive(client, async tx => { await tx`GRANT INSERT ON notification_outbox TO lab_runtime`; });

    // Discard the response in Chromium after it arrives from the real chain.
    const cdp = await page.context().newCDPSession(page);
    await cdp.send("Fetch.enable", { patterns: [{ urlPattern: origin + MUTATION_TARGET, requestStage: "Response" }] });
    const intercepted = new Promise<void>((resolve, reject) => {
      const timeout = setTimeout(() => reject(new Error("Committed response did not reach Chromium")), 15_000);
      cdp.once("Fetch.requestPaused", event => {
        clearTimeout(timeout);
        if (event.responseStatusCode !== 200) return reject(new Error("Expected a committed response before transport loss"));
        cdp.send("Fetch.failRequest", { requestId: event.requestId, errorReason: "Failed" }).then(() => resolve(), reject);
      });
    });
    relay.setPhase("dropped-response");
    await Promise.all([intercepted, clickSubmit()]);
    await cdp.detach();
    await expect(page.getByRole("heading", { name: "Gönderim sonucu belirsiz." })).toBeVisible();
    await expect(submit).toBeEnabled();
    await expect(confirmation).toHaveCount(0);
    await expect(tokenInput).toHaveValue(first);
    await inspect("dropped-response", first, 1);
    const changed = page.locator("#system");
    const original = await changed.inputValue();
    await changed.fill("Farklı bir sistem");
    await authorize();
    relay.setPhase("conflicting-retry");
    const conflict = page.waitForResponse(response => response.url() === origin + MUTATION_TARGET);
    await clickSubmit();
    assert.equal((await conflict).status(), 400);
    await expect(submit).toBeEnabled();
    await expect(confirmation).toHaveCount(0);
    // A rejected retry cannot resolve the earlier unconfirmed outcome, so the form keeps saying so.
    await expect(page.getByRole("heading", { name: "Gönderim sonucu belirsiz." })).toBeVisible();
    await inspect("conflicting-retry", first, 1);
    await changed.fill(original);
    relay.setPhase("same-token-retry");
    await authorize();
    await clickSubmit();
    await expect(confirmation).toBeVisible();
    await inspect("same-token-retry", first, 1);
    const fresh = await fill();
    assert.notEqual(first, fresh);
    relay.setPhase("fresh-commit");
    await authorize();
    await clickSubmit();
    await expect(confirmation).toBeVisible();
    await inspect("fresh-commit", fresh, 1);
    // Global reads: no stray rows, and each committed inquiry carries the originally signed content.
    const persisted = await client`SELECT i.submission_token AS token, i.system,
      (SELECT count(*) FROM inquiry_events e WHERE e.inquiry_id = i.id AND e.event_type = 'inquiry_received')::int AS events,
      (SELECT count(*) FROM notification_outbox o WHERE o.inquiry_id = i.id AND o.status = 'pending')::int AS jobs
      FROM inquiries i ORDER BY i.created_at`;
    const [totals] = await client`SELECT (SELECT count(*) FROM inquiries)::int AS inquiries,
      (SELECT count(*) FROM inquiry_events)::int AS events, (SELECT count(*) FROM notification_outbox)::int AS jobs`;
    assert.deepEqual({ ...totals }, { inquiries: 2, events: 2, jobs: 2 }, "global row totals");
    assert.deepEqual(persisted.map(row => [row.token, row.system, row.events, row.jobs]),
      [[first, "Hazırlık ortamı", 1, 1], [fresh, "Hazırlık ortamı", 1, 1]], "persisted content");

    await page.close();
    await relay.idle();
    assert((await app.finish(5000))?.drained);
    assert((await boundary.finish(5000))?.drained);
    assert((await plane.finish(5000))?.drained);
    collector.freeze();
    assert.deepEqual(collector.finalize(), { anomalies: [], anomalyTotal: 0 });
    const adminRequest = relay.exchanges().find(exchange => exchange.target === "/admin")!;
    const adminRecord = [...collector.allRecords()].find(record => record.rid === adminRequest.rid)!;
    assert(adminRecord.plane.some(event => event.kind === "L1_REJECTED"));
    assert.equal(adminRecord.app.length, 0);
    const records = new Map([...collector.allRecords()].map(record => [record.rid, record]));
    const submissions = relay.exchanges().filter(exchange => exchange.scenario === "inquiry").map(exchange => {
      const record = records.get(exchange.rid!)!;
      assert(protectedLineageComplete({ ...record, expected: "protected" }));
      return { phase: exchange.phase, rid: record.rid, status: exchange.status, mutations: record.app.filter(e => e.kind === "APP_MUTATED").length };
    });
    assert.deepEqual(submissions.map(s => [s.phase, s.status, s.mutations]), [
      ["unauthorized", 403, 0], ["expired", 403, 0], ["altered-payload", 403, 0], ["database-failure", 503, 0], ["dropped-response", 200, 1], ["conflicting-retry", 400, 0], ["same-token-retry", 200, 0], ["fresh-commit", 200, 1],
    ]);
    console.log(JSON.stringify({ postgres: state.serverVersion, observations, submissions, anomalies: 0 }, null, 2));
  } finally {
    const failures = [];
    for (const close of cleanup.reverse()) {
      try { await close(); } catch (error) { failures.push(error); }
    }
    if (failures.length) throw new AggregateError(failures, "Inquiry lab cleanup failed");
  }
}
void run().catch(error => { console.error(error); process.exitCode = 1; });
