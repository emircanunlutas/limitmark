// After npm run build: node --import tsx lab/defense/inquiry-journey.ts
// Uses the existing disposable PG16 composition. An already owned container is refused.
import assert from "node:assert/strict";
import { expect } from "@playwright/test";
import { MUTATION_TARGET } from "../../defense/core/lanes";
import { protectedLineageComplete } from "../../defense/core/lineage";
import { SYNTHETIC_SYSTEM, withInquiryLab } from "./inquiry-lab";

async function run() {
  await withInquiryLab(async lab => {
    const { authorize, client, collector, confirmation, fill, guard, origin, page, relay, submit, tokenInput } = lab;
    async function clickSubmit() {
      await lab.waitForSubmitBudget();
      await submit.click();
    }
    const observations: Record<string, unknown>[] = [];
    async function inspect(phase: string, token: string, expected: number) {
      const counts = await lab.inspect(token);
      assert.deepEqual({ ...counts }, { inquiries: expected, events: expected, jobs: expected }, phase);
      observations.push({ phase, ...counts });
    }
    const first = await fill();
    for (const port of lab.ingressPorts) {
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
    await page.locator("#system").fill(SYNTHETIC_SYSTEM);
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
      [[first, SYNTHETIC_SYSTEM, 1, 1], [fresh, SYNTHETIC_SYSTEM, 1, 1]], "persisted content");

    assert.deepEqual(await lab.finish(), { drained: true, anomalies: [], anomalyTotal: 0 });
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
    console.log(JSON.stringify({ postgres: lab.postgres, observations, submissions, anomalies: 0 }, null, 2));
  });
}
void run().catch(error => { console.error(error); process.exitCode = 1; });
