import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash, randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdirSync, mkdtempSync, readFileSync, rmdirSync, writeFileSync } from "node:fs";
import { request as tlsRequest } from "node:https";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, request as playwrightRequest } from "@playwright/test";
import postgres from "postgres";
import { assertEvidenceSafe } from "../lab/evidence/redact";
import { startCustomerJourney } from "../lab/defense/private-browser/customer-journey";
import { RECEIPT_HEADER } from "../lab/defense/private-browser/ingress";
import { visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { adminUrl, labDbDown, labDbUp, operatorUrl, runtimeUrl, type PgLabState } from "../lab/postgres/lab-db";
import { openInquiryOperator } from "../lab/defense/private-browser/inquiry-operator";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";
import { connectionOptions, parseTestDatabaseUrl, verifyDisposableDatabase } from "./support/test-database-guard";
import { MUTATION_TARGET } from "../defense/core/lanes";
import { FORM_CONTENT_TYPE } from "../defense/core/semantic-request";

async function unusedPort() {
  const socket = createServer().listen(0, "127.0.0.1");
  await once(socket, "listening");
  const address = socket.address();
  assert(address && typeof address !== "string");
  await new Promise<void>(resolve => socket.close(() => resolve()));
  return address.port;
}

const fields = {
  name: "Disposable Customer", email: "customer@example.invalid", company: "Disposable Company",
  service: "web", system: "staging.example.invalid", objective: "Check the private staging inquiry journey.",
  environment: "staging", authority: "owner",
};
type AuditEvent = Parameters<Parameters<typeof startCustomerJourney>[0]["audit"]>[0];
type Observation = { label: string; status: number; receipt?: string };

async function run(state: PgLabState, output: string) {
  await verifyDisposableDatabase(adminUrl(state), state.proofToken);
  const admin = postgres(connectionOptions(parseTestDatabaseUrl(adminUrl(state))));
  try {
    const [initial] = await admin`SELECT count(*)::int AS total FROM inquiries`;
    assert.equal(initial.total, 0, "The journey requires a fresh database");
    const browserTls = syntheticTlsCertificate();
    const gatewayTls = syntheticTlsCertificate();
    const otherClient = syntheticTlsCertificate("other-staging-client");
    const ingressTls = syntheticTlsCertificate();
    const password = randomBytes(32).toString("base64url");
    const audit: AuditEvent[] = [];
    const ingressPort = await unusedPort();
    const profile = await startCustomerJourney({
      browserPort: await unusedPort(), ingressPort, browserTls, gatewayTls: { ...gatewayTls, ca: ingressTls.cert },
      ingressTls: { ...ingressTls, ca: [gatewayTls.cert, otherClient.cert] },
      credentials: visitorCredentials(JSON.stringify({ customer: createHash("sha256").update(password).digest("hex") })),
      audit: event => audit.push(event), runtimeUrl: runtimeUrl(state), proof: state.proofToken, evidenceDirectory: output,
    });
    const observations: Observation[] = [];
    const browserErrors: string[] = [];
    const spki = new X509Certificate(browserTls.cert).publicKey.export({ type: "spki", format: "der" });
    try {
      const browser = await chromium.launch({
        executablePath: process.env.BROWSER_EXECUTABLE,
        args: ["--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64"),
          "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--no-proxy-server"],
      });
      try {
        const httpCredentials = { username: "customer", password, origin: profile.origin };
        const controls = await playwrightRequest.newContext({ ignoreHTTPSErrors: true, httpCredentials: { ...httpCredentials, send: "always" } });
        const context = await browser.newContext({
          httpCredentials,
        });
        const page = await context.newPage();
        const reads: Observation[] = [];
        page.on("response", response => {
          if (response.request().method() !== "GET") return;
          const url = new URL(response.url());
          assert.equal(url.origin, profile.origin);
          reads.push({ label: response.request().resourceType(), status: response.status(), receipt: response.headers()[RECEIPT_HEADER] });
        });
        page.on("pageerror", () => browserErrors.push("page-error"));
        page.on("console", message => { if (message.type() === "error") browserErrors.push("console-error"); });
        page.on("requestfailed", () => browserErrors.push("request-failed"));
        await page.goto(profile.origin);
        await page.locator('header a[href="/test-talep-et"]').click();
        await page.waitForURL(profile.origin + "/test-talep-et");
        await page.locator("form.request-form").waitFor();
        await page.waitForFunction(() => document.documentElement.style.getPropertyValue("--header-offset"));

        const submit = page.getByRole("button", { name: "Talebi Gönder" });
        await submit.click();
        await page.getByText("Lütfen işaretli alanları kontrol edin.").waitFor();
        for (const field of ["name", "email", "company", "system", "objective"] as const) {
          await page.locator("#" + field).fill(fields[field]);
        }
        await page.locator("#service").selectOption(fields.service);
        await page.locator("#environment").selectOption(fields.environment);
        await page.locator('input[name=authority][value=owner]').check();
        const successful = page.waitForResponse(response => response.url().endsWith(MUTATION_TARGET));
        await submit.click();
        const saved = await successful;
        observations.push({ label: "customer-submit", status: saved.status(), receipt: saved.headers()[RECEIPT_HEADER] });
        assert.equal(saved.status(), 200);
        await page.getByRole("heading", { name: "Talebinizi aldık." }).waitFor();
        await page.getByText("Sentetik talep geçici test veritabanına kaydedildi. E-posta gönderilmez.").waitFor();
        assert.deepEqual(browserErrors, []);
        assert(reads.some(response => response.label === "script"));
        assert(reads.every(response => response.status === 200 && response.receipt));
        observations.push(...reads);

        const body = saved.request().postData();
        assert(body);
        async function control(label: string, operation: Promise<import("@playwright/test").APIResponse>, status: number) {
          const received = await operation;
          assert.equal(received.status(), status, label);
          observations.push({ label, status, receipt: received.headers()[RECEIPT_HEADER] });
          return received;
        }
        const headers = { "content-type": FORM_CONTENT_TYPE, origin: profile.origin };
        const url = profile.origin + MUTATION_TARGET;
        await control("retry", controls.post(url, { headers, data: body }), 200);
        const invalid = new URLSearchParams(body);
        invalid.set("email", "invalid");
        const invalidResult = await control("invalid-field", controls.post(url, { headers, data: invalid.toString() }), 400);
        assert((await invalidResult.json()).state.errors.email);
        invalid.set("email", fields.email);
        invalid.set("objective", "A different request using the same submission identity.");
        await control("changed-retry", controls.post(url, { headers, data: invalid.toString() }), 400);
        await control("l1-duplicate-field", controls.post(url, { headers, data: body + "&email=duplicate" }), 422);
        await control("foreign-origin", controls.post(url, { headers: { ...headers, origin: "https://example.invalid" }, data: body }), 403);
        await control("oversized", controls.post(url, { headers, data: "x".repeat(32769) }), 413);
        await control("customer-admin", controls.get(profile.origin + "/admin"), 404);

        const anonymous = await browser.newContext({ ignoreHTTPSErrors: true });
        await control("anonymous-submit", anonymous.request.post(url, { headers, data: body }), 401);
        await anonymous.close();

        const planeResponse = await fetch("http://127.0.0.1:" + profile.chain.plane.port + MUTATION_TARGET, { method: "POST", headers, body });
        assert.equal(planeResponse.status, 403);
        assert.equal(planeResponse.headers.get(RECEIPT_HEADER), null);
        observations.push({ label: "direct-plane", status: planeResponse.status });
        const appResponse = await fetch("http://127.0.0.1:" + profile.chain.app.port + MUTATION_TARGET, { method: "POST", headers, body });
        assert.equal(appResponse.status, 403);
        observations.push({ label: "direct-app", status: appResponse.status });

        const directIngress = await new Promise<Observation>((resolve, reject) => {
          const request = tlsRequest({
            ...otherClient, ca: ingressTls.cert, hostname: "127.0.0.1", port: ingressPort, path: MUTATION_TARGET, method: "POST",
            headers: { ...headers, "content-length": Buffer.byteLength(body) },
          }, response => {
            response.resume();
            response.once("end", () => resolve({
              label: "wrong-ingress-certificate", status: response.statusCode!, receipt: response.headers[RECEIPT_HEADER] as string | undefined,
            }));
          });
          request.once("error", reject);
          request.end(body);
        });
        assert.equal(directIngress.status, 403);
        assert.equal(directIngress.receipt, undefined);
        observations.push(directIngress);
        await controls.dispose();
        await context.close();
      } finally {
        await browser.close();
      }
    } finally {
      await profile.close();
    }

    const result = await profile.close();
    assert(result.complete, JSON.stringify(result.verdict.anomalies));
    assert.equal(result.mutations, 1);
    const records = [...profile.collector.allRecords()];
    const matched = new Set<string>();
    let inquiryId: string | undefined;
    for (const observation of observations) {
      if (!observation.receipt) {
        assert(["foreign-origin", "oversized", "anonymous-submit", "direct-plane", "direct-app", "wrong-ingress-certificate"].includes(observation.label));
        continue;
      }
      assert(!matched.has(observation.receipt));
      matched.add(observation.receipt);
      const row = records.find(record => profile.runId + "." + record.rid === observation.receipt);
      assert(row);
      assert.equal(row.harness.at(-1)?.status, observation.status);
      const gate = audit.find(event => event.kind === "ingress_response" && event.receipt === observation.receipt);
      assert(gate && gate.status === observation.status);
      assert(audit.some(event => event.id === gate.id && event.kind === "visitor_authorized" && event.visitor === "customer"));
      assert(audit.some(event => event.id === gate.id && event.kind === "delivery_finished"));
      if (observation.label === "customer-submit") {
        assert(row.plane.some(event => event.kind === "L2_DECIDED" && event.lane === "credited" && event.outcome === "admitted"));
        inquiryId = row.app.find(event => event.kind === "APP_MUTATED")?.inquiryId;
        assert.equal(row.app.at(-1)?.status, 200);
      }
      if (["retry", "invalid-field", "changed-retry"].includes(observation.label)) {
        assert.equal(row.app.at(-1)?.status, observation.status);
        assert(row.app.every(event => event.kind !== "APP_MUTATED"));
      }
      if (observation.label === "l1-duplicate-field" || observation.label === "customer-admin") assert.equal(row.app.length, 0);
    }
    assert.equal(matched.size, result.requests);
    assert(inquiryId);
    assert(audit.some(event => event.kind === "visitor_denied" && event.status === 401));
    assert.deepEqual(audit.filter(event => event.kind === "gateway_refused").map(event => event.status).sort(), [403, 413]);
    const journal = readFileSync(join(output, "journal.jsonl"));
    assert.equal(createHash("sha256").update(journal).digest("hex"), result.journal?.sha256);
    assert(journal.includes("inquiry." + inquiryId));
    assert(!journal.includes(fields.email) && !journal.includes(fields.objective) && !journal.includes(password));

    const detail = JSON.parse(execFileSync(process.execPath, [
      "--import", "tsx", "--conditions=react-server", "lab/defense/private-browser/inquiry-operator.ts", inquiryId,
    ], { encoding: "utf8", env: { ...process.env, LIMITMARK_INQUIRY_OPERATOR_URL: operatorUrl(state), TEST_DATABASE_PROOF: state.proofToken } }));
    assert.equal(detail.inquiry.id, inquiryId);
    assert.equal(detail.inquiry.status, "received");
    for (const [key, value] of Object.entries(fields)) assert.equal(detail.inquiry[key], value);
    assert.deepEqual(detail.events.map((event: { eventType: string }) => event.eventType), ["inquiry_received"]);

    await assert.rejects(openInquiryOperator(runtimeUrl(state), state.proofToken), /separate inquiry operator role/);
    await assert.rejects(openInquiryOperator(operatorUrl(state).replace(state.operatorPassword!, password), state.proofToken), /proof-unverifiable/);
    const writerDb = postgres(connectionOptions(parseTestDatabaseUrl(runtimeUrl(state))));
    try {
      await assert.rejects(writerDb`SELECT email FROM inquiries LIMIT 0`, { code: "42501" });
    } finally { await writerDb.end({ timeout: 2 }); }
    const operatorDb = postgres(connectionOptions(parseTestDatabaseUrl(operatorUrl(state))));
    try {
      await assert.rejects(operatorDb`UPDATE inquiries SET notes = notes WHERE false`, { code: "42501" });
    } finally { await operatorDb.end({ timeout: 2 }); }

    assert.equal((await admin`SELECT count(*)::int AS total FROM inquiries`)[0].total, 1);
    assert.equal((await admin`SELECT count(*)::int AS total FROM inquiry_events`)[0].total, 1);
    assert.equal((await admin`SELECT count(*)::int AS total FROM notification_outbox`)[0].total, 1);
    const [outbox] = await admin`SELECT inquiry_id, status FROM notification_outbox`;
    assert.equal(outbox.inquiry_id, inquiryId);
    assert.equal(outbox.status, "pending");
    const report = {
      runId: profile.runId, inquiryRef: "inquiry." + inquiryId,
      complete: result.complete, drained: result.drained, mutations: result.mutations, requests: result.requests,
      ingress: result.ingress, anomalyTotal: result.verdict.anomalyTotal, journal: result.journal,
      observations: observations.map(({ receipt, ...row }) => ({ ...row, receipt: receipt ?? null })),
      audit: audit.map(({ id, receipt, ...event }) => ({ ...event, gateRef: "gate." + id, receipt: receipt ?? null })),
      operatorVerified: true, outboxStatus: outbox.status, serverVersion: state.serverVersion.split(" ")[0],
    };
    assertEvidenceSafe(report);
    writeFileSync(join(output, "journey.json"), JSON.stringify(report, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    console.log("Verified " + matched.size + " receipts and one persisted inquiry with operator lookup.");
  } finally {
    await admin.end({ timeout: 2 });
  }
}

async function main() {
  const [output, ...extra] = process.argv.slice(2);
  assert(output && !extra.length, "Pass a new evidence directory");
  mkdirSync(output, { mode: 0o700 });
  const provided = process.env.LAB_CUSTOMER_JOURNEY_STATE;
  const stateDirectory = mkdtempSync(join(tmpdir(), "limitmark-customer-journey-"));
  try {
    const state: PgLabState = provided
      ? JSON.parse(readFileSync(provided, "utf8"))
      : await labDbUp("17", stateDirectory, true);
    try {
      await run(state, output);
    } finally {
      if (!provided) await labDbDown("17", stateDirectory);
    }
  } finally {
    // No recursive deletion. The owned state file must have been removed by successful teardown.
    try { rmdirSync(stateDirectory); } catch { /* Preserve state on failed teardown. */ }
  }
}

void main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
