import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { createHash, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmdirSync, unlinkSync, writeFileSync } from "node:fs";
import { request as tlsRequest } from "node:https";
import { createServer } from "node:net";
import { createInterface } from "node:readline";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium, request as playwrightRequest, type Page } from "@playwright/test";
import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import { assertEvidenceSafe } from "../lab/evidence/redact";
import { startCustomerJourney } from "../lab/defense/private-browser/customer-journey";
import { RECEIPT_HEADER } from "../lab/defense/private-browser/ingress";
import { visitorCredentials } from "../lab/defense/private-browser/staging-gateway";
import { adminUrl, labDbDown, labDbUp, operatorUrl, runtimeUrl, type PgLabState } from "../lab/postgres/lab-db";
import { readInquiryAttribution, reconcileInquiryAttribution } from "../lab/defense/private-browser/inquiry-recovery";
import { readQuiescentInquiryIds } from "../lab/defense/private-browser/inquiry-reconciliation";
import { openInquiryOperator } from "../lab/defense/private-browser/inquiry-operator";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";
import { startInquiryCommitGate } from "./support/lost-commit-acknowledgement";
import { connectionOptions, parseTestDatabaseUrl, verifyDisposableDatabase } from "./support/test-database-guard";
import { MUTATION_TARGET } from "../defense/core/lanes";
import { FORM_CONTENT_TYPE } from "../defense/core/semantic-request";
import { submissionTokenField } from "../src/lib/submission-token";
import * as schema from "../src/lib/db/schema";
import { PostgresInquiryRepository } from "../src/lib/inquiry-repository";
import { requestSchema } from "../src/lib/request-schema";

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

function browserOptions(cert: string) {
  const spki = new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" });
  return {
    executablePath: process.env.BROWSER_EXECUTABLE,
    args: ["--ignore-certificate-errors-spki-list=" + createHash("sha256").update(spki).digest("base64"),
      "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1", "--no-proxy-server"],
  };
}

async function fillInquiry(page: Page) {
  for (const field of ["name", "email", "company", "system", "objective"] as const) {
    await page.locator("#" + field).fill(fields[field]);
  }
  await page.locator("#service").selectOption(fields.service);
  await page.locator("#environment").selectOption(fields.environment);
  await page.locator('input[name=authority][value=owner]').check();
}

/**
 * PostgreSQL commits an inquiry but its acknowledgement never reaches the app. The visitor sees an unconfirmed
 * result, resends the unchanged form and receives the idempotent confirmation. No APP_MUTATED event exists for the
 * inquiry, so the run must report it as unattributed and must not count as complete.
 */
async function lostAcknowledgement(state: PgLabState, output: string, admin: postgres.Sql, existing: string) {
  const relay = await startInquiryCommitGate(state.port, "drop-acknowledgement");
  const directory = join(output, "lost-acknowledgement");
  mkdirSync(directory, { mode: 0o700 });
  try {
    const browserTls = syntheticTlsCertificate();
    const gatewayTls = syntheticTlsCertificate();
    const ingressTls = syntheticTlsCertificate();
    const password = randomBytes(32).toString("base64url");
    const profile = await startCustomerJourney({
      browserPort: await unusedPort(), ingressPort: await unusedPort(), browserTls,
      gatewayTls: { ...gatewayTls, ca: ingressTls.cert }, ingressTls: { ...ingressTls, ca: gatewayTls.cert },
      credentials: visitorCredentials(JSON.stringify({ customer: createHash("sha256").update(password).digest("hex") })),
      audit: () => undefined, proof: state.proofToken, evidenceDirectory: directory,
      runtimeUrl: runtimeUrl(state).replace(`@127.0.0.1:${state.port}/`, `@127.0.0.1:${relay.port}/`),
    });
    const statuses: number[] = [];
    try {
      const browser = await chromium.launch(browserOptions(browserTls.cert));
      try {
        const context = await browser.newContext({ httpCredentials: { username: "customer", password, origin: profile.origin } });
        const page = await context.newPage();
        await page.goto(profile.origin + "/test-talep-et");
        const submit = page.getByRole("button", { name: "Talebi Gönder" });
        // The staging form enables submission only once hydrated. Filling earlier can race the controlled inputs.
        await page.waitForFunction(() => document.querySelector<HTMLButtonElement>("form.request-form button[type=submit]")?.disabled === false);
        await fillInquiry(page);
        for (const heading of ["Gönderim sonucu belirsiz.", "Talebinizi aldık."]) {
          const response = page.waitForResponse(received => received.url().endsWith(MUTATION_TARGET));
          await submit.click();
          statuses.push((await response).status());
          await page.getByRole("heading", { name: heading }).waitFor();
        }
        await context.close();
      } finally {
        await browser.close();
      }
    } finally {
      await profile.close();
    }
    const result = await profile.close();
    assert(relay.tripped, "The relay must have discarded one COMMIT acknowledgement");
    assert.deepEqual(statuses, [503, 200]);
    const created = await admin`SELECT id::text AS id FROM inquiries WHERE id <> ${existing}`;
    assert.equal(created.length, 1);
    assert.equal(result.mutations, 0);
    // Every request lifecycle is consistent. Only the database reconciliation reveals the missing evidence.
    assert(result.drained);
    assert.equal(result.verdict.anomalyTotal, 0);
    assert.equal(result.complete, false);
    assert.deepEqual(result.inquiries, {
      status: "mismatch", baseline: 1, created: 1, evidenced: 0, unattributed: ["inquiry." + created[0].id],
      unpersisted: [], repeated: [], unidentified: 0, removed: 0,
    });
    const commits = await readInquiryAttribution(operatorUrl(state), state.proofToken, profile.runId);
    assert.equal(commits.length, 1);
    assert.equal(commits[0].inquiryRef, "inquiry." + created[0].id);
    const reconciliation = reconcileInquiryAttribution(commits, profile.runId, readFileSync(join(directory, "journal.jsonl")));
    assert.deepEqual(reconciliation.commits[0].observedMutationRows, []);
    assert.deepEqual(reconciliation.unmatchedMutationRows, []);
    await assertOneTransaction(admin, commits[0]);
    return { statuses, complete: result.complete, mutations: result.mutations, anomalyTotal: result.verdict.anomalyTotal, inquiries: result.inquiries, reconciliation };
  } finally {
    await relay.close();
  }
}

async function assertOneTransaction(admin: postgres.Sql, commit: { inquiryRef: string; auditEventRef: string }) {
  const [row] = await admin`
    SELECT i.xmin::text AS inquiry_xid, e.xmin::text AS event_xid, n.xmin::text AS outbox_xid, n.status
    FROM inquiries i JOIN inquiry_events e ON e.inquiry_id = i.id
    JOIN notification_outbox n ON n.inquiry_id = i.id
    WHERE i.id = ${commit.inquiryRef.slice("inquiry.".length)}::uuid AND e.id = ${commit.auditEventRef.slice("inquiry-event.".length)}::uuid`;
  assert(row);
  assert.equal(row.inquiry_xid, row.event_xid);
  assert.equal(row.inquiry_xid, row.outbox_xid);
  assert.equal(row.status, "pending");
}

/**
 * Pins the durability and listing rules of recovery against the database left by the journey.
 *
 * Attributed commits must flush their WAL before the app is acknowledged, even when the writer role defaults to
 * asynchronous commit. A recording trigger captures the effective setting inside each inquiry transaction. An
 * unattributed write keeps the role default and has the pre-P4.1 event shape. The full listing must skip it and an
 * attribution-shaped event from another actor, and a repeated attribution must fail closed.
 */
async function assertRecoveryBoundaries(state: PgLabState, admin: postgres.Sql) {
  const listed = await readInquiryAttribution(operatorUrl(state), state.proofToken);
  await admin.unsafe("CREATE TABLE p41_commit_mode (event_id uuid PRIMARY KEY, setting text NOT NULL)");
  await admin.unsafe(`CREATE FUNCTION p41_record_commit_mode() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
    BEGIN INSERT INTO p41_commit_mode VALUES (NEW.id, current_setting('synchronous_commit')); RETURN NEW; END $$`);
  await admin.unsafe("CREATE TRIGGER p41_record_commit_mode AFTER INSERT ON inquiry_events FOR EACH ROW EXECUTE FUNCTION p41_record_commit_mode()");
  await admin.unsafe("ALTER ROLE lab_runtime SET synchronous_commit = off");
  const writer = postgres(connectionOptions(parseTestDatabaseUrl(runtimeUrl(state)), { max: 1 }));
  const runId = randomUUID();
  let plain: string;
  let attributed: string;
  try {
    const repository = new PostgresInquiryRepository(drizzle(writer, { schema }));
    const request = requestSchema.parse(fields);
    const create = async (attribution?: { runId: string; boundaryTag: string }) => {
      const result = await repository.create({
        request, submissionToken: randomBytes(32).toString("base64url"), payloadFingerprint: randomBytes(32).toString("hex"),
      }, attribution);
      assert.equal(result.status, "created");
      return (result as { inquiryId: string }).inquiryId;
    };
    plain = await create();
    attributed = await create({ runId, boundaryTag: "P41-synchronous_" });
    const modes = await admin`SELECT e.inquiry_id::text AS id, m.setting FROM p41_commit_mode m JOIN inquiry_events e ON e.id = m.event_id`;
    assert.deepEqual(Object.fromEntries(modes.map(row => [row.id, row.setting])), { [plain]: "off", [attributed]: "on" });
  } finally {
    await writer.end({ timeout: 2 });
    await admin.unsafe("ALTER ROLE lab_runtime RESET synchronous_commit");
    await admin.unsafe("DROP TRIGGER p41_record_commit_mode ON inquiry_events");
    await admin.unsafe("DROP FUNCTION p41_record_commit_mode()");
    await admin.unsafe("DROP TABLE p41_commit_mode");
  }

  await admin`INSERT INTO inquiry_events (inquiry_id, event_type, actor_type, actor_identifier, metadata)
    VALUES (${plain}::uuid, 'inquiry_received', 'admin', 'operator@example.invalid', ${admin.json({ protectedInquiryV1: { runId, boundaryTag: "AAAAAAAAAAAAAAAA" } })})`;
  const all = JSON.parse(execFileSync(process.execPath, [
    "--import", "tsx", "--conditions=react-server", "lab/defense/private-browser/inquiry-recovery.ts",
  ], { encoding: "utf8", env: { ...process.env, LIMITMARK_INQUIRY_OPERATOR_URL: operatorUrl(state), TEST_DATABASE_PROOF: state.proofToken } }));
  const scoped = await readInquiryAttribution(operatorUrl(state), state.proofToken, runId);
  assert.equal(scoped.length, 1);
  const [created] = scoped;
  assert.equal(created.inquiryRef, "inquiry." + attributed);
  assert.deepEqual(
    all.commits.map((row: { auditEventRef: string }) => row.auditEventRef).sort(),
    [...listed, created].map(row => row.auditEventRef).sort(),
  );

  await admin`INSERT INTO inquiry_events (inquiry_id, event_type, actor_type, metadata)
    VALUES (${attributed}::uuid, 'inquiry_received', 'system', ${admin.json({ protectedInquiryV1: { runId, boundaryTag: "BBBBBBBBBBBBBBBB" } })})`;
  // inquiry_events is append-only, so the repeated row stays. Later full listings of this disposable lab fail closed,
  // while each journey run above remains recoverable by its run ID.
  await assert.rejects(readInquiryAttribution(operatorUrl(state), state.proofToken, runId), /Invalid or repeated/);
  for (const commit of listed) {
    assert.deepEqual(await readInquiryAttribution(operatorUrl(state), state.proofToken, commit.runId), listed.filter(row => row.runId === commit.runId));
  }
}

async function terminateAtCommitBoundary(
  state: PgLabState, output: string, admin: postgres.Sql, phase: "before-commit" | "after-commit" | "launcher",
) {
  const beforeCommit = phase === "before-commit";
  const relay = await startInquiryCommitGate(state.port, beforeCommit ? "hold-before-commit" : "hold-after-commit");
  const writer = runtimeUrl(state);
  const throughRelay = writer.replace(`@127.0.0.1:${state.port}/`, `@127.0.0.1:${relay.port}/`);
  const directory = join(output, phase);
  const browserTls = syntheticTlsCertificate();
  const gatewayTls = syntheticTlsCertificate();
  const ingressTls = syntheticTlsCertificate();
  const password = randomBytes(32).toString("base64url");
  const visitors = JSON.stringify({ customer: createHash("sha256").update(password).digest("hex") });
  const browserPort = await unusedPort();
  const ingressPort = await unusedPort();
  const origin = "https://127.0.0.1:" + browserPort;
  let runId: string;
  let kill: (() => Promise<unknown>) | undefined;
  let stop: (() => Promise<unknown>) | undefined;
  let tls: string | undefined;
  const tlsFiles: string[] = [];
  let expected: Awaited<ReturnType<typeof readInquiryAttribution>>;
  const body = new URLSearchParams({ ...fields, [submissionTokenField]: randomBytes(32).toString("base64url") });
  const baseline = await readQuiescentInquiryIds(writer);
  assert(baseline);

  try {
    if (phase === "launcher") {
      tls = mkdtempSync(join(tmpdir(), "limitmark-p41-launcher-"));
      for (const [name, value] of Object.entries({
        "browser.crt": browserTls.cert, "browser.key": browserTls.key,
        "gateway.crt": gatewayTls.cert, "gateway.key": gatewayTls.key,
        "server.crt": ingressTls.cert, "server.key": ingressTls.key,
        "ingress-ca.crt": ingressTls.cert, "client-ca.crt": gatewayTls.cert, "visitors.json": visitors,
      })) {
        const file = join(tls, name);
        writeFileSync(file, value, { mode: 0o600, flag: "wx" });
        tlsFiles.push(file);
      }
      const child = spawn(process.execPath, [
        "--import", "tsx", "lab/defense/private-browser/run-customer-journey.ts",
        String(browserPort), String(ingressPort), tls, join(tls, "visitors.json"), directory,
      ], {
        env: { ...process.env, LIMITMARK_INQUIRY_RUNTIME_URL: throughRelay, TEST_DATABASE_PROOF: state.proofToken },
        stdio: ["ignore", "pipe", "inherit"],
      });
      const exited = once(child, "exit");
      kill = async () => {
        assert(child.kill("SIGKILL"), "Launcher must still be alive at the fault");
        const [status] = await exited;
        assert.notEqual(status, 0);
      };
      stop = async () => {
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
        await exited;
      };
      const lines = createInterface({ input: child.stdout });
      try {
        const [line] = await once(lines, "line", { signal: AbortSignal.timeout(30_000) });
        const ready = / \(run ([a-f0-9-]{36})\)$/.exec(line);
        assert(ready, "Expected the protected launcher readiness line");
        runId = ready[1];
      } finally {
        lines.close();
      }
    } else {
      mkdirSync(directory, { mode: 0o700 });
      const profile = await startCustomerJourney({
        browserPort, ingressPort, browserTls, gatewayTls: { ...gatewayTls, ca: ingressTls.cert },
        ingressTls: { ...ingressTls, ca: gatewayTls.cert }, credentials: visitorCredentials(visitors),
        audit: () => undefined, proof: state.proofToken, evidenceDirectory: directory, runtimeUrl: throughRelay,
      });
      runId = profile.runId;
      stop = () => profile.close();
      kill = async () => {
        assert(profile.chain.app.pid);
        process.kill(profile.chain.app.pid, "SIGKILL");
        const result = await profile.close();
        assert.equal(result.complete, false);
        assert.deepEqual(result.inquiries?.unattributed, beforeCommit ? [] : expected.map(row => row.inquiryRef));
      };
    }

    const context = await playwrightRequest.newContext({ ignoreHTTPSErrors: true, httpCredentials: {
      username: "customer", password, origin, send: "always",
    } });
    try {
      const post = context.post(origin + MUTATION_TARGET, {
        headers: { origin, "content-type": FORM_CONTENT_TYPE }, data: body.toString(),
      }).then(response => response.status(), () => null);
      await Promise.race([relay.boundary, post.then(() => { throw new Error("POST ended before injected COMMIT boundary"); })]);
      expected = await readInquiryAttribution(operatorUrl(state), state.proofToken, runId);
      assert.equal(expected.length, beforeCommit ? 0 : 1);
      await kill();
      assert.notEqual(await post, 200);
    } finally {
      await context.dispose();
    }

    const final = await readQuiescentInquiryIds(writer);
    assert(final, "Writer sessions must exit after process termination");
    assert.deepEqual([...final].filter(id => !baseline.has(id)), expected.map(row => row.inquiryRef.slice("inquiry.".length)));
    if (phase === "launcher") assert.equal(existsSync(join(directory, "journey.json")), false);
    const journalPath = join(directory, "journal.jsonl");
    const journal = readFileSync(journalPath);
    const recover = (...args: string[]) => execFileSync(process.execPath, [
      "--import", "tsx", "--conditions=react-server", "lab/defense/private-browser/inquiry-recovery.ts", runId, ...args,
    ], { encoding: "utf8", env: { ...process.env, LIMITMARK_INQUIRY_OPERATOR_URL: operatorUrl(state), TEST_DATABASE_PROOF: state.proofToken } });
    const first = recover(journalPath);
    assert.equal(recover(journalPath), first, "Recovery is repeatable in fresh processes");
    assert.deepEqual(readFileSync(journalPath), journal, "Recovery leaves the journal bytes intact");
    assert.deepEqual(JSON.parse(recover()).commits, expected);
    const recovered = JSON.parse(first);
    assert.deepEqual(recovered.journal.commits, expected.map(row => ({ ...row, observedMutationRows: [] })));
    assert.deepEqual(recovered.journal.unmatchedMutationRows, []);
    for (const commit of expected) await assertOneTransaction(admin, commit);
    if (phase === "launcher") {
      const restartedDirectory = join(output, "after-launcher-restart");
      mkdirSync(restartedDirectory, { mode: 0o700 });
      const restarted = await startCustomerJourney({
        browserPort: await unusedPort(), ingressPort: await unusedPort(), browserTls,
        gatewayTls: { ...gatewayTls, ca: ingressTls.cert }, ingressTls: { ...ingressTls, ca: gatewayTls.cert },
        credentials: visitorCredentials(visitors), audit: () => undefined,
        runtimeUrl: writer, proof: state.proofToken, evidenceDirectory: restartedDirectory,
      });
      const resumed = await playwrightRequest.newContext({ ignoreHTTPSErrors: true, httpCredentials: {
        username: "customer", password, origin: restarted.origin, send: "always",
      } });
      const submit = () => resumed.post(restarted.origin + MUTATION_TARGET, {
        headers: { origin: restarted.origin, "content-type": FORM_CONTENT_TYPE }, data: body.toString(),
      });
      try {
        const retry = await submit();
        assert.equal(retry.status(), 200);
        assert.equal((await retry.json()).kind, "persisted");

        // Fail the final insert so both the earlier inquiry insert and its audit row must roll back.
        body.set(submissionTokenField, randomBytes(32).toString("base64url"));
        await admin`ALTER TABLE notification_outbox ADD CONSTRAINT p41_test_rollback CHECK (false) NOT VALID`;
        try {
          const failed = await submit();
          assert.equal(failed.status(), 503);
          assert.equal((await failed.json()).kind, "unconfirmed");
        } finally {
          await admin`ALTER TABLE notification_outbox DROP CONSTRAINT p41_test_rollback`;
        }
      } finally {
        await resumed.dispose();
        await restarted.close();
      }
      const restartResult = await restarted.close();
      assert.equal(restartResult.complete, true);
      assert.equal(restartResult.mutations, 0);
      assert.equal(restartResult.inquiries?.created, 0);
      assert.deepEqual(await readInquiryAttribution(operatorUrl(state), state.proofToken, restarted.runId), []);
      assert.deepEqual(JSON.parse(recover()).commits, expected, "Retry after restart preserves the original run attribution");
      recovered.restart = { retryStatus: 200, rollbackStatus: 503, mutations: 0 };
    }
    return { phase, recovered };
  } finally {
    try {
      try { await relay.close(); } finally { await stop?.(); }
    } finally {
      for (const file of tlsFiles) unlinkSync(file);
      if (tls) rmdirSync(tls);
    }
  }
}

async function run(state: PgLabState, output: string) {
  await verifyDisposableDatabase(adminUrl(state), state.proofToken);
  const admin = postgres(connectionOptions(parseTestDatabaseUrl(adminUrl(state))));
  try {
    await assert.rejects(readInquiryAttribution(runtimeUrl(state), state.proofToken), /separate inquiry operator role/);
    const [initial] = await admin`SELECT count(*)::int AS total FROM inquiries`;
    assert.equal(initial.total, 0, "The journey requires a fresh database");
    const browserTls = syntheticTlsCertificate();
    const gatewayTls = syntheticTlsCertificate();
    const otherClient = syntheticTlsCertificate("other-staging-client");
    const ingressTls = syntheticTlsCertificate();
    const password = randomBytes(32).toString("base64url");
    const secondPassword = randomBytes(32).toString("base64url");
    const audit: AuditEvent[] = [];
    const ingressPort = await unusedPort();
    const profile = await startCustomerJourney({
      browserPort: await unusedPort(), ingressPort, browserTls, gatewayTls: { ...gatewayTls, ca: ingressTls.cert },
      ingressTls: { ...ingressTls, ca: [gatewayTls.cert, otherClient.cert] },
      credentials: visitorCredentials(JSON.stringify({
        customer: createHash("sha256").update(password).digest("hex"),
        independent: createHash("sha256").update(secondPassword).digest("hex"),
      })),
      audit: event => { audit.push(event); }, runtimeUrl: runtimeUrl(state), proof: state.proofToken, evidenceDirectory: output,
    });
    const observations: Observation[] = [];
    const browserErrors: string[] = [];
    try {
      const browser = await chromium.launch(browserOptions(browserTls.cert));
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

        // A different browser identity renders its own form through the same
        // pools. Never write either submission identity to evidence or errors.
        const other = await browser.newContext({ httpCredentials: {
          username: "independent", password: secondPassword, origin: profile.origin,
        } });
        try {
          const independent = await other.newPage();
          independent.on("response", response => {
            observations.push({ label: "independent-read", status: response.status(), receipt: response.headers()[RECEIPT_HEADER] });
          });
          await independent.goto(profile.origin + "/test-talep-et");
          const selector = 'input[name="' + submissionTokenField + '"]';
          const original = await page.locator(selector).inputValue();
          const separate = await independent.locator(selector).inputValue();
          assert(original.length === 43 && separate.length === 43 && original !== separate, "form identities must be independent");
          assert.equal(await independent.locator("#name").inputValue(), "");
          assert(observations.some(row => row.label === "independent-read" && row.receipt));
        } finally { await other.close(); }

        const submit = page.getByRole("button", { name: "Talebi Gönder" });
        await submit.click();
        await page.getByText("Lütfen işaretli alanları kontrol edin.").waitFor();
        await fillInquiry(page);
        // A normal review pause outlives both generations of the compressed two-second profile.
        await delay(5_302);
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
        const invalidState = (await invalidResult.json()).state;
        assert(invalidState.errors.email);
        assert.equal(invalidState.values, undefined, "A staging validation response does not echo submitted fields");
        invalid.set("email", fields.email);
        invalid.set("objective", "A different request using the same submission identity.");
        await control("changed-retry", controls.post(url, { headers, data: invalid.toString() }), 400);
        await control("l1-duplicate-field", controls.post(url, { headers, data: body + "&email=duplicate" }), 422);
        await control("foreign-origin", controls.post(url, { headers: { ...headers, origin: "https://example.invalid" }, data: body }), 403);
        await control("oversized", controls.post(url, { headers, data: "x".repeat(32769) }), 413);
        // The profile opens exactly one POST target at the gateway. A request body for any other target is refused there.
        await control("other-post", controls.post(profile.origin + "/test-talep-et", { headers, data: body }), 400);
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

        const ingressPost = (label: string, client: { cert: string; key: string }, origin: string) => new Promise<Observation>((resolve, reject) => {
          const request = tlsRequest({
            ...client, ca: ingressTls.cert, hostname: "127.0.0.1", port: ingressPort, path: MUTATION_TARGET, method: "POST",
            headers: { ...headers, origin, "content-length": Buffer.byteLength(body) },
          }, response => {
            response.resume();
            response.once("end", () => resolve({
              label, status: response.statusCode!, receipt: response.headers[RECEIPT_HEADER] as string | undefined,
            }));
          });
          request.once("error", reject);
          request.end(body);
        });
        // The ingress refuses both before the chain: no receipt. It checks the origin even for the pinned gateway leaf.
        for (const direct of [
          await ingressPost("wrong-ingress-certificate", otherClient, profile.origin),
          await ingressPost("ingress-foreign-origin", gatewayTls, "https://example.invalid"),
        ]) {
          assert.equal(direct.status, 403, direct.label);
          assert.equal(direct.receipt, undefined, direct.label);
          observations.push(direct);
        }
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
    assert.deepEqual(result.inquiries, {
      status: "reconciled", baseline: 0, created: 1, evidenced: 1, unattributed: [], unpersisted: [], repeated: [], unidentified: 0, removed: 0,
    });
    const records = [...profile.collector.allRecords()];
    const documents = new Set(observations.filter(row => row.label === "document").map(row => row.receipt));
    const enrollments = records.filter(row => documents.has(profile.runId + "." + row.rid))
      .flatMap(row => row.plane.filter(event => event.kind === "L2_ENROLLED"));
    assert.equal(enrollments.length, 1, "Only the customer's own form document supplies this credit");
    assert(enrollments[0].creditTag);
    const matched = new Set<string>();
    let inquiryId: string | undefined;
    for (const observation of observations) {
      if (!observation.receipt) {
        assert(["foreign-origin", "oversized", "other-post", "anonymous-submit", "direct-plane", "direct-app", "wrong-ingress-certificate", "ingress-foreign-origin"]
          .includes(observation.label));
        continue;
      }
      assert(!matched.has(observation.receipt));
      matched.add(observation.receipt);
      const row = records.find(record => profile.runId + "." + record.rid === observation.receipt);
      assert(row);
      assert.equal(row.harness.at(-1)?.status, observation.status);
      const gate = audit.find(event => event.kind === "ingress_response" && event.receipt === observation.receipt);
      assert(gate && gate.status === observation.status);
      const visitor = observation.label === "independent-read" ? "independent" : "customer";
      if (visitor === "independent") assert.equal(observation.status, 200);
      assert(audit.some(event => event.id === gate.id && event.kind === "visitor_authorized" && event.visitor === visitor));
      assert(audit.some(event => event.id === gate.id && event.kind === "delivery_finished"));
      if (["customer-submit", "retry", "invalid-field"].includes(observation.label)) {
        assert(row.plane.some(event => event.kind === "L2_DECIDED" && event.lane === "credited" && event.outcome === "admitted"
          && event.creditTag === enrollments[0].creditTag && event.seq > enrollments[0].seq),
          "The reviewed form and its first two retries consume the customer's three uses");
      }
      if (observation.label === "changed-retry") {
        assert(row.plane.some(event => event.kind === "L2_DECIDED" && event.lane === "unverified" && event.outcome === "admitted"),
          "Processing the fourth attempt must not grant a fourth credited use");
      }
      if (observation.label === "customer-submit") {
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
    assert.deepEqual(audit.filter(event => event.kind === "gateway_refused").map(event => event.status).sort(), [400, 403, 413]);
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
    const commits = await readInquiryAttribution(operatorUrl(state), state.proofToken, profile.runId);
    assert.equal(commits.length, 1);
    assert.equal(commits[0].inquiryRef, "inquiry." + inquiryId);
    const reconciliation = reconcileInquiryAttribution(commits, profile.runId, journal);
    assert.deepEqual(reconciliation.unmatchedMutationRows, []);
    assert.deepEqual(reconciliation.commits[0].observedMutationRows, [observations.find(row => row.label === "customer-submit")?.receipt?.split(".")[1]]);
    await assertOneTransaction(admin, commits[0]);
    const lost = await lostAcknowledgement(state, output, admin, inquiryId);
    const crashes = [];
    for (const phase of ["before-commit", "after-commit", "launcher"] as const) {
      crashes.push(await terminateAtCommitBoundary(state, output, admin, phase));
    }
    for (const table of ["inquiries", "inquiry_events", "notification_outbox"]) {
      assert.equal((await admin`SELECT count(*)::int AS total FROM ${admin(table)}`)[0].total, 4, table);
    }
    await assertRecoveryBoundaries(state, admin);
    const report = {
      runId: profile.runId, inquiryRef: "inquiry." + inquiryId,
      complete: result.complete, drained: result.drained, mutations: result.mutations, requests: result.requests,
      ingress: result.ingress, anomalyTotal: result.verdict.anomalyTotal, journal: result.journal, inquiries: result.inquiries,
      lostAcknowledgement: lost, reconciliation, crashes,
      observations: observations.map(({ receipt, ...row }) => ({ ...row, receipt: receipt ?? null })),
      audit: audit.map(({ id, receipt, ...event }) => ({ ...event, gateRef: "gate." + id, receipt: receipt ?? null })),
      operatorVerified: true, outboxStatus: outbox.status, serverVersion: state.serverVersion.split(" ")[0],
    };
    assertEvidenceSafe(report);
    writeFileSync(join(output, "journey.json"), JSON.stringify(report, null, 2) + "\n", { flag: "wx", mode: 0o600 });
    console.log("Verified " + matched.size + " receipts and one persisted inquiry with operator lookup."
      + " Recovered transaction attribution after a lost acknowledgement and process termination.");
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
