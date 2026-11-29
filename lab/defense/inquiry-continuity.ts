// After npm run build: node --import tsx lab/defense/inquiry-continuity.ts
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { isDeepStrictEqual } from "node:util";
import { errors } from "@playwright/test";
import { protectedLineageComplete } from "../../defense/core/lineage";
import { SYNTHETIC_SYSTEM, withInquiryLab, type InquiryCounts, type InquiryLab } from "./inquiry-lab";

const CYCLES = 3;
const HOLD_MS = 350;
const WAIT_FOR_BLOCK_MS = 1500;
const LOCK_IDLE_LIMIT_MS = 3000;
const UI_TIMEOUT_MS = 8000;
const CONTROL_TARGET = "/admin";
const EMPTY = { inquiries: 0, events: 0, jobs: 0 };
const COMMITTED = { inquiries: 1, events: 1, jobs: 1 };

async function observeSubmission({ page, submit }: InquiryLab) {
  const started = performance.now();
  await submit.click({ timeout: UI_TIMEOUT_MS });
  try {
    const result = await page.waitForFunction(() => {
      for (const heading of document.querySelectorAll("[role=status] h2, [role=alert] h2")) {
        if (!heading.getClientRects().length || getComputedStyle(heading).visibility !== "visible") continue;
        switch (heading.textContent) {
          case "Talebinizi aldık.": return "confirmed";
          case "Gönderim sonucu belirsiz.": return "unconfirmed";
          case "Talep gönderilemedi.": return "rejected";
          case "Lütfen işaretli alanları kontrol edin.": return "validation-error";
        }
      }
    }, undefined, { timeout: Math.max(1, UI_TIMEOUT_MS - (performance.now() - started)) });
    return { outcome: await result.jsonValue(), observedMs: performance.now() - started };
  } catch (error) {
    if (!(error instanceof errors.TimeoutError)) throw error;
    return { outcome: "timed-out", observedMs: performance.now() - started };
  }
}

async function outboxWriterBlocked({ client }: InquiryLab, blocker: number) {
  const [row] = await client<{ blocked: boolean }[]>`SELECT EXISTS (
    SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
    WHERE a.datname = current_database() AND a.usename = 'lab_runtime'
      AND l.locktype = 'relation' AND l.database = a.datid AND l.relation = 'notification_outbox'::regclass
      AND l.mode = 'RowExclusiveLock' AND NOT l.granted AND ${blocker} = ANY(pg_blocking_pids(l.pid))
  ) AS blocked`;
  return row.blocked;
}

async function submitUnderLock(lab: InquiryLab, token: string) {
  const holder = lab.guard.connect();
  assert(holder, "Expected a guarded lock connection");
  try {
    const { submission, pressure } = await lab.guard.destructive(holder, async tx => {
      await tx`SET LOCAL lock_timeout = '250ms'`;
      await tx`SELECT set_config('idle_in_transaction_session_timeout', ${String(LOCK_IDLE_LIMIT_MS)}, true)`;
      // SHARE conflicts with the runtime INSERT but lets the observer read committed rows.
      await tx`LOCK TABLE notification_outbox IN SHARE MODE`;
      const [session] = await tx<{ pid: number }[]>`SELECT pg_backend_pid() AS pid`;
      const started = performance.now();
      const submission = observeSubmission(lab);
      // The browser result is joined after this transaction releases the lock.
      void submission.catch(() => undefined);
      while (performance.now() - started < WAIT_FOR_BLOCK_MS) {
        if (await outboxWriterBlocked(lab, session.pid)) {
          const observed = performance.now();
          const visibleRowsWhileBlocked = await lab.inspect(token);
          const control = await lab.page.request.get(lab.origin + CONTROL_TARGET, {
            timeout: 700, maxRedirects: 0, failOnStatusCode: false,
          });
          await delay(HOLD_MS);
          const pendingButton = lab.page.getByRole("button", { name: "Gönderiliyor…", exact: true });
          const pendingBeforeRelease = await pendingButton.isVisible() && !await lab.confirmation.isVisible();
          const stillBlockedBeforeRelease = await outboxWriterBlocked(lab, session.pid);
          return { submission, pressure: {
            waitObservedMs: observed - started,
            observedToReleaseMs: performance.now() - observed,
            visibleRowsWhileBlocked, pendingBeforeRelease, stillBlockedBeforeRelease,
            controlStatus: control.status(),
          } };
        }
        await delay(20);
      }
      return { submission, pressure: null };
    });
    return { ui: await submission, pressure };
  } finally {
    await holder.end({ timeout: 2 });
  }
}

async function measure(lab: InquiryLab, cycle: number, condition: "baseline" | "pressure" | "recovery") {
  const phase = `${cycle}-${condition}`;
  lab.relay.setPhase(phase);
  const token = await lab.fill();
  await lab.authorize();
  await lab.waitForSubmitBudget();
  const { ui, pressure } = condition === "pressure"
    ? await submitUnderLock(lab, token)
    : { ui: await observeSubmission(lab), pressure: null };
  const rows = await lab.inspect(token);
  const [content] = await lab.client<{ matches: boolean }[]>`SELECT EXISTS (
    SELECT 1 FROM inquiries i
    JOIN inquiry_events e ON e.inquiry_id = i.id
    JOIN notification_outbox o ON o.inquiry_id = i.id
    WHERE i.submission_token = ${token} AND i.system = ${SYNTHETIC_SYSTEM}
      AND e.event_type = 'inquiry_received' AND e.actor_type = 'system'
      AND o.event_type = 'inquiry_received' AND o.status = 'pending'
  ) AS matches`;
  return { token, observation: { phase, condition, ui, pressure, rows, persistedContentMatches: content.matches } };
}

async function run() {
  const report = await withInquiryLab(async lab => {
    lab.page.setDefaultTimeout(UI_TIMEOUT_MS);
    lab.page.setDefaultNavigationTimeout(UI_TIMEOUT_MS);
    // Warm the browser, Next render, defense chain and PostgreSQL client within this same stack.
    const warmup = await measure(lab, 0, "baseline");
    const attempts = [];
    for (let cycle = 1; cycle <= CYCLES; cycle++) {
      for (const condition of ["baseline", "pressure", "recovery"] as const) {
        attempts.push(await measure(lab, cycle, condition));
      }
    }

    const [totals] = await lab.client<InquiryCounts[]>`SELECT
      (SELECT count(*) FROM inquiries)::int AS inquiries,
      (SELECT count(*) FROM inquiry_events)::int AS events,
      (SELECT count(*) FROM notification_outbox)::int AS jobs`;
    const ledger = await lab.finish();
    const records = new Map([...lab.collector.allRecords()].map(record => [record.rid, record]));
    const exchanges = lab.relay.exchanges();
    const failures: string[] = [];
    function check(ok: boolean, detail: string) {
      if (!ok) failures.push(detail);
    }
    check(ledger.drained && ledger.anomalyTotal === 0, "Defense collector did not reconcile cleanly");
    check(exchanges.length === records.size && new Set(exchanges.map(exchange => exchange.rid)).size === exchanges.length
      && exchanges.every(exchange => exchange.rid !== null && records.has(exchange.rid)), "Relay exchanges and collector records differ");
    const measured = [warmup, ...attempts];
    check(new Set(measured.map(a => a.token)).size === measured.length, "Submission tokens were reused");
    const expectedTotals = { inquiries: measured.length, events: measured.length, jobs: measured.length };
    check(isDeepStrictEqual({ ...totals }, expectedTotals), "Unexpected global database totals");

    const samples = measured.map(({ observation: sample }) => {
      const posts = exchanges.filter(e => e.phase === sample.phase && e.scenario === "inquiry");
      const post = posts[0];
      const record = post?.rid ? records.get(post.rid) : undefined;
      const l2 = record?.plane.find(event => event.kind === "L2_DECIDED");
      const lineage = record !== undefined && protectedLineageComplete({ ...record, expected: "protected" });
      const mutations = record?.app.filter(event => event.kind === "APP_MUTATED").length ?? 0;
      const appStatus = record?.app.find(event => event.kind === "APP_COMPLETED")?.status ?? null;
      check(posts.length === 1 && post.result === "response" && post.status === 200, sample.phase + " expected one successful POST");
      check(lineage && l2?.outcome === "admitted" && l2.basis === undefined && appStatus === 200 && mutations === 1,
        sample.phase + " missing natural admission, authenticated lineage or exactly one app mutation");
      check(sample.ui.outcome === "confirmed", sample.phase + " browser did not confirm");
      check(isDeepStrictEqual(sample.rows, COMMITTED) && sample.persistedContentMatches,
        sample.phase + " committed data differs from expected inquiry/event/job");

      let refusal = null;
      if (sample.condition === "pressure") {
        const controls = exchanges.filter(e => e.phase === sample.phase && e.target === CONTROL_TARGET && e.method === "GET");
        const control = controls[0];
        const refusalRecord = control?.rid ? records.get(control.rid) : undefined;
        const rejectedAtL1 = refusalRecord?.plane.some(event => event.kind === "L1_REJECTED") === true;
        check(sample.pressure?.stillBlockedBeforeRelease === true && sample.pressure.pendingBeforeRelease
          && isDeepStrictEqual(sample.pressure.visibleRowsWhileBlocked, EMPTY),
        sample.phase + " did not witness a pending write with no visible partial rows");
        check(controls.length === 1 && sample.pressure?.controlStatus === 404 && control.status === 404
          && rejectedAtL1 && refusalRecord?.boundary.length === 0 && refusalRecord.app.length === 0,
        sample.phase + " negative route control did not terminate at L1");
        refusal = { rid: control?.rid ?? null, status: control?.status ?? null, rejectedAtL1 };
      }
      return {
        ...sample, rid: post?.rid ?? null, status: post?.status ?? null, relayMs: post?.latencyMs ?? null,
        l2: l2 ? { lane: l2.lane, outcome: l2.outcome } : null, lineage, appStatus, mutations, refusal,
      };
    });
    const paired = Array.from({ length: CYCLES }, (_, index) => {
      const [baseline, pressure, recovery] = samples.slice(1 + 3 * index, 4 + 3 * index);
      return {
        cycle: index + 1,
        pressureUiDeltaMs: pressure.ui.observedMs - baseline.ui.observedMs,
        recoveryUiDeltaMs: recovery.ui.observedMs - baseline.ui.observedMs,
      };
    });
    return {
      fixture: "inquiry-outbox-lock-v1", postgres: lab.postgres, browser: lab.browserVersion, node: process.version,
      cycles: CYCLES, holdMs: HOLD_MS, waitForBlockMs: WAIT_FOR_BLOCK_MS, lockIdleLimitMs: LOCK_IDLE_LIMIT_MS,
      ledger: { exchanges: exchanges.length, records: records.size, ...ledger },
      totals: { ...totals }, warmup: samples[0], samples: samples.slice(1), paired, failures,
    };
  });
  console.log(JSON.stringify(report, null, 2));
  assert.deepEqual(report.failures, [], "Inquiry continuity checks failed");
}
void run().catch(error => { console.error(error); process.exitCode = 1; });
