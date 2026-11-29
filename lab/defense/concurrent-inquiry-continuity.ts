// After npm run build: node --import tsx lab/defense/concurrent-inquiry-continuity.ts
import assert from "node:assert/strict";
import { setTimeout as delay } from "node:timers/promises";
import { protectedLineageComplete } from "../../defense/core/lineage";
import { observeSubmission, withInquiryLab, type InquiryLab, type InquirySession } from "./inquiry-lab";

const USERS = 3;
const POOL_SIZE = 2;
const CYCLES = 2;
const HOLD_MS = 350;
const WITNESS_TIMEOUT_MS = 1500;
const UI_TIMEOUT_MS = 8000;
type Condition = "warmup" | "baseline" | "pressure" | "recovery";

async function blockedWriters({ client }: InquiryLab, blockerPid: number) {
  const [row] = await client<{ writers: number }[]>`SELECT count(DISTINCT l.pid)::int AS writers
    FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
    WHERE a.datname = current_database() AND a.usename = 'lab_runtime'
      AND l.locktype = 'relation' AND l.database = a.datid AND l.relation = 'notification_outbox'::regclass
      AND l.mode = 'RowExclusiveLock' AND NOT l.granted AND ${blockerPid} = ANY(pg_blocking_pids(l.pid))`;
  return row.writers;
}

async function withOutboxPressure<T>(lab: InquiryLab, work: (pid: number) => Promise<T>) {
  const holder = lab.guard.connect();
  assert(holder, "Expected guarded PostgreSQL connection");
  try {
    return await lab.guard.destructive(holder, async tx => {
      await tx`SET LOCAL lock_timeout = '250ms'`;
      await tx`SET LOCAL idle_in_transaction_session_timeout = '3s'`;
      await tx`LOCK TABLE notification_outbox IN SHARE MODE`;
      const [{ pid }] = await tx<{ pid: number }[]>`SELECT pg_backend_pid() AS pid`;
      return work(pid);
    });
  } finally {
    await holder.end({ timeout: 2 });
  }
}

async function measure(lab: InquiryLab, sessions: InquirySession[], cycle: number, condition: Condition) {
  const phase = `${cycle}-${condition}`;
  const users = await Promise.all(sessions.map(async (session, index) => {
    session.relay.setPhase(phase);
    const name = `user-${index + 1}`;
    const email = `${name}@example.test`;
    const system = `Continuity fixture for ${name}`;
    const token = await session.fill({ email, system });
    await session.authorize();
    return { name, email, system, token, session };
  }));

  // Start all three real form clicks before joining any result.
  const launch = () => Promise.all(users.map(async ({ session }) => {
    try {
      return await observeSubmission(session, UI_TIMEOUT_MS);
    } catch {
      return { outcome: "browser-probe-error", observedMs: null };
    }
  }));

  let pressure = null;
  let submissions: ReturnType<typeof launch>;
  if (condition === "pressure") {
    const result = await withOutboxPressure(lab, async pid => {
      const started = performance.now();
      const pending = launch();
      let writers = 0;
      while (performance.now() - started < WITNESS_TIMEOUT_MS) {
        writers = await blockedWriters(lab, pid);
        if (writers === POOL_SIZE) break;
        await delay(20);
      }
      const witnessedAt = performance.now();
      if (writers === POOL_SIZE) await delay(HOLD_MS);
      const rows = await Promise.all(users.map(({ token }) => lab.inspect(token)));
      const pendingUi = await Promise.all(users.map(({ session }) =>
        session.page.getByRole("button", { name: "Gönderiliyor…", exact: true }).isVisible()));
      return { pending, pressure: {
        writers, writersBeforeRelease: await blockedWriters(lab, pid),
        witnessMs: witnessedAt - started, sampledHoldMs: performance.now() - witnessedAt,
        users: users.map(({ name }, index) => ({ name, pendingUi: pendingUi[index], visibleRows: rows[index] })),
      } };
    });
    ({ pending: submissions, pressure } = result);
  } else {
    submissions = launch();
  }
  const ui = await submissions;
  await Promise.all(sessions.map(({ relay }) => relay.idle()));
  const samples = await Promise.all(users.map(async ({ name, email, system, token, session }, index) => {
    const rows = await lab.inspect(token);
    const [{ matches }] = await lab.client<{ matches: boolean }[]>`SELECT EXISTS (
      SELECT 1 FROM inquiries i
      JOIN inquiry_events e ON e.inquiry_id = i.id
      JOIN notification_outbox o ON o.inquiry_id = i.id
      WHERE i.submission_token = ${token} AND i.email = ${email} AND i.system = ${system}
        AND e.event_type = 'inquiry_received' AND e.actor_type = 'system'
        AND o.event_type = 'inquiry_received' AND o.status = 'pending'
    ) AS matches`;
    const posts = session.relay.exchanges().filter(exchange => exchange.phase === phase && exchange.scenario === "inquiry");
    return { token, name, ui: ui[index], rows, matches, posts };
  }));
  return { phase, condition, pressure, samples };
}

async function run() {
  const report = await withInquiryLab(async lab => {
    // Each context has its own cookie jar. Its loopback relay stamps measurement identity
    // before forwarding to the same Plane, Boundary, guarded App and database.
    const sessions = [lab];
    const peers = await Promise.all(Array.from({ length: USERS - 1 }, () => lab.openSession()));
    const cohort: InquirySession[] = [...sessions, ...peers];
    for (const { page } of cohort) {
      page.setDefaultTimeout(UI_TIMEOUT_MS);
      page.setDefaultNavigationTimeout(UI_TIMEOUT_MS);
    }
    const rounds = [await measure(lab, cohort, 0, "warmup")];
    for (let cycle = 1; cycle <= CYCLES; cycle++) {
      for (const condition of ["baseline", "pressure", "recovery"] as const) {
        rounds.push(await measure(lab, cohort, cycle, condition));
      }
    }
    const [totals] = await lab.client`SELECT
      (SELECT count(*) FROM inquiries)::int AS inquiries,
      (SELECT count(*) FROM inquiry_events)::int AS events,
      (SELECT count(*) FROM notification_outbox)::int AS jobs`;
    const ledger = await lab.finish();
    const records = new Map([...lab.collector.allRecords()].map(record => [record.rid, record]));
    const exchanges = cohort.flatMap(session => session.relay.exchanges());
    const failures: string[] = [];
    const check = (ok: boolean, detail: string) => { if (!ok) failures.push(detail); };
    const tokens = rounds.flatMap(round => round.samples.map(sample => sample.token));
    check(new Set(tokens).size === tokens.length, "Submission identities collided");
    check([totals.inquiries, totals.events, totals.jobs].every(n => n === tokens.length), "Unexpected database totals");
    check(ledger.drained && ledger.anomalyTotal === 0 && exchanges.length === records.size
      && new Set(exchanges.map(e => e.rid)).size === exchanges.length
      && exchanges.every(e => e.rid !== null && records.has(e.rid)), "Unreconciled defensive ledger");
    const results = rounds.map(({ phase, condition, pressure, samples }) => {
      const users = samples.map(({ name, ui, rows, matches, posts }) => {
        const post = posts[0];
        const record = post?.rid ? records.get(post.rid) : undefined;
        const l2 = record?.plane.find(event => event.kind === "L2_DECIDED");
        const executed = record?.app.find(event => event.kind === "APP_EXECUTED");
        const mutations = record?.app.filter(event => event.kind === "APP_MUTATED") ?? [];
        const completed = record?.app.find(event => event.kind === "APP_COMPLETED");
        const lineage = record !== undefined && protectedLineageComplete({ ...record, expected: "protected" });
        check(posts.length === 1 && post.result === "response" && post.status === 200 && ui.outcome === "confirmed",
          `${phase} ${name} did not confirm exactly once`);
        check(lineage && l2?.outcome === "admitted" && l2.basis === undefined && completed?.status === 200 && mutations.length === 1,
          `${phase} ${name} did not reconcile natural admission and exactly one mutation`);
        check(matches && rows.inquiries === 1 && rows.events === 1 && rows.jobs === 1, `${phase} ${name} row or ownership mismatch`);
        return {
          name, ui, rows, ownershipMatches: matches, rid: post?.rid ?? null, status: post?.status ?? null, relayMs: post?.latencyMs ?? null,
          lineage, l2: l2 ? { lane: l2.lane, outcome: l2.outcome, shedReason: l2.shedReason, creditTag: l2.creditTag } : null,
          plane: record?.plane.map(({ kind, reason, status }) => ({ kind, reason, status })) ?? [],
          boundary: record?.boundary.map(({ kind, reason, status }) => ({ kind, reason, status })) ?? [],
          app: record?.app.map(({ kind, reason, status }) => ({ kind, reason, status })) ?? [],
          executedAtAppMs: executed?.t ?? null, mutatedAtAppMs: mutations[0]?.t ?? null,
        };
      });
      // All these event timestamps come from the same App process clock.
      const allExecutingBeforeFirstMutation = users.every(user => user.executedAtAppMs !== null && user.mutatedAtAppMs !== null)
        && Math.max(...users.map(user => user.executedAtAppMs!)) < Math.min(...users.map(user => user.mutatedAtAppMs!));
      const credited = users.flatMap(({ l2 }) => l2?.creditTag ? [l2.creditTag] : []);
      check(new Set(credited).size === credited.length, phase + " shared a credited submission identity");
      if (condition === "pressure") {
        check(allExecutingBeforeFirstMutation && pressure?.writers === POOL_SIZE && pressure.writersBeforeRelease === POOL_SIZE
          && pressure.users.every(({ pendingUi, visibleRows }) =>
            pendingUi && visibleRows.inquiries === 0 && visibleRows.events === 0 && visibleRows.jobs === 0),
        phase + " lacked concurrent execution, database pressure, or isolation evidence");
      }
      return { phase, condition, pressure, allExecutingBeforeFirstMutation, users };
    });
    return { fixture: "concurrent-inquiry-v1", postgres: lab.postgres, browser: lab.browserVersion,
      node: process.version, users: USERS, poolSize: POOL_SIZE, cycles: CYCLES, holdMs: HOLD_MS,
      totals: { ...totals }, ledger: { exchanges: exchanges.length, records: records.size, ...ledger }, results, failures };
  }, { runtimePoolSize: POOL_SIZE });
  console.log(JSON.stringify(report, null, 2));
  assert.deepEqual(report.failures, [], "Concurrent inquiry checks failed");
}

void run().catch(error => { console.error(error); process.exitCode = 1; });
