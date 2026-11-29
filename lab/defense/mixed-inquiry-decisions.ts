import assert from "node:assert/strict";
import http from "node:http";
import { MUTATION_TARGET } from "../../defense/core/lanes";
import { terminalOutcomeL2 } from "../../defense/core/ledger";
import type { RelayExchange } from "./browser-relay";
import { attributeInquiryDecision, overlapMs, reconcileExchange } from "./inquiry-decisions";
import { observeSubmission, withInquiryLab, type InquiryLab, type InquirySession } from "./inquiry-lab";

const TIMEOUT_MS = 8_000;
const CONDITIONS = ["baseline", "mixed", "recovery"] as const;

function fixtureRequest(origin: string, target: string, body?: string) {
  return new Promise<number | null>(resolve => {
    const request = http.request(origin + target, {
      method: body === undefined ? "GET" : "POST",
      headers: body === undefined ? {} : {
        origin, "content-type": "application/x-www-form-urlencoded", "content-length": Buffer.byteLength(body),
      },
      signal: AbortSignal.timeout(TIMEOUT_MS),
    }, response => {
      response.on("error", () => resolve(null));
      response.on("end", () => resolve(response.statusCode ?? null));
      response.resume();
    });
    request.on("error", () => resolve(null));
    request.end(body);
  });
}

async function measure(lab: InquiryLab, fixture: InquirySession, cycle: number, condition: typeof CONDITIONS[number]) {
  const phase = cycle + "-" + condition;
  const identity = { email: "legitimate@example.test", system: "Synthetic inquiry " + phase };
  lab.relay.setPhase(phase);
  fixture.relay.setPhase(phase);
  const token = await lab.fill(identity);
  await lab.authorize();
  let fixtureResponse: Promise<(number | null)[]> | undefined;
  let fixtureToken: string | null = null;
  if (condition === "mixed") {
    fixtureToken = await fixture.fill({ email: "unsigned@example.test", system: "Unsigned fixture " + phase });
    const fields = await fixture.page.locator("form").evaluate(form => [...new FormData(form as HTMLFormElement)]
      .filter(([name]) => !name.startsWith("$ACTION_")).map(([name, value]) => [name, String(value)] as [string, string]));
    const body = new URLSearchParams(fields);
    // Start the fixed fixtures once the relay starts forwarding the Chromium POST.
    lab.relay.observeRequestStart((method, target) => {
      if (method !== "POST" || target !== MUTATION_TARGET) return;
      lab.relay.observeRequestStart();
      fixtureResponse = Promise.all([
        fixtureRequest(fixture.origin, "/admin"),
        fixtureRequest(fixture.origin, MUTATION_TARGET, body.toString()),
      ]);
    });
  }
  const ui = await observeSubmission(lab, TIMEOUT_MS).catch(() => ({ outcome: "browser-probe-error", observedMs: null }));
  lab.relay.observeRequestStart();
  const fixtureStatuses = await (fixtureResponse ?? []);
  await Promise.all([lab.relay.idle(), fixture.relay.idle()]);

  const rows = await lab.inspect(token);
  const refusedRows = fixtureToken === null ? null : await lab.inspect(fixtureToken);
  const [{ matches }] = await lab.client<{ matches: boolean }[]> `SELECT EXISTS (
    SELECT 1 FROM inquiries i
    JOIN inquiry_events e ON e.inquiry_id = i.id
    JOIN notification_outbox o ON o.inquiry_id = i.id
    WHERE i.submission_token = ${token} AND i.email = ${identity.email} AND i.system = ${identity.system}
      AND e.event_type = 'inquiry_received' AND e.actor_type = 'system'
      AND o.event_type = 'inquiry_received' AND o.status = 'pending'
  ) AS matches`;
  return { phase, condition, token, fixtureToken, ui, rows, refusedRows, matches, fixtureStatuses };
}

async function run() {
  const report = await withInquiryLab(async lab => {
    const fixture = await lab.openSession();
    for (const { page } of [lab, fixture]) {
      page.setDefaultTimeout(TIMEOUT_MS);
      page.setDefaultNavigationTimeout(TIMEOUT_MS);
    }
    const rounds = [];
    for (const cycle of [1, 2]) {
      for (const condition of CONDITIONS) {
        // Preserve natural admission and allow the small unverified bucket to refill between samples.
        await lab.waitForSubmitBudget();
        rounds.push(await measure(lab, fixture, cycle, condition));
      }
    }
    const [totals] = await lab.client`SELECT
      (SELECT count(*) FROM inquiries)::int AS inquiries,
      (SELECT count(*) FROM inquiry_events)::int AS events,
      (SELECT count(*) FROM notification_outbox)::int AS jobs`;
    const ledger = await lab.finish();
    const records = [...lab.collector.allRecords()];
    const byId = new Map(records.map(record => [record.rid, record]));
    const exchanges = [...lab.relay.exchanges(), ...fixture.relay.exchanges()];
    const recordFor = ({ rid }: RelayExchange) => rid === null ? undefined : byId.get(rid);
    const failures: string[] = [];
    const check = (ok: boolean, detail: string) => { if (!ok) failures.push(detail); };
    check(ledger.drained && ledger.anomalyTotal === 0, "Defensive streams were incomplete or anomalous");
    check(records.length === byId.size && exchanges.length === records.length
      && new Set(exchanges.map(exchange => exchange.rid)).size === exchanges.length
      && exchanges.every(exchange => reconcileExchange(exchange, recordFor(exchange))), "Relay and ledger records did not reconcile");
    const tokens = rounds.flatMap(round => [round.token, ...(round.fixtureToken ? [round.fixtureToken] : [])]);
    check(new Set(tokens).size === tokens.length, "Submission identities collided");
    check([totals.inquiries, totals.events, totals.jobs].every(count => count === rounds.length), "Unexpected database totals");

    const results = rounds.map(round => {
      const legitimate = lab.relay.exchanges().filter(e => e.phase === round.phase && e.scenario === "inquiry");
      const refused = fixture.relay.exchanges().filter(e => e.phase === round.phase
        && (e.scenario === "inquiry" || e.target === "/admin"));
      const post = legitimate[0];
      const decision = (exchange: RelayExchange) => attributeInquiryDecision(exchange, recordFor(exchange));
      check(legitimate.length === 1 && !!post && decision(post) === "persisted" && round.ui.outcome === "confirmed",
        round.phase + " did not reconcile one confirmed browser submission");
      check(round.matches && Object.values(round.rows).every(count => count === 1), round.phase + " persisted incorrect rows");
      const refusals = refused.map(exchange => ({ rid: exchange.rid, target: exchange.target, decision: decision(exchange),
        overlapMs: post ? overlapMs(post, exchange) : 0 }));
      if (round.condition === "mixed") {
        check(round.fixtureStatuses.join(",") === "404,403" && refusals.length === 2
          && refusals.some(entry => entry.target === "/admin" && entry.decision === "plane-route-refusal")
          && refusals.some(entry => entry.target === MUTATION_TARGET && entry.decision === "application-refusal"),
        round.phase + " did not reconcile both expected refusals");
        check(refusals.length === 2 && refusals.every(entry => entry.overlapMs > 0), round.phase + " lacked relay overlap for both refusals");
        check(round.refusedRows !== null && Object.values(round.refusedRows).every(count => count === 0),
          round.phase + " persisted a refused fixture");
      } else {
        check(refused.length === 0, round.phase + " unexpectedly contained refusal fixtures");
      }
      return { phase: round.phase, condition: round.condition, ui: round.ui, rows: round.rows, matches: round.matches,
        refusedRows: round.refusedRows, fixtureStatuses: round.fixtureStatuses, legitimateRid: post?.rid ?? null, flow: post ? decision(post) : null,
        relayMs: post?.latencyMs ?? null, refusals };
    });

    // Retain the safe event fields used for attribution. Request bodies, proofs and headers are excluded.
    const evidence = exchanges.map(exchange => {
      const { rid, phase, scenario, method, result, status, outcome, startedMs, latencyMs } = exchange;
      const record = recordFor(exchange);
      return { rid, phase, scenario, method, result, status, outcome, startedMs, latencyMs,
        terminal: record ? terminalOutcomeL2(record.plane) : null, decision: attributeInquiryDecision(exchange, record),
        plane: record?.plane.map(({ kind, status, reason, lane, outcome, basis }) => ({ kind, status, reason, lane, outcome, basis })),
        boundary: record?.boundary.map(({ kind, status, reason }) => ({ kind, status, reason })),
        app: record?.app.map(({ kind, status, reason }) => ({ kind, status, reason })),
      };
    });
    return { fixture: "mixed-inquiry-decisions-v1", postgres: lab.postgres, browser: lab.browserVersion,
      node: process.version, totals: { ...totals }, ledger: { exchanges: exchanges.length, records: records.length, ...ledger },
      results, evidence, failures };
  });
  console.log(JSON.stringify(report, null, 2));
  assert.deepEqual(report.failures, [], "Mixed inquiry decision checks failed");
}

void run().catch(error => { console.error(error); process.exitCode = 1; });
