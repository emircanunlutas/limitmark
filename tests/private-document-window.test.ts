import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmdirSync, unlinkSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { newNonce } from "../lab/defense/client";
import { Collector, DEFAULT_COLLECTOR_LIMITS } from "../lab/defense/collector";
import { DOCUMENT_TICKET_HEADER, DocumentPermits, type DocumentPlan } from "../lab/defense/private-browser/document-permits";
import { createPrivateBrowserIngress, DOCUMENT_REF_HEADER, RECEIPT_HEADER } from "../lab/defense/private-browser/ingress";
import { encodeInquiryAudit, openGatewayAudit } from "../lab/defense/private-browser/gateway-audit-writer";
import { createStagingGateway, visitorCredentials, type AuditEvent } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const host = "127.0.0.1";
const browser = syntheticTlsCertificate();
const client = syntheticTlsCertificate("gateway");
const server = syntheticTlsCertificate();
const body = Buffer.from("<title>Resilience testing</title>".padEnd(1024));
const sha = (value: Buffer | string) => createHash("sha256").update(value).digest("hex");
const visitor = "synthetic";
const secret = randomBytes(32).toString("base64url");
const basic = "Basic " + Buffer.from(visitor + ":" + secret).toString("base64");
const credentials = visitorCredentials(JSON.stringify({ [visitor]: sha(secret) }));

function grant(count = 2) {
  const windowId = randomUUID();
  const tickets = Array.from({ length: count }, () => windowId + "." + randomBytes(32).toString("base64url"));
  const plan: DocumentPlan = {
    windowId, visitor, expiresAtMs: Date.now() + 120_000, expectedBody: { bytes: body.length, sha256: sha(body) },
    operations: tickets.map(ticket => ({ operationId: randomUUID(), ticketSha256: sha(ticket) })),
  };
  return { plan, tickets };
}

function latch() {
  let release!: () => void;
  const ready = new Promise<void>(resolve => { release = resolve; });
  return { release, ready };
}

async function setup(t: TestContext, hooks: {
  audit?: (event: AuditEvent) => Promise<void>;
  storage?: () => void;
  response?: (res: http.ServerResponse) => void;
  credentials?: ReadonlyMap<string, Buffer>;
  count?: number;
} = {}) {
  const { plan, tickets } = grant(hooks.count);
  const emergency = new AbortController();
  const documents = new DocumentPermits(plan, emergency.signal, hooks.storage ?? (() => {}));
  const seen: http.IncomingHttpHeaders[] = [];
  const plane = http.createServer((req, res) => {
    seen.push(req.headers);
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("cache-control", "public");
    if (hooks.response) hooks.response(res);
    else res.end(body);
  }).listen(0, host);
  await once(plane, "listening");
  const planePort = (plane.address() as net.AddressInfo).port;
  const probe = net.createServer().listen(0, host);
  await once(probe, "listening");
  const ingressPort = (probe.address() as net.AddressInfo).port;
  probe.close();
  await once(probe, "close");
  let reserved = 0;
  const ingress = createPrivateBrowserIngress({
    port: ingressPort, planePort, tls: { ...server, ca: client.cert }, assets: new Set(),
    documentGatewayFingerprint: new X509Certificate(client.cert).fingerprint256,
    documentReservation: id => documents.reserve(id),
    ledger: {
      reserve: () => ({ nonce: newNonce(), receipt: documents.runId + ".r" + ++reserved }),
      completed: () => {},
    },
  });
  await ingress.listen();
  const directory = mkdtempSync(join(tmpdir(), "lm-window-"));
  const file = join(directory, "gateway.jsonl");
  const writer = openGatewayAudit(file, encodeInquiryAudit, { groupCommit: true });
  const audit: AuditEvent[] = [];
  const gateway = createStagingGateway({
    ingressPort, browserTls: browser, ingressTls: { ...client, ca: server.cert }, credentials: hooks.credentials ?? credentials, documents,
    async audit(event) {
      await hooks.audit?.(event);
      await writer.append(event);
      audit.push(event);
      if (event.kind === "delivery_finished") documents.finish(event.id);
    },
  }).listen(0, host);
  await once(gateway, "listening");
  const port = (gateway.address() as net.AddressInfo).port;
  t.after(async () => {
    emergency.abort();
    await gateway.drainAudit();
    await writer.close();
    plane.closeAllConnections();
    await ingress.close();
    await new Promise<void>(resolve => plane.close(() => resolve()));
    documents.dispose();
    unlinkSync(file);
    rmdirSync(directory);
  });

  // One local invocation of the fixture. No retries, redirect following, remote address or credential output.
  function visit(index: number, headers: http.OutgoingHttpHeaders = {}, path = "/", ca = browser.cert) {
    return new Promise<{ status?: number; receipt?: string | string[]; data: Buffer; headers: http.IncomingHttpHeaders }>((resolve, reject) => {
      const outgoing: http.OutgoingHttpHeaders = { authorization: basic, [DOCUMENT_TICKET_HEADER]: tickets[index], ...headers };
      if (outgoing.authorization === undefined) delete outgoing.authorization;
      const req = https.request({
        host, port, path, agent: false, ca, minVersion: "TLSv1.3", servername: "localhost",
        headers: outgoing,
      }, res => {
        const chunks: Buffer[] = [];
        res.on("data", chunk => chunks.push(chunk));
        res.on("error", reject);
        res.on("end", () => resolve({ status: res.statusCode, receipt: res.headers[RECEIPT_HEADER], data: Buffer.concat(chunks), headers: res.headers }));
      });
      req.on("error", reject);
      req.setTimeout(3_000, () => req.destroy(new Error("Fixture deadline")));
      req.end();
    });
  }
  return { plan, documents, tickets, emergency, seen, visit, gateway, ingress, audit, file };
}

test("two independent authorizations on one listener produce distinct ordered durable receipts", async t => {
  const f = await setup(t);
  const original = [...f.documents.operations];
  f.plan.operations[0].operationId = randomUUID();
  f.plan.operations[0].ticketSha256 = "0".repeat(64);
  f.plan.expectedBody.bytes++;
  f.plan.visitor = "another";
  for (const [index, ordinal] of [[1, 1], [0, 2]]) {
    const response = await f.visit(index);
    assert.equal(response.status, 200);
    assert.equal(response.headers["x-content-type-options"], "nosniff");
    assert.equal(response.headers["cache-control"], "private, no-store");
    assert.equal(response.receipt, f.documents.runId + ".r" + ordinal);
    assert.deepEqual(response.data, body);
  }
  await f.gateway.drainAudit();
  assert.equal(f.documents.complete, true);
  assert.deepEqual(f.documents.counts, { charged: 2, consumed: 2, reserved: 2, delivered: 2 });
  assert.equal(f.ingress.counts().admitted, 2);
  assert.deepEqual(f.audit.map(row => row.id), [original[1], original[0]].flatMap(id => [id, id, id]));
  assert.deepEqual(f.audit.map(row => row.kind), Array(2).fill(["visitor_authorized", "ingress_response", "delivery_finished"]).flat());
  const bytes = readFileSync(f.file, "utf8");
  for (const value of [basic, secret, ...f.tickets]) assert.equal(bytes.includes(value), false);
  for (const headers of f.seen) {
    assert.equal(headers.authorization, undefined);
    assert.equal(headers[DOCUMENT_TICKET_HEADER], undefined);
    assert.equal(headers[DOCUMENT_REF_HEADER], undefined);
  }
});

test("manifest is finite, fresh, non-duplicated and tied to the independent stop", () => {
  const { plan } = grant();
  const emergency = new AbortController();
  const make = (change: Partial<DocumentPlan>) => new DocumentPermits({ ...plan, ...change }, emergency.signal, () => {});
  const [a, b] = plan.operations;
  for (const change of [
    { operations: [] }, { operations: grant(513).plan.operations }, { operations: [a, a] },
    { operations: [a, { ...b, ticketSha256: a.ticketSha256 }] }, { operations: [{ ...a, operationId: plan.windowId }] },
    { expiresAtMs: Date.now() }, { expiresAtMs: Date.now() + 301_000 }, { visitor: "" }, { windowId: "../" },
    { expectedBody: { bytes: 255, sha256: sha(body) } },
  ]) assert.throws(() => make(change), /Invalid document/);
  const full = make({ operations: grant(512).plan.operations });
  for (let n = 0; n < 512; n++) assert.equal(full.charge(), true);
  assert.equal(full.charge(), false);
  assert.equal(full.signal.reason, "budget");
  full.dispose();
  emergency.abort();
  assert.throws(() => make({}), /Invalid document/);
});

for (const fault of ["visitor", "absent", "ticket", "missing", "duplicate", "window", "host", "query", "cookie", "internal"] as const) {
  test("document admission rejects " + fault + " and latches before dispatch", async t => {
    const f = await setup(t);
    const changes: Record<typeof fault, http.OutgoingHttpHeaders> = {
      absent: { authorization: undefined },
      visitor: { authorization: "Basic " + Buffer.from(visitor + ":" + randomBytes(32).toString("base64url")).toString("base64") },
      ticket: { [DOCUMENT_TICKET_HEADER]: f.plan.windowId + "." + randomBytes(32).toString("base64url") },
      missing: { [DOCUMENT_TICKET_HEADER]: "" },
      duplicate: { [DOCUMENT_TICKET_HEADER]: [f.tickets[0], f.tickets[0]] },
      window: { [DOCUMENT_TICKET_HEADER]: randomUUID() + f.tickets[0].slice(36) },
      host: { host: "wrong.invalid" }, query: {}, cookie: { cookie: "x" },
      internal: { [DOCUMENT_REF_HEADER]: f.documents.operations[0] },
    };
    const response = await f.visit(0, changes[fault], fault === "query" ? "/?x" : "/");
    assert.equal(response.status, 401);
    assert.equal(response.receipt, undefined);
    await f.gateway.drainAudit();
    assert.equal(f.documents.signal.reason, "authorization");
    assert.deepEqual(f.documents.counts, { charged: 1, consumed: 0, reserved: 0, delivered: 0 });
    assert.deepEqual(f.audit.map(row => row.kind), ["visitor_denied"]);
    assert.equal(f.seen.length, 0);
    assert.equal(f.gateway.listening, false);
  });
}

test("a consumed ticket cannot spend another pending permit", async t => {
  const f = await setup(t);
  await f.visit(0);
  await f.gateway.drainAudit();
  assert.equal((await f.visit(0)).status, 401);
  await f.gateway.drainAudit();
  assert.equal(f.documents.signal.reason, "authorization");
  assert.equal(f.seen.length, 1);
  assert.equal(f.documents.counts.consumed, 1);
});

for (const reason of ["stop", "expired", "storage", "audit", "replay"] as const) {
  test("no dispatch if " + reason + " intervenes during authorization persistence", { timeout: 8_000 }, async t => {
    const writing = latch(), resume = latch();
    let writable = true;
    const f = await setup(t, {
      storage: () => { if (!writable) throw new Error("Volume gone"); },
      async audit(event) {
        if (event.kind !== "visitor_authorized") return;
        writing.release();
        await resume.ready;
        if (reason === "audit") throw new Error("fsync refused");
      },
    });
    const first = assert.rejects(f.visit(0));
    await writing.ready;
    try {
      if (reason === "stop") f.emergency.abort();
      if (reason === "expired") t.mock.method(Date, "now", () => f.plan.expiresAtMs);
      if (reason === "storage") writable = false;
      if (reason === "replay") assert.equal((await f.visit(0)).status, 401);
    } finally { resume.release(); }
    await first;
    await f.gateway.drainAudit();
    writable = true;
    assert.equal(f.documents.signal.reason, reason === "replay" ? "authorization" : reason);
    assert.equal(f.documents.counts.consumed, 1);
    assert.equal(f.documents.live(), false);
    assert.equal(f.seen.length, 0);
    assert.equal(f.gateway.listening, false);
  });
}

test("independent abort cuts a reserved operation with one unused valid permit and no automatic recovery", { timeout: 8_000 }, async t => {
  const reached = latch();
  const f = await setup(t, { response(res) { res.writeProcessing(); reached.release(); } });
  const interrupted = assert.rejects(f.visit(0));
  await reached.ready;
  assert.equal(f.ingress.inFlight(), 1);
  assert.equal(f.documents.counts.reserved, 1);
  assert.deepEqual(f.documents.bindings, [{ gateRef: "gate." + f.documents.operations[0], receipt: f.documents.runId + ".r1" }]);
  assert.equal(f.documents.counts.consumed, 1);
  f.emergency.abort();
  await interrupted;
  await f.gateway.drainAudit();
  await assert.rejects(f.visit(1));
  assert.equal(f.documents.signal.reason, "stop");
  assert.equal(f.gateway.listening, false);
  assert.equal(f.documents.complete, false);
  assert.equal(f.seen.length, 1);
  assert.equal(f.audit.some(row => row.kind === "delivery_finished"), false);
});

test("a same-length corrupt document cannot leave the gateway", async t => {
  const f = await setup(t, { response(res) { res.end(Buffer.alloc(body.length)); } });
  await assert.rejects(f.visit(0));
  await f.gateway.drainAudit();
  assert.equal(f.documents.signal.reason, "response");
  assert.equal(f.audit.at(-1)?.kind, "delivery_reset");
  assert.equal(f.documents.counts.delivered, 0);
});

async function assertDurableEvents(f: Awaited<ReturnType<typeof setup>>) {
  await f.gateway.drainAudit();
  assert.equal(f.gateway.auditHealthy(), true);
  const raw = readFileSync(f.file, "utf8");
  const lines = raw.trimEnd().split("\n");
  assert.equal(lines.length, f.audit.length);
  assert.equal(raw, f.audit.map((event, index) => encodeInquiryAudit(event, JSON.parse(lines[index]).at)).join(""));
}

// The single document visitor can use at most 12 waiting places. The distinct global
// limit of 16 is covered with two identities in private-staging-admission.test.ts.
test("a document waiter receives its own receipt only after a held active slot drains", { timeout: 8_000 }, async t => {
  const full = latch(), queued = latch();
  const held: http.ServerResponse[] = [];
  const f = await setup(t, {
    count: 13,
    response(res) {
      if (held.length === 12) return void res.end(body);
      held.push(res);
      if (held.length === 12) full.release();
    },
    async audit(event) { if (event.kind === "gateway_queued") queued.release(); },
  });
  const active = Promise.allSettled(Array.from({ length: 12 }, (_, i) => f.visit(i)));
  await full.ready;
  const waiting = f.visit(12);
  await queued.ready;
  assert.equal(f.ingress.inFlight(), 12);
  assert.equal(f.documents.counts.reserved, 12);
  held[0].end(body);
  const response = await waiting;
  assert.equal(response.status, 200);
  assert.equal(response.receipt, f.documents.runId + ".r13");
  for (const res of held.slice(1)) res.end(body);
  assert.ok((await active).every(r => r.status === "fulfilled" && r.value.status === 200));
  await assertDurableEvents(f);
  assert.deepEqual(f.audit.filter(row => row.id === f.documents.operations[12]).map(row => row.kind),
    ["visitor_authorized", "gateway_queued", "ingress_response", "delivery_finished"]);
  assert.deepEqual(f.documents.counts, { charged: 13, consumed: 13, reserved: 13, delivered: 13 });
  assert.equal(f.documents.complete, true);
});

for (const refusal of ["visitor-wait-limit", "queue-deadline"] as const) {
  test("a durable document " + refusal + " terminates admission before another reservation", { timeout: 8_000 }, async t => {
    const full = latch(), queued = latch();
    const waiters = refusal === "visitor-wait-limit" ? 12 : 1;
    let held = 0, queuedCount = 0;
    const f = await setup(t, {
      count: 26,
      response() { if (++held === 12) full.release(); },
      async audit(event) { if (event.kind === "gateway_queued" && ++queuedCount === waiters) queued.release(); },
    });
    const active = Promise.allSettled(Array.from({ length: 12 }, (_, i) => f.visit(i)));
    await full.ready;
    const waiting = Promise.allSettled(Array.from({ length: waiters }, (_, i) => f.visit(12 + i)));
    await queued.ready;
    assert.equal(f.ingress.inFlight(), 12);
    // The safety latch can close the connection before a 503 can be observed.
    // The durable refusal identifies the cause even when the socket was reset.
    const over = refusal === "visitor-wait-limit" ? await Promise.allSettled([f.visit(24)]) : [];
    const results = [...await active, ...await waiting, ...over];
    assert.ok(results.every(r => r.status === "rejected" || (r.value.status === 503 && !r.value.receipt)));
    await assertDurableEvents(f);
    const id = f.documents.operations[refusal === "visitor-wait-limit" ? 24 : 12];
    const target = f.audit.filter(row => row.id === id);
    assert.deepEqual(target.map(row => row.kind), refusal === "visitor-wait-limit"
      ? ["visitor_authorized", "gateway_refused"] : ["visitor_authorized", "gateway_queued", "gateway_refused"]);
    assert.deepEqual(target.at(-1), { id, kind: "gateway_refused", status: 503, admissionRefusal: refusal });
    assert.equal(f.audit.filter(row => row.kind === "gateway_queued").length, waiters);
    assert.equal(f.documents.signal.reason, "transport");
    assert.equal(f.gateway.listening, false);
    const attempts = refusal === "visitor-wait-limit" ? 25 : 13;
    assert.deepEqual(f.documents.counts, { charged: attempts, consumed: attempts, reserved: 12, delivered: 0 });
    assert.equal(f.seen.length, 12);
  });
}

test("STOP before 103 preserves out-of-order document bindings and cancels a queued grant even across its audit ACK", { timeout: 8_000 }, async t => {
  // A deliberate ticket order different from the ledger order. No Plane response
  // sends even 102, so no early receipt can have been observed at the gateway.
  const order = [7, 1, 8, 3, 5, 0, 10, 9, 2, 4, 11, 6];
  const reached = order.map(() => latch());
  const held: http.ServerResponse[] = [];
  const queued = latch(), persist = latch();
  const f = await setup(t, {
    count: 14,
    response(res) { held.push(res); reached[held.length - 1].release(); },
    async audit(event) {
      if (event.kind === "gateway_queued") {
        queued.release();
        await persist.ready;
      }
    },
  });
  const interrupted: Promise<void>[] = [];
  for (const [index, ticket] of order.entries()) {
    interrupted.push(assert.rejects(f.visit(ticket)));
    await reached[index].ready;
  }
  const bindings = order.map((index, ordinal) => ({
    gateRef: "gate." + f.documents.operations[index], receipt: f.documents.runId + ".r" + (ordinal + 1),
  }));
  const waitingSocketClosed = new Promise<void>(resolve => {
    f.gateway.once("request", req => req.socket.once("close", () => resolve()));
  });
  const cancelled = assert.rejects(f.visit(12));
  try {
    await queued.ready;
    assert.equal(f.documents.live(), true);
    assert.equal(f.gateway.listening, true);
    assert.equal(f.ingress.inFlight(), 12);
    assert.equal(held.length, 12);
    assert.ok(held.every(res => !res.headersSent && !res.writableEnded && !res.destroyed));
    assert.deepEqual(f.documents.bindings, bindings);
    assert.deepEqual(f.documents.counts, { charged: 13, consumed: 13, reserved: 12, delivered: 0 });
    f.emergency.abort();
    await waitingSocketClosed;
    await Promise.all([...interrupted, cancelled]);
  } finally { persist.release(); }
  await assertDurableEvents(f);
  assert.equal(f.documents.signal.reason, "stop");
  assert.equal(f.documents.complete, false);
  assert.equal(f.gateway.listening, false);
  const waiter = f.documents.operations[12];
  const events = f.audit.filter(row => row.id === waiter);
  assert.deepEqual(events.map(row => row.kind), ["visitor_authorized", "gateway_queued", "gateway_cancelled"]);
  assert.equal(events.at(-1)?.cancellation, "connection-closed");
  for (const [ordinal, index] of order.entries()) {
    const id = f.documents.operations[index];
    assert.deepEqual(f.audit.filter(row => row.id === id), [
      { id, kind: "visitor_authorized", visitor },
      { id, kind: "upstream_failure", status: 502, receipt: bindings[ordinal].receipt },
    ]);
  }
  await assert.rejects(f.visit(13), { code: "ECONNREFUSED" });
  assert.equal(f.documents.live(), false);
  assert.deepEqual(f.documents.bindings, bindings);
  assert.deepEqual(f.documents.counts, { charged: 13, consumed: 13, reserved: 12, delivered: 0 });
  assert.equal(f.seen.length, 12);
});

test("a credential from a closed run cannot use a newly approved ticket after rotation", async t => {
  const f = await setup(t, { credentials: new Map([[visitor, randomBytes(32)]]) });
  assert.equal((await f.visit(0)).status, 401);
  await f.gateway.drainAudit();
  assert.deepEqual(f.audit.map(row => [row.kind, row.status]), [["visitor_denied", 401]]);
  assert.equal(f.documents.counts.consumed, 0);
  assert.equal(f.ingress.counts().admitted, 0);
  assert.equal(f.gateway.listening, false);
});

test("a wrong TLS trust root rejects the peer before credentials or grants are sent", async t => {
  const f = await setup(t);
  await assert.rejects(f.visit(0, {}, "/", server.cert), /self-signed|certificate|unable to verify/i);
  assert.equal(f.documents.counts.charged, 0);
  assert.equal(f.seen.length, 0);
  assert.deepEqual(f.audit, []);
});

test("mismatched content type and redirects cannot turn a valid digest into a delivered document", async t => {
  for (const name of ["content-type", "location"]) {
    const f = await setup(t, { response(res) {
      res.setHeader(name, name === "content-type" ? "text/plain" : "/");
      res.end(body);
    } });
    await assert.rejects(f.visit(0));
    await f.gateway.drainAudit();
    assert.equal(f.documents.signal.reason, "response");
    assert.equal(f.audit.at(-1)?.kind, "delivery_reset");
  }
});

test("overflow is visible to the supervisor before forwarding even with an otherwise healthy ledger", async () => {
  const directory = mkdtempSync(join(tmpdir(), "lm-journal-"));
  const file = join(directory, "journal.jsonl");
  const collector = new Collector(file, { ...DEFAULT_COLLECTOR_LIMITS, maxJournalBytes: 1 });
  const emergency = new AbortController();
  const permits = new DocumentPermits(grant().plan, emergency.signal, () => {
    if (collector.journalOverflowed) permits.fail("audit");
  });
  try {
    assert.equal(permits.live(), true);
    assert.equal(collector.sent(newNonce(), {
      lane: "protected", phase: "private-browser", cls: "canary", method: "GET", scenario: "document", journey: 1, step: 1,
    }), true);
    assert.equal(collector.journalOverflowed, true);
    assert.equal(permits.live(), false);
    assert.equal(permits.charge(), false);
    assert.equal(permits.signal.reason, "audit");
    assert.equal(permits.counts.delivered, 0);
  } finally {
    permits.dispose();
    collector.freeze();
    await collector.closeJournal();
    unlinkSync(file);
    rmdirSync(directory);
  }
});

test("a revoked startup cannot bind even if the listener event arrives late", async t => {
  const emergency = new AbortController();
  const documents = new DocumentPermits(grant().plan, emergency.signal, () => {});
  const params = { ingressPort: 18642, browserTls: browser, ingressTls: { ...client, ca: server.cert }, credentials, audit: () => {} };
  assert.throws(() => createStagingGateway({ ...params, documents: undefined }), /isolated/);
  assert.throws(() => createStagingGateway({ ...params, documents, inquiryOrigin: "https://127.0.0.1:18643" }), /isolated/);
  const gateway = createStagingGateway({ ...params, documents });
  t.after(() => { if (gateway.listening) gateway.close(); documents.dispose(); });
  const closed = once(gateway, "close");
  gateway.listen(0, host);
  emergency.abort();
  await closed;
  assert.equal(gateway.listening, false);
  assert.equal(documents.signal.reason, "stop");
  assert.equal(documents.counts.charged, 0);
});

test("loss of a waiting connection independently latches transport failure and persists the cancellation", { timeout: 8_000 }, async t => {
  const full = latch(), waiting = latch();
  let held = 0;
  const f = await setup(t, {
    count: 14,
    response() { if (++held === 12) full.release(); },
    async audit(event) { if (event.kind === "gateway_queued") waiting.release(); },
  });
  const active = Promise.allSettled(Array.from({ length: 12 }, (_, i) => f.visit(i)));
  await full.ready;
  const incoming = once(f.gateway, "request");
  const cancelled = assert.rejects(f.visit(12));
  const [req] = await incoming;
  await waiting.ready;
  assert.equal(f.documents.live(), true);
  assert.equal(f.ingress.inFlight(), 12);
  (req as http.IncomingMessage).socket.destroy();
  await cancelled;
  assert.ok((await active).every(r => r.status === "rejected"));
  await assertDurableEvents(f);
  assert.equal(f.emergency.signal.aborted, false);
  assert.equal(f.documents.signal.reason, "transport");
  assert.equal(f.gateway.listening, false);
  const id = f.documents.operations[12];
  assert.deepEqual(f.audit.filter(row => row.id === id), [
    { id, kind: "visitor_authorized", visitor },
    { id, kind: "gateway_queued" },
    { id, kind: "gateway_cancelled", cancellation: "connection-closed" },
  ]);
  assert.equal(f.documents.receipt(id), undefined);
  assert.deepEqual(f.documents.counts, { charged: 13, consumed: 13, reserved: 12, delivered: 0 });
  assert.equal(f.seen.length, 12);
});

test("a same-length altered document that still carries the marker is never released", async t => {
  // Only the digest distinguishes this body: length, content type, status, receipt and marker all match the plan.
  const altered = Buffer.from(body);
  altered[altered.length - 1] = 0x21;
  assert.equal(altered.length, body.length);
  assert.notEqual(sha(altered), sha(body));
  const f = await setup(t, { response(res) { res.end(altered); } });
  const outcome = await f.visit(0).then(result => result.data, () => undefined);
  await f.gateway.drainAudit();
  assert.ok(outcome === undefined || !outcome.equals(altered));
  assert.equal(f.documents.signal.reason, "response");
  assert.equal(f.audit.at(-1)?.kind, "delivery_reset");
  assert.equal(f.documents.counts.delivered, 0);
  await assert.rejects(f.visit(1));
});

// The real ingress reserves and binds. Only its final TLS response header changes.
// This Plane sends no 102, so the gateway cannot rely on its separate 103 check.
for (const mismatch of [false, true]) {
  test("M8 " + (mismatch ? "wrong" : "matching") + " final receipt without early hints", { timeout: 8_000 }, async t => {
    const f = await setup(t);
    const id = f.documents.operations[0];
    const issued = f.documents.runId + ".r1";
    const wrong = f.documents.runId + ".r2"; // Valid syntax and run, no such binding.
    const captured: unknown[] = [];
    const early = t.mock.method(http.ServerResponse.prototype, "writeEarlyHints");
    const original = http.ServerResponse.prototype.writeHead;
    t.mock.method(http.ServerResponse.prototype, "writeHead", function (this: http.ServerResponse, ...args: unknown[]) {
      if (args[0] === 200 && this.req.headers[DOCUMENT_REF_HEADER] === id) {
        const headers = args[1] as http.OutgoingHttpHeaders;
        captured.push([headers[RECEIPT_HEADER], f.documents.receipt(id)]);
        if (mismatch) args[1] = { ...headers, [RECEIPT_HEADER]: wrong };
      }
      return Reflect.apply(original, this, args);
    } as typeof original);

    let reset: unknown;
    const reply = await f.visit(0).catch((error: unknown) => { reset = error; return undefined; });
    await assertDurableEvents(f);
    assert.deepEqual(captured, [[issued, issued]]);
    assert.equal(early.mock.callCount(), 0);
    const authorized = { id, kind: "visitor_authorized", visitor };
    if (mismatch) {
      assert.equal(f.audit[1]?.kind, "upstream_failure", "M8 expected bound-receipt upstream_failure");
      assert.deepEqual(f.audit, [authorized, { id, kind: "upstream_failure", status: 502, receipt: issued }]);
      assert.equal(readFileSync(f.file, "utf8").includes(wrong), false);
      if (reply) {
        assert.equal(reply.status, 502);
        assert.equal(reply.receipt, undefined);
        assert.equal(reply.data.length, 0);
      } else {
        assert.equal((reset as NodeJS.ErrnoException)?.code, "ECONNRESET");
      }
      assert.equal(f.documents.signal.reason, "transport");
      assert.equal(f.gateway.listening, false);
      await assert.rejects(f.visit(1), { code: "ECONNREFUSED" });
      await assertDurableEvents(f);
      assert.equal(f.audit.length, 2);
    } else {
      assert.ok(reply);
      assert.equal(reply.status, 200);
      assert.deepEqual(reply.data, body);
      assert.equal(reply.receipt, issued);
      assert.deepEqual(f.audit, [authorized, { id, kind: "ingress_response", status: 200, receipt: issued },
        { id, kind: "delivery_finished" }]);
      assert.equal(f.documents.live(), true);
      assert.equal(f.gateway.listening, true);
    }
    assert.equal(f.ingress.counts().admitted, 1);
    assert.equal(f.seen.length, 1);
    assert.deepEqual(f.documents.bindings, [{ gateRef: "gate." + id, receipt: issued }]);
    assert.deepEqual(f.documents.counts, { charged: 1, consumed: 1, reserved: 1, delivered: mismatch ? 0 : 1 });
  });
}
