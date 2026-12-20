import assert from "node:assert/strict";
import { createHash, randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { MUTATION_TARGET, NONCE_HEADER } from "../defense/core/types";
import { Collector } from "../lab/defense/collector";
import { DOCUMENT_TICKET_HEADER, DocumentPermits } from "../lab/defense/private-browser/document-permits";
import { finiteGroupStock, SINGLE_DOCUMENT_STOCK, FiniteDocuments, type FiniteDocumentPlan } from "../lab/defense/private-browser/finite-documents";
import { documentGatewayAudit } from "../lab/defense/private-browser/finite-ledger";
import { DOCUMENT_BATCH, initializeMember, receiveInventory, type InventoryBatch } from "../lab/defense/private-browser/finite-inventory";
import type { MemberBoot } from "../lab/defense/private-browser/finite-plan";
import { finiteProfile, finiteScope } from "../lab/defense/private-browser/finite-profile";
import { encodeInquiryAudit, openGatewayAudit } from "../lab/defense/private-browser/gateway-audit-writer";
import { createPrivateBrowserIngress, DOCUMENT_REF_HEADER, RECEIPT_HEADER, runLedger } from "../lab/defense/private-browser/ingress";
import { createStagingGateway, type AuditEvent } from "../lab/defense/private-browser/staging-gateway";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const host = "127.0.0.1";
const visitor = "visitor-1";
const home = Buffer.from("<title>Resilience testing</title>".padEnd(768));
const privacy = Buffer.from("<title>Gizlilik</title>".padEnd(512));
const hash = (value: string | Buffer) => createHash("sha256").update(value).digest("hex");
const reference = (body: Buffer) => ({ bytes: body.length, sha256: hash(body) });
const browser = syntheticTlsCertificate();
const gateway = syntheticTlsCertificate("gateway");
const other = syntheticTlsCertificate("different-leaf");
const server = syntheticTlsCertificate();
const pin = new X509Certificate(gateway.cert).fingerprint256;
const scope = finiteScope("documents");
const timeout = { timeout: 10_000 };
type Operation = FiniteDocumentPlan["operations"][number];

function planFor(count = 2) {
  const windowId = randomUUID();
  const runId = randomUUID();
  const tickets = Array.from({ length: count }, () => windowId + "." + randomBytes(32).toString("base64url"));
  const operations: Operation[] = tickets.map((ticket, i) => ({
    operationId: randomUUID(), ticketSha256: hash(ticket), page: i === count - 1 ? "/gizlilik" : "/",
  }));
  const bodies = { "/": reference(home), "/gizlilik": reference(privacy) };
  const plan = { operations, bodies };
  const open = (check = () => {}) => new FiniteDocuments(plan, visitor, windowId, runId, check);
  return { windowId, runId, tickets, plan, open };
}

test("the two-page profile has a finite inventory and cannot widen a legacy document window", () => {
  const { plan, runId, windowId } = planFor(513);
  const make = (changes: Partial<FiniteDocumentPlan>) => new FiniteDocuments({ ...plan, ...changes }, visitor, windowId, runId, () => {});
  assert.equal(make({}).total, 513);
  assert.equal(finiteGroupStock("documents", 1), 1_800_000);
  for (const family of ["documents", "form", "enrollment", "credited", "transaction"]) {
    assert.equal(finiteGroupStock(family, 2), 120_000);
    if (family !== "documents") assert.equal(finiteGroupStock(family, 1), 120_000);
  }
  assert.throws(() => new FiniteDocuments({ ...plan, operations: new Array<Operation>(120_001) },
    visitor, windowId, runId, () => {}, 2), /Invalid finite documents/);
  const [first, second] = plan.operations;
  for (const operations of [
    [], new Array<Operation>(SINGLE_DOCUMENT_STOCK + 1), [first, first], [first, { ...second, ticketSha256: first.ticketSha256 }],
    [first, { ...second, operationId: first.operationId }], [{ ...first, operationId: runId }], [{ ...first, operationId: windowId }],
    [{ ...first, ticketSha256: "not-a-digest" }], [{ ...first, page: "/test-talep-et" as Operation["page"] }],
  ]) assert.throws(() => make({ operations }), /Invalid finite/);
  for (const change of [{ bytes: 255 }, { bytes: 262145 }, { bytes: 512.25 }, { sha256: "broken" }]) {
    assert.throws(() => make({ bodies: { ...plan.bodies, "/gizlilik": { ...reference(privacy), ...change } } }), /finite body/);
  }
  assert.throws(() => new DocumentPermits({
    visitor, windowId, expiresAtMs: Date.now() + 120_000, expectedBody: reference(home), operations: plan.operations,
  }, new AbortController().signal, () => {}), /Invalid document window/);
});

function batchPlan(count = DOCUMENT_BATCH + 1) {
  const { plan, runId, windowId, tickets } = planFor(count);
  const member: MemberBoot = {
    type: "init", runId, worker: 0, generation: "0".repeat(32), profile: finiteProfile({ family: "documents" }),
    assignment: { visitor, visitorSha256: hash(visitor), windowId, browserPort: 18643, ingressPort: 18642,
      operations: count, documents: plan, submissions: 0 },
    manifestSha256: hash(JSON.stringify(plan)), device: "1", inode: "2", expiresAtMs: Date.now() + 30_000,
    browserTls: browser, gatewayTls: { ...gateway, ca: server.cert }, ingressTls: { ...server, ca: gateway.cert },
    runtimeUrl: "", proof: "",
  };
  return { member, tickets, plan };
}

test("bounded inventory transfer keeps the original plan, page and step binding until the final command", async () => {
  for (const n of [DOCUMENT_BATCH, DOCUMENT_BATCH + 1, DOCUMENT_BATCH * 2]) {
    const { member, tickets, plan } = batchPlan(n);
    const inbox = receiveInventory();
    let batches = 0;
    let expectedTime = 70_000;
    const result = await initializeMember({
      async command(message, expect, socket, timeout) {
        assert(!socket && timeout && timeout > 0 && timeout <= expectedTime);
        expectedTime = timeout;
        if (expect === "indexed") {
          batches++;
          const batch = structuredClone(message) as InventoryBatch;
          assert(batch.rows.length <= DOCUMENT_BATCH);
          return { type: expect, end: inbox.append(batch) };
        }
        assert.equal(expect, "ready");
        const init = structuredClone(message) as MemberBoot;
        assert.equal(init.assignment.documents!.operations.length, batches ? 0 : n);
        const docs = inbox.open(init, () => {})!;
        assert.throws(() => inbox.open(init, () => {}));
        assert.deepEqual(docs.operations, plan.operations.map(o => o.operationId));
        assert(docs.charge());
        const id = docs.take(parsed(tickets[n - 1]), visitor)!;
        assert.equal(id, docs.operations[n - 1]);
        assert(docs.dispatch(id));
        assert.equal(docs.reserve(id, "/gizlilik")!.step, n);
        return { type: expect };
      },
    }, member, () => {});
    assert.equal(result.type, "ready");
    assert.equal(batches, n <= DOCUMENT_BATCH ? 0 : Math.ceil(n / DOCUMENT_BATCH));
    assert.equal(member.assignment.documents!.operations.length, n);
  }
});

test("missing, reordered, rebound, duplicated and tampered batches cannot initialize a member", async () => {
  const { member } = batchPlan();
  for (const fault of ["ack", "missing", "order", "duplicate", "size", "run", "window", "tamper", "collision", "digest", "inline", "stop"]) {
    const inbox = receiveInventory();
    let calls = 0;
    await assert.rejects(initializeMember({
      async command(message, expect) {
        calls++;
        if (expect === "indexed") {
          const batch = structuredClone(message) as InventoryBatch;
          if (fault === "ack") return { type: expect, end: -1 };
          if (calls === 2) {
            if (fault === "missing") return { type: expect, end: batch.total };
            if (fault === "order") batch.offset--;
            if (fault === "size") batch.rows = [];
            if (fault === "run") batch.runId = randomUUID();
            if (fault === "window") batch.windowId = randomUUID();
            if (fault === "tamper") batch.rows = [{ ...batch.rows[0], page: "/" }];
            if (fault === "collision") batch.rows = [member.assignment.documents!.operations[0]];
          }
          const end = inbox.append(batch);
          if (fault === "duplicate") inbox.append(batch);
          return { type: expect, end };
        }
        const init = structuredClone(message) as MemberBoot & { inventorySha256?: string };
        if (fault === "digest") delete init.inventorySha256;
        if (fault === "inline") init.assignment.documents = member.assignment.documents;
        inbox.open(init, () => {});
        return { type: expect };
      },
    }, member, () => { if (calls && fault === "stop") throw new Error("Stopped"); }));
    if (fault === "ack" || fault === "stop") assert.equal(calls, 1);
    assert.throws(() => inbox.open(member, () => {}));
  }
});

// Unit-level state checks. The live tests below exercise the actual parser and authentication.
function parsed(ticket: string, url = "/gizlilik") {
  return {
    method: "GET", httpVersion: "1.1", url, socket: { localPort: 18643 }, headers: { host: host + ":18643" },
    headersDistinct: { [DOCUMENT_TICKET_HEADER]: [ticket] },
  } as unknown as http.IncomingMessage;
}

function dispatched() {
  const f = planFor(1);
  const docs = f.open();
  const id = docs.operations[0];
  const req = parsed(f.tickets[0]);
  assert.equal(docs.take(req, visitor), undefined);
  assert(docs.charge());
  assert.equal(docs.take(req, visitor), id);
  assert(docs.dispatch(id));
  return { docs, id, receipt: f.runId + ".r1" };
}

test("compact gateway audit binds each unique delivery to its own receipt, status and durable finish", () => {
  const { docs, id, receipt } = dispatched();
  const a = documentGatewayAudit(docs);
  const auth = { id, visitor, kind: "visitor_authorized" } as const;
  const reply = { id, receipt, status: 200, kind: "ingress_response" } as const;
  const finish = { id, kind: "delivery_finished" } as const;
  assert.throws(() => a.observe({ ...auth, id: randomUUID() }));
  assert.throws(() => a.observe({ ...auth, visitor: "other" }));
  a.observe(auth);
  assert.throws(() => a.observe(auth));
  assert.throws(() => a.observe(finish));
  a.observe({ id, kind: "gateway_queued" });
  assert.throws(() => a.observe(reply));
  assert(docs.reserve(id, "/gizlilik")!.bind(receipt));
  assert.throws(() => a.observe({ ...reply, receipt: docs.runId + ".r2" }));
  assert.throws(() => a.observe({ ...reply, status: 503 }));
  a.observe(reply);
  assert.throws(() => a.observe(reply));
  assert.throws(() => a.observe({ id, kind: "delivery_reset" }));
  assert(docs.accepts(id, receipt, privacy));
  a.observe(finish);
  assert.equal(a.complete, false);
  assert(docs.finish(id));
  assert(a.complete);
  assert.throws(() => a.observe(finish));
  assert.throws(() => a.observe(auth));
});

test("reservation binds the target and the ledger's next receipt exactly once", () => {
  const wrong = dispatched();
  assert.equal(wrong.docs.reserve(wrong.id, "/"), null);
  assert.equal(wrong.docs.signal.reason, "authorization");
  assert.equal(wrong.docs.reserve(wrong.id, "/gizlilik"), null);
  const stale = dispatched();
  assert.equal(stale.docs.reserve(stale.id, "/gizlilik")!.bind(stale.docs.runId + ".r2"), false);
  assert.equal(stale.docs.signal.reason, "audit");
  const { docs, id, receipt } = dispatched();
  const grant = docs.reserve(id, "/gizlilik")!;
  assert(grant.bind(receipt));
  assert.equal(grant.bind(receipt), false);
  assert.equal(docs.counts.reserved, 1);
  assert.equal(docs.complete, false);
});

test("a terminal ACK alone cannot turn an unverified, wrong-receipt or corrupt body into a delivery", () => {
  for (const fault of ["not-checked", "receipt", "bytes", "digest"]) {
    const { docs, id, receipt } = dispatched();
    assert(docs.reserve(id, "/gizlilik")!.bind(receipt));
    if (fault !== "not-checked") {
      const body = fault === "digest" ? Buffer.alloc(privacy.length) : fault === "bytes" ? home : privacy;
      assert.equal(docs.accepts(id, fault === "receipt" ? receipt + "0" : receipt, body), false);
    }
    assert.equal(docs.finish(id), false);
    assert.equal(docs.counts.delivered, 0);
    assert.equal(docs.complete, false);
  }
  const { docs, id, receipt } = dispatched();
  assert(docs.reserve(id, "/gizlilik")!.bind(receipt));
  assert(docs.accepts(id, receipt, privacy));
  assert.equal(docs.complete, false);
  assert(docs.finish(id));
  assert(docs.complete);
  assert.equal(docs.charge(), false);
  assert.equal(docs.signal.reason, "budget");
  assert.equal(docs.counts.delivered, 1);
});

test("a finite document listener cannot combine admission modes or lose its mTLS pin", () => {
  const f = planFor();
  const finiteDocuments = f.open();
  const documents = new DocumentPermits({
    visitor, windowId: f.windowId, expectedBody: reference(home), expiresAtMs: Date.now() + 120_000, operations: f.plan.operations,
  }, new AbortController().signal, () => {});
  const edge = {
    ingressPort: 18642, browserTls: browser, credentials: new Map([[visitor, randomBytes(32)]]),
    ingressTls: { ...gateway, ca: server.cert }, audit() {}, finiteScope: scope, finiteDocuments,
  };
  const inner = {
    port: 18642, planePort: 18641, tls: { ...server, ca: gateway.cert }, assets: new Set<string>(),
    ledger: runLedger(new Collector(null), f.runId), finiteScope: scope, documentGatewayFingerprint: pin, finiteDocuments,
  };
  for (const finiteScope of [undefined, { reads: ["/"], submit: "" }, { reads: ["/"], submit: MUTATION_TARGET }]) {
    assert.throws(() => createStagingGateway({ ...edge, finiteScope }), /isolated document/);
    assert.throws(() => createPrivateBrowserIngress({ ...inner, finiteScope }), /finite document/);
  }
  assert.throws(() => createStagingGateway({ ...edge, documents }), /isolated document/);
  assert.throws(() => createStagingGateway({ ...edge, inquiryOrigin: "https://127.0.0.1:18643" }), /isolated document/);
  assert.throws(() => createStagingGateway({ ...edge, beforeFormRelease: async () => {} }), /form release/);
  assert.throws(() => createPrivateBrowserIngress({ ...inner, documentGatewayFingerprint: undefined }), /canonical SHA-256/);
  assert.throws(() => createPrivateBrowserIngress({ ...inner, documentReservation: () => null }), /finite document/);
  assert.throws(() => createPrivateBrowserIngress({
    ...inner, inquiry: { origin: "https://127.0.0.1:18643", gatewayFingerprint: pin, planeKey: randomBytes(32).toString("hex") },
  }), /mutually exclusive/);
  documents.dispose();
});

function latch() {
  let release!: () => void;
  const ready = new Promise<void>(resolve => { release = resolve; });
  return { ready, release };
}

async function fixture(t: TestContext, hooks: {
  count?: number;
  check?: () => void;
  afterWrite?: (event: AuditEvent) => Promise<void>;
  body?: Buffer;
} = {}) {
  const f = planFor(hooks.count);
  const docs = f.open(hooks.check);
  const seen: { path: string; headers: http.IncomingHttpHeaders }[] = [];
  const plane = http.createServer((req, res) => {
    seen.push({ path: req.url!, headers: req.headers });
    res.setHeader("content-type", "text/html; charset=utf-8");
    res.setHeader("cache-control", "public");
    res.end(hooks.body ?? (req.url === "/" ? home : privacy));
  }).listen(0, host);
  await once(plane, "listening");
  const probe = net.createServer().listen(0, host);
  await once(probe, "listening");
  const ingressPort = (probe.address() as net.AddressInfo).port;
  await new Promise<void>(resolve => probe.close(() => resolve()));
  const collector = new Collector(null);
  const ingress = createPrivateBrowserIngress({
    port: ingressPort, planePort: (plane.address() as net.AddressInfo).port, tls: { ...server, ca: [gateway.cert, other.cert] },
    assets: new Set(), ledger: runLedger(collector, f.runId), finiteScope: scope, finiteDocuments: docs, documentGatewayFingerprint: pin,
  });
  await ingress.listen();
  const dir = mkdtempSync(join(tmpdir(), "lm-finite-doc-"));
  const file = join(dir, "gateway.jsonl");
  const writer = openGatewayAudit(file, encodeInquiryAudit, { groupCommit: true });
  const audit: AuditEvent[] = [];
  const password = randomBytes(32).toString("base64url");
  const auth = "Basic " + Buffer.from(visitor + ":" + password).toString("base64");
  const listener = createStagingGateway({
    ingressPort, browserTls: browser, ingressTls: { ...gateway, ca: server.cert },
    credentials: new Map([[visitor, createHash("sha256").update(password).digest()]]),
    finiteScope: scope, finiteDocuments: docs,
    async audit(event) {
      await writer.append(event);
      audit.push(event);
      await hooks.afterWrite?.(event);
      if (event.kind === "delivery_finished" && !docs.finish(event.id)) throw new Error("Unverified delivery");
    },
  }).listen(0, host);
  await once(listener, "listening");
  const port = (listener.address() as net.AddressInfo).port;
  t.after(async () => {
    docs.fail("stop");
    await listener.drainAudit();
    await writer.close();
    plane.closeAllConnections();
    await ingress.close();
    await new Promise<void>(resolve => plane.close(() => resolve()));
    rmSync(dir, { recursive: true, force: true });
  });

  let responses = 0;
  function read(path: string, headers: http.OutgoingHttpHeaders, leaf?: typeof gateway) {
    return new Promise<{ status: number; headers: http.IncomingHttpHeaders; body: Buffer }>((resolve, reject) => {
      const req = https.get({
        host, path, headers, agent: false, minVersion: "TLSv1.3",
        ...(leaf ? { ...leaf, port: ingressPort, ca: server.cert } : { port, ca: browser.cert }),
      }, res => {
        responses++;
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.once("error", reject);
        res.once("end", () => resolve({ status: res.statusCode!, headers: res.headers, body: Buffer.concat(chunks) }));
      });
      req.once("error", reject);
      req.setTimeout(4000, () => req.destroy(new Error("Local document deadline")));
    });
  }
  function visit(index: number, path = f.plan.operations[index].page as string, extra: http.OutgoingHttpHeaders = {}) {
    return read(path, { authorization: auth, [DOCUMENT_TICKET_HEADER]: f.tickets[index], ...extra });
  }
  function redacted() {
    const raw = readFileSync(file, "utf8");
    return ![password, auth, ...f.tickets].some(value => raw.includes(value));
  }
  return { ...f, docs, seen, collector, listener, ingress, audit, visit, read, redacted, responses: () => responses };
}

test("both routes preserve reservation order independently of manifest order and strip gateway secrets", timeout, async t => {
  const f = await fixture(t);
  const [first, second] = f.docs.operations;
  f.plan.bodies["/gizlilik"].sha256 = hash(home);
  f.plan.operations[1].page = "/";
  for (const [index, path, expected, ordinal] of [[1, "/gizlilik", privacy, 1], [0, "/", home, 2]] as const) {
    const response = await f.visit(index, path);
    assert.equal(response.status, 200);
    assert.deepEqual(response.body, expected);
    assert.equal(response.headers["cache-control"], "private, no-store");
    assert.equal(response.headers[RECEIPT_HEADER], f.runId + ".r" + ordinal);
    assert.equal(f.docs.receipt(f.docs.operations[index]), response.headers[RECEIPT_HEADER]);
    await f.listener.drainAudit();
  }
  assert(f.docs.complete);
  assert.deepEqual(f.docs.counts, { charged: 2, consumed: 2, reserved: 2, delivered: 2 });
  assert.deepEqual([...f.collector.allRecords()].map(r => [r.rid, r.meta.step]), [["r1", 2], ["r2", 1]]);
  assert.deepEqual(f.seen.map(x => x.path), ["/gizlilik", "/"]);
  for (const { headers } of f.seen) {
    assert.deepEqual(Object.keys(headers).sort(), ["connection", "host", NONCE_HEADER].sort());
  }
  assert.deepEqual(f.audit.map(e => e.id), [second, second, second, first, first, first]);
  assert(f.redacted());
});

test("only the new profile accepts a manifest step above 512 and only the pinned leaf can spend it", timeout, async t => {
  const f = await fixture(t, { count: 513 });
  const ref = { [DOCUMENT_REF_HEADER]: f.docs.operations[512] };
  assert.equal((await f.read("/gizlilik", ref, other)).status, 403);
  assert.equal((await f.read("/gizlilik", {}, gateway)).status, 403);
  assert.equal((await f.read("/gizlilik?x", ref, gateway)).status, 403);
  assert.equal(f.collector.size, 0);
  assert.equal((await f.visit(512)).status, 200);
  await f.listener.drainAudit();
  assert.equal([...f.collector.allRecords()][0].meta.step, 513);
  assert.equal((await f.read("/gizlilik", ref, gateway)).status, 403);
  assert.equal(f.docs.signal.reason, "authorization");
  assert.equal(f.seen.length, 1);
  assert.equal(f.ingress.counts().admitted, 1);
});

for (const fault of ["route", "query", "credential", "duplicate", "internal"] as const) {
  test("finite ticket refusal closes admission before ingress on " + fault, timeout, async t => {
    const f = await fixture(t);
    const extra: http.OutgoingHttpHeaders = {};
    if (fault === "credential") extra.authorization = "Basic invalid";
    if (fault === "duplicate") extra[DOCUMENT_TICKET_HEADER] = [f.tickets[1], f.tickets[1]];
    if (fault === "internal") extra[DOCUMENT_REF_HEADER] = f.docs.operations[1];
    const denied = await f.visit(1, fault === "route" ? "/" : fault === "query" ? "/gizlilik?" : "/gizlilik", extra);
    assert.equal(denied.status, 401);
    assert.equal(denied.headers[RECEIPT_HEADER], undefined);
    await f.listener.drainAudit();
    assert.equal(f.docs.signal.reason, "authorization");
    assert.deepEqual(f.docs.counts, { charged: 1, consumed: 0, reserved: 0, delivered: 0 });
    assert.deepEqual(f.audit.map(e => e.kind), ["visitor_denied"]);
    assert.equal(f.collector.size, 0);
    assert.equal(f.listener.listening, false);
    assert(f.redacted());
  });
}

for (const fault of ["replay", "supervisor", "stop"] as const) {
  test("a consumed ticket stays spent while its authorization ACK is withheld on " + fault, timeout, async t => {
    const entered = latch(), resume = latch();
    let live = true;
    const f = await fixture(t, {
      check() { if (!live) throw new Error("Supervisor closed"); },
      async afterWrite(event) {
        if (event.kind === "visitor_authorized") { entered.release(); await resume.ready; }
      },
    });
    const first = assert.rejects(f.visit(1));
    await entered.ready;
    try {
      assert.equal(f.docs.counts.consumed, 1);
      assert.equal(f.seen.length, 0);
      if (fault === "replay") assert.equal((await f.visit(1)).status, 401);
      if (fault === "stop") f.docs.fail("stop");
      if (fault === "supervisor") live = false;
    } finally { resume.release(); }
    await first;
    await f.listener.drainAudit();
    assert.equal(f.docs.signal.reason, fault === "replay" ? "authorization" : fault === "stop" ? "stop" : "service");
    assert.equal(f.docs.counts.consumed, 1);
    assert.equal(f.docs.charge(), false);
    assert.equal(f.listener.listening, false);
    assert.equal(f.seen.length, 0);
  });
}

for (const [fault, body] of [["SHA", Buffer.alloc(privacy.length)], ["short", privacy.subarray(1)], ["long", home]] as const) {
  test("no response headers or delivery on a " + fault + " privacy body mismatch", timeout, async t => {
    const f = await fixture(t, { body });
    await assert.rejects(f.visit(1));
    await f.listener.drainAudit();
    assert.equal(f.responses(), 0);
    assert.equal(f.docs.signal.reason, "response");
    assert.equal(f.audit.at(-1)?.kind, "delivery_reset");
    assert.deepEqual(f.docs.counts, { charged: 1, consumed: 1, reserved: 1, delivered: 0 });
    assert.equal(f.listener.listening, false);
  });
}
