import assert from "node:assert/strict";
import { randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import test, { type TestContext } from "node:test";
import { FORM_CONTENT_TYPE } from "../defense/core/semantic-request";
import { MUTATION_TARGET, NONCE_HEADER } from "../defense/core/types";
import { newNonce } from "../lab/defense/client";
import { createPrivateBrowserIngress, DOCUMENT_REF_HEADER, type IngressLedger, RECEIPT_HEADER } from "../lab/defense/private-browser/ingress";
import { syntheticTlsCertificate } from "./workers/support/synthetic-tls";

const host = "127.0.0.1";
const server = syntheticTlsCertificate();
const gateway = syntheticTlsCertificate("gateway");
const other = syntheticTlsCertificate("also-trusted");
const tls = { ...server, ca: [gateway.cert, other.cert] };
const pin = new X509Certificate(gateway.cert).fingerprint256;
const first = "9d5bc834-7bb4-40c8-92f2-5997e082bb1e";
const second = "5598a26c-efa2-4447-8ec6-76807ff09fea";
const reference = { [DOCUMENT_REF_HEADER]: first };
const inquiry = { origin: "https://inquiry.example.test", gatewayFingerprint: pin, planeKey: "k".repeat(43) };
const asset = "/_next/static/chunks/test.js";
const assets = new Set([asset]);
type Profile = Pick<Parameters<typeof createPrivateBrowserIngress>[0], "documentGatewayFingerprint" | "documentReservation" | "inquiry">;
type Grant = ReturnType<NonNullable<Profile["documentReservation"]>>;

function permits(...ids: string[]) {
  const pending = new Map(ids.map((id, index) => [id, index + 1]));
  const checked: string[] = [];
  const bound: { id: string; receipt: string }[] = [];
  const profile = {
    documentGatewayFingerprint: pin,
    documentReservation(id: string) {
      checked.push(id);
      const step = pending.get(id);
      if (step === undefined) return null;
      pending.delete(id);
      return { step, bind(receipt: string) { bound.push({ id, receipt }); return true; } };
    },
  };
  return { checked, bound, profile };
}

test("document pin and reservation check must be paired and cannot coexist with inquiry admission", () => {
  const ledger: IngressLedger = { reserve: () => null, completed: () => {} };
  const base = { port: 4443, planePort: 4444, tls, assets, ledger };
  for (const invalid of [undefined, null, "", " ", pin.slice(3), pin + ":AA", pin + "\n", pin.replaceAll(":", ""), "aa:".repeat(31) + "aa", [pin]]) {
    assert.throws(() => createPrivateBrowserIngress({ ...base, documentGatewayFingerprint: invalid as string }), /canonical SHA-256/);
  }
  const { profile } = permits(first);
  assert.throws(() => createPrivateBrowserIngress({ ...base, documentGatewayFingerprint: pin }), /document reservation check/);
  assert.throws(() => createPrivateBrowserIngress({ ...base, documentReservation: profile.documentReservation }), /canonical SHA-256/);
  assert.throws(() => createPrivateBrowserIngress({ ...base, ...profile, documentReservation: undefined }), /document reservation check/);
  assert.throws(() => createPrivateBrowserIngress({ ...base, ...profile, inquiry }), /mutually exclusive/);
});

async function fixture(t: TestContext, profile: Profile, ledgerFull = false) {
  const seen: http.IncomingMessage[] = [];
  const plane = http.createServer((req, res) => {
    seen.push(req);
    req.resume();
    res.end("document");
  }).listen(0, host);
  await once(plane, "listening");
  t.after(() => new Promise<void>(resolve => plane.close(() => resolve())));
  const probe = net.createServer().listen(0, host);
  await once(probe, "listening");
  const { port } = probe.address() as net.AddressInfo;
  probe.close();
  await once(probe, "close");
  const reservations: string[] = [];
  const completed: string[] = [];
  const metadata: Parameters<IngressLedger["reserve"]>[0][] = [];
  const outcomes: Parameters<IngressLedger["completed"]>[1][] = [];
  const ledger: IngressLedger = {
    reserve(meta) {
      metadata.push(meta);
      const nonce = newNonce();
      reservations.push(nonce);
      if (ledgerFull) return null;
      return { nonce, receipt: "fixture.r" + reservations.length };
    },
    completed(nonce, outcome) { completed.push(nonce); outcomes.push(outcome); },
  };
  const ingress = createPrivateBrowserIngress({ port, planePort: (plane.address() as net.AddressInfo).port, tls, ledger, assets, ...profile });
  await ingress.listen();
  const agent = new https.Agent({ keepAlive: true, maxCachedSessions: 0 });
  t.after(async () => { agent.destroy(); await ingress.close(); });
  function exchange(method: string, path: string, identity: typeof gateway | null = gateway,
    headers: http.OutgoingHttpHeaders = {}, body?: string, version: "TLSv1.2" | "TLSv1.3" = "TLSv1.3") {
    return new Promise<{ status: number; receipt?: string; reused: boolean }>((resolve, reject) => {
      const req = https.request({
        host, port, method, path, headers, ca: server.cert, minVersion: version, maxVersion: version,
        ...(identity ?? {}), agent: identity === gateway && version === "TLSv1.3" ? agent : false,
      }, res => {
        res.once("error", reject);
        res.once("end", () => resolve({ status: res.statusCode!, receipt: res.headersDistinct[RECEIPT_HEADER]?.[0], reused: req.reusedSocket }));
        res.resume();
      });
      req.once("error", reject);
      req.end(body);
    });
  }
  return { exchange, seen, reservations, completed, metadata, outcomes, counts: ingress.counts, inFlight: ingress.inFlight };
}

test("only a TLS 1.3 gateway leaf matching the document pin can reserve a read", async t => {
  const { checked, profile } = permits(first);
  const { exchange, reservations, seen, counts } = await fixture(t, profile);
  await assert.rejects(exchange("GET", "/", null, reference), /certificate required|socket hang up|ECONNRESET/i);
  await assert.rejects(exchange("GET", "/", gateway, reference, undefined, "TLSv1.2"), /protocol version|socket hang up|ECONNRESET/i);
  const wrong = await exchange("GET", "/", other, reference);
  assert.equal(wrong.status, 403, "the other trusted leaf passed mTLS but failed the explicit pin");
  assert.equal(wrong.receipt, undefined);
  assert.deepEqual(checked, []);
  assert.equal(counts().admitted, 0);
  assert.equal(reservations.length, 0);
  assert.equal(seen.length, 0);
});

const form = { origin: inquiry.origin, "content-type": FORM_CONTENT_TYPE, "content-length": 3 };
test("document scope rejects other methods, targets, queries and mutations before reservation", async t => {
  const { checked, profile } = permits(first);
  const { exchange, seen, reservations, counts } = await fixture(t, profile);
  for (const [method, path] of [
    ["HEAD", "/"], ["POST", "/"], ["PUT", "/"], ["DELETE", "/"], ["OPTIONS", "/"],
    ["GET", "/?"], ["GET", "/?a=b"], ["GET", "/gizlilik"], ["GET", asset], ["GET", MUTATION_TARGET],
  ]) {
    const result = await exchange(method, path, gateway, reference);
    assert.ok([400, 403, 405].includes(result.status), method + " " + path);
    assert.equal(result.receipt, undefined);
  }
  assert.equal((await exchange("POST", MUTATION_TARGET, gateway, { ...reference, ...form }, "a=b")).status, 400);
  assert.equal((await exchange("GET", "/", gateway, { ...reference, host: host + ":1" })).status, 400);
  assert.deepEqual(checked, []);
  assert.equal(counts().admitted, 0);
  assert.equal(reservations.length, 0);
  assert.equal(seen.length, 0);
});

test("missing, repeated and noncanonical operation references fail before permit consumption", async t => {
  const { checked, profile } = permits(first);
  const { exchange, reservations, seen } = await fixture(t, profile);
  for (const headers of [
    {}, ...["", first.toUpperCase(), first.replace("-40c8", "-10c8"), first.replace("-92f2", "-02f2"),
      first.slice(1), [first, first], first + "," + second].map(value => ({ [DOCUMENT_REF_HEADER]: value })),
  ]) {
    const result = await exchange("GET", "/", gateway, headers);
    assert.equal(result.status, 403);
    assert.equal(result.receipt, undefined);
  }
  assert.deepEqual(checked, []);
  assert.equal(reservations.length, 0);
  assert.equal(seen.length, 0);
});

test("absent, asynchronous, malformed or throwing grants cannot open a ledger record", async t => {
  const bind = () => true;
  const invalid: unknown[] = [
    null, undefined, true, Promise.resolve({ step: 1, bind }), { step: 1, bind, then() {} },
    { step: 1 }, { step: 1, bind: true }, { get step() { throw new Error("unreadable step"); }, bind },
    ...[0, -1, 1.5, 513, Infinity, NaN, "1"].map(step => ({ step, bind })),
  ];
  let index = 0;
  const { exchange, reservations, seen } = await fixture(t, {
    documentGatewayFingerprint: pin,
    documentReservation(id) {
      if (id === first) throw new Error("permit source unavailable");
      return invalid[index++] as Grant;
    },
  });
  for (const id of [first, ...invalid.map(() => randomUUID())]) {
    const response = await exchange("GET", "/", gateway, { [DOCUMENT_REF_HEADER]: id });
    assert.equal(response.status, 403);
    assert.equal(response.receipt, undefined);
  }
  assert.equal(index, invalid.length);
  assert.equal(reservations.length, 0);
  assert.equal(seen.length, 0);
});

test("failed evidence admission cannot release a consumed permit for another attempt", async t => {
  const { profile, checked, bound } = permits(first);
  const { exchange, reservations, seen, counts, completed } = await fixture(t, profile, true);
  assert.equal((await exchange("GET", "/", gateway, reference)).status, 503);
  assert.equal((await exchange("GET", "/", gateway, reference)).status, 403);
  assert.deepEqual(checked, [first, first]);
  assert.deepEqual(bound, []);
  assert.deepEqual(completed, []);
  assert.equal(reservations.length, 1);
  assert.equal(counts().evidenceRefusals, 1);
  assert.equal(counts().admitted, 0);
  assert.equal(seen.length, 0);
});

test("a false, throwing or non-synchronous binding closes the held ledger once without issuing a receipt or dispatching", async t => {
  const attempts: string[] = [];
  const { exchange, reservations, completed, outcomes, seen, counts, metadata, inFlight } = await fixture(t, {
    documentGatewayFingerprint: pin,
    documentReservation() {
      return {
        step: 512,
        bind(receipt) {
          attempts.push(receipt);
          if (attempts.length === 1) return false;
          if (attempts.length === 2) throw new Error("binding unavailable");
          return Promise.resolve(true) as unknown as boolean;
        },
      };
    },
  });
  for (let index = 0; index < 3; index++) {
    const result = await exchange("GET", "/", gateway, { [DOCUMENT_REF_HEADER]: randomUUID() });
    assert.equal(result.status, 503);
    assert.equal(result.receipt, undefined);
  }
  assert.deepEqual(attempts, ["fixture.r1", "fixture.r2", "fixture.r3"]);
  assert.deepEqual(completed, reservations);
  assert.equal(completed.length, 3);
  assert.ok(outcomes.every(outcome => outcome.result === "error" && outcome.latencyMs >= 0));
  assert.ok(metadata.every(meta => meta.journey === 1 && meta.step === 512));
  assert.equal(counts().evidenceRefusals, 3);
  assert.equal(counts().admitted, 0);
  assert.equal(inFlight(), 0);
  assert.equal(seen.length, 0);
});

test("repeat reads over the pinned connection get distinct receipts and only ingress-owned metadata", async t => {
  const { checked, profile, bound } = permits(first, second);
  const { exchange, seen, reservations, completed, counts, metadata } = await fixture(t, profile);
  const headers = { authorization: "Basic synthetic", cookie: "sample", "x-forwarded-for": "visitor", [NONCE_HEADER]: "spoofed" };
  assert.deepEqual(await exchange("GET", "/", gateway, { ...headers, ...reference }), { status: 200, receipt: "fixture.r1", reused: false });
  assert.deepEqual(await exchange("GET", "/", gateway, { ...headers, [DOCUMENT_REF_HEADER]: second }), { status: 200, receipt: "fixture.r2", reused: true });
  assert.equal((await exchange("GET", "/", gateway, reference)).status, 403);
  assert.deepEqual(checked, [first, second, first]);
  assert.deepEqual(bound, [{ id: first, receipt: "fixture.r1" }, { id: second, receipt: "fixture.r2" }]);
  assert.deepEqual(metadata.map(meta => [meta.journey, meta.step]), [[1, 1], [1, 2]]);
  assert.equal(counts().admitted, 2);
  assert.equal(new Set(reservations).size, 2);
  assert.deepEqual(completed, reservations);
  assert.deepEqual(seen.map(req => req.headers[NONCE_HEADER]), reservations);
  for (const req of seen) {
    assert.equal(req.method, "GET");
    assert.equal(req.url, "/");
    assert.deepEqual(Object.keys(req.headers).sort(), ["connection", "host", NONCE_HEADER]);
  }
});

test("legacy reads and origin-bound inquiry posts retain their distinct admission rules", async t => {
  const legacy = await fixture(t, {});
  assert.equal((await legacy.exchange("GET", asset, other)).status, 200);
  const journey = await fixture(t, { inquiry });
  assert.equal((await journey.exchange("GET", "/", other)).status, 200);
  assert.equal((await journey.exchange("POST", MUTATION_TARGET, other, form, "a=b")).status, 403);
  assert.equal((await journey.exchange("POST", MUTATION_TARGET, gateway, form, "a=b")).status, 200);
  assert.equal(journey.reservations.length, 2);
  assert.ok([...legacy.metadata, ...journey.metadata].every(meta => meta.journey === null && meta.step === null));
});
