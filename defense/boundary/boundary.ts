/**
 * The Origin Boundary: a separate process that admits a request only when it carries a valid Plane-to-Boundary (PB) proof, then issues
 * a distinct Boundary-to-App (BA) proof and forwards the request, REBUILT from the verified claims, to the one fixed loopback App.
 *
 * Every profile requires an authentic, request-bound proof. The private read-only profile also enforces its own method and target
 * scope before it signs a downstream proof. The Boundary does not consult the Plane's liveness or any remote policy service.
 * A body byte is read only after the proof's signature and the replay reservation.
 *
 * This is application-layer refusal on an open socket. It is NOT network or transport isolation and says nothing about volumetric,
 * handshake or connection-state exhaustion.
 */
import http from "node:http";
import { relayRequest, RequestOwners, responseClosed } from "../transport/request-owner";
import { PrivateReadPool } from "../transport/private-read-pool";
import type { AddressInfo } from "node:net";
import type { KeyObject } from "node:crypto";
import type { BoundaryEvent, EgressErrorKind } from "../core/ledger";
import { EGRESS_ERROR_KINDS } from "../core/ledger";
import { admitHopRequest, newAdmissionStats, type PbAdmissionConfig, type Refused } from "../core/hop-admission";
import { issueBa, type BaIssuerConfig } from "../core/hop-proof";
import { ClockFence, ReplayGuard } from "../core/replay-guard";
import type { SharedReplay } from "../core/shared-replay";
import { inFiniteScope, type FiniteScope } from "../core/finite-scope";
import { READ_ONLY_PAGE_TARGETS } from "../core/read-only-scope";
import { HOP_BA_HEADER, HOP_PB_HEADER, readMeasurementTag, semanticWireHeaders } from "../core/semantic-request";
import { MUTATION_TARGET, OB_REASONS, type ObReason } from "../core/types";
import { validateStaticAssets } from "../layers/a7-static-assets";
import type { BoundaryLimits, BoundaryStats } from "./protocol";

export type BoundaryOptions = {
  /** The one upstream: the Protected App, a fixed loopback port. A request cannot choose or influence it. */
  appPort: number;
  keyP: KeyObject;
  kidP: string;
  boundaryId: string;
  keyB: KeyObject;
  kidB: string;
  appId: string;
  limits: BoundaryLimits;
  /** Only the finite multi-process launcher supplies its role-bound replay endpoint. */
  sharedReplay?: SharedReplay;
  finiteScope?: FiniteScope;
  maxConnections?: number;
  privateReadSockets?: number;
  readOnlyAssets?: readonly string[];
  /** Opens only the guarded inquiry POST alongside the private read scope. */
  privateInquiry?: true;
  emit: (event: Omit<BoundaryEvent, "seq" | "t">) => number;
  /**
   * Continuous evidence only (core/finality.ts): false refuses a request of an already fenced evidence segment, without forwarding it
   * and without any event. It can only add refusals. Absent in every other composition.
   */
  admit?: (nonce: string) => boolean;
  /** Injected for tests; the process entry uses the real clocks. */
  now?: () => number;
  mono?: () => number;
};

export type Boundary = {
  listen(): Promise<number>;
  close(): Promise<void>;
  drainPrivate(): Promise<void>;
  stats(): BoundaryStats;
};

const RELAY_RESPONSE_HEADERS: ReadonlySet<string> = new Set(["content-type", "cache-control", "x-content-type-options", "etag", "last-modified", "location", "content-language"]);
const PARSER_CODES: ReadonlySet<string> = new Set([
  "HPE_HEADER_OVERFLOW", "HPE_INVALID_METHOD", "HPE_INVALID_HEADER_TOKEN", "HPE_UNEXPECTED_CONTENT_LENGTH", "HPE_INVALID_CONTENT_LENGTH",
  "HPE_INVALID_TRANSFER_ENCODING", "HPE_INVALID_CONSTANT", "HPE_INVALID_URL", "HPE_INVALID_VERSION", "HPE_CR_EXPECTED", "HPE_LF_EXPECTED",
  "HPE_INVALID_CHUNK_SIZE", "HPE_INVALID_STATUS", "HPE_STRICT",
]);
const MAX_RESPONSE_BYTES = 1_048_576;

export function createBoundary(options: BoundaryOptions): Boundary {
  if (!Number.isInteger(options.appPort) || options.appPort < 1 || options.appPort > 65_535) throw new Error("the app must be a fixed 127.0.0.1 port");
  const readOnlyTargets = options.readOnlyAssets === undefined ? null
    : new Set([...READ_ONLY_PAGE_TARGETS, ...validateStaticAssets(options.readOnlyAssets)]);
  const wall = options.now ?? (() => Date.now());
  const mono = options.mono ?? (() => performance.now());
  if (options.sharedReplay !== undefined && options.sharedReplay.role !== "pb") throw new Error("Expected a Boundary replay endpoint");
  const guard = options.sharedReplay ?? new ReplayGuard(options.limits.replayCapacity, mono);
  const fence = new ClockFence(wall, mono);
  const admissionStats = newAdmissionStats();
  if (options.sharedReplay) admissionStats.signatures = { own: 0, lineage: 0 };
  const admission: PbAdmissionConfig = {
    role: "pb", keyP: options.keyP, kidP: options.kidP, boundaryId: options.boundaryId, guard, fence, now: wall,
    bodyDeadlineMs: options.limits.bodyDeadlineMs, stats: admissionStats,
  };
  const baIssuer: BaIssuerConfig = { kid: options.kidB, privateKey: options.keyB, appId: options.appId, lifetimeMs: options.limits.baLifetimeMs, now: wall };
  const upstream = Object.freeze({ host: "127.0.0.1" as const, port: options.appPort });
  const owners = new RequestOwners();
  const oneShot = new http.Agent({ keepAlive: false });
  const pool = readOnlyTargets !== null ? new PrivateReadPool(options.privateReadSockets) : undefined;
  const sockets = new Set<import("node:net").Socket>();
  const counters = {
    arrived: 0, admitted: 0, rejected: 0, appProofsIssued: 0, relayed: 0, forwardResponded: 0, forwardFailed: 0, responded: 0, aborted: 0, parserRejected: 0, protocolRefused: 0,
  };
  const rejectedByReason: Record<string, number> = Object.fromEntries(OB_REASONS.map((reason) => [reason, 0]));
  const forwardFailedByKind = Object.fromEntries(EGRESS_ERROR_KINDS.map((kind) => [kind, 0])) as Record<EgressErrorKind, number>;

  // requireHostHeader is off so a missing Host is a measured refusal (the proof binds Host) rather than an unattributed parser answer.
  const server = http.createServer({ maxHeaderSize: 16_384, requestTimeout: 15_000, headersTimeout: 10_000, keepAliveTimeout: 5_000, requireHostHeader: false }, (req, res) => {
    owners.track(handle(req, res).catch(() => { if (!res.writableEnded) res.destroy(); }));
  });
  server.maxConnections = options.maxConnections ?? 512;
  server.on("connection", (socket) => { sockets.add(socket); socket.on("close", () => sockets.delete(socket)); });

  // The HTTP parser refused the bytes before any request existed: anonymous, bounded, counted.
  server.on("clientError", (error: NodeJS.ErrnoException, socket) => {
    const code = error.code ?? "";
    if (PARSER_CODES.has(code) && socket.writable) {
      counters.parserRejected++;
      options.emit({ nonce: null, kind: "BOUNDARY_PARSER_REJECTED", code });
      socket.end(`HTTP/1.1 ${code === "HPE_HEADER_OVERFLOW" ? "431 Request Header Fields Too Large" : "400 Bad Request"}\r\nconnection: close\r\ncontent-length: 0\r\nx-ba0-outcome: refused\r\n\r\n`);
      return;
    }
    socket.destroy();
  });
  // No 100-continue invitation to an unauthenticated sender, no upgrade, no tunnel.
  server.on("checkContinue", (req, res) => { refuse(res, { ok: false, reason: "ob.expect_refused", nonce: readMeasurementTag(req.rawHeaders) }); });
  server.on("upgrade", (_req, socket) => { counters.protocolRefused++; options.emit({ nonce: null, kind: "BOUNDARY_PROTOCOL_REFUSED", code: "upgrade" }); socket.destroy(); });
  server.on("connect", (_req, socket) => { counters.protocolRefused++; options.emit({ nonce: null, kind: "BOUNDARY_PROTOCOL_REFUSED", code: "connect" }); socket.destroy(); });

  /** Exactly one terminal event per request, whatever happens to the connection. */
  function track(res: http.ServerResponse, nonce: string | null): void {
    const terminal = () => {
      if (res.writableFinished) { counters.responded++; options.emit({ nonce, kind: "BOUNDARY_RESPONDED", status: res.statusCode }); }
      else { counters.aborted++; options.emit({ nonce, kind: "BOUNDARY_ABORTED" }); }
    };
    owners.track(responseClosed(res).then(terminal));
  }

  /** Refusal reasons and verified proof identities are recorded internally. */
  function refuse(res: http.ServerResponse, refused: Refused, verified?: { hop: number; pbTag: string }): void {
    if (refused.nonce !== null && options.admit?.(refused.nonce) === false) { refuseFenced(res); return; }
    counters.arrived++;
    counters.rejected++;
    rejectedByReason[refused.reason] = (rejectedByReason[refused.reason] ?? 0) + 1;
    options.emit({ nonce: refused.nonce, kind: "BOUNDARY_ARRIVED" });
    options.emit({ nonce: refused.nonce, kind: "BOUNDARY_REJECTED", reason: refused.reason as ObReason, ...verified });
    track(res, refused.nonce);
    if (res.writableEnded || res.destroyed || res.req.socket.destroyed) return;
    // Cache exhaustion is only reachable AFTER a proof verified, so a distinct status tells an unauthenticated sender nothing.
    res.writeHead(refused.reason === "ob.replay_cache_full" || refused.reason === "ob.read_pool_full" ? 503 : 403, { "content-length": 0, connection: "close", "x-ba0-outcome": "refused" });
    res.end();
    const socket = res.socket;
    if (socket) setTimeout(() => { if (!socket.destroyed) socket.destroy(); }, 1_000).unref();
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const outcome = await admitHopRequest(admission, {
      method: req.method ?? "", url: req.url ?? "", rawHeaders: req.rawHeaders, stream: req,
      crossCheck: (claims) => claims.pairs.every(([name, value]) => req.headers[name] === value) && (["content-type", "host", "origin"] as const).every((name) => req.headers[name] === undefined || claims.pairs.some(([key]) => key === name)),
    });
    if (!outcome.ok) { refuse(res, outcome); return; }
    const { method, target } = outcome.request;
    const inquiry = options.privateInquiry === true && method === "POST" && target === MUTATION_TARGET;
    if ((options.finiteScope && !inFiniteScope(options.finiteScope, method, target))
      || (readOnlyTargets !== null && !inquiry && (method !== "GET" || !readOnlyTargets.has(target)))) {
      const { nonce, hop, pbTag } = outcome;
      refuse(res, { ok: false, reason: "ob.read_scope_denied", nonce }, { hop, pbTag });
      return;
    }
    // Only a verified, in-scope read may report exhaustion. Bind its refusal to
    // the verified PB and never issue a BA or count an admission for this case.
    if (method === "GET" && pool && !pool.available()) {
      const { nonce, hop, pbTag } = outcome;
      refuse(res, { ok: false, reason: "ob.read_pool_full", nonce }, { hop, pbTag });
      return;
    }
    if (options.admit?.(outcome.nonce) === false) { refuseFenced(res); return; }

    const nonce = outcome.nonce;
    counters.arrived++;
    counters.admitted++;
    options.emit({ nonce, kind: "BOUNDARY_ARRIVED" });
    options.emit({ nonce, kind: "BOUNDARY_ADMITTED", hop: outcome.hop, pbTag: outcome.pbTag });
    // The terminal event is emitted only after everything the request did, so a client that vanishes cannot put it ahead of the forward events.
    const closed = responseClosed(res);

    if (method === "GET" && pool && (res.destroyed || req.socket.destroyed)) {
      counters.aborted++;
      options.emit({ nonce, kind: "BOUNDARY_ABORTED" });
      return;
    }
    let headers: Record<string, string> | null = null;
    let baTag = "";
    try {
      const issued = issueBa(baIssuer, outcome.pb);
      baTag = issued.tag;
      counters.appProofsIssued++;
      options.emit({ nonce, kind: "APP_PROOF_ISSUED", hop: outcome.hop, pbTag: outcome.pbTag, baTag });
      headers = { ...semanticWireHeaders(outcome.request), [HOP_BA_HEADER]: issued.header, [HOP_PB_HEADER]: outcome.pb.header };
    } catch {
      sendStatus(res, 503, "refused");
    }
    if (headers !== null) await forward(res, closed, nonce, outcome.hop, outcome.pbTag, baTag, outcome.request.method, outcome.request.target, headers, outcome.body);
    await closed;
    if (res.writableFinished) { counters.responded++; options.emit({ nonce, kind: "BOUNDARY_RESPONDED", status: res.statusCode }); }
    else { counters.aborted++; options.emit({ nonce, kind: "BOUNDARY_ABORTED" }); }
  }

  /** A request of a fenced segment: the uniform refusal answer, no event and no forward. Synchronous with the admission check. */
  function refuseFenced(res: http.ServerResponse): void {
    if (res.writableEnded || res.destroyed || res.req.socket.destroyed) return;
    res.writeHead(403, { "content-length": 0, connection: "close", "x-ba0-outcome": "refused" });
    res.end();
  }

  function sendStatus(res: http.ServerResponse, status: number, label: string): void {
    if (res.writableEnded || res.destroyed || res.req.socket.destroyed) return;
    res.writeHead(status, { "content-length": 0, "x-ba0-outcome": label, "cache-control": "no-store" });
    res.end();
  }

  async function forward(res: http.ServerResponse, closed: Promise<void>, nonce: string, hop: number, pbTag: string, baTag: string, method: string, path: string, headers: Record<string, string>, body: Buffer): Promise<void> {
    const reads = method === "GET" ? pool : undefined;
    const result = await relayRequest({
      host: upstream.host, port: upstream.port, method, path, headers, agent: reads ?? oneShot,
    }, body, MAX_RESPONSE_BYTES, options.limits.forwardTimeoutMs, reads ? closed : undefined, () => {
      counters.relayed++;
      options.emit({ nonce, kind: "BOUNDARY_FORWARDED", hop, pbTag, baTag });
    });
    if (!result.ok) {
      counters.forwardFailed++;
      forwardFailedByKind[result.kind]++;
      options.emit({ nonce, kind: "BOUNDARY_FORWARD_FAILED", forwardError: result.kind });
      if (result.kind !== "cancelled") sendStatus(res, result.kind === "timeout" ? 504 : 502, "forward_failed");
      return;
    }
    const { response, payload } = result;
    const status = response.statusCode ?? 502;
    counters.forwardResponded++;
    options.emit({ nonce, kind: "BOUNDARY_FORWARD_RESPONDED", status });
    const relayed: Record<string, string | number> = {};
    for (const [name, value] of Object.entries(response.headers)) if (RELAY_RESPONSE_HEADERS.has(name) && typeof value === "string") relayed[name] = value;
    relayed["content-length"] = payload.length;
    if (!res.destroyed && !res.req.socket.destroyed) { res.writeHead(status, relayed); payload.end(res); }
  }

  return {
    listen: () => new Promise<number>((resolve, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => { server.off("error", reject); resolve((server.address() as AddressInfo).port); });
    }),
    drainPrivate: () => pool ? owners.drain() : Promise.resolve(),
    close: () => new Promise<void>((resolve) => {
      server.close(() => {
        clearTimeout(timeout);
        pool?.destroy();
        oneShot.destroy();
        void owners.drain().then(resolve);
      });
      const timeout = setTimeout(() => { for (const socket of sockets) socket.destroy(); }, 1_000);
      timeout.unref();
      server.closeIdleConnections();
    }),
    stats: () => ({
      ...counters, rejectedByReason: { ...rejectedByReason }, forwardFailedByKind: { ...forwardFailedByKind }, replay: guard.stats(),
      ...(admissionStats.signatures && { pbVerified: admissionStats.signatures.own }),
      contentReadsStarted: admissionStats.contentReadsStarted, contentBytesRead: admissionStats.contentBytesRead, clockStepMs: fence.stepMs(), clockStep: fence.stepDetected(),
    }),
  };
}
