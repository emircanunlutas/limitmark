import { FORM_CONTENT_TYPE } from "../../../defense/core/semantic-request";
import { inFiniteScope, type FiniteScope } from "../../../defense/core/finite-scope";
import crypto from "node:crypto";
import { once } from "node:events";
import http from "node:http";
import { receiveRelayBody } from "../../../defense/transport/relay-body";
import { PrivateReadPool } from "../../../defense/transport/private-read-pool";
import https, { type ServerOptions } from "node:https";
import type { TLSSocket } from "node:tls";
import type { Duplex } from "node:stream";
import type { ClientResultKind } from "../../../defense/core/ledger";
import { L1_LIMITS, MUTATION_TARGET, NONCE_HEADER, OUTCOME_HEADER, RESPONSE_RELAY_HEADERS } from "../../../defense/core/types";
import { MAX_RELAYED_ASSET_BYTES, READ_ONLY_PAGE_TARGETS } from "../browser-scope";
import { newNonce } from "../client";
import type { Collector, RequestMeta } from "../collector";
import { FiniteDocuments } from "./finite-documents";
import { finiteConcurrency, snapshotFiniteScope, type FiniteConcurrencyInput } from "./finite-concurrency";

export const RECEIPT_HEADER = "x-limitmark-receipt";
export const EARLY_RECEIPT_HEADER = "x-limitmark-early-receipt";
export const DOCUMENT_REF_HEADER = "x-limitmark-document-ref";
const DOCUMENT_REF = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const LOOPBACK = "127.0.0.1";
export { MAX_IN_FLIGHT } from "./finite-concurrency";
const RESPONSE_DEADLINE_MS = 8_000;
const REQUESTS_PER_SOCKET = 1_000;
const REQUEST_JITTER = REQUESTS_PER_SOCKET / 10;
const MAX_REQUESTS_PER_SOCKET = REQUESTS_PER_SOCKET + REQUEST_JITTER;
const MAX_SOCKET_AGE_MS = 60_000;
const AGE_CLOSE_LEAD_MS = 5_000;
const CLOSE_GRACE_MS = 1_000;

/** Where the ingress records each request it forwards. Admission is refused when no record can be reserved. */
export type IngressLedger = {
  /**
   * Reserves the request's evidence record before dispatch and chooses its correlation id (the continuous ledger puts the evidence
   * segment in it). Returns the id and the client receipt, or null when the request cannot be recorded.
   */
  reserve(meta: RequestMeta): { nonce: string; receipt: string } | null;
  completed(nonce: string, outcome: { result: ClientResultKind; status?: number; outcomeHeader?: string; latencyMs: number }): void;
};

/** The finite run: one collector for the whole run; receipts are `<runId>.<rid>`. */
export function runLedger(collector: Collector, runId: string): IngressLedger {
  return {
    reserve: meta => {
      const nonce = newNonce();
      return collector.sent(nonce, meta) ? { nonce, receipt: runId + "." + collector.recordFor(nonce)!.rid } : null;
    },
    completed: (nonce, outcome) => collector.clientCompleted(nonce, outcome),
  };
}

type DocumentGrant = { step: number; bind: (receipt: string) => boolean };
type Options = {
  concurrency?: FiniteConcurrencyInput;
  finiteScope?: FiniteScope;
  port: number;
  planePort: number;
  tls: Pick<ServerOptions, "ca" | "cert" | "key">;
  ledger: IngressLedger;
  assets: ReadonlySet<string>;
  inquiry?: { origin: string; gatewayFingerprint: string; planeKey: string };
  /** Restrict this listener to GET / from exactly the designated mTLS gateway leaf. */
  documentGatewayFingerprint?: string;
  /** Synchronously consume the gateway's one-use operation permit, even if ledger admission later fails. */
  documentReservation?: (id: string) => DocumentGrant | null;
  finiteDocuments?: FiniteDocuments;
};
/**
 * `admitted` requests were recorded and forwarded to the Plane. The refusals never reach the Plane: `httpRefusals` (malformed, wrong
 * authority, non-GET, CONNECT or a parser error), `busyRefusals` (closing, the in-flight limit or a connection limit) and
 * `evidenceRefusals` (no evidence record could be reserved or bound). `tlsErrors` counts failed handshakes, which carry no request.
 */
export type IngressCounts = { tlsErrors: number; httpRefusals: number; busyRefusals: number; evidenceRefusals: number; admitted: number };

export function createPrivateBrowserIngress(options: Options) {
  const limits = finiteConcurrency(options.concurrency);
  const scope = snapshotFiniteScope(options.finiteScope);
  const { port, planePort, tls, ledger, assets, inquiry, documentGatewayFingerprint, documentReservation } = options;
  const { finiteDocuments } = options;
  if ("documentGatewayFingerprint" in options || "documentReservation" in options || "finiteDocuments" in options) {
    if (inquiry !== undefined) throw new Error("Document and inquiry ingress are mutually exclusive");
    if (typeof documentGatewayFingerprint !== "string" || !/^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$/.test(documentGatewayFingerprint)) {
      throw new Error("Expected a canonical SHA-256 document gateway fingerprint");
    }
    if ("finiteDocuments" in options) {
      if (!(finiteDocuments instanceof FiniteDocuments) || !scope || scope.submit !== undefined || "documentReservation" in options) {
        throw new Error("Invalid finite document reservation");
      }
    } else if (typeof documentReservation !== "function") throw new Error("Expected a document reservation check");
  }
  for (const value of [port, planePort]) {
    if (!Number.isInteger(value) || value < 1 || value > 65_535) throw new Error("Expected a fixed listener port");
  }
  const authority = LOOPBACK + ":" + port;
  const sockets = new Set<Duplex>();
  const pages = new Set(READ_ONLY_PAGE_TARGETS);
  const counts: IngressCounts = { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 };
  const reads = new PrivateReadPool(limits.ingressReadSockets);
  let inFlight = 0;
  let closing = false;
  // The first response on a connection that ends it. Node still parses a request pipelined behind such a response and emits it, but
  // that request's response is never given a socket, so it can neither finish nor close.
  const closedBy = new WeakMap<Duplex, http.ServerResponse>();
  type Connection = {
    remaining: number;
    expires: number;
    draining: boolean;
    pending: Map<http.ServerResponse, () => void>;
  };
  const connections = new WeakMap<Duplex, Connection>();

  function finishDrain(socket: Duplex) {
    if (socket.destroyed) return;
    // A late request clears Node's idle timeout. Bound the wait for the peer's FIN after the last write.
    const cutoff = setTimeout(() => socket.destroy(), CLOSE_GRACE_MS);
    cutoff.unref();
    socket.once("close", () => clearTimeout(cutoff));
    if (!socket.writableEnded) socket.end();
  }

  function drain(socket: Duplex, connection: Connection) {
    if (connection.draining) return;
    connection.draining = true;
    // HTTP/1.1 writes in request order. Closing an earlier response would strand already admitted followers.
    const last = [...connection.pending.keys()].at(-1);
    if (last) last.shouldKeepAlive = false;
    else finishDrain(socket);
  }

  class IngressResponse extends http.ServerResponse {
    constructor(...args: ConstructorParameters<typeof http.ServerResponse>) {
      super(...args);
      const [req] = args;
      // Node creates the response before its HTTP/1.1 Host check, which sends a 400 without emitting request or clientError.
      if (req.httpVersion === "1.1" && req.headers.host === undefined) {
        counts.httpRefusals++;
        // Node's own 400 for this case closes the connection.
        closedBy.set(req.socket, this);
      }
    }
  }

  const server = https.createServer({
    ServerResponse: IngressResponse, requireHostHeader: true,
    ...tls, requestCert: true, rejectUnauthorized: true, minVersion: "TLSv1.3", handshakeTimeout: 3_000,
    maxHeaderSize: 8_192, headersTimeout: 5_000, requestTimeout: 5_000, keepAliveTimeout: 5_000,
    connectionsCheckingInterval: 1_000, shouldUpgradeCallback: () => false,
  }, handle);
  server.maxConnections = limits.ingressConnections;
  // Node's ceiling applies to the whole server. Pick the actual retirement point once per authenticated socket.
  server.maxRequestsPerSocket = MAX_REQUESTS_PER_SOCKET;
  server.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  server.on("secureConnection", socket => {
    const expires = performance.now() + MAX_SOCKET_AGE_MS;
    const remaining = crypto.randomInt(REQUESTS_PER_SOCKET - REQUEST_JITTER, MAX_REQUESTS_PER_SOCKET + 1);
    const connection: Connection = { remaining, expires, draining: false, pending: new Map() };
    connections.set(socket, connection);
    // Stop reuse at the absolute age. Admitted requests retain their original response deadlines.
    const expiry = setTimeout(() => drain(socket, connection), MAX_SOCKET_AGE_MS);
    expiry.unref();
    socket.once("close", () => {
      clearTimeout(expiry);
      connections.delete(socket);
      for (const finish of connection.pending.values()) finish();
    });
  });
  server.on("tlsClientError", () => { counts.tlsErrors++; });
  server.on("drop", () => { counts.busyRefusals++; });
  server.on("dropRequest", () => { counts.busyRefusals++; });
  server.on("checkContinue", (_req, res) => refuse(res, 417));
  server.on("checkExpectation", (_req, res) => refuse(res, 417));
  server.on("connect", (_req, socket) => { counts.httpRefusals++; socket.destroy(); });
  server.on("clientError", (_error, socket) => { counts.httpRefusals++; socket.destroy(); });

  function empty(res: http.ServerResponse, status: number) {
    if (!closedBy.has(res.req.socket)) closedBy.set(res.req.socket, res);
    res.writeHead(status, { "cache-control": "no-store", connection: "close", "content-length": 0 });
    res.end();
  }

  /** True when an earlier response on this connection ends it, so a response to this request could never be written. */
  function behindClosing(req: http.IncomingMessage, res: http.ServerResponse) {
    const owner = closedBy.get(req.socket);
    return owner !== undefined && owner !== res;
  }

  function refuse(res: http.ServerResponse, status: number) {
    counts.httpRefusals++;
    empty(res, status);
  }

  function handle(req: http.IncomingMessage, res: http.ServerResponse) {
    // A delayed timer must never allow a new reservation on an expired connection.
    const connection = connections.get(req.socket);
    if (!connection || connection.draining || performance.now() >= connection.expires) {
      counts.busyRefusals++;
      if (connection) drain(req.socket, connection);
      else req.socket.destroy();
      return;
    }
    // Evaluated before this response can mark the connection, so only an earlier response counts.
    const behind = behindClosing(req, res);
    // Serve the last request normally. Mark its response now so pipelined followers cannot reserve work.
    if (!behind && --connection.remaining === 0) res.shouldKeepAlive = false;
    if (!res.shouldKeepAlive && !closedBy.has(req.socket)) closedBy.set(req.socket, res);
    const target = req.url ?? "";
    const post = inquiry?.origin !== undefined && req.method === "POST" && target === MUTATION_TARGET;
    const length = req.headersDistinct["content-length"];
    const invalid = req.headersDistinct.host?.length !== 1 || req.headers.host !== authority
      || !/^\/(?!\/)[\x21-\x7e]*$/.test(target) || req.headers["transfer-encoding"] !== undefined
      || req.headers.expect !== undefined || req.headers.upgrade !== undefined
      || (post ? length?.length !== 1 || !/^[1-9]\d{0,8}$/.test(length[0]) : length !== undefined);
    const tooLarge = post && Number(length?.[0]) > L1_LIMITS.maxBodyBytes;
    const wrongType = post && (req.headersDistinct["content-type"]?.length !== 1 || req.headers["content-type"] !== FORM_CONTENT_TYPE
      || req.headers["content-encoding"] !== undefined);
    const forbidden = post && (req.headersDistinct.origin?.length !== 1 || req.headers.origin !== inquiry?.origin
      || (req.socket as TLSSocket).getPeerCertificate().fingerprint256 !== inquiry.gatewayFingerprint);
    if (invalid) return refuse(res, 400);
    if (tooLarge) return refuse(res, 413);
    if (forbidden) return refuse(res, 403);
    if (wrongType) return refuse(res, 415);
    if (!post && req.method !== "GET") return refuse(res, 405);
    if (documentGatewayFingerprint !== undefined) {
      const peer = req.socket as TLSSocket;
      if ((target !== "/" && (!finiteDocuments || target !== "/gizlilik")) || !peer.authorized || peer.getProtocol() !== "TLSv1.3"
        || peer.getPeerCertificate()?.fingerprint256 !== documentGatewayFingerprint) return refuse(res, 403);
    }
    if (scope && inquiry) {
      const peer = req.socket as TLSSocket;
      if (!peer.authorized || peer.getProtocol() !== "TLSv1.3"
        || peer.getPeerCertificate()?.fingerprint256 !== inquiry.gatewayFingerprint) return refuse(res, 403);
    }
    if (scope && !inFiniteScope(scope, req.method ?? "", target)) return refuse(res, 403);
    if (closing || inFlight >= limits.ingressInFlight || behind || (!post && !reads.available())) {
      counts.busyRefusals++;
      return empty(res, 503);
    }
    let grant: DocumentGrant | null = null;
    if (documentGatewayFingerprint !== undefined) {
      const refs = req.headersDistinct[DOCUMENT_REF_HEADER];
      if (refs?.length !== 1 || !DOCUMENT_REF.test(refs[0])) return refuse(res, 403);
      try {
        const value = finiteDocuments ? finiteDocuments.reserve(refs[0], target) : documentReservation?.(refs[0]);
        if (!value || typeof value !== "object" || Array.isArray(value) || "then" in value) return refuse(res, 403);
        const { step, bind } = value;
        if (!Number.isInteger(step) || step < 1 || step > (finiteDocuments?.total ?? 512) || typeof bind !== "function") return refuse(res, 403);
        grant = { step, bind: receipt => bind.call(value, receipt) };
      } catch {
        return refuse(res, 403);
      }
    }

    const scenario = post ? "inquiry" : pages.has(target) ? "document" : assets.has(target) ? "static-asset" : "other-read";
    const reserved = ledger.reserve({
      lane: "protected", phase: "private-browser", cls: "canary", scenario,
      journey: grant ? 1 : null, step: grant?.step ?? null, method: post ? "POST" : "GET",
    });
    if (reserved === null) {
      counts.evidenceRefusals++;
      return empty(res, 503);
    }
    const { nonce, receipt } = reserved;
    const started = performance.now();
    if (grant) {
      // A reservation already wrote SENT. Close it exactly once on failure, without publishing the receipt or dispatching.
      let bound = false;
      try { bound = grant.bind(receipt) === true; } catch { /* Deny on any binding error. */ }
      if (!bound) {
        counts.evidenceRefusals++;
        ledger.completed(nonce, { result: "error", latencyMs: performance.now() - started });
        return empty(res, 503);
      }
    }
    counts.admitted++;
    inFlight++;
    let completed = false;
    let answer: { result: ClientResultKind; status: number; outcomeHeader?: string } | undefined;

    // The HTTPS front owns the measurement tag. Caller headers, including any
    // caller-selected identity or forwarding metadata, never cross this hop.
    let released = false;
    const upstream = http.request({
      host: LOOPBACK, port: planePort, method: req.method, path: target, agent: post ? false : reads,
      headers: { host: authority, [NONCE_HEADER]: nonce, ...(post && {
        authorization: "Bearer " + inquiry.planeKey, origin: inquiry.origin,
        "content-type": FORM_CONTENT_TYPE, "content-length": length![0],
      }) },
    }, response => {
      receiveRelayBody(response, MAX_RELAYED_ASSET_BYTES, body => {
        // From this point a pooled socket may already have another owner.
        released = !post;
        if (completed || answer || res.destroyed) return;
        const status = response.statusCode ?? 502;
        const outcome = response.headers[OUTCOME_HEADER];
        answer = { result: "response", status, outcomeHeader: typeof outcome === "string" ? outcome : undefined };
        const headers: http.OutgoingHttpHeaders = { [RECEIPT_HEADER]: receipt, "content-length": body.length };
        // Exactly the Plane's closed relay set: this hop neither adds nor removes a response policy the chain delivers.
        for (const name of RESPONSE_RELAY_HEADERS) {
          const value = response.headers[name];
          if (typeof value === "string") headers[name] = value;
        }
        // Signal close before the gateway's four-second idle timeout could overlap the age limit.
        if (performance.now() >= connection.expires - AGE_CLOSE_LEAD_MS) drain(req.socket, connection);
        res.writeHead(status, headers);
        body.end(res);
      }, () => fail("error"));
    });

    function fail(result: "error" | "timeout") {
      if (completed || answer || res.destroyed) return;
      answer = { result, status: 502 };
      if (!released) upstream.destroy();
      res.setHeader(RECEIPT_HEADER, receipt);
      empty(res, 502);
    }

    const deadline = setTimeout(() => {
      if (answer) res.destroy();
      else fail("timeout");
    }, RESPONSE_DEADLINE_MS);
    const socket = req.socket;
    const complete = (observed: { result: ClientResultKind; status?: number; outcomeHeader?: string }) => {
      if (completed) return;
      completed = true;
      connection.pending.delete(res);
      // Headers may have been sent before expiry. Finish the last write before ending that socket.
      if (connection.draining && !connection.pending.size) finishDrain(socket);
      clearTimeout(deadline);
      if (post) req.unpipe(upstream);
      if (!released) upstream.destroy();
      ledger.completed(nonce, { ...observed, latencyMs: performance.now() - started });
      inFlight--;
    };
    // "finish" records delivery to the TLS socket. The receipt allows a
    // separate client to establish what it actually received.
    res.once("finish", () => complete(answer ?? { result: "error" }));
    res.once("close", () => {
      if (!res.writableFinished) complete({ result: "reset" });
    });
    // Queued responses may never emit a terminal event. Share one socket listener across all admitted requests.
    connection.pending.set(res, onSocketClose);
    function onSocketClose() {
      if (!res.writableFinished) complete({ result: "reset" });
    }
    // Advertise a reservation only to an opted-in mTLS caller, after the
    // Plane has opened its evidence stream. This is never a final response.
    if (!post && req.headers[EARLY_RECEIPT_HEADER] === "1") {
      upstream.once("information", info => {
        if (info.statusCode === 102 && !completed && !answer && !res.destroyed && !socket.destroyed) {
          res.writeEarlyHints({ link: "</>; rel=canonical", [RECEIPT_HEADER]: receipt });
        }
      });
    }
    upstream.once("error", () => fail("error"));
    if (post) {
      req.once("error", () => upstream.destroy());
      req.pipe(upstream);
    } else upstream.end();
  }

  return {
    async listen() {
      server.listen(port, LOOPBACK);
      await once(server, "listening");
    },
    async close() {
      closing = true;
      const cutoff = setTimeout(() => {
        for (const socket of sockets) socket.destroy();
      }, RESPONSE_DEADLINE_MS + 500);
      try {
        await new Promise<void>(resolve => server.close(() => resolve()));
      } finally {
        clearTimeout(cutoff);
        reads.destroy();
      }
    },
    counts: () => ({ ...counts }),
    /** Requests admitted and not yet completed at the TLS socket. */
    inFlight: () => inFlight,
  };
}
