import { FORM_CONTENT_TYPE } from "../../../defense/core/semantic-request";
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

export const RECEIPT_HEADER = "x-limitmark-receipt";
export const EARLY_RECEIPT_HEADER = "x-limitmark-early-receipt";
const LOOPBACK = "127.0.0.1";
export const MAX_IN_FLIGHT = 16;
const RESPONSE_DEADLINE_MS = 8_000;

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

type Options = {
  port: number;
  planePort: number;
  tls: Pick<ServerOptions, "ca" | "cert" | "key">;
  ledger: IngressLedger;
  assets: ReadonlySet<string>;
  inquiry?: { origin: string; gatewayFingerprint: string; planeKey: string };
};
/**
 * `admitted` requests were recorded and forwarded to the Plane. The refusals never reach the Plane: `httpRefusals` (malformed, wrong
 * authority, non-GET, CONNECT or a parser error), `busyRefusals` (closing, the in-flight limit or a connection limit) and
 * `evidenceRefusals` (no evidence record could be reserved). `tlsErrors` counts failed handshakes, which carry no request.
 */
export type IngressCounts = { tlsErrors: number; httpRefusals: number; busyRefusals: number; evidenceRefusals: number; admitted: number };

export function createPrivateBrowserIngress({ port, planePort, tls, ledger, assets, inquiry }: Options) {
  for (const value of [port, planePort]) {
    if (!Number.isInteger(value) || value < 1 || value > 65_535) throw new Error("Expected a fixed listener port");
  }
  const authority = LOOPBACK + ":" + port;
  const sockets = new Set<Duplex>();
  const pages = new Set(READ_ONLY_PAGE_TARGETS);
  const counts: IngressCounts = { tlsErrors: 0, httpRefusals: 0, busyRefusals: 0, evidenceRefusals: 0, admitted: 0 };
  const reads = new PrivateReadPool();
  let inFlight = 0;
  let closing = false;
  // The first response on a connection that ends it. Node still parses a request pipelined behind such a response and emits it, but
  // that request's response is never given a socket, so it can neither finish nor close.
  const closedBy = new WeakMap<Duplex, http.ServerResponse>();
  const socketCompletions = new WeakMap<Duplex, Set<() => void>>();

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
  server.maxConnections = 32;
  server.maxRequestsPerSocket = 16;
  server.on("connection", socket => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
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
    // Evaluated before this response can mark the connection, so only an earlier response counts.
    const behind = behindClosing(req, res);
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
    if (closing || inFlight >= MAX_IN_FLIGHT || behind || (!post && !reads.available())) {
      counts.busyRefusals++;
      return empty(res, 503);
    }

    const scenario = post ? "inquiry" : pages.has(target) ? "document" : assets.has(target) ? "static-asset" : "other-read";
    const reserved = ledger.reserve({ lane: "protected", phase: "private-browser", cls: "canary", scenario, journey: null, step: null, method: post ? "POST" : "GET" });
    if (reserved === null) {
      counts.evidenceRefusals++;
      return empty(res, 503);
    }
    const { nonce, receipt } = reserved;
    counts.admitted++;
    const started = performance.now();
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
    // "finish" records delivery to the TLS socket. The receipt allows a
    // separate client to establish what it actually received.
    res.once("finish", () => complete(answer ?? { result: "error" }));
    res.once("close", () => {
      if (!res.writableFinished) complete({ result: "reset" });
    });
    // Queued responses may never emit a terminal event. Share one socket listener across all admitted requests.
    const socket = req.socket;
    let pending = socketCompletions.get(socket);
    if (!pending) {
      const completions = new Set<() => void>();
      pending = completions;
      socketCompletions.set(socket, completions);
      socket.once("close", () => {
        socketCompletions.delete(socket);
        for (const finish of completions) finish();
      });
    }
    const completions = pending;
    completions.add(onSocketClose);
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

    function complete(observed: { result: ClientResultKind; status?: number; outcomeHeader?: string }) {
      if (completed) return;
      completed = true;
      completions.delete(onSocketClose);
      clearTimeout(deadline);
      if (post) req.unpipe(upstream);
      if (!released) upstream.destroy();
      ledger.completed(nonce, { ...observed, latencyMs: performance.now() - started });
      inFlight--;
    }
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
