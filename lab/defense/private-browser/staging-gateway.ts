import { FORM_CONTENT_TYPE } from "../../../defense/core/semantic-request";
import { isFormRoute } from "../../../defense/core/enrollment";
import { inFiniteScope, type FiniteScope } from "../../../defense/core/finite-scope";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { channel } from "node:diagnostics_channel";
import type { IncomingMessage, OutgoingHttpHeaders, ServerResponse } from "node:http";
import { Agent, createServer, request, type ServerOptions } from "node:https";
import { Socket } from "node:net";
import { resolve } from "node:path";
import { pipeline, type Duplex } from "node:stream";
import { createSecureContext } from "node:tls";
import { pathToFileURL } from "node:url";
import { L1_LIMITS, MUTATION_TARGET, RESPONSE_RELAY_HEADERS } from "../../../defense/core/types";
import { receiveRelayBody, type RelayBody } from "../../../defense/transport/relay-body";
import { MAX_RELAYED_ASSET_BYTES } from "../browser-scope";
import { finiteConcurrency, snapshotFiniteScope, type FiniteConcurrencyInput } from "./finite-concurrency";
import { DOCUMENT_REF_HEADER, EARLY_RECEIPT_HEADER, RECEIPT_HEADER } from "./ingress";
import { DocumentPermits } from "./document-permits";
import { FiniteDocuments } from "./finite-documents";
import { encodeReadAudit, openGatewayAudit } from "./gateway-audit-writer";

const auditState = channel("limitmark.gateway.audit.state");

const LOOPBACK = "127.0.0.1";
const NO_CACHE = "private, no-store";
const WAIT_MS = 500;
const KEEP_ALIVE_MS = 5_000;
const TIMEOUT_MS = 12_000;
const USER = /^[a-zA-Z0-9_-]{1,48}$/;
const TOKEN = /^[a-zA-Z0-9_-]{43}$/; // 32 random bytes, base64url
const RECEIPT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.r[1-9]\d*$/;

type TLS = Pick<ServerOptions, "cert" | "key" | "ca">;
type AdmissionRefusal = "shutdown" | "post-busy" | "socket-busy" | "queue-full" | "visitor-wait-limit" | "queue-deadline" | "finite-scope";
// Why a waiting read ended without dispatch: its connection closed, or an earlier failed response on it is closing it.
type Cancellation = "connection-closed" | "earlier-response-failed";
export type AuditEvent = {
  id: string;
  kind: "visitor_denied" | "visitor_authorized" | "gateway_refused" | "gateway_queued" | "gateway_cancelled"
    | "ingress_response" | "upstream_failure" | "delivery_finished" | "delivery_reset";
  visitor?: string;
  status?: number;
  receipt?: string;
  admissionRefusal?: AdmissionRefusal;
  cancellation?: Cancellation;
};

export function visitorCredentials(raw: string) {
  const entries = Object.entries(JSON.parse(raw) as Record<string, unknown>);
  if (!entries.length) throw new Error("Expected staging visitor credentials");
  return new Map(entries.map(([visitor, digest]) => {
    if (!USER.test(visitor) || typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest)) {
      throw new Error("Invalid staging visitor credential");
    }
    return [visitor, Buffer.from(digest, "hex")];
  }));
}

function authenticate(req: IncomingMessage, credentials: ReadonlyMap<string, Buffer>) {
  const header = req.headersDistinct.authorization;
  const encoded = header?.length === 1 ? /^Basic ([A-Za-z0-9+/]{1,128}={0,2})$/i.exec(header[0])?.[1] : undefined;
  if (!encoded) return;
  const [visitor, token, extra] = Buffer.from(encoded, "base64").toString("utf8").split(":");
  if (!USER.test(visitor) || !TOKEN.test(token ?? "") || extra !== undefined) return;
  const digest = createHash("sha256").update(token).digest();
  const expected = credentials.get(visitor);
  if (timingSafeEqual(expected ?? Buffer.alloc(32), digest) && expected) return visitor;
}

export function createStagingGateway(options: {
  concurrency?: FiniteConcurrencyInput;
  finiteScope?: FiniteScope;
  /** Finite inquiry only. The owner must confirm the disposition of this exact render. */
  beforeFormRelease?: (receipt: string) => Promise<void>;
  ingressPort: number;
  browserTls: TLS;
  ingressTls: TLS;
  credentials: ReadonlyMap<string, Buffer>;
  inquiryOrigin?: string;
  documents?: DocumentPermits;
  finiteDocuments?: FiniteDocuments;
  audit: (event: AuditEvent) => void | Promise<void>;
  observe?: (sample: { tokens: number; active: number; waiting: number }) => void;
}) {
  const { ingressPort, browserTls, ingressTls, credentials, inquiryOrigin, audit, beforeFormRelease } = options;
  const documents = options.finiteDocuments ?? options.documents;
  const limits = finiteConcurrency(options.concurrency);
  const scope = snapshotFiniteScope(options.finiteScope);
  if (beforeFormRelease !== undefined && (typeof beforeFormRelease !== "function" || documents !== undefined)) {
    throw new Error("Invalid form release barrier");
  }
  if (("documents" in options || "finiteDocuments" in options) && (
    ("documents" in options && (!(options.documents instanceof DocumentPermits) || "finiteDocuments" in options))
    || ("finiteDocuments" in options && (!(options.finiteDocuments instanceof FiniteDocuments) || !scope || scope.submit !== undefined))
    || !documents || inquiryOrigin !== undefined || credentials.size !== 1
    || credentials.get(documents.visitor)?.length !== 32 || !documents.live())) {
    throw new Error("Expected an isolated document window for one visitor");
  }
  const { ca, cert, key } = ingressTls;
  if (!Number.isInteger(ingressPort) || ingressPort < 1 || ingressPort > 65535 || !ca) {
    throw new Error("Expected a loopback ingress port and an explicit ingress CA");
  }
  // One private configuration for this gateway's fixed peer and credential generation.
  // Each new socket still performs its own verified handshake.
  const ingressAgent = new Agent({
    secureContext: createSecureContext({ ca, cert, key, minVersion: "TLSv1.3" }),
    rejectUnauthorized: true,
    keepAlive: true, maxSockets: limits.gatewayMtlsSockets, maxFreeSockets: Math.min(12, limits.gatewayMtlsSockets), timeout: 4_000,
    // New connections must present the gateway leaf, including after a pooled connection retires.
    maxCachedSessions: 0,
  });
  let active = 0;
  let tokens = 0;
  let auditHealthy = true;
  let pumping = false;
  const drained = new Set<() => void>();
  type Waiting = { visitor: string; ready: boolean; start: () => void; cancel: (reason: Cancellation) => void };
  type Decision = { req: IncomingMessage; res: ServerResponse };
  type SocketState = { busy: boolean; paused: boolean; pending: Decision[] };
  const waiting = new Map<Duplex, Waiting>();
  const sockets = new Map<Duplex, SocketState>();
  const closing = new WeakMap<Duplex, number>();
  const dropped = new WeakMap<Duplex, number>();
  const responseOrder = new WeakMap<ServerResponse, number>();
  let requestOrder = 0;
  let denial: { address: string; port: number } | undefined;

  function closeAfter(res: ServerResponse) {
    const socket = res.req.socket;
    const order = responseOrder.get(res)!;
    closing.set(socket, Math.min(closing.get(socket) ?? order, order));
  }

  function earlierResponseCloses(res: ServerResponse) {
    const order = closing.get(res.req.socket);
    return order !== undefined && order < responseOrder.get(res)!;
  }
  const watching = new WeakMap<Duplex, Set<() => void>>();
  function watch(socket: Duplex, gone: () => void) {
    let gones = watching.get(socket);
    if (!gones) {
      const set = (gones = new Set<() => void>());
      watching.set(socket, set);
      socket.once("close", () => { watching.delete(socket); for (const fn of set) fn(); });
    }
    gones.add(gone);
    return () => gones.delete(gone);
  }

  function report() {
    if (!options.observe && !auditState.hasSubscribers) return;
    const sample = { tokens, active, waiting: waiting.size };
    options.observe?.(sample);
    if (auditState.hasSubscribers) auditState.publish(sample);
  }

  function record(event: AuditEvent, next: (ok: boolean) => void) {
    if (documents) {
      if (event.kind === "visitor_denied") documents.fail("authorization");
      if (event.kind === "gateway_refused" || event.kind === "gateway_cancelled" || event.kind === "delivery_reset"
        || event.kind === "upstream_failure" || (event.kind === "ingress_response" && (event.status !== 200 || !event.receipt))) {
        documents.fail("transport");
      }
    }
    if (!auditHealthy) return next(false);
    function failed() {
      if (auditHealthy) console.error("Staging authorization audit unavailable");
      auditHealthy = false;
      documents?.fail("audit");
      next(false);
    }
    let pending: void | Promise<void>;
    try {
      pending = audit(event);
    } catch {
      return failed();
    }
    if (pending) void pending.then(() => next(auditHealthy), failed);
    else next(true);
  }

  function empty(res: ServerResponse, status: number, challenge = false) {
    closeAfter(res);
    if (res.destroyed || res.req.socket.destroyed) return;
    res.writeHead(status, {
      "cache-control": NO_CACHE, "content-length": 0, connection: "close",
      ...(challenge && { "www-authenticate": 'Basic realm="LimitMark staging", charset="UTF-8"' }),
      ...(status === 503 && { "retry-after": "1" }),
    });
    res.end();
  }

  function pumpWaiting() {
    while (active < limits.gatewayActive && waiting.size) {
      const next = waiting.values().next().value!;
      if (!next.ready) return;
      next.start();
    }
  }

  function pumpDecisions() {
    if (pumping) return;
    pumping = true;
    queueMicrotask(() => {
      pumping = false;
      for (const [socket, state] of sockets) {
        if (closing.has(socket)) state.pending.length = 0;
        if (state.busy || socket.destroyed) continue;
        if (state.pending.length && tokens < limits.gatewayTokens) {
          const { req, res } = state.pending.shift()!;
          beginDecision(req, res, state);
        }
        if (state.paused && !state.busy && !state.pending.length) {
          state.paused = false;
          socket.resume();
        }
      }
    });
  }

  function handle(req: IncomingMessage, res: ServerResponse) {
    const socket = req.socket;
    if (documents && (!documents.charge() || closing.has(socket) || socket.destroyed)) {
      documents.fail("transport");
      socket.destroy();
      return;
    }
    if (socket.destroyed) return;
    // Node resumes the socket after every parsed request, so pause() cannot hold pipelined requests unparsed.
    // Undecided requests are never recorded; ending a connection that pipelines past the bound keeps what is
    // parsed and retained per socket bounded while a record is pending.
    if (closing.has(socket)) {
      const count = (dropped.get(socket) ?? 0) + 1;
      dropped.set(socket, count);
      if (count > limits.gatewayPipelined) socket.destroy();
      return;
    }
    responseOrder.set(res, ++requestOrder);
    let state = sockets.get(socket);
    if (!state) {
      state = { busy: false, paused: false, pending: [] };
      sockets.set(socket, state);
      const tracked = state;
      watch(socket, () => {
        if (tracked.pending.length) documents?.fail("transport");
        sockets.delete(socket);
        tracked.pending.length = 0;
      });
    }
    // The relay installs its own error handler once a body is being forwarded.
    req.on("error", () => {});
    if (!state.busy && !state.pending.length && tokens < limits.gatewayTokens) {
      beginDecision(req, res, state);
    } else if (state.pending.length >= limits.gatewayPipelined) {
      documents?.fail("transport");
      socket.destroy();
    } else {
      // Keep the parsed batch in order; it is decided one request at a time.
      state.pending.push({ req, res });
      if (!state.paused) {
        state.paused = true;
        socket.pause();
      }
    }
  }

  function beginDecision(req: IncomingMessage, res: ServerResponse, state: SocketState) {
    const socket = req.socket;
    state.busy = true;
    tokens++;
    report();
    if (!state.paused) {
      state.paused = true;
      socket.pause();
    }
    if (!res.shouldKeepAlive) closeAfter(res);
    let returned = false;
    function releaseToken() {
      if (returned) return;
      returned = true;
      tokens--;
      report();
      if (!tokens) {
        for (const resolve of drained) resolve();
        drained.clear();
      }
      pumpDecisions();
    }
    function decisionMade() {
      state.busy = false;
      pumpDecisions();
    }

    const visitor = authenticate(req, credentials);
    const operation = documents?.take(req, visitor);
    const id = operation ?? randomUUID();
    if (!visitor || (documents && !operation)) {
      closeAfter(res);
      // Revoke first. Only this connection may drain its durable denial, with no further reads.
      if (documents && !documents.signal.aborted && socket.remoteAddress && socket.remotePort) {
        denial = { address: socket.remoteAddress, port: socket.remotePort };
        socket.setTimeout(TIMEOUT_MS, () => socket.destroy());
      }
      record({ id, kind: "visitor_denied", status: 401 }, ok => {
        empty(res, ok ? 401 : 503, ok);
        releaseToken();
      });
      return decisionMade();
    }
    record({ id, kind: "visitor_authorized", visitor }, ok => {
      if (!ok) {
        empty(res, 503);
        releaseToken();
      } else if (socket.destroyed || res.destroyed || req.aborted) {
        record({ id, kind: "gateway_cancelled", cancellation: "connection-closed" }, releaseToken);
      } else if (earlierResponseCloses(res)) {
        record({ id, kind: "gateway_cancelled", cancellation: "earlier-response-failed" }, releaseToken);
      } else admit(visitor);
      decisionMade();
    });

    function admit(visitor: string) {
      const target = req.url ?? "";
      const post = inquiryOrigin !== undefined && req.method === "POST" && target === MUTATION_TARGET;
      const length = req.headersDistinct["content-length"];
      const invalid = req.headersDistinct.host?.length !== 1 || req.headers.host !== LOOPBACK + ":" + req.socket.localPort
        || !/^\/(?!\/)[\x21-\x7e]*$/.test(target) || req.headers["transfer-encoding"] !== undefined
        || req.headers.expect !== undefined || req.headers.upgrade !== undefined
        || (post ? length?.length !== 1 || !/^[1-9]\d{0,8}$/.test(length[0]) : length !== undefined);
      const tooLarge = post && Number(length?.[0]) > L1_LIMITS.maxBodyBytes;
      const wrongType = post && (req.headersDistinct["content-type"]?.length !== 1 || req.headers["content-type"] !== FORM_CONTENT_TYPE
        || req.headers["content-encoding"] !== undefined);
      const forbidden = post && (req.headersDistinct.origin?.length !== 1 || req.headers.origin !== inquiryOrigin);
      const refusal = invalid ? 400 : tooLarge ? 413 : forbidden ? 403 : wrongType ? 415 : !post && req.method !== "GET" ? 405 : 0;
      if (refusal) return refuse(refusal);
      if (scope && !inFiniteScope(scope, req.method ?? "", target)) return refuse(403, "finite-scope");
      if (!server.listening) return refuse(503, "shutdown");
      const dispatch = () => {
        // This is after the durable authorization and any queue ACK, even for a delayed waiter.
        if (documents && !documents.dispatch(id)) return refuse(503, "shutdown");
        relay(req, res, id, target, post, length?.[0], releaseToken);
      };
      if (active < limits.gatewayActive && (post ? !waiting.has(socket) : !waiting.size)) return dispatch();
      if (post) return refuse(503, "post-busy");
      if (waiting.has(socket)) return refuse(503, "socket-busy");
      if (waiting.size >= limits.gatewayWaiting) return refuse(503, "queue-full");
      if ([...waiting.values()].filter(entry => entry.visitor === visitor).length >= limits.gatewayWaitingPerVisitor) {
        return refuse(503, "visitor-wait-limit");
      }
      const deadline = performance.now() + WAIT_MS;
      let finishAfterAck: (() => void) | undefined;
      let finished = false;
      const entry: Waiting = {
        visitor, ready: false, start: () => finishWaiting(true), cancel: reason => finishWaiting(false, reason),
      };
      const expiry = setTimeout(() => finishWaiting(false), WAIT_MS);
      const unwatch = watch(socket, () => entry.cancel("connection-closed"));
      waiting.set(socket, entry);
      report();
      record({ id, kind: "gateway_queued" }, ok => {
        entry.ready = true;
        if (!ok) {
          remove();
          empty(res, 503);
          releaseToken();
        } else finishAfterAck?.();
        pumpWaiting();
      });

      function remove() {
        if (waiting.get(socket) === entry) waiting.delete(socket);
        clearTimeout(expiry);
        unwatch();
        report();
      }

      function finishWaiting(admit: boolean, cancelled?: Cancellation) {
        if (finished) return;
        finished = true;
        remove();
        finishAfterAck = () => {
          if (cancelled || res.destroyed || socket.destroyed) {
            record({ id, kind: "gateway_cancelled", cancellation: cancelled ?? "connection-closed" }, releaseToken);
          } else if (earlierResponseCloses(res)) {
            record({ id, kind: "gateway_cancelled", cancellation: "earlier-response-failed" }, releaseToken);
          } else if (!server.listening) {
            refuse(503, "shutdown");
          } else if (!auditHealthy) {
            empty(res, 503);
            releaseToken();
          } else if (!admit || performance.now() >= deadline) {
            refuse(503, "queue-deadline");
          } else dispatch();
        };
        if (entry.ready) finishAfterAck();
        else {
          // The relative reply order is already committed if this waiter expired.
          if (!cancelled) closeAfter(res);
          pumpWaiting();
        }
      }
    }

    function refuse(status: number, admissionRefusal?: AdmissionRefusal) {
      closeAfter(res);
      record({ id, kind: "gateway_refused", status, ...(admissionRefusal && { admissionRefusal }) }, ok => {
        empty(res, ok ? status : 503);
        releaseToken();
      });
    }
  }

  function relay(req: IncomingMessage, res: ServerResponse, id: string, target: string, post: boolean,
    length: string | undefined, releaseToken: () => void) {
    const socket = req.socket;
    active++;
    report();
    let settled = false;
    let streaming = false;
    let terminal = false;
    let released = false;
    let releaseOnGone = false;
    let expired = false;
    let upstreamBroken = false;
    let ingressResponse: IncomingMessage | undefined;
    let reservation: string | undefined;
    const formBarrier = beforeFormRelease && isFormRoute(req.method ?? "", target)
      ? { wait: beforeFormRelease, deadline: performance.now() + TIMEOUT_MS } : undefined;
    let cancelForm: (() => void) | undefined;
    const left = () => res.destroyed || socket.destroyed;

    function abortUpstream(error?: Error) {
      // Do not destroy a socket that may already belong to another request.
      if (!upstream.writableFinished || !ingressResponse?.complete || !ingressResponse.readableEnded) upstream.destroy(error);
    }
    function release() {
      if (released) return;
      released = true;
      active--;
      clearTimeout(timer);
      unwatch();
      if (post) req.unpipe(upstream);
      abortUpstream();
      releaseToken();
      pumpWaiting();
    }
    function delivery(kind: "delivery_finished" | "delivery_reset", then = release) {
      if (terminal) return;
      terminal = true;
      clearTimeout(timer);
      record({ id, kind }, then);
    }
    function gone() {
      cancelForm?.();
      if (releaseOnGone) release();
      else if (streaming && !res.writableFinished) delivery("delivery_reset");
      else if (!settled && reservation && !expired) {
        // A reservation ties this dispatch to the ingress record even if no
        // final headers exist. Keep the token until the reset is durable.
        settled = terminal = true;
        clearTimeout(timer);
        upstream.destroy();
        record({ id, kind: "delivery_reset", receipt: reservation }, release);
      }
    }
    function failDelivery(status: number) {
      closeAfter(res);
      waiting.get(socket)?.cancel("earlier-response-failed");
      if (left()) return release();
      releaseOnGone = true;
      res.once("finish", release);
      empty(res, status);
    }
    const upstream = request({
      hostname: LOOPBACK, port: ingressPort, path: target, method: req.method, agent: ingressAgent,
      headers: { host: LOOPBACK + ":" + ingressPort, ...(documents && { [DOCUMENT_REF_HEADER]: id }),
        ...(!post && { [EARLY_RECEIPT_HEADER]: "1" }), ...(post && {
        origin: inquiryOrigin, "content-type": FORM_CONTENT_TYPE, "content-length": length,
      }) },
    }, response => {
      if (settled) { response.destroy(); return; }
      ingressResponse = response;
      settled = true;
      response.once("error", () => {
        upstreamBroken = true;
        if (!streaming) closeAfter(res);
      });
      const status = response.statusCode ?? 502;
      const value = response.headers[RECEIPT_HEADER];
      const receipt = typeof value === "string" && RECEIPT.test(value) ? value : undefined;
      if (reservation && receipt !== reservation) {
        response.destroy();
        closeAfter(res);
        return record({ id, kind: "upstream_failure", status: 502, receipt: reservation }, ok => failDelivery(ok ? 502 : 503));
      }
      if (documents && documents.receipt(id) !== receipt) {
        response.destroy();
        return record({ id, kind: "upstream_failure", status: 502, receipt: documents.receipt(id) }, () => failDelivery(502));
      }
      const barrier = status === 200 ? formBarrier : undefined;
      if (barrier && (!receipt || response.headersDistinct[RECEIPT_HEADER]?.length !== 1)) {
        response.destroy();
        closeAfter(res);
        return record({ id, kind: "upstream_failure", status: 502 }, ok => failDelivery(ok ? 502 : 503));
      }
      // Drain the bounded render immediately. Waiting on its enrollment before
      // draining can deadlock a producer whose delivery triggers enrollment.
      const form = barrier && receipt ? {
        body: new Promise<RelayBody | null>(resolve => {
          receiveRelayBody(response, MAX_RELAYED_ASSET_BYTES, resolve, () => resolve(null));
        }),
        wait: () => barrier.wait(receipt),
        deadline: barrier.deadline,
      } : undefined;
      record({ id, kind: "ingress_response", status, receipt }, ok => {
        if (!ok) {
          if (form) abortUpstream();
          else response.destroy();
          return failDelivery(503);
        }
        if (left() || expired || upstreamBroken || response.aborted || (!form && response.destroyed)) {
          if (!left() && !expired) closeAfter(res);
          if (form) abortUpstream();
          else response.destroy();
          return delivery("delivery_reset", () => {
            if (left() || expired) release();
            else failDelivery(auditHealthy ? 502 : 503);
          });
        }
        const headers: OutgoingHttpHeaders = {};
        for (const name of [...RESPONSE_RELAY_HEADERS, "content-length", RECEIPT_HEADER]) {
          const header = response.headers[name];
          if (typeof header === "string") headers[name] = header;
        }
        headers["cache-control"] = NO_CACHE;
        delete headers.etag;
        delete headers["last-modified"];
        if (!receipt) delete headers[RECEIPT_HEADER];
        streaming = true;
        res.once("finish", () => delivery("delivery_finished"));
        if (form) {
          const blocked = () => terminal || released || expired || left() || upstreamBroken || !auditHealthy
            || earlierResponseCloses(res) || performance.now() >= form.deadline;
          const reset = () => {
            if (terminal || released) return;
            closeAfter(res);
            abortUpstream();
            delivery("delivery_reset", () => {
              if (left() || expired) release();
              else failDelivery(auditHealthy ? 502 : 503);
            });
          };
          // A close (including the existing response deadline) frees the body
          // even if the owner cannot answer. Never allow a late grant to send it.
          const send = async () => {
            const body = await form.body;
            if (!body || blocked()) return reset();
            const closed = new Promise<false>(resolve => { cancelForm = () => resolve(false); });
            try {
              const grant = form.wait();
              if (!(grant instanceof Promise) || await Promise.race([grant, closed]) !== undefined || blocked()) return reset();
            } finally { cancelForm = undefined; }
            res.writeHead(status, { ...headers, "content-length": body.length });
            body.end(res);
          };
          void send().catch(reset);
          return;
        }
        if (documents) {
          // Keep the visitor's integrity barrier. Invalid documents never stream to the caller.
          const reset = () => {
            documents.fail("response");
            response.destroy();
            delivery("delivery_reset");
          };
          if (status !== 200 || !receipt || response.headersDistinct[RECEIPT_HEADER]?.length !== 1
            || !/^text\/html(?:;\s*charset=utf-8)?$/i.test(response.headers["content-type"] ?? "")
            || response.headers.location !== undefined) return reset();
          const expected = documents instanceof FiniteDocuments ? documents.bytes(id) : documents.expectedBody.bytes;
          return receiveRelayBody(response, expected, body => {
            if (left() || expired || !documents.accepts(id, receipt, body.contiguous())) return reset();
            res.writeHead(200, { ...headers, "content-length": body.length });
            body.end(res);
          }, reset);
        }
        res.writeHead(status, headers);
        pipeline(response, res, () => {});
      });
    });
    if (!post) upstream.once("information", info => {
      const value = info.headers[RECEIPT_HEADER];
      if (!settled && info.statusCode === 103 && typeof value === "string" && RECEIPT.test(value)) {
        reservation = value;
        if (left()) gone();
      }
    });
    upstream.once("error", () => {
      if (settled) return;
      settled = true;
      closeAfter(res);
      const issued = documents?.receipt(id) ?? reservation;
      record({ id, kind: "upstream_failure", status: 502, ...(issued && { receipt: issued }) }, ok => failDelivery(ok ? 502 : 503));
    });
    const timer = setTimeout(() => {
      expired = true;
      cancelForm?.();
      abortUpstream(new Error("Staging ingress deadline"));
      if (ingressResponse) res.destroy();
    }, TIMEOUT_MS);
    res.once("close", gone);
    const unwatch = watch(socket, gone);
    if (post) {
      req.once("error", abortUpstream);
      req.pipe(upstream);
    } else upstream.end();
  }

  const server = createServer({
    ...browserTls, minVersion: documents ? "TLSv1.3" : "TLSv1.2", requestCert: false, maxHeaderSize: 8192, handshakeTimeout: 3000,
    ...(documents && { requireHostHeader: false }), // Count missing Host as a denial in handle().
    headersTimeout: 5000, requestTimeout: 5000, keepAliveTimeout: KEEP_ALIVE_MS, connectionsCheckingInterval: 1000,
  }, handle);
  server.on("checkContinue", handle);
  server.on("checkExpectation", handle);
  server.maxConnections = limits.gatewayConnections;
  if (documents) {
    const connections = new Set<Duplex>();
    const cut = () => {
      if (server.listening) server.close();
      for (const socket of connections) {
        if (denial && socket instanceof Socket && socket.remoteAddress === denial.address && socket.remotePort === denial.port) continue;
        socket.destroy();
      }
      ingressAgent.destroy();
    };
    server.on("connection", socket => {
      if (!documents.live()) { socket.destroy(); return; }
      connections.add(socket);
      socket.once("close", () => connections.delete(socket));
    });
    documents.signal.addEventListener("abort", cut, { once: true });
    server.on("listening", () => { if (!documents.live()) cut(); });
    server.on("error", () => documents.fail("transport"));
    server.on("drop", () => documents.fail("budget"));
    server.on("tlsClientError", () => documents.fail("transport"));
    server.on("clientError", (_error, socket) => { documents.fail("transport"); socket.destroy(); });
    server.on("connect", (_req, socket) => { documents.fail("transport"); socket.destroy(); });
    server.on("upgrade", (_req, socket) => { documents.fail("transport"); socket.destroy(); });
  }
  const drainAudit = () => tokens ? new Promise<void>(resolve => { drained.add(resolve); }) : Promise.resolve();
  server.once("close", () => { void drainAudit().then(() => ingressAgent.destroy()); });
  return Object.assign(server, { drainAudit, auditHealthy: () => auditHealthy });
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const [port, ingressPort, tlsDir, visitorsFile, auditFile, ...extra] = process.argv.slice(2);
  if (!port || !ingressPort || !tlsDir || !visitorsFile || !auditFile || extra.length) {
    throw new Error("Usage: staging-gateway.ts PORT INGRESS_PORT TLS_DIRECTORY VISITOR_DIGESTS NEW_AUDIT_FILE");
  }
  if (!/^[1-9]\d{0,4}$/.test(port) || Number(port) > 65535 || Number(port) === Number(ingressPort)) {
    throw new Error("Expected a distinct browser loopback port");
  }
  const tls = (name: string) => readFileSync(resolve(tlsDir, name));
  const credentials = visitorCredentials(readFileSync(visitorsFile, "utf8"));
  const browserTls = { cert: tls("browser.crt"), key: tls("browser.key") };
  const ingressTls = { ca: tls("ingress-ca.crt"), cert: tls("gateway.crt"), key: tls("gateway.key") };
  const writer = openGatewayAudit(auditFile, encodeReadAudit, {
    onFailure(reason) {
      console.error("Gateway audit incomplete: " + (reason === "deadline" ? "acknowledgement deadline, durability unknown" : reason));
      process.exitCode = 1;
    },
  });
  const server = createStagingGateway({
    ingressPort: Number(ingressPort), browserTls, ingressTls, credentials, audit: writer.append,
  });
  // listen() resolves its host asynchronously, so a stop signal can arrive before the listener exists.
  // Remember it and close as soon as the listener is up, instead of serving until SIGKILL.
  let stopRequested = false;
  const stop = () => {
    stopRequested = true;
    if (server.listening) server.close();
  };
  async function closeAudit() {
    try {
      await server.drainAudit();
      await writer.close();
    } finally {
      process.off("SIGINT", stop);
      process.off("SIGTERM", stop);
    }
  }
  server.once("close", () => { void closeAudit().catch(() => { process.exitCode = 1; }); });
  server.on("error", () => {
    console.error("Staging gateway listener failed");
    process.exitCode = 1;
    server.close();
  });
  process.on("SIGINT", stop);
  process.on("SIGTERM", stop);
  server.listen(Number(port), LOOPBACK, () => {
    if (stopRequested) server.close();
    else console.log("Staging gateway ready");
  });
}
