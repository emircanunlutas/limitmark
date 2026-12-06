import { MUTATION_TARGET } from "../../../defense/core/lanes";
import { FORM_CONTENT_TYPE } from "../../../defense/core/semantic-request";
import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { closeSync, fsyncSync, openSync, readFileSync, writeFileSync } from "node:fs";
import type { IncomingMessage, OutgoingHttpHeaders, ServerResponse } from "node:http";
import { createServer, request, type ServerOptions } from "node:https";
import { resolve } from "node:path";
import { pipeline, type Duplex } from "node:stream";
import { pathToFileURL } from "node:url";
import { L1_LIMITS, RESPONSE_RELAY_HEADERS } from "../../../defense/core/types";
import { RECEIPT_HEADER } from "./ingress";

const LOOPBACK = "127.0.0.1";
const NO_CACHE = "private, no-store";
const MAX_ACTIVE = 12;
const TIMEOUT_MS = 12_000;
const USER = /^[a-zA-Z0-9_-]{1,48}$/;
const TOKEN = /^[a-zA-Z0-9_-]{43}$/; // 32 random bytes, base64url
const RECEIPT = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\.r[1-9]\d*$/;

type TLS = Pick<ServerOptions, "cert" | "key" | "ca">;
type AuditEvent = {
  id: string;
  kind: "visitor_denied" | "visitor_authorized" | "gateway_refused" | "ingress_response" | "upstream_failure" | "delivery_finished" | "delivery_reset";
  visitor?: string;
  status?: number;
  receipt?: string;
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
  ingressPort: number;
  browserTls: TLS;
  ingressTls: TLS;
  credentials: ReadonlyMap<string, Buffer>;
  inquiryOrigin?: string;
  audit: (event: AuditEvent) => void;
}) {
  const { ingressPort, browserTls, ingressTls, credentials, inquiryOrigin, audit } = options;
  if (!Number.isInteger(ingressPort) || ingressPort < 1 || ingressPort > 65535 || !ingressTls.ca) {
    throw new Error("Expected a loopback ingress port and an explicit ingress CA");
  }
  let active = 0;
  let auditHealthy = true;
  // A response that ends its connection. Node still emits requests pipelined behind it, but never gives their responses a socket.
  const closing = new WeakSet<Duplex>();
  // Releases for requests whose response may never get a socket, so they cannot rely on the response's own close event.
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
  function record(event: AuditEvent) {
    if (!auditHealthy) return false;
    try {
      audit(event);
      return true;
    } catch {
      auditHealthy = false;
      console.error("Staging authorization audit unavailable");
      return false;
    }
  }

  function empty(res: ServerResponse, status: number, challenge = false) {
    closing.add(res.req.socket);
    res.writeHead(status, {
      "cache-control": NO_CACHE, "content-length": 0, connection: "close",
      ...(challenge && { "www-authenticate": 'Basic realm="LimitMark staging", charset="UTF-8"' }),
    });
    res.end();
  }

  function handle(req: IncomingMessage, res: ServerResponse) {
    const socket = req.socket;
    // Nothing can be delivered to a request behind a closing response, so none is decided, audited or forwarded.
    if (closing.has(socket)) return;
    if (!res.shouldKeepAlive) closing.add(socket);
    const id = randomUUID();
    const visitor = authenticate(req, credentials);
    if (!visitor) {
      const logged = record({ id, kind: "visitor_denied", status: 401 });
      return empty(res, logged ? 401 : 503, logged);
    }
    if (!record({ id, kind: "visitor_authorized", visitor })) return empty(res, 503);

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
    const refusal = invalid ? 400 : tooLarge ? 413 : forbidden ? 403 : wrongType ? 415
      : !post && req.method !== "GET" ? 405 : active >= MAX_ACTIVE ? 503 : 0;
    if (refusal) {
      const logged = record({ id, kind: "gateway_refused", status: refusal });
      return empty(res, logged ? refusal : 503);
    }

    active++;
    // `settled`: the ingress outcome is known. `answered`: it is being relayed. `done`: the delivery outcome is recorded.
    let settled = false, answered = false, done = false, released = false;
    const left = () => res.destroyed || socket.destroyed;
    function release() {
      if (released) return;
      released = true;
      active--;
      clearTimeout(timer);
      unwatch();
      req.unpipe(upstream);
      upstream.destroy();
    }
    // A visitor who leaves keeps the slot until the ingress outcome is known, so its receipt is still recorded against the visitor.
    function gone() {
      if (answered && !done && !res.writableFinished) {
        done = true;
        record({ id, kind: "delivery_reset" });
      }
      if (settled) release();
    }
    const upstream = request({
      ...ingressTls, hostname: LOOPBACK, port: ingressPort, path: target, method: req.method,
      agent: false, minVersion: "TLSv1.3", rejectUnauthorized: true,
      headers: { host: LOOPBACK + ":" + ingressPort, ...(post && {
        origin: inquiryOrigin, "content-type": FORM_CONTENT_TYPE, "content-length": length![0],
      }) },
    }, response => {
      settled = true;
      const abandoned = left();
      const status = response.statusCode ?? 502;
      const value = response.headers[RECEIPT_HEADER];
      const receipt = typeof value === "string" && RECEIPT.test(value) ? value : undefined;
      const recorded = record({ id, kind: "ingress_response", status, receipt });
      if (recorded && abandoned) record({ id, kind: "delivery_reset" });
      if (!recorded || abandoned) {
        response.destroy();
        if (abandoned) release();
        else empty(res, 503);
        return;
      }
      answered = true;
      const headers: OutgoingHttpHeaders = {};
      for (const name of [...RESPONSE_RELAY_HEADERS, "content-length", RECEIPT_HEADER]) {
        const header = response.headers[name];
        if (typeof header === "string") headers[name] = header;
      }
      headers["cache-control"] = NO_CACHE;
      delete headers.etag;
      delete headers["last-modified"];
      if (!receipt) delete headers[RECEIPT_HEADER];
      res.once("finish", () => {
        if (!done) {
          done = true;
          record({ id, kind: "delivery_finished" });
        }
      });
      res.writeHead(status, headers);
      pipeline(response, res, () => {});
    });
    upstream.once("error", () => {
      if (settled) return;
      settled = true;
      const abandoned = left();
      const logged = record({ id, kind: "upstream_failure", status: 502 });
      if (abandoned) release();
      else empty(res, logged ? 502 : 503);
    });
    const timer = setTimeout(() => {
      upstream.destroy(new Error("Staging ingress deadline"));
      if (answered) res.destroy();
    }, TIMEOUT_MS);
    res.once("close", gone);
    const unwatch = watch(socket, gone);
    if (post) {
      req.once("error", () => upstream.destroy());
      req.pipe(upstream);
    } else upstream.end();
  }

  const server = createServer({
    ...browserTls, minVersion: "TLSv1.2", requestCert: false, maxHeaderSize: 8192, handshakeTimeout: 3000,
    headersTimeout: 5000, requestTimeout: 5000, keepAliveTimeout: 1000, connectionsCheckingInterval: 1000,
  }, handle);
  server.on("checkContinue", handle);
  server.on("checkExpectation", handle);
  server.maxConnections = 48;
  return server;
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
  const fd = openSync(auditFile, "wx", 0o600);
  const server = createStagingGateway({
    ingressPort: Number(ingressPort), browserTls, ingressTls, credentials,
    audit(event) {
      writeFileSync(fd, JSON.stringify({ at: new Date().toISOString(), ...event }) + "\n");
      fsyncSync(fd);
    },
  });
  server.once("close", () => closeSync(fd));
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.once(signal, () => server.close());
  }
  server.listen(Number(port), LOOPBACK, () => console.log("Staging gateway ready"));
}
