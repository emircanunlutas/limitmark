import { once } from "node:events";
import { existsSync } from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import next from "next";
import { RequestOwners, serveOwnedResponse } from "../../defense/transport/request-owner";
import { importPublicKey } from "../../defense/core/hop-proof";
import { APP_FINALITY_KINDS, ProducerFinality, parseFence, type FinalityReport } from "../../defense/core/finality";
import { BoundedEventChannel, type AppEvent, type DrainTarget } from "../../defense/core/ledger";
import { readMeasurementTag } from "../../defense/core/semantic-request";
import { OUTCOME_HEADER, type ObReason } from "../../defense/core/types";
import { createAppGuard } from "../../defense/origin/app-guard";
import type { AppControl, AppFinStats, AppInit, AppMessage } from "../../defense/origin/app-protocol";
import { READ_ONLY_PAGE_TARGETS, staticAssetTargets } from "./browser-scope";

import { openInquiryLab, type InquiryLabConfig, type StagingInquiryConfig } from "./protected-inquiry";
import { MUTATION_TARGET } from "../../defense/core/lanes";
import { inFiniteScope } from "../../defense/core/finite-scope";
import { finiteScope } from "./private-browser/finite-profile";
import { finiteReplayPort } from "./private-browser/finite-replay";
import { connectAuthority } from "./private-browser/finite-wire";

/** A fin may carry an evidence-finality fence (defense/core/finality.ts); the reply then carries its report. */
type Control = Exclude<AppControl, { type: "fault" } | { type: "fin" }> | { type: "fin"; fence?: unknown };
type Message = AppMessage | (Extract<AppMessage, { type: "fin_result" }> & { finality: FinalityReport; drainTarget: DrainTarget });


function empty(res: http.ServerResponse, status: number, refused = false): void {
  if (res.destroyed || res.writableEnded) return;
  res.writeHead(status, {
    "cache-control": "private, no-store",
    "content-length": 0,
    connection: "close",
    ...(refused ? { [OUTCOME_HEADER]: "refused" } : {}),
  });
  res.end();
}

async function start(init: AppInit & { inquiry?: InquiryLabConfig | StagingInquiryConfig; finite?: true }, send: (message: Message) => void) {
  const owner = init.finite === true ? connectAuthority("ba") : undefined;
  const profile = owner?.binding.profile;
  if (profile && (!init.inquiry || !("browserOrigin" in init.inquiry) || process.env.LIMITMARK_APP_SLOT
    || init.limits.replayCapacity !== profile.tiers.replayCapacity)) throw new Error("Inconsistent finite app profile");
  const scope = profile && finiteScope(profile.family);
  const inquiry = init.inquiry && await openInquiryLab(init.inquiry);
  if (inquiry) {
    process.env.REQUEST_SUBMISSION_MODE = "demo";
    process.env.ALLOW_DEMO_SUBMISSIONS = "true";
    Reflect.set(globalThis, Symbol.for("limitmark.lab.protectedInquiry"), init.inquiry && "browserOrigin" in init.inquiry ? "staging" : true);
  }
  const targets = new Set([...READ_ONLY_PAGE_TARGETS, ...staticAssetTargets(process.cwd())]);
  const { guard, stats: guardStats } = createAppGuard({
    keyB: importPublicKey(init.publicKeyB), kidB: init.kidB,
    keyP: importPublicKey(init.publicKeyP), kidP: init.kidP,
    appId: init.appId, boundaryId: init.boundaryId,
    ...init.limits,
    ...(owner && { sharedReplay: finiteReplayPort("ba", owner.transport) }),
  });
  const channel = new BoundedEventChannel<AppEvent>({ send }, init.channel);
  // Every event passes the finality bookkeeping first. A request of a fenced evidence segment is refused before any event or execution.
  const finality = new ProducerFinality(APP_FINALITY_KINDS);
  const emit = (event: Omit<AppEvent, "seq" | "t">) => { finality.observe(event); return channel.emit(event); };
  const counters: AppFinStats["counters"] = {
    admitted: 0, refused: 0, executed: 0, stateMutations: 0,
    parserRejected: 0, protocolRefused: 0, refusedByReason: {},
  };
  const served: AppFinStats["served"] = {
    received: 0, completed: 0, aborted: 0, overloaded: 0, activeHighWater: 0, spoofedHeadersSeen: 0,
  };
  const frontend = next({ dev: false, hostname: "127.0.0.1", quiet: true });
  await frontend.prepare();
  const render = frontend.getRequestHandler();
  const owners = new RequestOwners();
  const server = http.createServer({
    maxHeaderSize: 16_384, headersTimeout: 10_000, requestTimeout: 15_000, keepAliveTimeout: 5_000,
    requireHostHeader: false,
    // Next registers an upgrade handler on first use. Keep upgrade requests on
    // the guarded HTTP path even after that handler is registered.
    shouldUpgradeCallback: () => false,
  }, (req, res) => {
    owners.track(handle(req, res).catch(() => failed(res)));
  });
  server.maxConnections = profile?.tiers.appConnections ?? 256;
  server.on("connect", (_req, socket) => { counters.protocolRefused++; socket.destroy(); });
  server.on("checkContinue", refuseExpectation);
  server.on("checkExpectation", refuseExpectation);
  server.on("clientError", (error: NodeJS.ErrnoException, socket) => {
    if (error.code?.startsWith("HPE_") && error.code !== "HPE_INVALID_EOF_STATE") counters.parserRejected++;
    socket.destroy();
  });

  function refuse(res: http.ServerResponse, reason: ObReason, nonce: string | null): void {
    if (nonce !== null && !finality.admit(nonce)) return fenced(res);
    counters.refused++;
    counters.refusedByReason[reason] = (counters.refusedByReason[reason] ?? 0) + 1;
    emit({ kind: "APP_REFUSED", reason, nonce });
    empty(res, reason === "ob.replay_cache_full" ? 503 : 403, true);
  }

  /** A request of a fenced evidence segment: refused before any event, guard counter or execution. */
  function fenced(res: http.ServerResponse): void {
    empty(res, 403, true);
  }

  function refuseExpectation(req: http.IncomingMessage, res: http.ServerResponse): void {
    counters.protocolRefused++;
    refuse(res, "ob.expect_refused", readMeasurementTag(req.rawHeaders));
  }

  function failed(res: http.ServerResponse) {
    if (res.headersSent) res.destroy();
    else empty(res, 500);
  }

  async function handle(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    const decision = await guard(req);
    if (!decision.ok) return refuse(res, decision.reason, decision.nonce);
    const { identity } = decision;
    if (scope && !inFiniteScope(scope, decision.facts.method, decision.facts.url)) {
      return refuse(res, "ob.read_scope_denied", identity.nonce);
    }
    if (!finality.admit(identity.nonce)) return fenced(res);
    counters.admitted++;
    served.received++;
    served.activeHighWater = Math.max(served.activeHighWater, served.received - served.completed - served.aborted);
    // A successful guard has already rejected every unbound input header.
    emit({ ...identity, kind: "APP_ADMITTED", spoofed: 0 });
    await serveOwnedResponse(res, () => execute(req, res, decision), () => failed(res), finished => {
      if (finished) {
        served.completed++;
        emit({ ...identity, kind: "APP_COMPLETED", status: res.statusCode });
      } else {
        served.aborted++;
        emit({ ...identity, kind: "APP_ABORTED" });
      }
    });
  }

  async function execute(req: http.IncomingMessage, res: http.ServerResponse,
    { facts, identity }: Extract<Awaited<ReturnType<typeof guard>>, { ok: true }>) {
    if (inquiry && facts.method === "POST" && facts.url === MUTATION_TARGET) {
      counters.executed++;
      emit({ ...identity, kind: "APP_EXECUTED" });
      const result = await inquiry.submit(facts, identity.baTag, (inquiryId) => {
        counters.stateMutations++;
        emit({ ...identity, kind: "APP_MUTATED", ...(inquiryId && { inquiryId }) });
      });
      if (res.destroyed || req.socket.destroyed) return;
      res.writeHead(result.status, { "content-type": "application/json", "cache-control": "private, no-store" });
      res.end(JSON.stringify(result.body));
      return;
    }
    if (facts.method !== "GET" || !targets.has(facts.url)) return empty(res, 404);

    // Use only verified request facts. The framework never receives proofs,
    // measurement tags or any caller-selected routing headers.
    req.method = facts.method;
    req.url = facts.url;
    req.headers = { host: facts.host, ...(facts.origin === undefined ? {} : { origin: facts.origin }) };
    req.rawHeaders = Object.entries(req.headers).flatMap(([name, value]) => typeof value === "string" ? [name, value] : []);
    counters.executed++;
    emit({ ...identity, kind: "APP_EXECUTED" });
    await render(req, res);
  }

  const appSocket = process.env.LIMITMARK_APP_SOCKET;
  if (appSocket) server.listen(appSocket);
  else server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return {
    port: appSocket ? 0 : (server.address() as AddressInfo).port,
    acknowledge: (received: number) => channel.acknowledge(received),
    async finish(rawFence: unknown) {
      // The fence is applied and reported at the instant the message is handled, and the delivery target is captured in the same
      // synchronous step: the fenced drain then delivers every earlier event first while later activity continues.
      const fence = parseFence(rawFence);
      const report = fence === null ? null : finality.fence(fence);
      const target = report === null ? null : channel.checkpointTarget();
      if (rawFence === undefined) await owners.drain();
      const drained = target === null ? await channel.drain(3_000) : await channel.drainThrough(target, 3_000);
      const stats = { counters, served, guard: guardStats() };
      send(report === null || target === null ? { type: "fin_result", drained, channel: channel.stats(), stats } : { type: "fin_result", drained, channel: channel.stats(), stats, finality: report, drainTarget: target });
    },
    async close() {
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeAllConnections();
      await closed;
      await owners.drain();
      await frontend.close();
      await inquiry?.close();
    },
  };
}

async function main(): Promise<void> {
  if (!process.send || process.env.NODE_ENV !== "production") throw new Error("Expected the private Next app subprocess");
  if ([".env", ".env.local", ".env.production", ".env.production.local"].some((file) => existsSync(file))) {
    throw new Error("Run the private Next app from a credential-free build directory");
  }
  // Node 22 added shouldUpgradeCallback in 22.21.0.
  const [major, minor] = process.versions.node.split(".").map(Number);
  if (major < 22 || (major === 22 && minor < 21) || (major === 23) || (major === 24 && minor < 9)) {
    throw new Error("This private probe requires Node 22.21+, 24.9+, or newer");
  }
  process.on("disconnect", () => process.exit(1));
  const send = (message: Message) => { process.send!(message); };
  const [init] = await once(process, "message") as [AppInit];
  if (init.type !== "init") throw new Error("Expected application guard configuration");
  const app = await start(init, send);
  process.on("message", (control: Control) => {
    if (control.type === "stop") void app.close().then(() => process.exit(0), () => process.exit(1));
    if (control.type === "ack") app.acknowledge(control.received);
    if (control.type === "fin") void app.finish(control.fence).catch(() => process.exit(1));
  });
  send({ type: "ready", port: app.port });
}

void main().catch(() => {
  // Only a fixed message can leave this process on startup failure.
  console.error("Private Next app startup failed");
  process.exit(1);
});
