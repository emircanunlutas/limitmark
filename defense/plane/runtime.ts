/**
 * Slice 3 plane runtime: the composition shared by the normal Slice-3 entry (`main-l2.ts`) and the harness-only collapse entry
 * (`lab/defense/collapse/plane-collapse-main.ts`). The legacy Slice-1/2 entry (`main.ts`) is NOT touched and does not use this file.
 *
 *   L1 (shape gate + semantic gate)  ->  L2 (journey lanes, ALWAYS present)  ->  canonicalization  ->  PB issuance  ->  Boundary
 *
 * `startPlane(deps)` takes optional INJECTED dependencies. The normal entry passes none. The injection seams are the only way a harness
 * can add a fault wrapper or a verdict override; nothing in this file implements either, and nothing here reads an environment variable,
 * a file or a request to decide whether to. Control messages handled here: init | ack | fin | stop. Unknown messages are ignored, so a
 * harness entry can register its own listener for its own message types without this file knowing they exist.
 */
import { randomBytes } from "node:crypto";
import { monitorEventLoopDelay } from "node:perf_hooks";
import { BoundedEventChannel } from "../core/ledger";
import { PLANE_FINALITY_KINDS, ProducerFinality, parseFence } from "../core/finality";
import { JourneyLanes } from "../core/lanes";
import type { VerdictOverridePort } from "../core/override-port";
import type { Layer } from "../core/types";
import { PB_MAX_LIFETIME_MS, importPrivateKey, issuePb } from "../core/hop-proof";
import { ProcessSampler, TickSource } from "../core/telemetry";
import { AuthorizationPageGate } from "../layers/a7-authorization-page";
import { ShapeGate } from "../layers/a7-shape-gate";
import { StaticAssetGate, validateStaticAssets } from "../layers/a7-static-assets";
import { createFront, type Front, type HopIssuer } from "./front";
import { L2Stage } from "./l2-stage";
import type { FiniteLanesPort } from "../core/l2-port";
import type { FiniteScope } from "../core/finite-scope";
import type { PlaneL2Advisory, PlaneL2Init, PlaneTickData } from "./l2-protocol";
import type { PlaneMessage } from "./protocol";
import { SemanticGate } from "./semantic-gate";

export const MAX_RESPONSE_BYTES = 1_048_576;

export type PlaneRuntimeDeps = {
  /** A finite private chain binds the policy owner before the listener exists. */
  finite?: { scope: FiniteScope; lanes: FiniteLanesPort; maxConnections: number; privateReadSockets: number };
  /** Harness-only: wraps the L1 composite (a fault wrapper). The normal entry passes nothing. */
  wrapL1?: (layer: Layer) => Layer;
  /** Harness-only: wraps the layer the L2 composer runs (a fault wrapper). The normal entry passes nothing. */
  wrapL2?: (layer: Layer) => Layer;
  /** Harness-only: a verdict-override implementation (core/override-port.ts). The normal entry passes nothing. */
  verdictOverride?: VerdictOverridePort;
};

export type PlaneRuntimeHandle = {
  /** Present after `init`. The harness entry reads these for its own read-only probe. */
  stage(): L2Stage | null;
  front(): Front | null;
  channel(): BoundedEventChannel | null;
  send(message: unknown): void;
};

/**
 * init | ack | fin | close_ingress | stop. close_ingress only stops the listener accepting; it is reachable over the IPC pipe alone. A fin may
 * carry an evidence-finality fence (core/finality.ts): it only adds refusals for requests of already sealed segments.
 */
type Control = PlaneL2Init | { type: "ack"; received: number } | { type: "fin"; fence?: unknown } | { type: "close_ingress" } | { type: "stop" };

export function startPlane(deps: PlaneRuntimeDeps = {}): PlaneRuntimeHandle {
  if (typeof process.send !== "function") throw new Error("the defense plane must be started with an IPC channel");
  const send = (message: PlaneMessage | Record<string, unknown>) => { process.send!(message); };
  let channel: BoundedEventChannel | null = null;
  let front: Front | null = null;
  let gate: ShapeGate | null = null;
  let stage: L2Stage | null = null;
  let ticks: TickSource<PlaneTickData> | null = null;
  let tickTimer: NodeJS.Timeout | null = null;
  const finality = new ProducerFinality(PLANE_FINALITY_KINDS);
  const loop = monitorEventLoopDelay({ resolution: 10 });
  loop.enable();
  let rssMax = 0;
  const sample = setInterval(() => { rssMax = Math.max(rssMax, process.memoryUsage.rss()); }, 250);
  sample.unref();

  process.on("message", (raw: Control) => {
    void (async () => {
      if (raw.type === "init" && front === null) {
        const ch = new BoundedEventChannel({ send: (frame) => send(frame) }, raw.channel);
        channel = ch;
        gate = new ShapeGate();
        // Browser delivery: exact static assets wrap the unchanged shape gate. Throws (the init fails closed, before any listener exists)
        // when the list is not an exact, valid set. Absent, the composition is exactly the shape gate under the semantic gate.
        if (deps.finite && (raw.ingress || raw.localOpenReads || !raw.privateReadPool || deps.wrapL1 || deps.wrapL2 || deps.verdictOverride)) {
          throw new Error("Expected a finite isolated composition");
        }
        const assets = raw.assets ?? [];
        const openAssets = validateStaticAssets(assets);
        if (raw.authorizationPage !== undefined && raw.authorizationPage !== true) throw new Error("invalid authorization page opt-in");
        if (raw.privateReadPool !== undefined && (raw.privateReadPool !== true || raw.ingress !== undefined)) {
          throw new Error("Private read pool requires loopback");
        }
        if (raw.localOpenReads !== undefined && (raw.localOpenReads !== true || raw.ingress !== undefined)) {
          throw new Error("invalid continuous private read mode");
        }
        if (raw.privateInquiryKey !== undefined && (raw.ingress || raw.localOpenReads)) {
          throw new Error("Private inquiry requires a finite loopback Plane");
        }
        const assetGate = assets.length > 0 ? new StaticAssetGate(gate, assets) : gate;
        const browserGate = raw.authorizationPage === true ? new AuthorizationPageGate(assetGate) : assetGate;
        const semantic = new SemanticGate(browserGate);
        const l1: Layer = deps.wrapL1 ? deps.wrapL1(semantic) : semantic;
        const config = { kid: raw.hop.kid, privateKey: importPrivateKey(raw.hop.privateKey), boundaryId: raw.hop.boundaryId, lifetimeMs: Math.min(raw.hop.lifetimeMs, PB_MAX_LIFETIME_MS), now: () => Date.now() };
        const hop: HopIssuer = { issue: (approved, context) => issuePb(config, approved, context) };
        const lanes = new JourneyLanes({
          filterBits: raw.l2.filterBits, filterHashes: raw.l2.filterHashes, epochMs: raw.l2.epochMs, credited: raw.l2.credited, unverified: raw.l2.unverified,
          maxUses: raw.l2.maxUses, ledgerCapacity: raw.l2.ledgerCapacity, mono: () => performance.now(), key: randomBytes(32), openAssets, authorizationPage: raw.authorizationPage,
        });
        stage = new L2Stage(lanes, {
          finiteLanes: deps.finite?.lanes,
          composer: raw.l2.stage, wrapLayer: deps.wrapL2, maxResponseBytes: MAX_RESPONSE_BYTES, localOpenReads: raw.localOpenReads,
        });
        front = createFront({
          finiteScope: deps.finite?.scope, maxConnections: deps.finite?.maxConnections, privateReadSockets: deps.finite?.privateReadSockets,
          upstream: { host: "127.0.0.1", port: raw.upstreamPort }, emit: (event) => { finality.observe(event); return ch.emit(event); }, admit: (nonce) => finality.admit(nonce), layer: l1, hop, l2: stage, verdictOverride: deps.verdictOverride,
          composer: raw.composer, bodyDeadlineMs: raw.bodyDeadlineMs, egressTimeoutMs: raw.egressTimeoutMs, maxResponseBytes: MAX_RESPONSE_BYTES, ingress: raw.ingress, privateInquiryKey: raw.privateInquiryKey, privateReadPool: raw.privateReadPool,
        });
        const ready = await front.listen();
        const tickMs = raw.telemetry?.tickMs;
        if (typeof tickMs === "number" && Number.isSafeInteger(tickMs) && tickMs >= 100 && tickMs <= 10_000) {
          const owned = { front, stage, gate, channel: ch };
          ticks = new TickSource<PlaneTickData>("plane", new ProcessSampler(), () => {
            const interval = owned.front.intervalInFlight();
            const l2 = owned.stage.stats();
            return {
              ingressOpen: owned.front.listening(), front: owned.front.stats(), inFlightMax: interval.max, inFlightExternalMax: interval.maxExternal,
              external: owned.front.externalStats(), connections: owned.front.connectionStats(), l1Composer: owned.front.layerComposerStats(),
              l1Occupancy: owned.front.composerOccupancy(), l1: owned.gate.stats(), hop: owned.front.hopStats(), l2, channel: owned.channel.stats(),
            };
          });
          // Observation only: a tick that fails to build or send changes nothing about any request.
          tickTimer = setInterval(() => { try { send(ticks!.next()); } catch { /* a missing tick is a measurement gap, never a verdict */ } }, tickMs);
          tickTimer.unref();
        }
        send({ type: "ready", port: ready });
      } else if (raw.type === "ack") {
        channel?.acknowledge(raw.received);
      } else if (raw.type === "close_ingress" && front) {
        send({ type: "ingress_closed", closed: front.closeIngress() });
      } else if (raw.type === "fin" && channel && front && gate && stage) {
        // The fence is applied and reported at the instant the message is handled, and the delivery target is captured in the same
        // synchronous step: the fenced drain then delivers every earlier event first while later activity continues.
        const fence = parseFence(raw.fence);
        const report = fence === null ? null : finality.fence(fence);
        const target = report === null ? null : channel.checkpointTarget();
        if (raw.fence === undefined) await front.drainPrivate();
        const drained = target === null ? await channel.drain(3_000) : await channel.drainThrough(target, 3_000);
        if (ticks) { try { send(ticks.next(true)); } catch { /* see above */ } }
        rssMax = Math.max(rssMax, process.memoryUsage.rss());
        const cpu = process.cpuUsage();
        const advisory: PlaneL2Advisory = {
          rssMaxMb: Math.round(rssMax / 1_048_576), eventLoopDelayP99Ms: Math.round(loop.percentile(99) / 1e4) / 100,
          eventLoopDelayMaxMs: Math.round(loop.max / 1e4) / 100, cpuUserMs: Math.round(cpu.user / 1000), cpuSystemMs: Math.round(cpu.system / 1000),
          front: front.stats(), composer: front.layerComposerStats(), l1: gate.stats(), hop: front.hopStats(),
          l2: stage.stats(), overrideInjected: deps.verdictOverride !== undefined, channelNow: channel.stats(),
        };
        send({ type: "fin_result", drained, channel: channel.stats(), advisory, ...(report !== null && target !== null && { finality: report, drainTarget: target }) });
      } else if (raw.type === "stop") {
        if (tickTimer) clearInterval(tickTimer);
        await front?.close();
        process.exit(0);
      }
    })();
  });
  process.on("disconnect", () => process.exit(1));
  return { stage: () => stage, front: () => front, channel: () => channel, send };
}
