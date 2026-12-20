/**
 * The private-browser defense chain behind the HTTPS ingress: the guarded Next app, an optional relay to its isolated Unix socket, the
 * Origin Boundary and the Plane (L1/L2). Shared by the finite run (run.ts) and the continuous runtime (continuous.ts) so that both start
 * and stop exactly the same processes with the same limits. Every event of every process goes to `sink`.
 *
 * The continuous runtime passes an evidence-finality fence with each checkpoint (defense/core/finality.ts); the finite run never does, and
 * then every process answers exactly as before.
 */
import net from "node:net";
import { once } from "node:events";
import { closeSync, constants, fstatSync, openSync } from "node:fs";
import path from "node:path";
import type { FenceRequest } from "../../../defense/core/finality";
import { RETAIN_BA_MS, RETAIN_PB_MS } from "../../../defense/core/hop-admission";
import { REPLAY_PURGE_MS } from "../../../defense/core/replay-guard";
import { PRIVATE_INQUIRY_L2 } from "../../../defense/plane/inquiry-credit";
import type { StagingInquiryConfig } from "../protected-inquiry";
import type { CollectorSink } from "../collector";
import { BA0_COLLAPSE_LOCAL_V1 } from "../collapse-thresholds";
import { ChainBoundaryProcess, NextAppProcess } from "../field-processes";
import { HopTrustRoot } from "../hop-keys";
import { PLANE_L2_ENTRY, PlaneProcess } from "../plane-process";
import { createAppRelay } from "./app-relay";
import { MAX_IN_FLIGHT } from "./ingress";
import { finiteChannel } from "./finite-profile";
import { launchRole, type Cohort } from "./finite-role";

// State budget only. Cover the longer retention window, one periodic purge interval
// and a burst of outstanding reservations. The app budgets two distinct ids per
// request. No ingress or lane limit changes, and historical BA0 profiles stay fixed.
const PROTECTED_READS_PER_SECOND_GOAL = 10_000;
const REPLAY_HORIZON_MS = Math.max(RETAIN_PB_MS, RETAIN_BA_MS) + REPLAY_PURGE_MS;
export const PRIVATE_REPLAY_CAPACITY = Math.ceil(PROTECTED_READS_PER_SECOND_GOAL * REPLAY_HORIZON_MS / 1000) + MAX_IN_FLIGHT;

export type DefenseChain = {
  readonly plane: PlaneProcess;
  readonly boundary: ChainBoundaryProcess;
  readonly app: NextAppProcess;
  /** True once any of the three processes exited. */
  readonly exited: boolean;
  /**
   * Asks each process to drain its event channel and report its counters. The processes keep serving. With a `fence`, each process
   * first fences that evidence segment and reports its finality.
   */
  finish(timeoutMs: number, fence?: FenceRequest): Promise<{
    plane: Awaited<ReturnType<PlaneProcess["finish"]>>;
    boundary: Awaited<ReturnType<ChainBoundaryProcess["finish"]>>;
    app: Awaited<ReturnType<NextAppProcess["finish"]>>;
  }>;
  /** Stops the Plane, then the Boundary, then the relay, then the app. */
  stop(): Promise<void>;
};

export async function startDefenseChain(
  sink: CollectorSink, assets: readonly string[], appSlot: string | undefined, mode: "finite" | "continuous",
  inquiry?: { app: StagingInquiryConfig; planeKey: string },
  cohort?: Cohort,
): Promise<DefenseChain> {
  if (inquiry && (mode !== "finite" || appSlot)) throw new Error("Protected inquiry requires an isolated finite run");
  if (cohort && (!inquiry || mode !== "finite" || appSlot)) throw new Error("Expected private finite deployment");
  const trust = new HopTrustRoot();
  const { hop } = BA0_COLLAPSE_LOCAL_V1;
  const l2 = inquiry ? PRIVATE_INQUIRY_L2 : BA0_COLLAPSE_LOCAL_V1.l2;
  const tiers = cohort?.profile.tiers;
  const events = tiers && finiteChannel(tiers);
  const limits = { replayCapacity: tiers?.replayCapacity ?? PRIVATE_REPLAY_CAPACITY, bodyDeadlineMs: hop.bodyDeadlineMs };

  let app: NextAppProcess | undefined;
  let endpointFd: number | undefined;
  let relay: net.Server | undefined;
  const connections = new Set<net.Socket>();
  let boundary: ChainBoundaryProcess | undefined;
  let plane: PlaneProcess | undefined;

  async function stop() {
    await plane?.stop();
    await boundary?.stop();
    for (const socket of connections) socket.destroy();
    if (relay?.listening) await new Promise<void>(resolve => relay!.close(() => resolve()));
    if (endpointFd !== undefined) {
      closeSync(endpointFd);
      endpointFd = undefined;
    }
    await app?.stop();
  }

  try {
    app = await NextAppProcess.start(sink, trust.appInit(limits, events), inquiry?.app, appSlot, cohort && launchRole("ba", cohort));
    let appPort = app.port;
    if (appSlot) {
      // Pin the inode before serving. A later rename in the shared slot cannot
      // redirect the relay. Linux O_PATH opens the socket without connecting.
      const O_PATH = 0o10000000;
      endpointFd = openSync(path.join(appSlot, "http.sock"), O_PATH | constants.O_NOFOLLOW);
      if (!fstatSync(endpointFd).isSocket()) throw new Error("Expected a Unix socket in the private slot");
      const socketPath = `/proc/self/fd/${endpointFd}`;
      relay = createAppRelay(() => net.connect(socketPath), connections);
      relay.listen(0, "127.0.0.1");
      await once(relay, "listening");
      appPort = (relay.address() as net.AddressInfo).port;
    }
    boundary = await ChainBoundaryProcess.start(sink, {
      ...trust.boundaryInit(appPort, { ...limits, forwardTimeoutMs: 5_000, baLifetimeMs: hop.baLifetimeMs }, events),
      readOnlyAssets: assets,
      ...(inquiry && { privateInquiry: true }),
    }, 20_000, cohort && launchRole("pb", cohort));
    plane = await PlaneProcess.start(sink, {
      upstreamPort: boundary.port, hop: trust.planeInit(hop.pbLifetimeMs), privateReadPool: true,
      l2: tiers ? { ...l2, stage: { ...l2.stage, maxConcurrent: tiers.laneSlots } } : l2,
      ...(tiers && { channel: events, composer: { maxConcurrent: tiers.shapeSlots } }),
      egressTimeoutMs: 6_000, assets: [...assets], authorizationPage: true,
      ...(inquiry && { privateInquiryKey: inquiry.planeKey }),
      ...(mode === "continuous" && { localOpenReads: true }),
    }, 20_000, PLANE_L2_ENTRY, cohort && launchRole("plane", cohort));
  } catch (error) {
    await stop();
    throw error;
  }

  const started = { app, boundary, plane };
  return {
    ...started,
    get exited() { return started.app.hasExited || started.boundary.hasExited || started.plane.hasExited; },
    async finish(timeoutMs, fence) {
      // After finite ingress shutdown, drain senders before their receivers.
      // A FIN timeout never earns a second, potentially misattributed reply.
      if (mode === "finite" && !fence) {
        const deadline = performance.now() + timeoutMs;
        const remaining = () => Math.max(1, deadline - performance.now());
        const plane = await started.plane.finish(remaining());
        const boundary = await started.boundary.finish(remaining());
        const app = await started.app.finish(remaining());
        return { plane, boundary, app };
      }
      const [planeFin, boundaryFin, appFin] = await Promise.all([
        started.plane.finish(timeoutMs, fence), started.boundary.finish(timeoutMs, fence), started.app.finish(timeoutMs, fence),
      ]);
      return { plane: planeFin, boundary: boundaryFin, app: appFin };
    },
    stop,
  };
}
