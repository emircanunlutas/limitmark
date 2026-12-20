/**
 * The Protected App's own admission edge. It is an INDEPENDENT instance of the same ordered admission the Boundary runs: its own key
 * (K_B public, plus K_P public for the lineage), its own audience, its own replay state and its own counters. It accepts only a
 * Boundary-to-App (BA) proof that carries the Plane's Plane-to-Boundary (PB) proof as lineage. A PB alone admits nothing here, and this
 * process holds no private key at all.
 *
 * On admission it returns the request as plain FACTS built from the VERIFIED CLAIMS, so the application interprets exactly the
 * representation the Defense Plane approved and never a header view of its own.
 */
import type { KeyObject } from "node:crypto";
import { admitHopRequest, newAdmissionStats, type BaAdmissionConfig } from "../core/hop-admission";
import { ClockFence, ReplayGuard, type ReplayStats } from "../core/replay-guard";
import type { SharedReplay } from "../core/shared-replay";
import type { AppGuard } from "./synthetic-origin";

export type AppGuardOptions = {
  keyB: KeyObject; kidB: string;
  keyP: KeyObject; kidP: string;
  appId: string; boundaryId: string;
  replayCapacity: number;
  /** Only the finite multi-process launcher supplies its role-bound replay endpoint. */
  sharedReplay?: SharedReplay;
  bodyDeadlineMs: number;
  now?: () => number;
  mono?: () => number;
};

export type AppGuardStats = {
  replay: ReplayStats; contentReadsStarted: number; contentBytesRead: number; clockStepMs: number; clockStep: boolean;
  baVerified?: number; lineageVerified?: number;
};

export function createAppGuard(options: AppGuardOptions): { guard: AppGuard; stats(): AppGuardStats } {
  const wall = options.now ?? (() => Date.now());
  const mono = options.mono ?? (() => performance.now());
  // Two entries per admitted request (the BA and the lineage PB), so the set is sized for both.
  if (options.sharedReplay !== undefined && options.sharedReplay.role !== "ba") throw new Error("Expected an application replay endpoint");
  const replay = options.sharedReplay ?? new ReplayGuard(options.replayCapacity * 2, mono);
  const fence = new ClockFence(wall, mono);
  const admissionStats = newAdmissionStats();
  if (options.sharedReplay) admissionStats.signatures = { own: 0, lineage: 0 };
  const config: BaAdmissionConfig = {
    role: "ba", keyB: options.keyB, kidB: options.kidB, keyP: options.keyP, kidP: options.kidP, appId: options.appId, boundaryId: options.boundaryId,
    guard: replay, fence, now: wall, bodyDeadlineMs: options.bodyDeadlineMs, stats: admissionStats,
  };
  const guard: AppGuard = async (req) => {
    // Project the verified pairs during the merged-header check. Values are local to this call, including across body reads.
    let contentType: string | undefined;
    let host: string | undefined;
    let origin: string | undefined;
    const outcome = await admitHopRequest(config, {
      method: req.method ?? "", url: req.url ?? "", rawHeaders: req.rawHeaders, stream: req,
      crossCheck: (claims) => {
        // Decoding enforces a closed, unique set. Compare absent fields too, before either replay entry can commit.
        for (const [name, value] of claims.pairs) {
          switch (name) {
            case "host": host = value; break;
            case "origin": origin = value; break;
            case "content-type": contentType = value; break;
            default: return false;
          }
        }
        const merged = req.headers;
        return merged.host === host && merged.origin === origin && merged["content-type"] === contentType;
      },
    });
    if (!outcome.ok) return { ok: false, reason: outcome.reason, nonce: outcome.nonce };
    const { method, target } = outcome.request;
    return {
      ok: true,
      identity: { nonce: outcome.nonce, hop: outcome.hop, pbTag: outcome.pbTag, baTag: outcome.baTag ?? "" },
      facts: { method, url: target, contentType, origin, host, body: method === "POST" ? outcome.body : null },
    };
  };
  return { guard, stats: () => ({
    replay: replay.stats(), contentReadsStarted: admissionStats.contentReadsStarted, contentBytesRead: admissionStats.contentBytesRead,
    clockStepMs: fence.stepMs(), clockStep: fence.stepDetected(),
    ...(admissionStats.signatures && { baVerified: admissionStats.signatures.own, lineageVerified: admissionStats.signatures.lineage }),
  }) };
}
