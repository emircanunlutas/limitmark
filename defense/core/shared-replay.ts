/** A synchronous replay endpoint selected once at construction. No signing or admission capability crosses it. */
import type { HopRole } from "./hop-proof";
import type { ReplayStats, ReserveRequest, ReserveResult } from "./replay-guard";

export type ReplayWindow = { readonly iat: number; readonly exp: number };
export type ReplayTimeReason = "ob.clock_step" | "ob.lifetime_invalid" | "ob.not_yet_valid" | "ob.expired" | "ob.before_fence";
export type SharedReserveResult = ReserveResult | { ok: false; reason: ReplayTimeReason };

export type SharedReplay = {
  readonly role: HopRole;
  /** One window per entry in reservation order. A successful ticket settles synchronously at the owner. */
  reserve(requests: readonly ReserveRequest[], windows: readonly ReplayWindow[]): SharedReserveResult;
  /** This worker's counters only. The owner separately reports the authoritative role totals. */
  stats(): ReplayStats;
};
