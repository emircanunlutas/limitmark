import { performance } from "node:perf_hooks";
import type { StoreVerdict } from "./segments";
import { storeVerdict, type StoreLimits, type StoreUsage } from "./store";

// The scan interval is 5 s. Two intervals allow one missed update without extending an old authorization indefinitely.
export const STORE_MAX_AGE_MS = 10_000;

type Observation = { started: number; usage: StoreUsage; verdict: StoreVerdict };

export class StoreAdmission {
  private observation: Observation | null = null;
  private scanStarted: number | null = null;
  private lastFailure: "not-scanned" | "store-unreadable" | "store-scan-timeout" = "not-scanned";
  private expiry: NodeJS.Timeout | undefined;
  private stopped = false;

  constructor(
    private readonly limits: StoreLimits,
    private readonly scan: () => Promise<StoreUsage>,
    private readonly changed: () => void,
    private readonly now: () => number = () => performance.now(),
  ) {}

  verdict(): StoreVerdict {
    return this.verdictAt(this.now());
  }

  status() {
    const now = this.now();
    const ageMs = this.observation === null ? null : Math.floor(now - this.observation.started);
    const scanAgeMs = this.scanStarted === null ? null : Math.floor(now - this.scanStarted);
    const scan = scanAgeMs === null ? "idle" : scanAgeMs >= STORE_MAX_AGE_MS ? "overdue" : "running";
    const verdict = this.verdictAt(now);
    const observation = ageMs !== null ? ageMs >= STORE_MAX_AGE_MS ? "stale" : "current"
      : !verdict.ok && verdict.reason === "not-scanned" ? "missing" : "unavailable";
    return {
      ...(observation === "current" ? this.observation?.usage : undefined),
      observation, ageMs, scan, scanAgeMs, maxAgeMs: STORE_MAX_AGE_MS, verdict, limits: this.limits,
    };
  }

  async refresh(): Promise<void> {
    if (this.stopped || this.scanStarted !== null) return;
    const started = this.now();
    this.scanStarted = started;
    try {
      const usage = await this.scan();
      if (this.stopped) return;
      // The traversal accounts for a changing filesystem. Bound the age of its oldest possible data,
      // and discard a late result even when the dependency eventually responds.
      if (this.now() - started >= STORE_MAX_AGE_MS) {
        this.lastFailure = "store-scan-timeout";
      } else {
        this.observation = { started, usage, verdict: storeVerdict(usage, this.limits) };
        this.armExpiry();
      }
    } catch {
      if (this.stopped) return;
      this.observation = null;
      this.lastFailure = "store-unreadable";
      clearTimeout(this.expiry);
    } finally {
      // Keep this slot until both traversal and statfs settle. A timed-out dependency cannot queue more work.
      this.scanStarted = null;
    }
    this.changed();
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.expiry);
  }

  private verdictAt(now: number): StoreVerdict {
    if (this.observation) {
      if (now - this.observation.started >= STORE_MAX_AGE_MS) return { ok: false, reason: "store-stale" };
      return this.observation.verdict;
    }
    if (this.scanStarted !== null && now - this.scanStarted >= STORE_MAX_AGE_MS) {
      return { ok: false, reason: "store-scan-timeout" };
    }
    return { ok: false, reason: this.lastFailure };
  }

  private armExpiry(): void {
    clearTimeout(this.expiry);
    if (!this.observation) return;
    const remaining = STORE_MAX_AGE_MS - (this.now() - this.observation.started);
    if (remaining <= 0) {
      this.changed();
      return;
    }
    this.expiry = setTimeout(() => this.armExpiry(), Math.ceil(remaining));
    this.expiry.unref();
  }
}
