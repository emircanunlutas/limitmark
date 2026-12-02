import { performance } from "node:perf_hooks";
import type { StoreVerdict } from "./segments";
import { storeVerdict, type StoreLimits, type StoreUsage } from "./store";

// Scans start every 5 s. An observation is replaced before it expires only while scan duration plus scheduling delay stays under
// 5 s. A slower scan suspends admission from the previous observation's expiry until a fresh result arrives.
export const STORE_MAX_AGE_MS = 10_000;

type Observation = { started: number; usage: StoreUsage; verdict: StoreVerdict };

export class StoreAdmission {
  private observation: Observation | null = null;
  private scanStarted: number | null = null;
  private lastFailure: "not-scanned" | "store-unreadable" | "store-scan-timeout" = "not-scanned";
  private expiry: NodeJS.Timeout | undefined;
  private schedule: NodeJS.Timeout | undefined;
  /** A scheduled update arrived while the only scan slot was busy. */
  private deferred = false;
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

  /**
   * Starts the first scan and the periodic schedule. The schedule is anchored at the first scan's start, not at its completion, so a
   * slow first scan cannot push the next one past the first observation's lifetime. Resolves when the first scan settles.
   */
  start(intervalMs: number, tick: () => void): Promise<void> {
    if (this.stopped) return Promise.resolve();
    const first = this.refresh();
    clearInterval(this.schedule);
    this.schedule = setInterval(() => {
      void this.refresh();
      tick();
    }, intervalMs);
    return first;
  }

  async refresh(): Promise<void> {
    if (this.stopped) return;
    if (this.scanStarted !== null) {
      // Defer, never drop, an update that finds the slot busy: it starts when the slot frees. Scans stay serial, at most one waits,
      // and a deferred scan only follows one that outlasted the schedule, so scans are never more frequent than scheduled.
      this.deferred = true;
      return;
    }
    this.deferred = false;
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
    if (this.deferred) void this.refresh();
  }

  stop(): void {
    this.stopped = true;
    clearTimeout(this.expiry);
    clearInterval(this.schedule);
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
