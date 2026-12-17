/**
 * Slice 2: single-use replay state for a hop verifier.
 *
 *   UNSEEN --reserve()--> RESERVED --commit()--> COMMITTED     (admitted)
 *                             \--burn()--------> BURNED        (any failure)
 *
 * - `reserve` is SYNCHRONOUS (no await between the lookup and the insert), so two requests presenting the same id can never both see
 *   UNSEEN, and it runs before any asynchronous work (the body read). Reserving several ids is all-or-nothing.
 * - A ticket that is not committed is BURNED: a timeout, an abort, a digest mismatch, an exception all leave the id burned until its
 *   retention ends. COMMITTED and BURNED are indistinguishable to a later presenter: both are `replayed`.
 * - No unexpired entry is ever evicted. Entries are purged only after their retention elapsed (monotonic clock); a RESERVED entry is
 *   never purged. At capacity `reserve` fails closed with `full` and creates nothing.
 * - Only verified proofs reach `reserve`, so an unauthenticated sender cannot fill the set.
 * - Fencing: a verifier refuses any proof issued before its own start (`ClockFence.fenceMs`), which closes the replay-across-restart
 *   window without persisting anything. The clock-step detector compares the wall/monotonic offset at start with now.
 *
 * Pure: no I/O, no timers; time is injected.
 */
export type ReplayEntryState = "RESERVED" | "COMMITTED" | "BURNED";
export type ReserveRequest = { key: string; retainMs: number };
export type ReserveResult = { ok: true; ticket: ReplayTicket } | { ok: false; reason: "replayed" | "full" };

export type ReplayStats = {
  reserved: number;
  committed: number;
  burned: number;
  replayRejected: number;
  capacityRejected: number;
  purged: number;
  /** Currently RESERVED (in flight). Must be 0 at finalization. */
  open: number;
  size: number;
  highWater: number;
  stateViolations: number;
};

export const REPLAY_PURGE_MS = 250;

type Reservation = { readonly key: string; readonly retainUntil: number };
// A committed key stores its ticket number. The other two states need no per-key object.
type Cell = "RESERVED" | "BURNED" | number;
type Settlement = "COMMITTED" | "BURNED" | "VIOLATION";

export class ReplayTicket {
  #settled = false;
  readonly #apply: (next: Settlement) => void;
  constructor(apply: (next: Settlement) => void) { this.#apply = apply; }
  get isSettled(): boolean { return this.#settled; }
  commit(): void { this.settle("COMMITTED"); }
  burn(): void { this.settle("BURNED"); }
  private settle(next: "COMMITTED" | "BURNED"): void {
    const operation = this.#settled ? "VIOLATION" : next;
    this.#settled = true;
    this.#apply(operation);
  }
}

export class ReplayGuard {
  private readonly entries = new Map<string, Cell>();
  // Settled ids alone enter this min-heap. Keep deadlines contiguous and retain the
  // exact same key strings as the map. No per-entry objects survive settlement in the guard.
  private readonly deadlines: Float64Array;
  private readonly keys: string[] = [];
  private latestExpiry = Number.NEGATIVE_INFINITY;
  private lastPurge = Number.NEGATIVE_INFINITY;
  private counters = { reserved: 0, committed: 0, burned: 0, replayRejected: 0, capacityRejected: 0, purged: 0, open: 0, highWater: 0, stateViolations: 0 };

  constructor(private readonly capacity: number, private readonly mono: () => number) {
    if (!Number.isSafeInteger(capacity) || capacity < 1) throw new Error("replay capacity must be a positive integer");
    this.deadlines = new Float64Array(capacity);
  }

  /** Atomic and synchronous. All-or-nothing across the requested ids. */
  reserve(requests: readonly ReserveRequest[]): ReserveResult {
    const now = this.mono();
    if (!Number.isFinite(now)) throw new Error("invalid replay clock");
    // Snapshot both fields before mutating any replay state, including for the app's two-id batch.
    const batch = requests.map(({ key, retainMs }) => {
      const retainUntil = now + retainMs;
      if (!Number.isFinite(retainUntil) || retainMs < 0) throw new Error("invalid replay deadline");
      return { key, retainUntil };
    });
    if (now - this.lastPurge >= REPLAY_PURGE_MS || this.entries.size + batch.length > this.capacity) this.purge(now);
    for (const { key } of batch) {
      if (this.entries.has(key)) { this.counters.replayRejected++; return { ok: false, reason: "replayed" }; }
    }
    const duplicate = batch.length === 2 ? batch[0].key === batch[1].key :
      batch.length > 2 && new Set(batch.map(r => r.key)).size !== batch.length;
    if (duplicate) { this.counters.replayRejected++; return { ok: false, reason: "replayed" }; }
    const id = this.counters.reserved + batch.length;
    if (this.entries.size + batch.length > this.capacity || !Number.isSafeInteger(id)) {
      this.counters.capacityRejected++;
      return { ok: false, reason: "full" };
    }
    for (const { key } of batch) this.entries.set(key, "RESERVED");
    this.counters.reserved = id;
    this.counters.open += batch.length;
    if (this.entries.size > this.counters.highWater) this.counters.highWater = this.entries.size;
    // Only this ticket can settle the captured ids. The caller cannot supply a replacement deadline.
    return { ok: true, ticket: new ReplayTicket(next => this.#settle(batch, id, next)) };
  }

  #settle(batch: readonly Reservation[], id: number, next: Settlement): void {
    if (next === "VIOLATION") {
      this.counters.stateViolations++;
      // A stale ticket cannot burn later uses of its keys after the original retention ends.
      for (const { key } of batch) {
        if (this.entries.get(key) === id) { this.entries.set(key, "BURNED"); this.counters.committed--; this.counters.burned++; }
      }
      return;
    }
    for (const { key, retainUntil } of batch) {
      if (this.entries.get(key) !== "RESERVED") { this.counters.stateViolations++; continue; }
      this.entries.set(key, next === "COMMITTED" ? id : "BURNED");
      this.trackExpiry(key, retainUntil);
      this.counters.open--;
      if (next === "COMMITTED") this.counters.committed++; else this.counters.burned++;
    }
  }

  /** The state of an id, or UNSEEN. Diagnostic and test use. */
  stateOf(key: string): ReplayEntryState | "UNSEEN" {
    const cell = this.entries.get(key);
    return typeof cell === "number" ? "COMMITTED" : cell ?? "UNSEEN";
  }

  stats(): ReplayStats { return { ...this.counters, size: this.entries.size }; }

  private trackExpiry(key: string, deadline: number): void {
    const { keys, deadlines } = this;
    this.latestExpiry = Math.max(this.latestExpiry, deadline);
    let at = keys.length;
    while (at > 0) {
      const parent = (at - 1) >>> 1;
      if (deadlines[parent] <= deadline) break;
      deadlines[at] = deadlines[parent];
      keys[at] = keys[parent];
      at = parent;
    }
    deadlines[at] = deadline;
    keys[at] = key;
  }

  /** Keep the periodic and capacity triggers. A full guard with no expired keys checks just the root. */
  private purge(now: number): void {
    this.lastPurge = now;
    const { keys, deadlines } = this;
    // After idle, all settled entries may be due at once. Avoid a heap drain on the
    // first new request. RESERVED entries have no heap key and must survive.
    if (keys.length && now >= this.latestExpiry) {
      if (keys.length === this.entries.size) this.entries.clear();
      else for (const key of keys) this.entries.delete(key);
      this.counters.purged += keys.length;
      keys.length = 0;
      this.latestExpiry = Number.NEGATIVE_INFINITY;
      return;
    }
    while (keys.length && deadlines[0] <= now) {
      this.entries.delete(keys[0]);
      this.counters.purged++;
      const tail = keys.pop()!;
      if (!keys.length) break;
      const deadline = deadlines[keys.length];
      let at = 0;
      while (2 * at + 1 < keys.length) {
        let child = 2 * at + 1;
        if (child + 1 < keys.length && deadlines[child + 1] < deadlines[child]) child++;
        if (deadline <= deadlines[child]) break;
        deadlines[at] = deadlines[child];
        keys[at] = keys[child];
        at = child;
      }
      deadlines[at] = deadline;
      keys[at] = tail;
    }
  }
}

/** Verifier-start fence and wall/monotonic step detection. Time is injected so tests need no real waiting. */
export class ClockFence {
  readonly fenceMs: number;
  private readonly startOffset: number;
  private stepped = false;
  constructor(private readonly wall: () => number, private readonly mono: () => number, private readonly stepThresholdMs = 250) {
    this.fenceMs = wall();
    this.startOffset = this.fenceMs - mono();
  }
  /** Latched until this verifier is replaced: recovering the wall offset cannot undo an unsafe proof-clock interval. */
  stepDetected(): boolean {
    this.stepped ||= Math.abs(this.wall() - this.mono() - this.startOffset) > this.stepThresholdMs;
    return this.stepped;
  }
  stepMs(): number { return Math.round(this.wall() - this.mono() - this.startOffset); }
}
