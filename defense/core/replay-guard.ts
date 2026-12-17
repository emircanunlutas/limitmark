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

type Entry = { readonly key: string; state: ReplayEntryState; readonly retainUntil: number };

export class ReplayTicket {
  private settled = false;
  constructor(private readonly guard: ReplayGuard, private readonly keys: readonly string[]) {}
  get isSettled(): boolean { return this.settled; }
  commit(): void { this.settle("COMMITTED"); }
  burn(): void { this.settle("BURNED"); }
  private settle(next: "COMMITTED" | "BURNED"): void {
    if (this.settled) { this.guard.violation(this.keys); return; }
    this.settled = true;
    this.guard.transition(this.keys, next);
  }
}

export class ReplayGuard {
  private readonly entries = new Map<string, Entry>();
  // A min-heap of references to settled entries only. One reference per key,
  // bounded by capacity. Reservation order need not match expiry or settlement.
  private readonly expiry: Entry[] = [];
  private lastPurge = Number.NEGATIVE_INFINITY;
  private counters = { reserved: 0, committed: 0, burned: 0, replayRejected: 0, capacityRejected: 0, purged: 0, open: 0, highWater: 0, stateViolations: 0 };

  constructor(private readonly capacity: number, private readonly mono: () => number) {
    if (!Number.isSafeInteger(capacity) || capacity < 1) throw new Error("replay capacity must be a positive integer");
  }

  /** Atomic and synchronous. All-or-nothing across `requests`. */
  reserve(requests: readonly ReserveRequest[]): ReserveResult {
    const now = this.mono();
    if (now - this.lastPurge >= 250 || this.entries.size + requests.length > this.capacity) this.purge(now);
    // The duplicate check, ticket and expiry index must all refer to the same keys.
    const keys = requests.map((request) => request.key);
    for (const key of keys) {
      if (this.entries.has(key)) { this.counters.replayRejected++; return { ok: false, reason: "replayed" }; }
    }
    if (new Set(keys).size !== requests.length) { this.counters.replayRejected++; return { ok: false, reason: "replayed" }; }
    if (this.entries.size + requests.length > this.capacity) { this.counters.capacityRejected++; return { ok: false, reason: "full" }; }
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      this.entries.set(key, { key, state: "RESERVED", retainUntil: now + requests[i].retainMs });
    }
    this.counters.reserved += requests.length;
    this.counters.open += requests.length;
    if (this.entries.size > this.counters.highWater) this.counters.highWater = this.entries.size;
    return { ok: true, ticket: new ReplayTicket(this, keys) };
  }

  /** Internal to ReplayTicket. */
  transition(keys: readonly string[], next: "COMMITTED" | "BURNED"): void {
    for (const key of keys) {
      const entry = this.entries.get(key);
      if (!entry || entry.state !== "RESERVED") { this.counters.stateViolations++; continue; }
      entry.state = next;
      this.trackExpiry(entry);
      this.counters.open--;
      if (next === "COMMITTED") this.counters.committed++; else this.counters.burned++;
    }
  }

  /** A second transition on a ticket is a bug: the ids are burned (never released) and the violation is counted. */
  violation(keys: readonly string[]): void {
    this.counters.stateViolations++;
    for (const key of keys) {
      const entry = this.entries.get(key);
      if (entry && entry.state === "COMMITTED") { entry.state = "BURNED"; this.counters.committed--; this.counters.burned++; }
    }
  }

  /** The state of an id, or UNSEEN. Diagnostic and test use. */
  stateOf(key: string): ReplayEntryState | "UNSEEN" { return this.entries.get(key)?.state ?? "UNSEEN"; }

  stats(): ReplayStats { return { ...this.counters, size: this.entries.size }; }

  private trackExpiry(entry: Entry): void {
    const heap = this.expiry;
    let at = heap.length;
    while (at > 0) {
      const parent = (at - 1) >>> 1;
      if (heap[parent].retainUntil <= entry.retainUntil) break;
      heap[at] = heap[parent];
      at = parent;
    }
    heap[at] = entry;
  }

  /** Keep the existing periodic and capacity triggers. A full guard with no
   * expired keys checks just the root, even on repeated refusals. */
  private purge(now: number): void {
    this.lastPurge = now;
    const heap = this.expiry;
    while (heap.length && heap[0].retainUntil <= now) {
      this.entries.delete(heap[0].key);
      this.counters.purged++;
      const tail = heap.pop()!;
      if (!heap.length) break;
      let at = 0;
      while (2 * at + 1 < heap.length) {
        let child = 2 * at + 1;
        if (child + 1 < heap.length && heap[child + 1].retainUntil < heap[child].retainUntil) child++;
        if (tail.retainUntil <= heap[child].retainUntil) break;
        heap[at] = heap[child];
        at = child;
      }
      heap[at] = tail;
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
