/**
 * Producer finality for continuously recorded evidence (contract `producer-fence-v1`).
 *
 * A continuously running process cannot prove that it has finished contributing to a segment by draining its queue: a request it
 * has not read yet (bytes held in a socket while the process or the transport stalled) or a request it is still processing can
 * produce events after any drain. This module is the producer side of an explicit finality contract instead:
 *
 *  - The evidence router mints every correlation id it records with the number of the segment that recorded it (`segmentNonce`).
 *    The id is opaque everywhere else; after verification the Boundary and the App read it from the signed proof claims.
 *  - A FENCE for segment k (carried by the existing FIN control message) raises a monotonic watermark to k. From that instant the
 *    producer refuses, before any processing and without any event, every request whose id belongs to a segment <= k (`admit`).
 *    The fence only ever adds refusals: it cannot admit, route, sign or release anything.
 *  - The fence reply reports, at the same instant, how many requests of segment k the producer is still processing (`open`). Open
 *    means: its first event was emitted and its terminal event was not. With `open` 0, no event can ever again be attributed to a
 *    request of segment k by this producer: new arrivals are refused, and nothing of segment k is in progress.
 *  - Every emitted event is observed. An event attributed to a fenced request that is not open is a VIOLATION of the contract; it is
 *    counted and reported (it is still emitted, never hidden: the router treats it as a protocol failure and stops).
 *
 * Pure bookkeeping: no I/O, no clock, no randomness of its own.
 */

export const FINALITY_CONTRACT = "producer-fence-v1";

/** The fence the router sends with a FIN: the segment being sealed and a correlation id for this checkpoint attempt. */
export type FenceRequest = { segment: number; id: number };

export type FinalityReport = {
  contract: typeof FINALITY_CONTRACT;
  /** Echo of the request: a reply for another segment or attempt never satisfies this one. */
  segment: number;
  id: number;
  /** Highest fenced segment after this request. */
  watermark: number;
  /** Requests of exactly `segment` still in progress at the fence instant. */
  open: number;
  /** Requests of earlier segments still in progress (they belong to segments that were already sealed without finality). */
  openEarlier: number;
  /** Cumulative arrivals refused because their segment was already fenced. */
  fenced: number;
  /** Cumulative events attributed to a fenced request that was not in progress. Zero unless the producer broke the contract. */
  violations: number;
  /** The in-progress table overflowed once; finality can no longer be reported for any segment. */
  overflow: boolean;
};

export type FinalityKinds = { readonly start: readonly string[]; readonly terminal: readonly string[] };

/** First and terminal events per producer, from each stream's lifecycle automaton (ledger.ts). */
export const PLANE_FINALITY_KINDS: FinalityKinds = { start: ["INGRESS_ACCEPTED"], terminal: ["INGRESS_RESPONDED", "INGRESS_ABORTED"] };
export const BOUNDARY_FINALITY_KINDS: FinalityKinds = { start: ["BOUNDARY_ARRIVED"], terminal: ["BOUNDARY_RESPONDED", "BOUNDARY_ABORTED"] };
export const APP_FINALITY_KINDS: FinalityKinds = { start: ["APP_ADMITTED", "APP_REFUSED"], terminal: ["APP_REFUSED", "APP_COMPLETED", "APP_ABORTED"] };

/** 48-bit segment numbers: the first eight base64url characters of a 22-character id. */
export const MAX_SEGMENT = 2 ** 48 - 1;
const ID22 = /^[A-Za-z0-9_-]{22}$/;
const SEGMENT_BYTES = 6;
const RANDOM_BYTES = 10;

/** A 22-character correlation id carrying `segment` followed by 80 random bits. */
export function segmentNonce(segment: number, random: Uint8Array): string {
  if (!Number.isSafeInteger(segment) || segment < 1 || segment > MAX_SEGMENT) throw new Error("invalid segment number");
  if (random.length !== RANDOM_BYTES) throw new Error("expected 10 random bytes");
  const bytes = Buffer.alloc(SEGMENT_BYTES + RANDOM_BYTES);
  bytes.writeUIntBE(segment, 0, SEGMENT_BYTES);
  Buffer.from(random).copy(bytes, SEGMENT_BYTES);
  return bytes.toString("base64url");
}

/** The segment number an id carries, or null for anything that is not a 22-character base64url id. */
export function nonceSegment(nonce: string): number | null {
  if (!ID22.test(nonce)) return null;
  return Buffer.from(nonce.slice(0, 8), "base64url").readUIntBE(0, SEGMENT_BYTES);
}

/** Validates the untrusted shape of a fence carried by an IPC message. Null when absent or malformed. */
export function parseFence(value: unknown): FenceRequest | null {
  if (typeof value !== "object" || value === null) return null;
  const { segment, id } = value as { segment?: unknown; id?: unknown };
  if (typeof segment !== "number" || !Number.isSafeInteger(segment) || segment < 1 || segment > MAX_SEGMENT) return null;
  if (typeof id !== "number" || !Number.isSafeInteger(id) || id < 1) return null;
  return { segment, id };
}

/** A FIN reply is untrusted IPC input too: absent or malformed counters can never stand in for zero work. */
export function parseFinalityReport(value: unknown): FinalityReport | null {
  const fence = parseFence(value);
  if (fence === null || Array.isArray(value)) return null;
  const report = value as Partial<FinalityReport>;
  const count = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
  if (report.contract !== FINALITY_CONTRACT || !count(report.watermark) || report.watermark < fence.segment || report.watermark > MAX_SEGMENT
      || !count(report.open) || !count(report.openEarlier) || !count(report.fenced) || !count(report.violations)
      || typeof report.overflow !== "boolean") return null;
  return {
    contract: FINALITY_CONTRACT, ...fence, watermark: report.watermark,
    open: report.open, openEarlier: report.openEarlier, fenced: report.fenced, violations: report.violations, overflow: report.overflow,
  };
}

export class ProducerFinality {
  private watermark = 0;
  /** In-progress requests: id -> [segment, number of request handlings that emitted a first and no terminal event]. */
  private readonly inProgress = new Map<string, [number, number]>();
  private fencedCount = 0;
  private violationCount = 0;
  private overflowed = false;
  private readonly start: ReadonlySet<string>;
  private readonly terminal: ReadonlySet<string>;

  constructor(kinds: FinalityKinds, private readonly capacity = 4_096) {
    this.start = new Set(kinds.start);
    this.terminal = new Set(kinds.terminal);
  }

  private fenced(nonce: string): boolean {
    if (this.watermark === 0) return false;
    const segment = nonceSegment(nonce);
    return segment !== null && segment <= this.watermark;
  }

  /**
   * Call where the producer first knows a request's id, synchronously before its first event. False: the request's segment is
   * fenced and the request is not in progress here, so the caller must refuse it without processing it and without any event.
   */
  admit(nonce: string): boolean {
    if (!this.fenced(nonce) || this.inProgress.has(nonce)) return true;
    this.fencedCount++;
    return false;
  }

  /** Every event the producer emits, in emission order, before it enters the channel. */
  observe(event: { nonce: string | null; kind: string }): void {
    const nonce = event.nonce;
    if (nonce === null) return;
    const entry = this.inProgress.get(nonce);
    if (entry === undefined && this.fenced(nonce)) this.violationCount++;
    if (this.start.has(event.kind)) {
      if (entry) entry[1]++;
      else if (this.inProgress.size >= this.capacity) this.overflowed = true;
      else this.inProgress.set(nonce, [nonceSegment(nonce) ?? 0, 1]);
    }
    if (this.terminal.has(event.kind)) {
      const current = this.inProgress.get(nonce);
      if (current && --current[1] === 0) this.inProgress.delete(nonce);
    }
  }

  /** Raises the watermark to `request.segment` (never lowers it) and reports, at the same instant, what is still in progress. */
  fence(request: FenceRequest): FinalityReport {
    this.watermark = Math.max(this.watermark, request.segment);
    let open = 0;
    let openEarlier = 0;
    for (const [segment, count] of this.inProgress.values()) {
      if (segment === request.segment) open += count;
      else if (segment < request.segment) openEarlier += count;
    }
    return {
      contract: FINALITY_CONTRACT, segment: request.segment, id: request.id, watermark: this.watermark, open, openEarlier,
      fenced: this.fencedCount, violations: this.violationCount, overflow: this.overflowed,
    };
  }
}
