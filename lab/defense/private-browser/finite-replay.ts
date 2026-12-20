/**
 * Finite, same-host replay coordination. The supervisor gives each verifier a private,
 * generation-bound channel. Its authenticated worker number comes from that channel.
 * No request can choose a worker, a retention time or an individual key to release.
 */
import {
  ClockFence, ReplayGuard, ReplayTicket, type ReplayStats, type ReserveRequest,
} from "../../../defense/core/replay-guard";
import { BA_MAX_LIFETIME_MS, HOP_SKEW_MS, PB_MAX_LIFETIME_MS, type HopRole } from "../../../defense/core/hop-proof";
import { RETAIN_BA_MS, RETAIN_PB_MS } from "../../../defense/core/hop-admission";
import type { ReplayTimeReason, ReplayWindow, SharedReplay, SharedReserveResult } from "../../../defense/core/shared-replay";

type Transport = { call(input: unknown): unknown; fatal(): never };
type Denial = Extract<SharedReserveResult, { ok: false }>["reason"];
type TimedId = ReplayWindow & { jti: string };
type WorkerState = {
  last: number;
  disconnected: boolean;
  tickets: Map<number, ReplayTicket>;
  replay: ReplayStats;
};

export type FiniteReplaySnapshot = {
  role: HopRole;
  capacity: number;
  replay: ReplayStats;
  clockStep: boolean;
  clockStepMs: number;
  fenceMs: number;
  failed: boolean;
  openTickets: number;
  workers: { worker: number; disconnected: boolean; openTickets: number; replay: ReplayStats }[];
};

function requireValid(value: unknown): asserts value {
  if (!value) throw new Error("Invalid finite replay exchange");
}

function record(value: unknown, length: number): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype && Object.keys(value).length === length;
}

const counter = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const identifier = (s: unknown): s is string => typeof s === "string" && /^[A-Za-z0-9_-]{22}$/.test(s);
const width = (role: HopRole) => role === "pb" ? 1 : 2;
const prefix = (role: HopRole, index: number) => index === 0 ? role : "ln";
const retention = (role: HopRole, index: number) => prefix(role, index) === "ba" ? RETAIN_BA_MS : RETAIN_PB_MS;

function emptyStats(): ReplayStats {
  return { reserved: 0, committed: 0, burned: 0, replayRejected: 0, capacityRejected: 0, purged: 0, open: 0, size: 0, highWater: 0, stateViolations: 0 };
}

const fields = Object.keys(emptyStats());
function validStats(value: unknown): value is ReplayStats {
  if (!record(value, fields.length) || !fields.every(field => counter(value[field]))) return false;
  const s = value as ReplayStats;
  return s.reserved === s.committed + s.burned + s.open && s.size === s.reserved - s.purged
    && s.open <= s.size && s.size <= s.highWater && s.highWater <= s.reserved;
}

function denial(value: unknown): value is Denial {
  return value === "full" || value === "replayed" || value === "ob.clock_step" || value === "ob.lifetime_invalid"
    || value === "ob.expired" || value === "ob.not_yet_valid" || value === "ob.before_fence";
}

/** The owner has no issuer, verification key or proof. It can only narrow the worker's already verified time window. */
function timeReason(role: HopRole, proofs: readonly TimedId[], now: number, fence: ClockFence): ReplayTimeReason | null {
  requireValid(counter(now) && counter(fence.fenceMs));
  if (fence.stepDetected()) return "ob.clock_step";
  for (let i = 0; i < proofs.length; i++) {
    const { iat, exp } = proofs[i];
    const lifetime = prefix(role, i) === "ba" ? BA_MAX_LIFETIME_MS : PB_MAX_LIFETIME_MS;
    if (exp <= iat || exp - iat > lifetime) return "ob.lifetime_invalid";
    if (iat - HOP_SKEW_MS > now) return "ob.not_yet_valid";
    if (now > exp + HOP_SKEW_MS) return "ob.expired";
    if (iat < fence.fenceMs) return "ob.before_fence";
  }
  return null;
}

export class FiniteReplayOwner {
  private readonly guard: ReplayGuard;
  private readonly fence = new ClockFence(() => Date.now(), () => performance.now());
  private readonly workers = new Map<number, WorkerState>();
  // Attribution only. The guard alone decides admission, expiry and capacity. Within
  // each namespace the fixed retention puts expiries in reservation order.
  private readonly stock = { pb: new Map<string, WorkerState>(), ba: new Map<string, WorkerState>(), ln: new Map<string, WorkerState>() };
  private attributedPurges = 0;
  private failed = false;

  constructor(private readonly role: HopRole, private readonly capacity: number) {
    requireValid(role === "pb" || role === "ba");
    requireValid(counter(capacity) && capacity > 0 && Number.isSafeInteger(capacity * width(role)));
    this.guard = new ReplayGuard(capacity * width(role), () => performance.now());
  }

  private session(worker: number): WorkerState {
    requireValid(counter(worker));
    let state = this.workers.get(worker);
    if (!state) {
      state = { last: 0, disconnected: false, tickets: new Map(), replay: emptyStats() };
      this.workers.set(worker, state);
    }
    return state;
  }

  /** A malformed, duplicated or uncertain command cannot be retried in this generation. */
  handle(worker: number, input: unknown): unknown {
    try {
      requireValid(!this.failed);
      const session = this.session(worker);
      requireValid(!session.disconnected && (record(input, 4) || record(input, 3)));
      const { role, seq, op } = input;
      requireValid(role === this.role && counter(seq) && seq === session.last + 1);
      session.last = seq;
      if (op === "stats") {
        requireValid(record(input, 3));
        return { role, seq, op, replay: { ...session.replay } };
      }
      requireValid(record(input, 4));
      if (op === "reserve") {
        const { proofs } = input;
        requireValid(Array.isArray(proofs) && proofs.length === width(this.role));
        const batch: TimedId[] = [];
        for (const proof of proofs) {
          requireValid(record(proof, 3));
          const { jti, iat, exp } = proof;
          requireValid(identifier(jti) && counter(iat) && counter(exp));
          batch.push({ jti, iat, exp });
        }
        const result = this.reserve(session, seq, batch);
        return { role, seq, op, result };
      }
      const { ticket } = input;
      requireValid((op === "commit" || op === "burn") && counter(ticket) && session.tickets.has(ticket));
      if (op === "commit" && this.fence.stepDetected()) {
        this.settle(session, ticket, "burn");
        throw new Error("Replay clock changed");
      }
      this.settle(session, ticket, op);
      return { role, seq, op, settled: ticket };
    } catch {
      this.failed = true;
      throw new Error("Finite replay owner stopped");
    }
  }

  private reserve(session: WorkerState, seq: number, proofs: readonly TimedId[]): "granted" | Denial {
    const requests = proofs.map(({ jti }, i) => ({ key: prefix(this.role, i) + ":" + jti, retainMs: retention(this.role, i) }));
    const reason = timeReason(this.role, proofs, Date.now(), this.fence);
    if (reason !== null) return reason;
    const result = this.guard.reserve(requests);
    const stats = session.replay;
    if (result.ok) {
      // Retain custody even if an attribution invariant subsequently fails.
      session.tickets.set(seq, result.ticket);
      stats.reserved += requests.length;
      stats.open += requests.length;
    }
    this.accountPurges(result.ok ? requests : []);
    if (!result.ok) {
      if (result.reason === "full") stats.capacityRejected++;
      else stats.replayRejected++;
      return result.reason;
    }
    for (let i = 0; i < requests.length; i++) {
      const index = this.stock[prefix(this.role, i)];
      requireValid(!index.has(requests[i].key));
      index.set(requests[i].key, session);
    }
    stats.size += requests.length;
    stats.highWater = Math.max(stats.highWater, stats.size);
    return "granted";
  }

  private accountPurges(reinserted: readonly ReserveRequest[]): void {
    const purged = this.guard.stats().purged;
    if (this.attributedPurges === purged) return;
    for (const index of Object.values(this.stock)) {
      for (const [key, session] of index) {
        const state = this.guard.stateOf(key);
        // An old key can be purged and reserved anew in the same guard call.
        if (state === "RESERVED" && !reinserted.some(entry => entry.key === key)) continue;
        if (state === "COMMITTED" || state === "BURNED") break;
        index.delete(key);
        session.replay.size--;
        session.replay.purged++;
        if (++this.attributedPurges === purged) return;
      }
    }
    throw new Error("Replay expiry attribution mismatch");
  }

  private settle(session: WorkerState, id: number, operation: "commit" | "burn"): void {
    const ticket = session.tickets.get(id);
    requireValid(ticket && !ticket.isSettled);
    if (operation === "commit") ticket.commit();
    else ticket.burn();
    session.tickets.delete(id);
    session.replay.open -= width(this.role);
    if (operation === "commit") session.replay.committed += width(this.role);
    else session.replay.burned += width(this.role);
  }

  /** The endpoint is retired permanently. A lost worker with live tickets invalidates this run. */
  disconnect(worker: number): void {
    const session = this.session(worker);
    if (session.disconnected) return;
    session.disconnected = true;
    if (session.tickets.size) this.failed = true;
    for (const id of session.tickets.keys()) this.settle(session, id, "burn");
  }

  snapshot(): FiniteReplaySnapshot {
    const workers = Array.from(this.workers, ([worker, session]) => ({
      worker, disconnected: session.disconnected, openTickets: session.tickets.size, replay: { ...session.replay },
    })).sort((a, b) => a.worker - b.worker);
    const openTickets = workers.reduce((sum, entry) => sum + entry.openTickets, 0);
    const replay = this.guard.stats();
    const clockStepMs = this.fence.stepMs();
    const clockStep = this.fence.stepDetected();
    return { role: this.role, capacity: this.capacity, replay, clockStep, clockStepMs, fenceMs: this.fence.fenceMs,
      failed: this.failed || clockStep, openTickets, workers };
  }
}

/** Transport is a private, bounded synchronous exchange. No callback on the waiting event loop can complete it. */
export function finiteReplayPort(role: HopRole, transport: Transport): SharedReplay {
  requireValid(role === "pb" || role === "ba");
  let last = 0;
  let stopped = false;

  function fatal(): never {
    stopped = true;
    return transport.fatal();
  }

  function exchange(op: "reserve" | "commit" | "burn" | "stats", payload: object): Record<string, unknown> {
    if (stopped) throw new Error("Finite replay endpoint stopped");
    try {
      const seq = ++last;
      requireValid(counter(seq));
      const reply = transport.call({ role, seq, op, ...payload });
      requireValid(record(reply, 4) && reply.role === role && reply.seq === seq && reply.op === op);
      return reply;
    } catch {
      return fatal();
    }
  }

  function reserve(requests: readonly ReserveRequest[], windows: readonly ReplayWindow[]): SharedReserveResult {
    if (requests.length !== width(role) || windows.length !== width(role)) return fatal();
    const proofs: TimedId[] = [];
    for (let i = 0; i < requests.length; i++) {
      const { key, retainMs } = requests[i];
      const { iat, exp } = windows[i];
      const jti = key.slice(3);
      if (!identifier(jti) || key !== prefix(role, i) + ":" + jti || retainMs !== retention(role, i) || !counter(iat) || !counter(exp)) return fatal();
      proofs.push({ jti, iat, exp });
    }
    const reply = exchange("reserve", { proofs });
    const result = reply.result;
    if (denial(result)) return { ok: false, reason: result };
    const ticket = reply.seq;
    if (result !== "granted" || !counter(ticket)) return fatal();
    // ReplayTicket marks itself settled before this callback. An ambiguous commit
    // stops the endpoint, so the admission finally block never retries it as a burn.
    return { ok: true, ticket: new ReplayTicket(next => {
      if (next === "VIOLATION") return fatal();
      const ack = exchange(next === "COMMITTED" ? "commit" : "burn", { ticket });
      if (ack.settled !== ticket) return fatal();
    }) };
  }

  function stats(): ReplayStats {
    const { replay } = exchange("stats", {});
    if (!validStats(replay)) return fatal();
    return { ...replay };
  }

  return Object.freeze({ role, reserve, stats });
}
