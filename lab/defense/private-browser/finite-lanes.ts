import { isDeepStrictEqual } from "node:util";
import type { EnrollmentEvent, FiniteLanesPort } from "../../../defense/core/l2-port";
import {
  discardedDecision, failureDecision, JourneyLanes, UNIT, type LaneDecision, type LanesConfig,
} from "../../../defense/core/lanes";

type Row = Record<string, unknown>;
type Stateful = "mutation" | "unknown";
type Transport = { call(input: unknown): unknown; fatal(): never };

function check(condition: unknown): asserts condition {
  // Do not include a command, token or response in an exception.
  if (!condition) throw new Error("Invalid finite policy exchange");
}

const row = (value: unknown): value is Row =>
  typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype;
const fields = (value: Row, ...keys: string[]) =>
  Object.keys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const count = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const stateful = (cls: unknown): cls is Stateful => cls === "mutation" || cls === "unknown";
const token = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{43}$/.test(value);
const tag = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{16}$/.test(value);

type Worker = {
  disconnected: boolean;
  pending: Map<number, LaneDecision>;
  decisions: Record<string, number>;
  spentOnDiscard: { credited: number; unverified: number };
  enrolled: number;
  alreadyEnrolled: number;
};

/**
 * The transport binds each inherited pipe to one worker for this window. There is one
 * synchronous state machine, one clock and one sequence. Only redacted decisions wait
 * here for the composer's final outcome. A pending spend is already irreversible.
 */
export class FiniteLanesOwner {
  private readonly lanes: JourneyLanes;
  private readonly workers = new Map<number, Worker>();
  private policySeq = 0;
  private failed = false;

  constructor(config: LanesConfig, private readonly maxPendingPerWorker = 4_096) {
    check(count(maxPendingPerWorker) && maxPendingPerWorker > 0);
    this.lanes = new JourneyLanes(config);
  }

  private worker(id: number): Worker {
    check(count(id));
    let worker = this.workers.get(id);
    if (!worker) {
      worker = {
        disconnected: false, pending: new Map(), decisions: {},
        spentOnDiscard: { credited: 0, unverified: 0 }, enrolled: 0, alreadyEnrolled: 0,
      };
      this.workers.set(id, worker);
    }
    return worker;
  }

  private next(): number {
    check(this.policySeq < Number.MAX_SAFE_INTEGER);
    return ++this.policySeq;
  }

  handle(worker: number, input: unknown): unknown {
    try {
      check(!this.failed && row(input));
      const state = this.worker(worker);
      check(!state.disconnected);
      if (input.op === "enroll") {
        check(fields(input, "op", "token") && token(input.token));
        const policySeq = this.next();
        const result = this.lanes.enroll(input.token);
        if (!result.ok) {
          state.alreadyEnrolled++;
          return { kind: "L2_ENROLL_SKIPPED", skipReason: result.reason, policySeq };
        }
        state.enrolled++;
        return { kind: "L2_ENROLLED", creditTag: result.creditTag, fill: this.lanes.filter.stats().popcount, policySeq };
      }
      if (input.op === "decide") {
        check(fields(input, "op", "cls", "token") && stateful(input.cls) &&
          (input.token === null || (input.cls === "mutation" && token(input.token))));
        check(state.pending.size < this.maxPendingPerWorker);
        const policySeq = this.next();
        const made = { ...this.lanes.decideProjected(input.cls, input.token), policySeq };
        state.pending.set(policySeq, made);
        return { ...made };
      }
      check(input.op === "record" && fields(input, "op", "decision") && row(input.decision));
      return this.record(state, input.decision);
    } catch {
      this.failed = true;
      throw new Error("Finite policy owner stopped");
    }
  }

  private record(state: Worker, final: Row): { recorded: number } {
    check(stateful(final.class));
    const seq = final.policySeq;
    let decision: LaneDecision;
    if (seq === undefined) {
      // Saturation or an evaluator failure before a decision reached the owner.
      const failure = final.outcome === "shed" ? "saturation" : final.errorKind;
      check(failure === "saturation" || failure === "throw" || failure === "timeout" || failure === "invalid_verdict");
      decision = failureDecision(final.class, failure);
    } else {
      check(count(seq));
      const made = state.pending.get(seq);
      check(made && made.class === final.class);
      if (made.outcome !== "error" && final.outcome === "error") {
        const failure = final.errorKind;
        check(failure === "throw" || failure === "timeout" || failure === "invalid_verdict");
        decision = discardedDecision(made.class, failure, made);
      } else decision = made;
    }
    check(isDeepStrictEqual(decision, final));
    const recorded = decision.policySeq ?? this.next();
    this.lanes.record(decision);
    const key = `${decision.class}.${decision.lane ?? "none"}.${decision.outcome}`;
    state.decisions[key] = (state.decisions[key] ?? 0) + 1;
    if (decision.spent === "credited" || decision.spent === "unverified") state.spentOnDiscard[decision.spent]++;
    state.pending.delete(recorded);
    return { recorded };
  }

  disconnect(worker: number): void {
    const state = this.worker(worker);
    state.disconnected = true;
    if (state.pending.size) this.failed = true;
  }

  snapshot() {
    const workers = Array.from(this.workers, ([worker, state]) => ({
      worker, disconnected: state.disconnected, pending: state.pending.size,
      decisions: { ...state.decisions }, spentOnDiscard: { ...state.spentOnDiscard },
      enrolled: state.enrolled, alreadyEnrolled: state.alreadyEnrolled,
    })).sort((a, b) => a.worker - b.worker);
    return {
      ...this.lanes.snapshot(), policySeq: this.policySeq, failed: this.failed, workers,
      pending: workers.reduce((sum, worker) => sum + worker.pending, 0),
      enrolled: workers.reduce((sum, worker) => sum + worker.enrolled, 0),
      alreadyEnrolled: workers.reduce((sum, worker) => sum + worker.alreadyEnrolled, 0),
    };
  }
}

/** Accept only a result that the synchronous state machine could have produced. */
function readDecision(reply: Row, cls: Stateful, hasToken: boolean, policySeq: number): LaneDecision {
  const { lane, outcome, dt, lvl, lseq } = reply;
  let result: LaneDecision;
  if (lane === null) {
    check(hasToken);
    result = { class: cls, lane, outcome: "error", errorKind: "ledger_full", policySeq };
  } else {
    check(lane === "unverified" || (lane === "credited" && hasToken));
    check(count(dt) && count(lvl) && count(lseq) && lseq > 0);
    check(outcome === "admitted" || outcome === "shed");
    result = { class: cls, lane, outcome, dt, lvl, lseq, policySeq };
    if (outcome === "shed") {
      result.shedReason = "lane_budget";
      if (reply.held === true) {
        check(lane === "credited" && lvl >= UNIT && lvl < 2 * UNIT);
        result.held = true;
      } else check(lvl < UNIT);
    } else if (lane === "credited") {
      check(tag(reply.creditTag));
      result.creditTag = reply.creditTag;
    }
  }
  check(isDeepStrictEqual(result, reply));
  return result;
}

/**
 * One private synchronous pipe per worker. fatal() exits the process even inside a
 * composer or delivery observer that catches exceptions. Never repeat a command.
 */
export function finiteLanesPort(transport: Transport): FiniteLanesPort {
  const call = transport.call.bind(transport);
  const stop = transport.fatal.bind(transport);
  let stopped = false;
  let last = 0;
  function fatal(): never {
    stopped = true;
    return stop();
  }
  function exchange<T>(input: Row, read: (reply: Row) => T): T {
    if (stopped) return fatal();
    try {
      const reply = call(input);
      check(row(reply));
      return read(reply);
    } catch { return fatal(); }
  }
  function ordered(value: unknown): number {
    check(count(value) && value > last);
    last = value;
    return value;
  }
  return Object.freeze<FiniteLanesPort>({
    fatal,
    decide(cls, value) {
      return exchange({ op: "decide", cls, token: value }, reply =>
        readDecision(reply, cls, cls === "mutation" && value !== null, ordered(reply.policySeq)));
    },
    record(decision) {
      return exchange({ op: "record", decision }, reply => {
        check(fields(reply, "recorded"));
        if (decision.policySeq === undefined) return { ...decision, policySeq: ordered(reply.recorded) };
        check(reply.recorded === decision.policySeq);
        return decision;
      });
    },
    enroll(value) {
      return exchange<EnrollmentEvent>({ op: "enroll", token: value }, reply => {
        const policySeq = ordered(reply.policySeq);
        if (reply.kind === "L2_ENROLL_SKIPPED") {
          check(fields(reply, "kind", "skipReason", "policySeq") && reply.skipReason === "already_enrolled");
          return { kind: "L2_ENROLL_SKIPPED", skipReason: reply.skipReason, policySeq };
        }
        check(fields(reply, "kind", "creditTag", "fill", "policySeq") && reply.kind === "L2_ENROLLED" && tag(reply.creditTag));
        const fill = reply.fill;
        check(Array.isArray(fill) && fill.length === 2 && count(fill[0]) && count(fill[1]));
        return { kind: "L2_ENROLLED", creditTag: reply.creditTag, fill: [fill[0], fill[1]], policySeq };
      });
    },
  });
}
