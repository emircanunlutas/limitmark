import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { FPR_POISON_THRESHOLD } from "../../../defense/core/credit-filter";
import { ENROLL_SKIP_REASONS } from "../../../defense/core/enrollment";
import { L2_ERROR_KINDS, UNIT, type LanesSnapshot } from "../../../defense/core/lanes";
import type { PlaneEvent } from "../../../defense/core/ledger";
import { PRIVATE_INQUIRY_L2 as policy } from "../../../defense/plane/inquiry-credit";
import type { L2StageStats } from "../../../defense/plane/l2-stage";
import { auditBucket, bucketLaneOf } from "../lane-accounting";
import type { FiniteLanesOwner } from "./finite-lanes";

type Owner = ReturnType<FiniteLanesOwner["snapshot"]>;
type Input = {
  worker: number;
  events: readonly PlaneEvent[];
  l2: L2StageStats;
  /** Exact natural open admissions already checked against their complete request records. */
  openDecisions?: number;
};
type Lane = "credited" | "unverified";
type Counts = Record<string, number>;
type Fill = [number, number];
const lanes = ["credited", "unverified"] as const;
const pair = () => ({ credited: 0, unverified: 0 });
const count = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;
const tag = (s: unknown): s is string => typeof s === "string" && /^[A-Za-z0-9_-]{16}$/.test(s);
const lane = (s: unknown): s is Lane => s === "credited" || s === "unverified";
const add = (counts: Counts, key: string, n = 1) => { counts[key] = (counts[key] ?? 0) + n; };

function check(condition: unknown, part: string): asserts condition {
  if (!condition) throw new Error("Finite policy mismatch in " + part);
}

const base = new Set(["kind", "seq", "t", "nonce"]);
const decisionFields = new Set([
  "class", "lane", "outcome", "shedReason", "l2ErrorKind", "spent", "touched", "held", "creditTag", "dt", "lvl", "lseq", "policySeq",
]);
const enrollFields = new Set(["creditTag", "fill", "policySeq"]);
const skipFields = new Set(["skipReason", "policySeq"]);

function shape(e: PlaneEvent, allowed: ReadonlySet<string>) {
  check((e.nonce === "" || e.nonce === null) && count(e.seq) && Number.isFinite(e.t) && e.t >= 0, "event envelope");
  for (const key of Object.keys(e)) {
    check(base.has(key) || allowed.has(key) || e[key as keyof PlaneEvent] === undefined, "event fields");
  }
}

function validateDecision(e: PlaneEvent) {
  shape(e, decisionFields);
  const { class: cls, lane: selected, outcome, l2ErrorKind, spent, touched, shedReason } = e;
  check(cls === "open" || cls === "mutation" || cls === "unknown", "operation class");
  if (cls === "open") {
    check(selected === "open" && (outcome === "admitted" || outcome === "degraded") && e.policySeq === undefined, "open decision");
  } else if (selected === null) {
    check(outcome === "error" || outcome === "shed", "evaluator outcome");
  } else {
    check(lane(selected) && (outcome === "admitted" || outcome === "shed"), "lane outcome");
  }
  check(shedReason === (outcome === "shed" ? selected === null ? "evaluator_saturation" : "lane_budget" : undefined), "shed reason");
  if (outcome === "error") {
    check(l2ErrorKind && L2_ERROR_KINDS.includes(l2ErrorKind), "error reason");
    if (l2ErrorKind === "ledger_full") check(cls === "mutation" && spent === undefined && touched === undefined, "ledger refusal");
  } else check(l2ErrorKind === undefined && spent === undefined && touched === undefined, "discard");
  if (spent !== undefined) check(lane(spent) && touched === undefined, "spent");
  if (touched !== undefined) check(lane(touched), "touched");
  const bucket = spent ?? touched ?? selected;
  if (bucket === "credited") check(cls === "mutation", "credited class");
  if (lane(bucket)) {
    check(count(e.dt) && count(e.lseq) && e.lseq > 0 && count(e.lvl) && e.lvl <= policy[bucket].capacity * UNIT, "bucket evidence");
  } else check(e.dt === undefined && e.lseq === undefined && e.lvl === undefined, "unexpected bucket");
  if (e.held !== undefined) {
    check(e.held === true && bucket === "credited" && (outcome === "shed" || touched === "credited"), "hold");
  }
  check(selected === "credited" && outcome === "admitted" ? tag(e.creditTag) : e.creditTag === undefined, "credit tag");
}

function validFill(fill: unknown): fill is Fill {
  return Array.isArray(fill) && fill.length === 2 && count(fill[0]) && count(fill[1])
    && fill[0] <= policy.filterBits && fill[1] <= policy.filterBits;
}

/** Lower bound on rotations between two observed fills, including a rotation immediately after insertion. */
function rotations([active, previous]: Fill, [a, b]: Fill, insert: boolean) {
  if (!insert) {
    if (active === a && previous === b) return 0;
    check(a === 0 && (b === 0 || b === active), "final generation");
    return b === active ? 1 : 2;
  }
  const grows = (after: number) => after > active && after - active <= policy.filterHashes;
  if (previous === b && grows(a)) return 0;
  if (a === 0) {
    if (grows(b)) return 1;
    check(b <= policy.filterHashes, "rotated insertion");
    return 2;
  }
  check(a <= policy.filterHashes && (b === 0 || b === active), "insertion");
  return b === active ? 1 : 2;
}

function checkState(s: LanesSnapshot) {
  const { filter: f, ledger: l, credited: c, unverified: u } = s;
  check(count(s.epoch) && f.epoch === s.epoch && count(f.rotations) && f.rotations >= Math.min(2, s.epoch)
    && f.rotations <= s.epoch && f.bitsPerGeneration === policy.filterBits && f.hashes === policy.filterHashes, "epochs");
  check(validFill(f.popcount) && count(f.inserts) && count(f.lookups) && count(f.hits) && f.hits <= f.lookups
    && f.popcount[0] + f.popcount[1] <= f.inserts * f.hashes, "filter");
  const ratios = f.popcount.map(n => n / f.bitsPerGeneration);
  const estimate = 1 - (1 - Math.pow(ratios[0], f.hashes)) * (1 - Math.pow(ratios[1], f.hashes));
  check(isDeepStrictEqual(f.fillRatio, ratios) && f.fprEstimate === estimate && s.poisoned === (estimate > FPR_POISON_THRESHOLD), "filter fill");
  check(l.capacity === policy.ledgerCapacity && l.stateViolations === 0 && count(l.size) && count(l.highWater)
    && count(l.committedLive) && count(l.allocated) && count(l.purged) && count(l.fullRefusals)
    && l.size + l.purged === l.allocated && l.size <= l.highWater && l.highWater <= Math.min(l.capacity, l.allocated)
    && (l.allocated === 0 || l.highWater > 0) && (s.epoch >= 2 || l.purged === 0), "ledger");
  check(l.size <= l.committedLive && l.committedLive <= l.size * policy.maxUses &&
    l.purged <= c.admitted - l.committedLive && c.admitted - l.committedLive <= l.purged * policy.maxUses, "ledger consumption");
  for (const name of lanes) {
    const bucket = s[name];
    check(bucket.capacity === policy[name].capacity && count(bucket.levelUnits) && bucket.levelUnits <= bucket.capacity * UNIT
      && count(bucket.takes) && count(bucket.admitted) && count(bucket.shed) && bucket.takes === bucket.admitted + bucket.shed, "bucket totals");
  }
  const digest = createHash("sha256").update(JSON.stringify({
    c: [c.capacity, c.levelUnits], u: [u.capacity, u.levelUnits], f: f.popcount, l: l.size,
  })).digest("hex").slice(0, 16);
  check(s.digest === digest, "state digest");
}

/** Reconcile the full local evaluator independently of the authority's worker counters. */
function checkWorker(input: Input, worker: Owner["workers"][number], ordered: PlaneEvent[], shared: Counts) {
  const { events, l2, openDecisions = 0 } = input;
  check(count(openDecisions) && l2.sharedPolicy === true && l2.localOpenReads === undefined && l2.occupancy === 0, "worker mode");
  const local = l2.lanes;
  checkState(local);
  check(local.filter.inserts === 0 && local.filter.lookups === 0 && local.ledger.fullRefusals === 0
    && lanes.every(name => local[name].takes === 0 && local[name].levelUnits === local[name].capacity * UNIT), "local policy use");
  const counts: Counts = {};
  const spent = pair();
  const errors = { timeout: 0, throw: 0, invalid_verdict: 0 };
  let decisions = openDecisions, pass = openDecisions, reject = 0, saturated = 0, degraded = 0;
  let enrolled = 0, already = 0, skipped = 0, degradedSkips = 0, entered = 0;
  if (openDecisions) add(counts, "open.open.admitted", openDecisions);
  for (const e of events) {
    if (e.kind === "L2_ENTERED") {
      shape(e, base);
      entered++;
      continue;
    }
    if (e.kind === "L2_DECIDED") {
      validateDecision(e);
      decisions++;
      const key = `${e.class}.${e.lane ?? "none"}.${e.outcome}`;
      add(counts, key);
      if (e.outcome === "admitted") pass++;
      if (e.outcome === "degraded") degraded++;
      if (e.shedReason === "lane_budget") reject++;
      if (e.shedReason === "evaluator_saturation") saturated++;
      if (e.l2ErrorKind) errors[e.l2ErrorKind === "ledger_full" ? "throw" : e.l2ErrorKind]++;
      if (e.class === "open") { check(!openDecisions, "double counted reads"); continue; }
      add(shared, key);
      if (lane(e.spent)) spent[e.spent]++;
    } else if (e.kind === "L2_ENROLLED") {
      shape(e, enrollFields);
      check(tag(e.creditTag) && validFill(e.fill), "enrollment");
      enrolled++;
    } else {
      check(e.kind === "L2_ENROLL_SKIPPED", "event kind");
      shape(e, skipFields);
      check(e.skipReason && ENROLL_SKIP_REASONS.includes(e.skipReason) && e.skipReason !== "simulated"
        && e.skipReason !== "not_get_form_route", "skip");
      skipped++;
      if (e.skipReason === "degraded") degradedSkips++;
      if (e.skipReason !== "already_enrolled") { check(e.policySeq === undefined, "local skip"); continue; }
      already++;
    }
    const seq = e.policySeq;
    check(count(seq) && seq > 0 && seq <= ordered.length && ordered[seq - 1] === undefined, "policy order");
    ordered[seq - 1] = e;
  }
  check((!entered || entered === decisions) && count(decisions) && isDeepStrictEqual(local.decisions, counts)
    && isDeepStrictEqual(local.spentOnDiscard, spent), "local decisions");
  check(degradedSkips <= degraded && enrolled + skipped - degradedSkips <= (counts["open.open.admitted"] ?? 0), "render counts");
  const stateful = Object.fromEntries(Object.entries(counts).filter(([key]) => !key.startsWith("open.")));
  check(worker.disconnected === true && worker.pending === 0 && worker.enrolled === enrolled && worker.alreadyEnrolled === already
    && isDeepStrictEqual(worker.decisions, stateful) && isDeepStrictEqual(worker.spentOnDiscard, spent), "worker closeout");
  const c = l2.composer;
  const allErrors = c.error.timeout + c.error.throw + c.error.invalid_verdict;
  check(c.inFlight === 0 && c.evaluated === decisions && c.pass === pass && c.reject === reject
    && count(c.shed) && c.shed >= saturated && allErrors + c.shed === degraded + saturated + errors.throw + errors.timeout + errors.invalid_verdict
    && count(c.error.throw) && c.error.throw >= errors.throw && count(c.error.invalid_verdict) && c.error.invalid_verdict >= errors.invalid_verdict
    && count(c.error.timeout) && c.error.timeout >= errors.timeout && count(c.inFlightHighWater) && c.inFlightHighWater <= decisions
    && (!decisions || c.inFlightHighWater > 0) && count(c.abandoned) && count(c.abandonedReclaimed) && c.abandonedReclaimed <= c.abandoned
    && count(c.lateVerdictsDiscarded) && c.abandoned + c.lateVerdictsDiscarded <= c.error.timeout, "composer");
  return { decisions, enrolled, already };
}

/** Snapshot reads refill in credited, then unverified order. No worker timestamp is compared to the owner. */
function finalClock(owner: Owner, name: Lane, tail: PlaneEvent | undefined, earliest: number) {
  const bucket = owner[name];
  const capacity = bucket.capacity * UNIT;
  if (!tail) {
    check(bucket.levelUnits === capacity, "idle bucket");
    return earliest;
  }
  const refill = policy[name].refillPerSecond * 1000;
  const elapsed = (bucket.levelUnits - tail.lvl!) / refill;
  check(elapsed >= 0, "final bucket level");
  if (bucket.levelUnits === capacity) return Math.max(earliest, tail.dt! + Math.ceil(elapsed));
  check(count(elapsed) && tail.dt! + elapsed >= earliest, "final bucket clock");
  return tail.dt! + elapsed;
}

function replay(owner: Owner, ordered: PlaneEvent[]) {
  const creditedUses = new Map<string, { generation: number; uses: number; firstUse?: number }>();
  let fill: Fill = [0, 0];
  let generation = 0, knownAllocations = 0, enrolled = 0, full = 0, mutations = 0, held = 0, clock = 0;
  const admitted = pair(), spent = pair(), touched = pair(), next = pair();
  const tail: Partial<Record<Lane, PlaneEvent>> = {};
  const bucketed: { event: PlaneEvent; bucketLane: Lane }[] = [];
  for (const event of ordered) {
    check(event, "missing policy operation");
    if (event.kind === "L2_ENROLLED") {
      generation += rotations(fill, event.fill!, true);
      fill = event.fill!;
      const prior = creditedUses.get(event.creditTag!);
      if (prior) {
        check(generation > prior.generation && (prior.firstUse === undefined || generation >= prior.firstUse + 2), "credit refresh");
      }
      creditedUses.set(event.creditTag!, { uses: 0, generation });
      enrolled++;
      continue;
    }
    if (event.kind === "L2_ENROLL_SKIPPED") {
      check(enrolled > 0, "duplicate without a prior enrollment");
      continue;
    }
    if (event.l2ErrorKind === "ledger_full") full++;
    const name = bucketLaneOf(event);
    if (!lane(name)) continue;
    check(event.lseq === ++next[name] && event.dt! >= clock, "bucket order");
    clock = event.dt!;
    tail[name] = event;
    bucketed.push({ event, bucketLane: name });
    if (event.class === "mutation") mutations++;
    if (event.held) held++;
    if (name === "credited") {
      check(admitted.credited + spent.credited < enrolled * policy.maxUses, "credit supply");
      if (event.outcome === "admitted") {
        const credit = creditedUses.get(event.creditTag!);
        check(credit && generation < credit.generation + 2 && credit.uses < policy.maxUses, "credit use");
        if (!credit.uses) { knownAllocations++; credit.firstUse = generation; }
        credit.uses++;
      }
    }
    if (event.outcome === "admitted") admitted[name]++;
    if (event.spent) spent[name]++;
    if (event.touched) touched[name]++;
  }
  const { filter, ledger } = owner;
  check(generation + rotations(fill, filter.popcount, false) <= filter.rotations, "filter history");
  check(filter.inserts === enrolled && filter.lookups <= mutations + full && filter.hits >= next.credited + full, "membership counts");
  // Discarded spends carry their bucket action but no tag. Bound their allocations independently of tagged admissions.
  check(ledger.fullRefusals === full && knownAllocations <= ledger.allocated
    && ledger.allocated <= knownAllocations + spent.credited && ledger.allocated <= enrolled, "credit allocations");
  check(isDeepStrictEqual(owner.spentOnDiscard, spent), "global discards");
  for (const name of lanes) {
    const audit = auditBucket(bucketed, name, policy[name]);
    const budget = owner[name];
    check(!audit.gaps && !audit.mismatches && audit.decisions === budget.takes && audit.admitted === budget.admitted
      && audit.shed === budget.shed && budget.admitted === admitted[name] + spent[name], "budget replay");
    clock = finalClock(owner, name, tail[name], clock);
  }
  return { ...admitted, held, spent, touched };
}

/**
 * Audit one closed cohort. The collector checks each receipt and producer sequence before stripping
 * identities. Only policySeq orders stateful operations here, independent of worker and completion order.
 */
export function reconcilePolicy(owners: Owner, inputs: readonly Input[]) {
  check(owners.failed === false && owners.pending === 0 && Array.isArray(owners.workers)
    && inputs.length > 0 && owners.workers.length === inputs.length, "owner closeout");
  const available = new Map(owners.workers.map(w => [w.worker, w]));
  check(available.size === inputs.length && count(owners.policySeq)
    && owners.policySeq <= inputs.reduce((n, group) => n + group.events.length, 0), "policy size");
  checkState(owners);
  // An all-document window allocates no per-read storage here.
  const ordered = new Array<PlaneEvent>(owners.policySeq);
  const shared: Counts = {};
  let decisions = 0, enrolled = 0, alreadyEnrolled = 0;
  for (const input of inputs) {
    const worker = available.get(input.worker);
    check(worker && count(input.worker) && input.worker < inputs.length, "worker identity");
    available.delete(input.worker);
    const local = checkWorker(input, worker, ordered, shared);
    decisions += local.decisions;
    enrolled += local.enrolled;
    alreadyEnrolled += local.already;
  }
  check(!available.size && count(decisions) && owners.enrolled === enrolled && owners.alreadyEnrolled === alreadyEnrolled
    && isDeepStrictEqual(owners.decisions, shared), "global totals");
  return { enrolled, alreadyEnrolled, ...replay(owners, ordered), decisions, policySeq: owners.policySeq };
}
