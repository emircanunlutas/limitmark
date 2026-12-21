import { isProxy } from "node:util/types";
import { FORM_ROUTE_TARGETS } from "../../../defense/core/enrollment";
import type { FiniteScope } from "../../../defense/core/finite-scope";
import { MUTATION_TARGET } from "../../../defense/core/types";
import { RETAIN_BA_MS, RETAIN_PB_MS } from "../../../defense/core/hop-admission";
import { REPLAY_PURGE_MS } from "../../../defense/core/replay-guard";
import { finiteConcurrency, MAX_IN_FLIGHT, type FiniteConcurrencyInput } from "./finite-concurrency";

export const FINITE_ROLES = ["plane", "pb", "ba"] as const;
export type FiniteRole = typeof FINITE_ROLES[number];
export const FINITE_FAMILIES = ["documents", "form", "enrollment", "credited", "transaction"] as const;
export type FiniteFamily = typeof FINITE_FAMILIES[number];

const defaults = Object.freeze({
  planeConnections: 512, boundaryConnections: 512, appConnections: 256,
  planeReadSockets: 16, boundaryReadSockets: 16, shapeSlots: 64, laneSlots: 64,
  queuedEvents: 4096, unackedEvents: 2048, frameEvents: 256, replayIoThreads: 0,
  replayCapacity: Math.ceil(10_000 * (Math.max(RETAIN_PB_MS, RETAIN_BA_MS) + REPLAY_PURGE_MS) / 1000) + MAX_IN_FLIGHT,
});
type Tiers = { -readonly [K in keyof typeof defaults]: number };
const max: Tiers = {
  planeConnections: 4096, boundaryConnections: 4096, appConnections: 4096,
  planeReadSockets: 512, boundaryReadSockets: 512, shapeSlots: 512, laneSlots: 512,
  queuedEvents: 65536, unackedEvents: 32768, frameEvents: 1024, replayCapacity: 262144, replayIoThreads: 4,
};
export type FiniteBudget = Readonly<{
  gatewayConnections: number; gatewayActive: number; gatewayWaiting: number; ingressInFlight: number;
}>;
export type FiniteInput = {
  family: FiniteFamily;
  groups?: number;
  concurrency?: FiniteConcurrencyInput;
  tiers?: Partial<Tiers>;
  /** Deployment-wide stock. Parallelism may not silently multiply any of these counts. */
  budget?: FiniteBudget;
};
export type FiniteProfile = Readonly<{
  family: FiniteFamily;
  groups: number;
  concurrency: ReturnType<typeof finiteConcurrency>;
  tiers: Readonly<Tiers>;
  budget: FiniteBudget;
}>;

function invalid(): never { throw new Error("Invalid finite deployment allocation"); }

function plain(value: object, keys: readonly string[]) {
  if (value === null || typeof value !== "object" || isProxy(value) || Array.isArray(value)
    || (Object.getPrototypeOf(value) !== Object.prototype && Object.getPrototypeOf(value) !== null)) invalid();
  for (const key of Reflect.ownKeys(value)) {
    if (typeof key !== "string" || !keys.includes(key)) invalid();
    const field = Object.getOwnPropertyDescriptor(value, key)!;
    if (!field.enumerable || !("value" in field) || field.value === undefined) invalid();
  }
}

/** One reviewable shape. Existing launchers never construct this profile. */
export function finiteProfile(input: FiniteInput): FiniteProfile {
  plain(input, ["family", "groups", "concurrency", "tiers", "budget"]);
  const { family, groups = 1, tiers = {}, budget } = input;
  if (!Object.hasOwn(input, "family") || !FINITE_FAMILIES.includes(family)
    || !Number.isSafeInteger(groups) || groups < 1 || groups > 128) invalid();
  plain(tiers, Object.keys(defaults));
  const t: Tiers = { ...defaults, ...tiers };
  for (const k of Object.keys(defaults) as (keyof Tiers)[]) {
    const minimum = k === "replayIoThreads" ? 0 : 1;
    if (!Number.isSafeInteger(t[k]) || t[k] < minimum || t[k] > max[k]) invalid();
  }
  const configured = finiteConcurrency(input.concurrency);
  // Only finite document groups opt in by default. Preserve an explicit zero
  // through the supervisor snapshot and every subsequent worker validation.
  const c = family === "documents" && configured.auditGroup > 1 && !Object.hasOwn(input.concurrency ?? {}, "auditFlushMs")
    ? Object.freeze({ ...configured, auditFlushMs: 5 }) : configured;
  if (t.replayIoThreads > groups || c.ingressReadSockets > t.planeConnections || t.planeReadSockets > t.boundaryConnections
    || t.boundaryReadSockets > t.appConnections || t.frameEvents > Math.min(t.queuedEvents, t.unackedEvents)
    || t.replayCapacity < c.ingressInFlight * groups) invalid();
  const allocation: FiniteBudget = {
    gatewayConnections: c.gatewayConnections * groups, gatewayActive: c.gatewayActive * groups,
    gatewayWaiting: c.gatewayWaiting * groups, ingressInFlight: c.ingressInFlight * groups,
  };
  if (budget !== undefined) {
    plain(budget, Object.keys(allocation));
    for (const key of Object.keys(allocation) as (keyof FiniteBudget)[]) {
      if (!Object.hasOwn(budget, key) || budget[key] !== allocation[key]) invalid();
    }
  } else if (groups > 1) invalid();
  return Object.freeze({ family, groups, concurrency: c, tiers: Object.freeze(t), budget: Object.freeze(allocation) });
}

const docs: FiniteScope = Object.freeze({ reads: Object.freeze(["/", "/gizlilik"]) });
const forms: FiniteScope = Object.freeze({ reads: FORM_ROUTE_TARGETS });
const mutation: FiniteScope = Object.freeze({ reads: FORM_ROUTE_TARGETS, submit: MUTATION_TARGET });
export function finiteScope(family: FiniteFamily): FiniteScope {
  switch (family) {
    case "documents": return docs;
    case "form":
    case "enrollment": return forms;
    case "credited":
    case "transaction": return mutation;
    default: return invalid();
  }
}

export function finiteChannel(t: FiniteProfile["tiers"]) {
  return { queueCap: t.queuedEvents, windowCap: t.unackedEvents, maxFrameEvents: t.frameEvents };
}

/** Each anonymous inherited descriptor connects exactly one verifier or policy worker to its fixed authority. */
export function authorityDescriptor(role: FiniteRole): number {
  if (!FINITE_ROLES.includes(role)) invalid();
  return 4 + FINITE_ROLES.indexOf(role);
}
