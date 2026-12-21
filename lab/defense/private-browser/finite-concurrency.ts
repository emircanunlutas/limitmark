import { isProxy } from "node:util/types";
import type { FiniteScope } from "../../../defense/core/finite-scope";

export const MAX_IN_FLIGHT = 16;

// One process group's allocation. The supervisor must account for the sum across groups
// and give each authenticated visitor exactly one queue owner throughout the run.
const defaults = Object.freeze({
  gatewayConnections: 48,
  gatewayActive: 12,
  gatewayWaiting: 16,
  gatewayWaitingPerVisitor: 12,
  gatewayPipelined: 8,
  gatewayTokens: 48 + 12 + 16,
  gatewayMtlsSockets: 12,
  ingressConnections: 32,
  ingressInFlight: MAX_IN_FLIGHT,
  ingressReadSockets: 16,
  auditRecords: 88,
  auditBytes: 32 * 1024,
  auditGroup: 16,
  auditFlushMs: 0,
});

export type FiniteConcurrency = { -readonly [K in keyof typeof defaults]: number };
export type FiniteConcurrencyInput = Partial<FiniteConcurrency>;

/** Keep the additional restriction stable through queued decisions and reconnects. */
export function snapshotFiniteScope(scope?: FiniteScope): FiniteScope | undefined {
  if (scope === undefined) return;
  if (!scope || !Array.isArray(scope.reads) || !scope.reads.every(read => typeof read === "string")
    || (scope.submit !== undefined && typeof scope.submit !== "string")) throw new Error("Invalid finite scope");
  return Object.freeze({ reads: Object.freeze([...scope.reads]), submit: scope.submit });
}

// Hard per-group bounds, independent of the supervisor's potentially smaller allocation.
// Per-visitor fairness and per-socket pipeline bounds can only be tightened.
const ceilings: Readonly<FiniteConcurrency> = {
  gatewayConnections: 512,
  gatewayActive: 512,
  gatewayWaiting: 512,
  gatewayWaitingPerVisitor: defaults.gatewayWaitingPerVisitor,
  gatewayPipelined: defaults.gatewayPipelined,
  gatewayTokens: 3 * 512,
  gatewayMtlsSockets: 512,
  ingressConnections: 1024,
  ingressInFlight: 512,
  ingressReadSockets: 512,
  auditRecords: 4 * 512,
  auditBytes: 1024 * 1024,
  auditGroup: 256,
  auditFlushMs: 5,
};

/** Validate and snapshot startup data before opening a file, pool or listener. */
export function finiteConcurrency(input?: FiniteConcurrencyInput): Readonly<FiniteConcurrency> {
  if (input === undefined) return defaults;
  const invalid = () => new Error("Invalid finite concurrency allocation");
  if (!input || typeof input !== "object" || isProxy(input) || Array.isArray(input)) throw invalid();
  const prototype = Object.getPrototypeOf(input);
  if (prototype !== null && prototype !== Object.prototype) throw invalid();
  const limits: FiniteConcurrency = { ...defaults };
  for (const key of Reflect.ownKeys(input)) {
    if (typeof key !== "string" || !Object.hasOwn(defaults, key)) throw invalid();
    const name = key as keyof FiniteConcurrency;
    const descriptor = Object.getOwnPropertyDescriptor(input, name)!;
    if (!descriptor.enumerable || !("value" in descriptor)) throw invalid();
    const value: unknown = descriptor.value;
    const minimum = name === "gatewayWaiting" || name === "gatewayWaitingPerVisitor" ||
      name === "gatewayPipelined" || name === "auditFlushMs" ? 0 : 1;
    if (typeof value !== "number" || !Number.isSafeInteger(value) || value < minimum || value > ceilings[name]) throw invalid();
    limits[name] = value;
  }

  const { gatewayConnections, gatewayActive, gatewayWaiting, ingressConnections, ingressInFlight } = limits;
  // A parsed decision, active relay and queued GET each hold a token. A caller cannot
  // override this relationship, even when passing a previously resolved allocation.
  const tokens = gatewayConnections + gatewayActive + gatewayWaiting;
  if (Object.hasOwn(input, "gatewayTokens") && limits.gatewayTokens !== tokens) throw invalid();
  limits.gatewayTokens = tokens;
  if (!Object.hasOwn(input, "gatewayMtlsSockets")) limits.gatewayMtlsSockets = gatewayActive;
  if (!Object.hasOwn(input, "gatewayWaitingPerVisitor")) {
    limits.gatewayWaitingPerVisitor = Math.min(defaults.gatewayWaitingPerVisitor, gatewayWaiting);
  }
  if (gatewayActive > gatewayConnections || gatewayWaiting > gatewayConnections
    || limits.gatewayWaitingPerVisitor > gatewayWaiting || (gatewayWaiting > 0 && !limits.gatewayWaitingPerVisitor)
    || gatewayActive > limits.gatewayMtlsSockets || limits.gatewayMtlsSockets > ingressConnections
    || gatewayActive > ingressInFlight || ingressInFlight > ingressConnections || ingressInFlight > limits.ingressReadSockets
    // Preserve a record per token plus terminal headroom, and room for one full
    // group of document audit rows (512 bytes including LF). Both bounds stay live.
    || limits.auditRecords < tokens + gatewayActive || limits.auditGroup > limits.auditRecords
    || limits.auditBytes < limits.auditGroup * 512) throw invalid();
  return Object.freeze(limits);
}
