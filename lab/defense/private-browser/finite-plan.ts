import { createHash, randomUUID, X509Certificate } from "node:crypto";
import { statfsSync } from "node:fs";
import { WINDOW_ROOT, type WindowVolume } from "./document-storage";
import { finiteId, FINITE_MAX_MS, finiteGroupStock, type FiniteDocumentPlan } from "./finite-documents";
import { finiteProfile, type FiniteInput, type FiniteProfile } from "./finite-profile";

type Keys = { cert: string; key: string };
type Peer = Keys & { ca: string };
export type FiniteAssignment = {
  windowId: string; visitor: string; visitorSha256: string;
  browserPort: number; ingressPort: number;
  operations: number; submissions: number;
  documents?: FiniteDocumentPlan;
};
export type FinitePlan = {
  profile: FiniteInput;
  volume: WindowVolume;
  expiresAtMs: number;
  assignments: readonly FiniteAssignment[];
  browserTls: Keys; gatewayTls: Peer; ingressTls: Peer;
  runtimeUrl: string; proof: string;
  emergency: AbortSignal;
};
export type MemberBoot = {
  type: "init"; generation: string; worker: number; runId: string;
  profile: FiniteProfile; assignment: FiniteAssignment; manifestSha256: string;
  expiresAtMs: number; device: string; inode: string;
  browserTls: Keys; gatewayTls: Peer; ingressTls: Peer;
  runtimeUrl: string; proof: string;
};

export function requireFinite(value: unknown): asserts value {
  if (!value) throw new Error("Inconsistent finite window");
}
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const visitor = (value: unknown) => typeof value === "string" && /^[a-zA-Z0-9_-]{1,48}$/.test(value);

function claim<T>(seen: Set<T>, key: T) {
  requireFinite(!seen.has(key));
  seen.add(key);
}

function keys(pair: Keys, server: boolean): Keys {
  const { cert, key } = pair;
  requireFinite(typeof cert === "string" && typeof key === "string" && cert.length > 0 && key.length > 0);
  const leaf = new X509Certificate(cert);
  if (server) requireFinite(leaf.checkIP("127.0.0.1"));
  return { cert, key };
}
function peer(pair: Peer, server: boolean): Peer {
  const { ca } = pair;
  requireFinite(typeof ca === "string" && ca.length > 0);
  return { ...keys(pair, server), ca };
}

export function finiteDeadline(expiresAtMs: number) {
  const remaining = expiresAtMs - Date.now();
  requireFinite(Number.isSafeInteger(expiresAtMs) && remaining > 0 && remaining <= FINITE_MAX_MS);
  const until = performance.now() + remaining;
  return () => requireFinite(Date.now() < expiresAtMs && performance.now() < until);
}

/** Privileged, explicit input only. Snapshot before any async work, issue no default permit or listener. */
export function finitePlan(input: FinitePlan) {
  const { volume, expiresAtMs, runtimeUrl, proof, emergency } = input;
  const profile = finiteProfile(input.profile);
  requireFinite(emergency instanceof AbortSignal && !emergency.aborted && typeof runtimeUrl === "string" && typeof proof === "string");
  const current = finiteDeadline(expiresAtMs);
  const { device, inode } = volume;
  requireFinite(typeof device === "bigint" && typeof inode === "bigint" && device > 0n && inode > 0n);
  const browserTls = keys(input.browserTls, true);
  const gatewayTls = peer(input.gatewayTls, false);
  const ingressTls = peer(input.ingressTls, true);
  requireFinite(Array.isArray(input.assignments) && input.assignments.length === profile.groups);
  const ports = new Set<number>();
  const visitors = new Set<string>();
  const credentials = new Set<string>();
  const windows = new Set<string>();
  const generation = randomUUID().replaceAll("-", "");
  let total = 0;
  const members = Array.from(input.assignments, (row, worker): MemberBoot => {
    const { windowId, operations, submissions, browserPort, ingressPort, visitor: name, visitorSha256 } = row;
    requireFinite(finiteId(windowId) && visitor(name) && digest(visitorSha256));
    requireFinite(Number.isSafeInteger(operations) && operations > 0 && operations <= finiteGroupStock(profile.family, profile.groups)
      && Number.isSafeInteger(submissions) && submissions >= 0 && submissions < operations);
    requireFinite((profile.family === "credited" || profile.family === "transaction") === (submissions > 0));
    requireFinite((profile.family === "documents") === (row.documents !== undefined));
    claim(windows, windowId);
    claim(visitors, name);
    claim(credentials, visitorSha256);
    for (const port of [browserPort, ingressPort]) {
      requireFinite(Number.isSafeInteger(port) && port > 0 && port <= 65_535);
      claim(ports, port);
    }
    const assignment: FiniteAssignment = { windowId, visitor: name, visitorSha256, browserPort, ingressPort, operations, submissions };
    if (row.documents) {
      requireFinite(Array.isArray(row.documents.operations) && row.documents.operations.length === operations);
      const page = (route: "/" | "/gizlilik") => {
        const { bytes, sha256 } = row.documents!.bodies[route];
        requireFinite(Number.isSafeInteger(bytes) && bytes >= 256 && bytes <= 262144 && digest(sha256));
        return { bytes, sha256 };
      };
      const body = { "/": page("/"), "/gizlilik": page("/gizlilik") };
      assignment.documents = {
        bodies: body,
        operations: Array.from(row.documents.operations, ({ operationId, ticketSha256, page }) => {
          requireFinite(finiteId(operationId) && digest(ticketSha256) && (page === "/" || page === "/gizlilik"));
          return { operationId, ticketSha256, page };
        }),
      };
    }
    total += operations;
    const manifestSha256 = createHash("sha256").update(JSON.stringify({ worker, profile, assignment, expiresAtMs })).digest("hex");
    return {
      type: "init", generation, worker, runId: randomUUID(), profile, assignment, manifestSha256, expiresAtMs,
      device: String(device), inode: String(inode), browserTls, gatewayTls, ingressTls, runtimeUrl, proof,
    };
  });
  requireFinite(total <= 14_400_000);
  // A distinct authenticated visitor, window id and digest per group. Receipts are runId.rN,
  // document permits include the window id in the hash. Gate references must also be unique.
  const ids = new Set<string>(windows);
  const tickets = new Set<string>();
  for (const { runId, assignment } of members) {
    claim(ids, runId);
    for (const { operationId, ticketSha256 } of assignment.documents?.operations ?? []) {
      claim(ids, operationId);
      claim(tickets, ticketSha256);
    }
  }
  const space = statfsSync(WINDOW_ROOT, { bigint: true });
  requireFinite(space.bavail * space.bsize >= 2n * 1024n ** 3n + 16n * 1024n ** 2n + BigInt(total) * 10_240n);
  current();
  return { profile, generation, members, current, emergency, total };
}
