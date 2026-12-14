import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";
import { MAX_SEGMENT } from "../../../defense/core/finality";

/**
 * Two separate questions about a summary + journal pair:
 *  - INTEGRITY: the journal bytes are exactly the ones the summary describes (size, line count, SHA-256);
 *  - COMPLETENESS: the summary claims a complete record AND that claim is final. A finite run is final because every producer process
 *    had exited before its summary was written. A continuous segment is final only with an established producer-fence finality record
 *    for exactly its own segment (defense/core/finality.ts). A continuous segment that claims completeness without one (written before
 *    the fence contract existed) is "complete-unfenced": its bytes may verify, but its completeness is unresolved and it is never joined.
 *    A segment directory that holds the runtime's `finality-violation.json` marker (a later event contradicted it despite its fence)
 *    is "finality-violated". The marker can only make a verdict stricter.
 */
export type EvidenceVerdict = {
  runId: string;
  integrity: "verified";
  completeness: "complete-final" | "complete-unfenced" | "incomplete" | "finality-violated";
  finality: "process-exit" | "producer-fence-v1" | "absent";
};
export const FINALITY_VIOLATION_MARKER = "finality-violation.json";

const integritySchema = z.object({
  schema: z.literal("private-browser-v1"),
  runId: z.uuid(),
  journal: z.object({
    lines: z.number().int().nonnegative(),
    bytes: z.number().int().nonnegative(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
  }),
});
const countSchema = z.number().int().nonnegative().max(Number.MAX_SAFE_INTEGER);
const producerFinalitySchema = z.object({
  open: z.literal(0),
  // Older non-final segments may still have work in progress; it cannot affect this segment's finality.
  openEarlier: countSchema,
  fenced: countSchema,
});
const finalitySchema = z.object({
  contract: z.literal("producer-fence-v1"),
  established: z.literal(true),
  fence: z.number().int().positive().max(MAX_SEGMENT),
  attempts: z.number().int().positive().max(Number.MAX_SAFE_INTEGER),
  ingress: z.object({ inFlight: z.literal(0) }),
  producers: z.object({ plane: producerFinalitySchema, boundary: producerFinalitySchema, app: producerFinalitySchema }),
  postSeal: countSchema,
});
const continuousSchema = z.object({ segment: z.number().int().positive().max(MAX_SEGMENT) });

const summarySchema = z.object({
  schema: z.literal("private-browser-v1"),
  runId: z.uuid(),
  gitSha: z.string().regex(/^[0-9a-f]{40}$/),
  complete: z.literal(true),
  drained: z.literal(true),
  mutations: z.literal(0),
  requests: z.number().int().positive(),
  anomalyTotal: z.literal(0),
  journal: z.object({
    lines: z.number().int().positive(),
    bytes: z.number().int().positive(),
    sha256: z.string().regex(/^[0-9a-f]{64}$/),
    overflow: z.literal(false),
  }),
});
const observationSchema = z.array(z.object({
  receipt: z.string().max(50),
  status: z.number().int().min(100).max(599),
})).min(1);
const rowSchema = z.object({
  src: z.enum(["h", "p", "b", "a", "o"]),
  k: z.string(),
  rid: z.string().regex(/^r[1-9]\d*$/).optional(),
  scn: z.string().optional(),
  result: z.string().optional(),
  status: z.number().int().nullable().optional(),
  reason: z.string().nullable().optional(),
  outcome: z.string().nullable().optional(),
  out: z.string().nullable().optional(),
  seq: countSchema.optional(),
  hop: countSchema.nullable().optional(),
  pb: z.string().nullable().optional(),
  ba: z.string().nullable().optional(),
  skip: z.string().optional(),
  fstage: z.string().nullable().optional(),
  egress: z.string().nullable().optional(),
});

const PLANE_NOT_PROXIED = ["L1_REJECTED", "L1_SHED", "L1_ERROR", "EGRESS_FAILED", "INGRESS_ABORTED"] as const;
const BOUNDARY_NOT_FORWARDED = ["BOUNDARY_REJECTED", "BOUNDARY_FORWARD_FAILED", "BOUNDARY_ABORTED", "BOUNDARY_PARSER_REJECTED", "BOUNDARY_PROTOCOL_REFUSED"] as const;
const APP_COMPLETED_READ = ["APP_ADMITTED", "APP_EXECUTED", "APP_COMPLETED"] as const;
const PLANE_L1_REFUSAL = ["INGRESS_ACCEPTED", "L1_ENTERED", "L1_REJECTED", "INGRESS_RESPONDED"] as const;
const BOUNDARY_SCOPE_REFUSAL = ["BOUNDARY_ARRIVED", "BOUNDARY_REJECTED", "BOUNDARY_RESPONDED"] as const;
const PLANE_SCOPE_REFUSAL = [
  "INGRESS_ACCEPTED", "L1_ENTERED", "L1_PASSED", "L2_ENTERED", "L2_DECIDED",
  "EGRESS_ATTEMPTED", "PROOF_ISSUED", "EGRESS_RESPONDED", "INGRESS_RESPONDED",
] as const;

/** True when `present` holds exactly the `expected` kinds, each once (and, when `ordered`, in that order). */
function sameKinds(present: string[], expected: readonly string[], ordered = false) {
  if (present.length !== expected.length) return false;
  return ordered ? present.every((kind, index) => kind === expected[index]) : expected.every(kind => present.filter(seen => seen === kind).length === 1);
}

/** Byte integrity, then the finality of the completeness claim. Throws only when the bytes do not match the summary. */
export function classifyPrivateBrowserEvidence(summaryInput: unknown, journal: Buffer): EvidenceVerdict {
  const described = integritySchema.parse(summaryInput);
  if (journal.length !== described.journal.bytes || createHash("sha256").update(journal).digest("hex") !== described.journal.sha256) {
    throw new Error("Journal checksum or size mismatch");
  }
  const lines = journal.length === 0 ? [""] : journal.toString("utf8").split("\n");
  if (lines.pop() !== "" || lines.length !== described.journal.lines) throw new Error("Journal line count mismatch");
  const verdict = { runId: described.runId, integrity: "verified" as const };
  if (!summarySchema.safeParse(summaryInput).success) return { ...verdict, completeness: "incomplete", finality: "absent" };
  const continuous = (summaryInput as { continuous?: unknown }).continuous;
  if (continuous === undefined) return { ...verdict, completeness: "complete-final", finality: "process-exit" };
  const segment = continuousSchema.safeParse(continuous);
  const finality = finalitySchema.safeParse((summaryInput as { finality?: unknown }).finality);
  if (segment.success && finality.success && finality.data.fence === segment.data.segment) {
    return { ...verdict, completeness: "complete-final", finality: "producer-fence-v1" };
  }
  return { ...verdict, completeness: "complete-unfenced", finality: "absent" };
}

export function reconcilePrivateBrowser(summaryInput: unknown, journal: Buffer, observationsInput: unknown) {
  const evidence = classifyPrivateBrowserEvidence(summaryInput, journal);
  if (evidence.completeness !== "complete-final") throw new Error(`Evidence is ${evidence.completeness}, not a final complete record`);
  const summary = summarySchema.parse(summaryInput);
  const observations = observationSchema.parse(observationsInput);
  const lines = journal.toString("utf8").split("\n");
  lines.pop();
  const records = new Map<string, z.infer<typeof rowSchema>[]>();
  for (const line of lines) {
    const row = rowSchema.parse(JSON.parse(line));
    if (row.rid === undefined) continue;
    const rows = records.get(row.rid);
    if (rows) rows.push(row);
    else records.set(row.rid, [row]);
  }
  if (records.size !== summary.requests) throw new Error("Journal request count mismatch");

  const seen = new Set<string>();
  const matches = observations.map(({ receipt, status }) => {
    const [runId, rid, ...extra] = receipt.split(".");
    if (runId !== summary.runId || !rid || extra.length || seen.has(rid)) throw new Error("Receipt belongs to another run or was repeated");
    seen.add(rid);
    const rows = records.get(rid) ?? [];
    const find = (src: string, kind: string) => {
      const found = rows.filter(row => row.src === src && row.k === kind);
      return found.length === 1 ? found[0] : undefined;
    };
    const sent = find("h", "SENT");
    const client = find("h", "CLIENT_COMPLETED");
    const plane = find("p", "INGRESS_RESPONDED");
    if (!sent?.scn || client?.result !== "response" || client.status !== status || plane?.status !== status) {
      throw new Error("Receipt has no matching completed response");
    }
    // A decision is named only when the request's whole lifecycle has that shape: required events exactly once and no event of
    // any other outcome. Anything else stays an unclassified Plane response instead of borrowing a label from a subset of rows.
    const kinds = (src: string) => rows.filter(row => row.src === src).map(row => row.k);
    const planeKinds = kinds("p");
    const boundaryKinds = kinds("b");
    const lane = find("p", "L2_DECIDED")?.out;
    const absent = (present: string[], forbidden: readonly string[]) => forbidden.every(kind => !present.includes(kind));
    const passed = client.outcome === "proxied" && (lane === "admitted" || lane === "degraded")
        && find("p", "L1_PASSED") && find("p", "EGRESS_ATTEMPTED") && find("p", "EGRESS_RESPONDED")?.status === status
        && absent(planeKinds, PLANE_NOT_PROXIED);
    if (passed && find("b", "BOUNDARY_ADMITTED") && find("b", "BOUNDARY_FORWARDED") && find("b", "BOUNDARY_FORWARD_RESPONDED")
        && find("b", "BOUNDARY_RESPONDED")?.status === status && absent(boundaryKinds, BOUNDARY_NOT_FORWARDED)
        && sameKinds(kinds("a"), APP_COMPLETED_READ) && find("a", "APP_COMPLETED")?.status === status && kinds("o").length === 0) {
      return { rid, scenario: sent.scn, status, decision: "application-response" };
    }
    const skip = find("p", "L2_ENROLL_SKIPPED");
    const expectedPlane = (egress: string, skipReason: string) => {
      const expected: string[] = [...PLANE_SCOPE_REFUSAL];
      expected[7] = egress;
      if (skip?.skip === (lane === "degraded" ? "degraded" : skipReason)) expected.splice(8, 0, "L2_ENROLL_SKIPPED");
      let last = -1;
      return sameKinds(planeKinds, expected, true) && rows.filter(row => row.src === "p").every(row => {
        if (row.seq === undefined || row.seq <= last || row.fstage != null) return false;
        last = row.seq;
        return true;
      });
    };
    if (status === 503 && client.outcome === "egress_failed" && (lane === "admitted" || lane === "degraded")
        && expectedPlane("EGRESS_FAILED", "upstream_failed") && find("p", "EGRESS_FAILED")?.egress === "busy"
        && find("p", "PROOF_ISSUED")?.pb && rows.every(row => (row.src === "p" || row.src === "h") && row.ba == null)) {
      return { rid, scenario: sent.scn, status, decision: "plane-read-pool-full" };
    }
    if (passed && (status === 403 || status === 503) && expectedPlane("EGRESS_RESPONDED", "status_not_200") && sameKinds(boundaryKinds, BOUNDARY_SCOPE_REFUSAL, true)
        && kinds("a").length === 0 && kinds("o").length === 0) {
      const arrived = find("b", "BOUNDARY_ARRIVED");
      const refused = find("b", "BOUNDARY_REJECTED");
      const response = find("b", "BOUNDARY_RESPONDED");
      const attempted = find("p", "EGRESS_ATTEMPTED");
      const proof = find("p", "PROOF_ISSUED");
      if (refused?.reason === (status === 403 ? "ob.read_scope_denied" : "ob.read_pool_full")
          && !rows.some(row => row.ba != null) && attempted?.seq !== undefined && refused.hop === attempted.seq
          && proof?.pb && refused.pb === proof.pb && response?.status === status
          && arrived?.seq !== undefined && refused.seq !== undefined && response.seq !== undefined
          && arrived.seq < refused.seq && refused.seq < response.seq) {
        return { rid, scenario: sent.scn, status, decision: status === 403 ? "boundary-read-scope-refusal" : "boundary-read-pool-full", reason: refused.reason };
      }
    }
    const rejected = find("p", "L1_REJECTED");
    if (client.outcome === "rejected" && rejected?.reason && sameKinds(planeKinds, PLANE_L1_REFUSAL, true)
        && !rows.some(row => row.src !== "h" && row.src !== "p")) {
      return { rid, scenario: sent.scn, status, decision: "plane-l1-refusal", reason: rejected.reason };
    }
    return { rid, scenario: sent.scn, status, decision: "other-plane-response" };
  });
  return { runId: summary.runId, gitSha: summary.gitSha, requests: summary.requests, evidence, matches };
}

/** The verdict for an evidence DIRECTORY: the bundle's own verdict, made stricter by a finality-violation marker beside it. */
export function classifyPrivateBrowserEvidenceDirectory(evidenceDir: string): EvidenceVerdict {
  const verdict = classifyPrivateBrowserEvidence(
    JSON.parse(readFileSync(path.join(evidenceDir, "summary.json"), "utf8")), readFileSync(path.join(evidenceDir, "journal.jsonl")),
  );
  let marked = true;
  try { lstatSync(path.join(evidenceDir, FINALITY_VIOLATION_MARKER)); } catch { marked = false; }
  return marked ? { ...verdict, completeness: "finality-violated" } : verdict;
}

export function reconcilePrivateBrowserFiles(evidenceDir: string, observationsFile: string) {
  const evidence = classifyPrivateBrowserEvidenceDirectory(evidenceDir);
  if (evidence.completeness !== "complete-final") throw new Error(`Evidence is ${evidence.completeness}, not a final complete record`);
  return reconcilePrivateBrowser(
    JSON.parse(readFileSync(path.join(evidenceDir, "summary.json"), "utf8")),
    readFileSync(path.join(evidenceDir, "journal.jsonl")),
    JSON.parse(readFileSync(observationsFile, "utf8")),
  );
}
