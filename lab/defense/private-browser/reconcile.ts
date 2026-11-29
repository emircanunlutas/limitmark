import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import path from "node:path";
import { z } from "zod";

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
});

const PLANE_NOT_PROXIED = ["L1_REJECTED", "L1_SHED", "L1_ERROR", "EGRESS_FAILED", "INGRESS_ABORTED"] as const;
const BOUNDARY_NOT_FORWARDED = ["BOUNDARY_REJECTED", "BOUNDARY_FORWARD_FAILED", "BOUNDARY_ABORTED", "BOUNDARY_PARSER_REJECTED", "BOUNDARY_PROTOCOL_REFUSED"] as const;
const APP_COMPLETED_READ = ["APP_ADMITTED", "APP_EXECUTED", "APP_COMPLETED"] as const;
const PLANE_L1_REFUSAL = ["INGRESS_ACCEPTED", "L1_ENTERED", "L1_REJECTED", "INGRESS_RESPONDED"] as const;

/** True when `present` holds exactly the `expected` kinds, each once (and, when `ordered`, in that order). */
function sameKinds(present: string[], expected: readonly string[], ordered = false) {
  if (present.length !== expected.length) return false;
  return ordered ? present.every((kind, index) => kind === expected[index]) : expected.every(kind => present.filter(seen => seen === kind).length === 1);
}

export function reconcilePrivateBrowser(summaryInput: unknown, journal: Buffer, observationsInput: unknown) {
  const summary = summarySchema.parse(summaryInput);
  const observations = observationSchema.parse(observationsInput);
  if (journal.length !== summary.journal.bytes || createHash("sha256").update(journal).digest("hex") !== summary.journal.sha256) {
    throw new Error("Journal checksum or size mismatch");
  }
  const lines = journal.toString("utf8").split("\n");
  if (lines.pop() !== "" || lines.length !== summary.journal.lines) throw new Error("Journal line count mismatch");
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
    if (client.outcome === "proxied" && (lane === "admitted" || lane === "degraded")
        && find("p", "L1_PASSED") && find("p", "EGRESS_ATTEMPTED") && find("p", "EGRESS_RESPONDED")?.status === status
        && absent(planeKinds, PLANE_NOT_PROXIED)
        && find("b", "BOUNDARY_ADMITTED") && find("b", "BOUNDARY_FORWARDED") && find("b", "BOUNDARY_FORWARD_RESPONDED")
        && find("b", "BOUNDARY_RESPONDED")?.status === status && absent(boundaryKinds, BOUNDARY_NOT_FORWARDED)
        && sameKinds(kinds("a"), APP_COMPLETED_READ) && find("a", "APP_COMPLETED")?.status === status && kinds("o").length === 0) {
      return { rid, scenario: sent.scn, status, decision: "application-response" };
    }
    const rejected = find("p", "L1_REJECTED");
    if (client.outcome === "rejected" && rejected?.reason && sameKinds(planeKinds, PLANE_L1_REFUSAL, true)
        && !rows.some(row => row.src !== "h" && row.src !== "p")) {
      return { rid, scenario: sent.scn, status, decision: "plane-l1-refusal", reason: rejected.reason };
    }
    return { rid, scenario: sent.scn, status, decision: "other-plane-response" };
  });
  return { runId: summary.runId, gitSha: summary.gitSha, requests: summary.requests, matches };
}

export function reconcilePrivateBrowserFiles(evidenceDir: string, observationsFile: string) {
  return reconcilePrivateBrowser(
    JSON.parse(readFileSync(path.join(evidenceDir, "summary.json"), "utf8")),
    readFileSync(path.join(evidenceDir, "journal.jsonl")),
    JSON.parse(readFileSync(observationsFile, "utf8")),
  );
}
