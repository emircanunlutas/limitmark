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
    const completed = find("a", "APP_COMPLETED");
    const rejected = find("p", "L1_REJECTED");
    const lane = find("p", "L2_DECIDED")?.out;
    if (client.outcome === "proxied" && completed?.status === status && find("a", "APP_EXECUTED") && find("a", "APP_ADMITTED")
        && find("b", "BOUNDARY_ADMITTED") && (lane === "admitted" || lane === "degraded")) {
      return { rid, scenario: sent.scn, status, decision: "application-response" };
    }
    if (client.outcome === "rejected" && rejected?.reason && !rows.some(row => row.src === "b" || row.src === "a")) {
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
