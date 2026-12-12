import { createHash } from "node:crypto";
import { open } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { isInquiryUuid } from "../../../src/lib/admin-inquiry-mutation-input";
import { assertEvidenceSafe } from "../../evidence/redact";
import { DEFAULT_COLLECTOR_LIMITS } from "../collector";
import { openInquiryOperatorDatabase } from "./inquiry-operator";

type AuditRow = { eventId: string; inquiryId: string; runId: string; boundaryTag: string };
const isBoundaryTag = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{16}$/.test(value);
const isInquiryRef = (value: unknown): value is string => typeof value === "string"
  && value.startsWith("inquiry.") && isInquiryUuid(value.slice("inquiry.".length));

/** Reads a committed snapshot. Only the audit identifiers and the two attribution fields leave PostgreSQL. */
export async function readInquiryAttribution(url: string, proof: string | undefined, runId?: string) {
  if (runId !== undefined && !isInquiryUuid(runId)) throw new Error("Invalid protected inquiry run ID");
  const client = await openInquiryOperatorDatabase(url, proof);
  try {
    const rows = await client<AuditRow[]>`
      SELECT id::text AS "eventId", inquiry_id::text AS "inquiryId",
        metadata #>> '{protectedInquiryV1,runId}' AS "runId",
        metadata #>> '{protectedInquiryV1,boundaryTag}' AS "boundaryTag"
      FROM inquiry_events
      WHERE event_type = 'inquiry_received' AND actor_type = 'system'
        AND metadata ? 'protectedInquiryV1'
        AND (${runId?.toLowerCase() ?? null}::text IS NULL OR metadata #>> '{protectedInquiryV1,runId}' = ${runId?.toLowerCase() ?? null})
      ORDER BY inquiry_id, id
      LIMIT 10001`;
    if (rows.length > 10_000) throw new Error("Too many protected inquiry events. Supply a run ID.");
    const seen = new Set<string>();
    return rows.map(({ eventId, inquiryId, runId, boundaryTag }) => {
      if (!isInquiryUuid(eventId) || !isInquiryUuid(inquiryId) || !isInquiryUuid(runId) || !isBoundaryTag(boundaryTag) || seen.has(inquiryId)) {
        throw new Error("Invalid or repeated protected inquiry attribution");
      }
      seen.add(inquiryId);
      return { auditEventRef: "inquiry-event." + eventId, inquiryRef: "inquiry." + inquiryId, runId, boundaryTag };
    });
  } finally {
    await client.end({ timeout: 2 });
  }
}

type Attribution = Awaited<ReturnType<typeof readInquiryAttribution>>;
type Mutation = { inquiryRef: string; boundaryTag: string; rid: string };

/** Compares whole surviving journal rows to committed audit events. The input remains untouched. */
export function reconcileInquiryAttribution(attribution: Attribution, runId: string, journal: Buffer) {
  if (attribution.some(row => row.runId !== runId.toLowerCase())) throw new Error("Attribution is outside the selected run");
  const lines = journal.toString("utf8").split("\n");
  const partialTail = lines.pop() !== "";
  const mutations: Mutation[] = [];
  for (const line of lines) {
    const row = JSON.parse(line);
    if (row?.src !== "a" || row.k !== "APP_MUTATED") continue;
    if (!isInquiryRef(row.inquiryRef) || !isBoundaryTag(row.ba) || typeof row.rid !== "string" || !/^r[1-9][0-9]{0,5}$/.test(row.rid)) {
      throw new Error("Invalid inquiry mutation journal row");
    }
    mutations.push({ inquiryRef: row.inquiryRef, boundaryTag: row.ba, rid: row.rid });
  }

  const key = (row: Pick<Mutation, "inquiryRef" | "boundaryTag">) => row.inquiryRef + ":" + row.boundaryTag;
  const expected = new Set(attribution.map(key));
  const observed = new Map<string, string[]>();
  for (const row of mutations) {
    const match = key(row);
    const rids = observed.get(match) ?? [];
    rids.push(row.rid);
    observed.set(match, rids);
  }
  return {
    sha256: createHash("sha256").update(journal).digest("hex"),
    partialTail,
    commits: attribution.map(row => ({ ...row, observedMutationRows: observed.get(key(row)) ?? [] })),
    unmatchedMutationRows: mutations.filter(row => !expected.has(key(row))),
  };
}

async function readJournal(file: string) {
  const handle = await open(file, "r");
  try {
    const { size } = await handle.stat();
    if (size > DEFAULT_COLLECTOR_LIMITS.maxJournalBytes) throw new Error("Journal is too large");
    const { buffer, bytesRead } = await handle.read({ buffer: Buffer.alloc(size + 1) });
    if (bytesRead !== size || (await handle.stat()).size !== size) throw new Error("Journal changed while reading");
    return buffer.subarray(0, size);
  } finally {
    await handle.close();
  }
}

async function main() {
  const [runId, journalFile, ...extra] = process.argv.slice(2);
  if (extra.length || (journalFile !== undefined && !journalFile)) throw new Error("Pass a run ID and optional journal path");
  const commits = await readInquiryAttribution(process.env.LIMITMARK_INQUIRY_OPERATOR_URL ?? "", process.env.TEST_DATABASE_PROOF, runId);
  const report = {
    schema: "protected-inquiry-recovery-v1",
    runId: runId?.toLowerCase() ?? null,
    ...(runId && journalFile
      ? { journal: reconcileInquiryAttribution(commits, runId, await readJournal(journalFile)) }
      : { commits }),
  };
  assertEvidenceSafe(report);
  console.log(JSON.stringify(report, null, 2));
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void main().catch(() => {
    console.error("Inquiry recovery failed. Check the operator credential, disposable database proof, run ID and journal.");
    process.exitCode = 1;
  });
}
