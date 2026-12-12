import postgres from "postgres";
import { setTimeout as delay } from "node:timers/promises";
import { connectionOptions, parseTestDatabaseUrl } from "../../../tests/support/test-database-guard";

/**
 * Joins the inquiries a finite run persisted to the APP_MUTATED evidence it recorded.
 *
 * The app emits APP_MUTATED only after PostgreSQL acknowledges the COMMIT. A lost acknowledgement or an app crash
 * between COMMIT and the event can leave a durable inquiry without an observed APP_MUTATED. The transactional
 * audit event can recover attribution independently. It cannot establish that the journal recorded the event.
 */
export type InquiryReconciliation = {
  status: "reconciled" | "mismatch" | "unavailable";
  /** Inquiries present before the run started. */
  baseline: number;
  /** Inquiries created during the run, or null when the final read failed. */
  created: number | null;
  /** APP_MUTATED events of the run. */
  evidenced: number;
  /** Inquiries created during the run without APP_MUTATED evidence. */
  unattributed: string[];
  /** APP_MUTATED evidence without an inquiry created during the run. */
  unpersisted: string[];
  /** Inquiries with more than one APP_MUTATED event, and APP_MUTATED events without an inquiry ID. */
  repeated: string[];
  unidentified: number;
  /** Baseline inquiries absent at the end. */
  removed: number;
};

const ref = (id: string) => "inquiry." + id;

export function reconcileInquiries(
  baseline: ReadonlySet<string>, final: ReadonlySet<string> | null, mutated: readonly (string | undefined)[],
): InquiryReconciliation {
  const identified = mutated.filter((id): id is string => typeof id === "string" && id.length > 0);
  const evidence = new Set(identified);
  const repeated = [...evidence].filter(id => identified.indexOf(id) !== identified.lastIndexOf(id)).map(ref);
  const unidentified = mutated.length - identified.length;
  if (final === null) {
    return { status: "unavailable", baseline: baseline.size, created: null, evidenced: mutated.length, unattributed: [], unpersisted: [], repeated, unidentified, removed: 0 };
  }
  const created = [...final].filter(id => !baseline.has(id));
  const unattributed = created.filter(id => !evidence.has(id)).map(ref);
  const unpersisted = [...evidence].filter(id => !final.has(id) || baseline.has(id)).map(ref);
  const removed = [...baseline].filter(id => !final.has(id)).length;
  const reconciled = !unattributed.length && !unpersisted.length && !repeated.length && !unidentified && !removed;
  return {
    status: reconciled ? "reconciled" : "mismatch",
    baseline: baseline.size, created: created.length, evidenced: mutated.length, unattributed, unpersisted, repeated, unidentified, removed,
  };
}

/**
 * Reads every inquiry ID once no other session of the same role remains. The caller stops the app first, so each
 * of its transactions has then either committed or rolled back. Returns null when the database does not become
 * quiescent in time or cannot be read in time. One finite run owns the disposable database's writer role.
 */
export async function readQuiescentInquiryIds(url: string, timeoutMs = 5_000): Promise<Set<string> | null> {
  const client = postgres(connectionOptions(parseTestDatabaseUrl(url)));
  const deadline = performance.now() + timeoutMs;
  async function read(): Promise<Set<string> | null> {
    for (;;) {
      const [{ others }] = await client`SELECT count(*)::int AS others FROM pg_stat_activity
        WHERE usename = current_user AND pid <> pg_backend_pid()`;
      if (others === 0) break;
      if (performance.now() >= deadline) return null;
      await delay(50);
    }
    const rows = await client`SELECT id::text AS id FROM inquiries`;
    return new Set(rows.map(row => row.id as string));
  }
  const expired = new AbortController();
  try {
    return await Promise.race([read(), delay(timeoutMs * 2, null, { signal: expired.signal })]);
  } catch {
    return null;
  } finally {
    expired.abort();
    await client.end({ timeout: 2 }).catch(() => undefined);
  }
}
