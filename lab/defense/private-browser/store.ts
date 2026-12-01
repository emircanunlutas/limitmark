/**
 * The continuous runtime's evidence-store bound: every segment directory under `<root>/segments` (from any runtime) counts, plus the
 * free space of the filesystem holding it.
 */
import { lstat, readdir, statfs } from "node:fs/promises";
import path from "node:path";
import type { StoreVerdict } from "./segments";

export type StoreLimits = { maxBytes: number; maxSegments: number; minFreeBytes: number };
export type StoreUsage = { bytes: number; segments: number; freeBytes: number };

/** Bytes and segment directories under `<root>/segments`, and free bytes on that filesystem. Entries removed during the scan are skipped. */
export async function scanStore(root: string): Promise<StoreUsage> {
  const segmentsDir = path.join(root, "segments");
  let bytes = 0;
  let segments = 0;
  const entries = (await readdir(segmentsDir, { withFileTypes: true })).filter(entry => entry.isDirectory());
  segments = entries.length;
  let next = 0;
  let failed = false;
  // A fixed worker bound keeps mature stores from serializing thousands of filesystem round trips without launching one promise
  // per file. No cached sizes or directory timestamps are trusted: every scan still observes every retained entry's current size.
  async function worker(): Promise<void> {
    while (!failed && next < entries.length) {
      const entry = entries[next++];
      let files: string[];
      try {
        files = await readdir(path.join(segmentsDir, entry.name));
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") continue;
        throw error;
      }
      for (const file of files) {
        try {
          const info = await lstat(path.join(segmentsDir, entry.name, file));
          bytes += info.size;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        }
      }
    }
  }
  // Drain every worker before returning or rejecting; a failed scan cannot leave work overlapping the next refresh.
  const results = await Promise.allSettled(Array.from({ length: Math.min(8, entries.length) }, () => worker().catch(error => {
    failed = true;
    throw error;
  })));
  for (const result of results) if (result.status === "rejected") throw result.reason;
  const fs = await statfs(root);
  return { bytes, segments, freeBytes: fs.bavail * fs.bsize };
}

export function storeVerdict(usage: StoreUsage, limits: StoreLimits): StoreVerdict {
  if (usage.bytes >= limits.maxBytes) return { ok: false, reason: "store-bytes" };
  if (usage.segments >= limits.maxSegments) return { ok: false, reason: "store-segments" };
  if (usage.freeBytes < limits.minFreeBytes) return { ok: false, reason: "filesystem-free" };
  return { ok: true };
}
