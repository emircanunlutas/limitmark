import { closeSync, existsSync, fsyncSync, openSync, writeFileSync } from "node:fs";
import path from "node:path";

export const VIOLATION_MARKER = "finality-violation.json";

/** Preserve the first violation across runtime replacement, even if its segment has already been pruned.
 * This bounded latch is an operational hold/signal, never custody or deletion authority. Reset requires operator archival.
 * Evidence storage failure remains best effort; it must never prevent the caller from stopping the runtime.
 */
export function recordFinalityViolation(root: string, runtimeId: string, violated: { seq: number; name: string; runId: string } | null): boolean {
  const marker = { schema: "private-browser-finality-violation-v1", runId: violated?.runId ?? "", segment: violated?.seq ?? null,
    source: violated === null ? "producer-counter" : "router-attribution",
    runtime: { runId: runtimeId }, detectedAt: new Date().toISOString() };
  const bytes = JSON.stringify(marker) + "\n";
  const persist = (directory: string): boolean => {
    let fd: number | undefined;
    try {
      fd = openSync(path.join(directory, VIOLATION_MARKER), "wx", 0o600);
      writeFileSync(fd, bytes);
      fsyncSync(fd);
      if (process.platform !== "win32") {
        const parent = openSync(directory, "r");
        try { fsyncSync(parent); } finally { closeSync(parent); }
      }
      return true;
    } catch (error) {
      return (error as NodeJS.ErrnoException).code === "EEXIST";
    } finally {
      if (fd !== undefined) closeSync(fd);
    }
  };
  // Write the fixed root latch first; it is independent of the segment's local retention lifetime.
  const latched = persist(root);
  if (violated && /^\d{8}T\d{6}Z-[0-9a-f]{8}-\d{6}$/.test(violated.name)) {
    const directory = path.join(root, "segments", violated.name);
    if (existsSync(directory)) persist(directory);
  }
  return latched;
}
