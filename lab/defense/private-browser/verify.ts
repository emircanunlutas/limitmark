import { readFileSync } from "node:fs";
import path from "node:path";
import { classifyPrivateBrowserEvidence, reconcilePrivateBrowserFiles } from "./reconcile";

const [evidenceDir, observationsFile, ...extra] = process.argv.slice(2);
if (!evidenceDir || !observationsFile || extra.length) {
  console.error("Usage: node --import tsx lab/defense/private-browser/verify.ts EVIDENCE_DIRECTORY CLIENT_OBSERVATIONS_JSON");
  process.exitCode = 1;
} else {
  try {
    console.log(JSON.stringify(reconcilePrivateBrowserFiles(evidenceDir, observationsFile), null, 2));
  } catch {
    // Say which question failed: the bytes, or the final completeness of a byte-verified record.
    let verdict: ReturnType<typeof classifyPrivateBrowserEvidence> | null = null;
    try {
      verdict = classifyPrivateBrowserEvidence(
        JSON.parse(readFileSync(path.join(evidenceDir, "summary.json"), "utf8")), readFileSync(path.join(evidenceDir, "journal.jsonl")),
      );
    } catch { /* the bytes themselves do not verify */ }
    if (verdict === null) console.error("Private browser evidence failed integrity: the journal does not match its summary.");
    else if (verdict.completeness !== "complete-final") {
      console.error(JSON.stringify({ evidence: verdict }));
      console.error(`Private browser evidence bytes verify, but the record is ${verdict.completeness}: it cannot be joined to client observations.`);
    } else console.error("Private browser observations could not be reconciled with a complete journal.");
    process.exitCode = 1;
  }
}
