import { reconcilePrivateBrowserFiles } from "./reconcile";

const [evidenceDir, observationsFile, ...extra] = process.argv.slice(2);
if (!evidenceDir || !observationsFile || extra.length) {
  console.error("Usage: node --import tsx lab/defense/private-browser/verify.ts EVIDENCE_DIRECTORY CLIENT_OBSERVATIONS_JSON");
  process.exitCode = 1;
} else {
  try {
    console.log(JSON.stringify(reconcilePrivateBrowserFiles(evidenceDir, observationsFile), null, 2));
  } catch {
    console.error("Private browser observations could not be reconciled with a complete journal.");
    process.exitCode = 1;
  }
}
