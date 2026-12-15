import { mkdtempSync, rmdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { labDbDown, labDbUp } from "../lab/postgres/lab-db";
import { runInquiryBrowsers } from "./support/inquiry-browser-supervisor";

async function main() {
  const directory = mkdtempSync(join(tmpdir(), "limitmark-inquiry-"));
  const controller = new AbortController();
  const cancel = () => controller.abort(new Error("Inquiry verification interrupted"));
  process.once("SIGINT", cancel);
  process.once("SIGTERM", cancel);
  try {
    const state = await labDbUp("16", directory);
    try {
      await runInquiryBrowsers(state, AbortSignal.any([controller.signal, AbortSignal.timeout(180_000)]));
    } finally {
      await labDbDown("16", directory);
    }
  } finally {
    process.off("SIGINT", cancel);
    process.off("SIGTERM", cancel);
    try { rmdirSync(directory); } catch { /* Keep state for diagnosis if teardown failed. */ }
  }
}

void main().catch(error => { console.error(error); process.exitCode = 1; });
