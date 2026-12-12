import "server-only";

import { pathToFileURL } from "node:url";
import { resolve } from "node:path";
import postgres from "postgres";
import { drizzle } from "drizzle-orm/postgres-js";
import * as schema from "../../../src/lib/db/schema";
import { PostgresAdminInquiryReadRepository } from "../../../src/lib/admin-inquiry-repository";
import { connectionOptions, parseTestDatabaseUrl, verifyDisposableDatabase } from "../../../tests/support/test-database-guard";

export async function openInquiryOperatorDatabase(url: string, proof: string | undefined) {
  const parsed = parseTestDatabaseUrl(url);
  if (parsed.user !== "lab_inquiry_operator") throw new Error("Expected the separate inquiry operator role");
  await verifyDisposableDatabase(url, proof);
  return postgres(connectionOptions(parsed));
}

export async function openInquiryOperator(url: string, proof: string | undefined) {
  const client = await openInquiryOperatorDatabase(url, proof);
  return {
    repository: new PostgresAdminInquiryReadRepository(drizzle(client, { schema })),
    close: () => client.end({ timeout: 2 }),
  };
}

async function main() {
  const [id, ...extra] = process.argv.slice(2);
  if (!id || extra.length || !/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(id)) {
    throw new Error("Expected one inquiry ID");
  }
  const operator = await openInquiryOperator(process.env.LIMITMARK_INQUIRY_OPERATOR_URL ?? "", process.env.TEST_DATABASE_PROOF);
  try {
    const detail = await operator.repository.getInquiryDetail(id);
    if (!detail) throw new Error("Inquiry not found");
    // This is operator output, separate from request evidence.
    console.log(JSON.stringify(detail, null, 2));
  } finally {
    await operator.close();
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void main().catch(() => {
    console.error("Inquiry lookup failed. Check the inquiry ID, disposable database proof and operator credential.");
    process.exitCode = 1;
  });
}
