import { createHmac, timingSafeEqual } from "node:crypto";
import { drizzle } from "drizzle-orm/postgres-js";
import postgres from "postgres";
import type { RequestFacts } from "../../defense/origin/synthetic-origin";
import { PostgresInquiryRepository } from "../../src/lib/inquiry-repository";
import * as schema from "../../src/lib/db/schema";
import { persistPublicInquiry } from "../../src/lib/persist-public-inquiry";
import { parseStrictUrlEncodedForm } from "../../src/lib/public-inquiry-body";
import { getFieldErrors, getRequestValues, readRequestFormData, requestSchema } from "../../src/lib/request-schema";
import { readSubmissionToken } from "../../src/lib/submission-token";
import { turnstileResponseField } from "../../src/lib/turnstile";
import { connectionOptions, parseTestDatabaseUrl } from "../../tests/support/test-database-guard";

export type InquiryLabConfig = { runtimeUrl: string; key: string; poolSize?: 2 };

// The driver authorizes one synthetic form payload. The browser receives only the expiring MAC.
// Repeat delivery of the identical payload is intentional: the repository owns idempotency.
export function inquiryCapability(key: string, origin: string, fields: URLSearchParams, expires: number) {
  const payload = [...fields].filter(([name]) => name !== turnstileResponseField);
  return createHmac("sha256", Buffer.from(key, "hex")).update(JSON.stringify(["lab-inquiry-v1", origin, expires, payload])).digest("hex");
}

export function openInquiryLab(config: InquiryLabConfig) {
  const db = parseTestDatabaseUrl(config.runtimeUrl);
  if (db.user !== "lab_runtime" || !/^[a-f0-9]{64}$/.test(config.key)) throw new Error("Invalid lab configuration");
  const client = postgres(connectionOptions(db, { max: config.poolSize }));
  const repository = new PostgresInquiryRepository(drizzle(client, { schema }));
  const refused = { status: 403, body: { kind: "state", state: { errors: {}, message: "Talep gönderilemedi." } } };
  return {
    close: () => client.end({ timeout: 2 }),
    async submit(facts: RequestFacts, created: () => void) {
      if (!facts.body || !facts.origin || !/^http:\/\/127\.0\.0\.1:[1-9]\d{0,4}$/.test(facts.origin) ||
          facts.origin !== "http://" + facts.host || facts.contentType !== "application/x-www-form-urlencoded") return refused;
      const form = parseStrictUrlEncodedForm(facts.body);
      const token = readSubmissionToken(form);
      const challenge = /^(\d{13})\.([a-f0-9]{64})$/.exec(String(form.get(turnstileResponseField)));
      if (!token || !challenge) return refused;
      const expires = Number(challenge[1]);
      const now = Date.now();
      const fields = new URLSearchParams(facts.body.toString("utf8"));
      if (expires < now || expires > now + 60_000 || !timingSafeEqual(Buffer.from(challenge[2], "hex"),
        Buffer.from(inquiryCapability(config.key, facts.origin, fields, expires), "hex"))) return refused;
      const raw = readRequestFormData(form);
      const parsed = requestSchema.safeParse(raw);
      const values = getRequestValues(raw);
      if (!parsed.success) return { status: 400, body: { kind: "state", state: { errors: getFieldErrors(parsed.error), values } } };
      const body = await persistPublicInquiry({ async create(input) {
        const result = await repository.create(input);
        if (result.status === "created") created();
        return result;
      } }, parsed.data, token, values);
      return { status: body.kind === "persisted" ? 200 : body.kind === "unconfirmed" ? 503 : 400, body };
    },
  };
}
