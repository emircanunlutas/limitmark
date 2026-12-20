/**
 * L1 `a7.shape-gate`: a pure, STATELESS decision on the shape and grammar of one request.
 *
 * It does not count, remember, score or rate-limit anything, and it has no notion of "who" sent the request or whether the harness
 * labelled it legitimate or hostile: its only input is a `LayerRequest`. Two identical requests always get the same answer.
 *
 * Event-loop safety: every size bound is checked BEFORE anything expensive. Stages 1-5 (method, target, headers, framing, content
 * type, body status) cost O(header bytes) at worst and run before the form grammar is touched; the grammar parser only ever sees a
 * body the front has already bounded to `L1_LIMITS.maxBodyBytes`, and `grammarParses` counts how many times it ran so a test can prove
 * an oversized body never reached it. (The composer's deadline cannot interrupt synchronous work; this ordering is what bounds it.)
 */
import type { Layer, LayerRequest, LayerVerdict, RejectReason } from "../core/types";
import { L1_LIMITS } from "../core/types";

const ROUTES: Readonly<Record<string, readonly string[]>> = {
  "/": ["GET"],
  "/gizlilik": ["GET"],
  "/test-talep-et": ["GET"],
  "/test-talep-et/tesekkurler": ["GET"],
  "/api/public-inquiries": ["POST"],
};
const SERVICE_VALUES: ReadonlySet<string> = new Set(["web", "network", "protection", "unsure"]);
const FORM_CONTENT_TYPE = "application/x-www-form-urlencoded";

/** Equals the application's form field set plus its token and Turnstile fields; pinned by a contract test. */
export const ALLOWED_FORM_FIELDS: ReadonlySet<string> = new Set([
  "name", "email", "company", "service", "system", "objective", "environment", "authority", "protection", "provider", "notes",
  "submissionToken", "cf-turnstile-response",
]);

const HEADER_NAME = /^[a-z0-9!#$%&'*+.^_`|~-]{1,64}$/;
const HEADER_VALUE = /^[\t\x20-\x7e]*$/;
const HOST_VALUE = /^(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:]{2,45}\])(?::[0-9]{1,5})?$/;
const TARGET_CHARS = /^[\x21-\x7e]+$/;
const BODY_CHARS = /^[A-Za-z0-9\-._~*+%=&]*$/;
const CONTENT_LENGTH = /^(?:0|[1-9][0-9]{0,8})$/;
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const BAD_ESCAPE = /%(?![0-9A-Fa-f]{2})/;

const reject = (reason: RejectReason): LayerVerdict => ({ kind: "reject", reason });
const PASS: LayerVerdict = { kind: "pass" };

/**
 * BODY_CHARS already restricted the wire bytes to ASCII. For grammar only, '+' and the space it denotes are
 * equivalent: neither is legal in a field name or token, and other values need only valid UTF-8.
 * Never forward this text. The original bytes are what the semantic gate binds.
 */
function decodeForGrammar(raw: string): string | null {
  if (!raw.includes("%")) return raw;
  if (BAD_ESCAPE.test(raw)) return null;
  try {
    // Strict UTF-8, including the original TextDecoder's removal of one leading BOM per component.
    const decoded = decodeURIComponent(raw);
    return decoded.charCodeAt(0) === 0xfeff ? decoded.slice(1) : decoded;
  } catch { return null; }
}

export class ShapeGate implements Layer {
  readonly id = "a7.shape-gate" as const;
  private evaluatedCount = 0;
  private grammarParseCount = 0;

  /** Counters for self-checks only; they never influence a verdict. */
  stats(): { evaluated: number; grammarParses: number } {
    return { evaluated: this.evaluatedCount, grammarParses: this.grammarParseCount };
  }

  evaluate(request: LayerRequest): LayerVerdict {
    this.evaluatedCount++;

    // 1. method
    if (request.method !== "GET" && request.method !== "POST") return reject("a7.method_not_allowed");

    // 2. target: length, then alphabet, then structure (all bounded, no decoding)
    const target = request.target;
    if (Buffer.byteLength(target, "latin1") > L1_LIMITS.maxTargetBytes) return reject("a7.target_too_long");
    if (!TARGET_CHARS.test(target) || target[0] !== "/" || target.startsWith("//") || target.includes("\\") || target.includes("#") || target.includes("%")) return reject("a7.target_malformed");
    const queryStart = target.indexOf("?");
    const path = queryStart < 0 ? target : target.slice(0, queryStart);
    const query = queryStart < 0 ? "" : target.slice(queryStart + 1);
    if (path.split("/").some((segment) => segment === "." || segment === "..")) return reject("a7.target_malformed");
    if (!Object.hasOwn(ROUTES, path)) return reject("a7.path_not_allowed");
    if (!ROUTES[path].includes(request.method)) return reject("a7.method_not_allowed");
    if (queryStart >= 0) {
      const allowed = path === "/test-talep-et" && query.length <= L1_LIMITS.maxQueryBytes && query.startsWith("hizmet=") && SERVICE_VALUES.has(query.slice("hizmet=".length));
      if (!allowed) return reject("a7.query_not_allowed");
    }

    // 3. headers: count, bytes, name and value alphabets, Host
    if (request.headers.length > L1_LIMITS.maxHeaderCount) return reject("a7.header_count_exceeded");
    let headerBytes = 0;
    for (const [name, value] of request.headers) headerBytes += name.length + value.length + 4;
    if (headerBytes > L1_LIMITS.maxHeaderBytes) return reject("a7.header_bytes_exceeded");
    // Collect the relevant fields during alphabet validation. Defer their verdicts until every header has passed it.
    let host = "", length = "", contentType = "";
    let hosts = 0, lengths = 0, contentTypes = 0;
    let hasTransferEncoding = false;
    for (const [name, value] of request.headers) {
      const lower = name.toLowerCase();
      if (!HEADER_NAME.test(lower)) return reject("a7.header_name_invalid");
      if (!HEADER_VALUE.test(value)) return reject("a7.header_value_invalid");
      switch (lower) {
        case "host": hosts++; host = value; break;
        case "content-length": lengths++; length = value; break;
        case "transfer-encoding": hasTransferEncoding = true; break;
        case "content-type": contentTypes++; contentType = value; break;
      }
    }
    if (hosts !== 1 || !HOST_VALUE.test(host)) return reject("a7.host_header_invalid");

    // 4. framing: a Content-Length only, never Transfer-Encoding, and no body on a GET
    if (hasTransferEncoding || lengths > 1) return reject("a7.framing_invalid");
    if (lengths === 1 && !CONTENT_LENGTH.test(length)) return reject("a7.framing_invalid");
    const declared = lengths === 1 ? Number(length) : null;
    if (request.method === "GET") {
      if (declared !== null && declared !== 0) return reject("a7.framing_invalid");
      return PASS;
    }
    if (declared === null) return reject("a7.framing_invalid");

    // 5. POST: content type, then body size/state, all decided without parsing the body
    if (contentTypes !== 1 || contentType !== FORM_CONTENT_TYPE) return reject("a7.content_type_invalid");
    if (declared > L1_LIMITS.maxBodyBytes || request.bodyStatus === "declared_oversize" || request.bodyStatus === "overflow") return reject("a7.body_too_large");
    if (request.bodyStatus === "timeout") return reject("a7.body_read_timeout");
    if (request.bodyStatus === "aborted") return reject("a7.body_incomplete");
    if (request.bodyStatus !== "complete" || request.body === null || request.body.length !== declared) return reject("a7.body_incomplete");

    // 6. grammar: only now, and only over a body already bounded to maxBodyBytes
    return this.parseForm(request.body);
  }

  private parseForm(body: Uint8Array): LayerVerdict {
    this.grammarParseCount++;
    // Decode only this request's visible bytes. The temporary view never leaves the synchronous conversion.
    const text = Buffer.from(body.buffer, body.byteOffset, body.byteLength).toString("latin1");
    if (!BODY_CHARS.test(text)) return reject("a7.body_encoding_invalid");
    if (text === "") return PASS;
    // Check the field cap before splitting or judging any field. Stop at the first excess separator.
    let fields = 1;
    for (let at = text.indexOf("&"); at !== -1; at = text.indexOf("&", at + 1)) {
      if (++fields > L1_LIMITS.maxFormFields) return reject("a7.form_field_count_exceeded");
    }
    const seen = new Set<string>();
    for (const pair of text.split("&")) {
      const separator = pair.indexOf("=");
      if (pair === "" || separator < 1) return reject("a7.form_grammar_invalid");
      const rawName = pair.slice(0, separator);
      const rawValue = pair.slice(separator + 1);
      if (rawName.length > L1_LIMITS.maxFieldNameBytes * 3) return reject("a7.form_field_not_allowed");
      if (rawValue.length > L1_LIMITS.maxFieldEncodedBytes) return reject("a7.form_field_too_long");
      const name = decodeForGrammar(rawName);
      if (name === null) return reject("a7.body_encoding_invalid");
      const value = decodeForGrammar(rawValue);
      if (value === null) return reject("a7.body_encoding_invalid");
      if (!ALLOWED_FORM_FIELDS.has(name)) return reject("a7.form_field_not_allowed");
      if (seen.has(name)) return reject("a7.form_field_duplicate");
      seen.add(name);
      if (name === "submissionToken" && !TOKEN.test(value)) return reject("a7.form_token_malformed");
    }
    return PASS;
  }
}
