/**
 * Closed vocabularies and shared shapes for the BA0 Defense Plane (application plane only).
 *
 * Nothing in here performs I/O. Every enum is CLOSED: a value outside it is a bug that the ledger turns into an INVALID run, never a
 * new category invented at runtime.
 */

/** Layer namespaces. BA0 populates `a7.*` only; `n3.*` and `t4.*` are reserved and always reported as not_measured. */
export const LAYER_NAMESPACES = { n3: "network-volumetric", t4: "transport", a7: "application" } as const;
export const IMPLEMENTED_NAMESPACES = ["a7"] as const;
export type LayerId = "a7.shape-gate" | "a7.journey-lanes";

/** Every distinct reject reason L1 can give. Exactly one per rejected request; the ledger refuses anything else. */
export const REJECT_REASONS = [
  "a7.method_not_allowed",
  "a7.target_too_long",
  "a7.target_malformed",
  "a7.path_not_allowed",
  "a7.query_not_allowed",
  "a7.header_count_exceeded",
  "a7.header_bytes_exceeded",
  "a7.header_name_invalid",
  "a7.header_value_invalid",
  "a7.host_header_invalid",
  "a7.framing_invalid",
  "a7.content_type_invalid",
  "a7.body_too_large",
  "a7.body_incomplete",
  "a7.body_read_timeout",
  "a7.body_encoding_invalid",
  "a7.form_grammar_invalid",
  "a7.form_field_not_allowed",
  "a7.form_field_duplicate",
  "a7.form_field_count_exceeded",
  "a7.form_field_too_long",
  "a7.form_token_malformed",
] as const;

/**
 * Slice 2 semantic gate reasons. Kept apart from REJECT_REASONS (the shape gate's list, pinned by Slice-1 tests): the shape gate never
 * produces these, only the semantic gate wrapped around it when the plane is configured to issue hop proofs.
 */
export const SEMANTIC_REJECT_REASONS = ["a7.semantic_duplicate", "a7.semantic_refused_header", "a7.semantic_value_invalid"] as const;
/**
 * Slice 3 (L2 `a7.journey-lanes`): a lane whose bucket is empty refuses with one of these. Separate again from REJECT_REASONS and the
 * semantic list, which Slice-1/2 tests pin: only the lane layer produces these.
 */
export const LANE_REJECT_REASONS = ["a7.lane_credited_budget", "a7.lane_unverified_budget"] as const;
export const ALL_REJECT_REASONS = [...REJECT_REASONS, ...SEMANTIC_REJECT_REASONS, ...LANE_REJECT_REASONS] as const;
export type RejectReason = (typeof ALL_REJECT_REASONS)[number];

/** `pre_parse`: decided from bounded, constant-cost facts, before any grammar parsing. `grammar`: decided by the form parser. */
export type RejectStage = "pre_parse" | "grammar";

export const REJECT_STATUS: Readonly<Record<RejectReason, number>> = Object.freeze({
  "a7.method_not_allowed": 405,
  "a7.target_too_long": 414,
  "a7.target_malformed": 400,
  "a7.path_not_allowed": 404,
  "a7.query_not_allowed": 400,
  "a7.header_count_exceeded": 431,
  "a7.header_bytes_exceeded": 431,
  "a7.header_name_invalid": 400,
  "a7.header_value_invalid": 400,
  "a7.host_header_invalid": 400,
  "a7.framing_invalid": 400,
  "a7.content_type_invalid": 415,
  "a7.body_too_large": 413,
  "a7.body_incomplete": 400,
  "a7.body_read_timeout": 408,
  "a7.body_encoding_invalid": 400,
  "a7.form_grammar_invalid": 400,
  "a7.form_field_not_allowed": 422,
  "a7.form_field_duplicate": 422,
  "a7.form_field_count_exceeded": 422,
  "a7.form_field_too_long": 422,
  "a7.form_token_malformed": 422,
  "a7.semantic_duplicate": 400,
  "a7.semantic_refused_header": 400,
  "a7.semantic_value_invalid": 400,
  "a7.lane_credited_budget": 503,
  "a7.lane_unverified_budget": 503,
});

export const REJECT_STAGE: Readonly<Record<RejectReason, RejectStage>> = Object.freeze({
  "a7.method_not_allowed": "pre_parse",
  "a7.target_too_long": "pre_parse",
  "a7.target_malformed": "pre_parse",
  "a7.path_not_allowed": "pre_parse",
  "a7.query_not_allowed": "pre_parse",
  "a7.header_count_exceeded": "pre_parse",
  "a7.header_bytes_exceeded": "pre_parse",
  "a7.header_name_invalid": "pre_parse",
  "a7.header_value_invalid": "pre_parse",
  "a7.host_header_invalid": "pre_parse",
  "a7.framing_invalid": "pre_parse",
  "a7.content_type_invalid": "pre_parse",
  "a7.body_too_large": "pre_parse",
  "a7.body_incomplete": "pre_parse",
  "a7.body_read_timeout": "pre_parse",
  "a7.body_encoding_invalid": "grammar",
  "a7.form_grammar_invalid": "grammar",
  "a7.form_field_not_allowed": "grammar",
  "a7.form_field_duplicate": "grammar",
  "a7.form_field_count_exceeded": "grammar",
  "a7.form_field_too_long": "grammar",
  "a7.form_token_malformed": "grammar",
  "a7.semantic_duplicate": "pre_parse",
  "a7.semantic_refused_header": "pre_parse",
  "a7.semantic_value_invalid": "pre_parse",
  "a7.lane_credited_budget": "pre_parse",
  "a7.lane_unverified_budget": "pre_parse",
});

/** What a layer returns. A layer never throws past the composer and never returns anything outside this union. */
export type LayerVerdict = { kind: "pass" } | { kind: "reject"; reason: RejectReason };

export const LAYER_ERROR_KINDS = ["throw", "timeout", "invalid_verdict"] as const;
export type LayerErrorKind = (typeof LAYER_ERROR_KINDS)[number];

/** The composer's explicit result for one layer evaluation: exactly one of pass | reject | shed | error. */
export type LayerOutcome =
  | { kind: "pass" }
  | { kind: "reject"; reason: RejectReason }
  | { kind: "shed" }
  | { kind: "error"; errorKind: LayerErrorKind };

/**
 * Slice 1 has ONE failure policy: an unexpected layer error is an explicit L1_ERROR and the request is refused (fail closed).
 * An error is never an ordinary pass. A distinct degraded/quarantine outcome is RESERVED for a later slice; it is not produced
 * anywhere, and when it exists it must not be equivalent to pass.
 */
export type FailurePolicy = "fail_closed";
export const FAILURE_POLICIES: readonly FailurePolicy[] = ["fail_closed"];
export const RESERVED_OUTCOMES = ["degraded"] as const;

export type BodyStatus = "none" | "complete" | "declared_oversize" | "overflow" | "timeout" | "aborted";

/**
 * What a layer is allowed to see. Deliberately has no traffic-class label, no harness correlation id and no connection identity:
 * a layer can only judge the SHAPE of the request.
 */
export type LayerRequest = {
  readonly method: string;
  /** The request target exactly as received (origin-form expected). */
  readonly target: string;
  readonly headers: readonly (readonly [name: string, value: string])[];
  readonly bodyStatus: BodyStatus;
  /** Present only when bodyStatus is "complete"; bounded by the front before any layer runs. */
  readonly body: Uint8Array | null;
};

export interface Layer {
  readonly id: LayerId;
  evaluate(request: LayerRequest): LayerVerdict | Promise<LayerVerdict>;
}

/** Limits L1 enforces. Constants rather than options: a request cannot influence them. */
export const L1_LIMITS = Object.freeze({
  maxTargetBytes: 2048,
  maxQueryBytes: 64,
  maxHeaderCount: 48,
  maxHeaderBytes: 8192,
  maxHeaderNameBytes: 64,
  /** Equals INGRESS_MAX_BODY_BYTES in the application; pinned by a contract test, not imported. */
  maxBodyBytes: 32_768,
  maxFormFields: 16,
  maxFieldNameBytes: 32,
  maxFieldEncodedBytes: 12_000,
  submissionTokenLength: 43,
});

export const MUTATION_TARGET = "/api/public-inquiries";

/**
 * Header names that only a trusted hop may set. The front removes them from what layers see and from what is forwarded:
 * a client cannot inject them. (The harness correlation header is read by the front for measurement and removed like the rest.)
 */
export const NONCE_HEADER = "x-ba0-nonce";
export const HOP_HEADER = "x-ba0-hop";
export const OUTCOME_HEADER = "x-ba0-outcome";
export const SPOOFABLE_HEADER_PATTERNS: readonly RegExp[] = [
  /^x-ba0-/,
  /^x-forwarded-/,
  /^forwarded$/,
  /^x-real-ip$/,
  /^x-client-ip$/,
  /^true-client-ip$/,
  /^cf-connecting-ip$/,
  /^cf-ipcountry$/,
  /^x-limitmark-/,
  /^x-vercel-/,
  /^x-original-url$/,
  /^x-rewrite-url$/,
  /^x-http-method-override$/,
];

// The policy consists of independent, anchored, flag-free alternatives. Compile them once so a normal header needs one match.
const SPOOFABLE_HEADER = new RegExp(SPOOFABLE_HEADER_PATTERNS.map((pattern) => pattern.source).join("|"));
export function isSpoofableHeader(lowerCaseName: string): boolean {
  return SPOOFABLE_HEADER.test(lowerCaseName);
}

/**
 * The closed set of upstream RESPONSE headers the Defense Plane passes on. Everything else is dropped. It holds the representation and
 * cache headers the plane always relayed plus the browser security policies the protected application emits (CSP, frame, referrer and
 * permissions policy), passed unchanged: the plane never adds, merges or rewrites a policy. Content-Length is always re-derived from the
 * relayed body. Cookies, server identity, Vary and every encoding/transfer header stay out: the plane forwards no Accept-Encoding, cookie
 * or router header, so the application never varies or encodes on them.
 *
 * The Origin Boundary keeps its own accepted (pinned) relay set, which does NOT include the four security policies: through the full
 * chain they are dropped at the boundary until that accepted file is amended.
 */
export const RESPONSE_RELAY_HEADERS: ReadonlySet<string> = new Set([
  "content-type", "cache-control", "x-content-type-options", "etag", "last-modified", "location", "content-language",
  "content-security-policy", "x-frame-options", "referrer-policy", "permissions-policy",
]);

/** Opaque per-request correlation nonce: 16 random bytes, base64url (22 chars). */
export const NONCE_PATTERN = /^[A-Za-z0-9_-]{22}$/;

export type Lane = "control" | "protected";

/**
 * Slice 2: every reason an origin-side hop gate (the Origin Boundary or the Protected App) can refuse a request. One closed list shared
 * by both gates; the `ob.` namespace keeps each id out of the evidence scanner's long-token rule.
 */
export const OB_REASONS = [
  "ob.proof_missing", "ob.proof_duplicate", "ob.proof_oversize", "ob.proof_malformed", "ob.wrong_hop", "ob.version_unsupported",
  "ob.key_unknown", "ob.audience_mismatch", "ob.lifetime_invalid", "ob.not_yet_valid", "ob.expired", "ob.before_fence", "ob.clock_step",
  "ob.method_mismatch", "ob.target_mismatch", "ob.header_unbound", "ob.header_duplicate", "ob.header_value_invalid", "ob.header_mismatch",
  "ob.length_mismatch", "ob.framing_invalid", "ob.signature_invalid", "ob.lineage_missing", "ob.lineage_mismatch",
  "ob.replayed", "ob.replay_cache_full", "ob.digest_mismatch", "ob.content_incomplete", "ob.expect_refused", "ob.canon_error",
  "ob.read_scope_denied", "ob.read_pool_full",
] as const;
export type ObReason = (typeof OB_REASONS)[number];

/** The single extra public document supported by the opt-in browser composition. */
export const AUTHORIZATION_PAGE_TARGET = "/test-yetkilendirmesi";
