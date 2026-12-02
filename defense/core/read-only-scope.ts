import { FORM_ROUTE_TARGETS } from "./enrollment";
import { AUTHORIZATION_PAGE_TARGET } from "./types";

/** The exact documents in the private read-only profile. No URL normalization is applied. */
export const READ_ONLY_PAGE_TARGETS: readonly string[] = Object.freeze([
  "/", "/gizlilik", "/test-talep-et/tesekkurler", ...FORM_ROUTE_TARGETS, AUTHORIZATION_PAGE_TARGET,
]);
