/** The standard build serves public navigation through the document-only read profile. */
export function usesPublicDocumentLinks(value: string | undefined): boolean {
  return value !== "0";
}
