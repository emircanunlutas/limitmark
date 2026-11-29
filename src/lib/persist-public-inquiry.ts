import type { PublicInquiryRepository, PublicInquiryFlowResult } from "./public-inquiry-flow.server";
import type { TestRequest, RequestState } from "./request-schema";
import { createPayloadFingerprint } from "./payload-fingerprint";

export async function persistPublicInquiry(repository: PublicInquiryRepository, request: TestRequest, submissionToken: string,
  values: RequestState["values"]): Promise<PublicInquiryFlowResult> {
  try {
    const stored = await repository.create({ request, submissionToken, payloadFingerprint: createPayloadFingerprint(request) });
    if (stored.status === "conflict") return { kind: "state", state: { errors: {}, values, submissionToken, message: "Talebiniz iletilemedi. Lütfen sayfayı yenileyip bilgilerinizi yeniden gönderin." } };
    if (stored.status === "created" || stored.status === "idempotent") return { kind: "persisted" };
  } catch {
    // The database may have committed before the connection was interrupted.
    return { kind: "unconfirmed" };
  }
  return { kind: "unconfirmed" };
}
