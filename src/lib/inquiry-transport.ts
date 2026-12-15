import type { RequestState } from "./request-schema";

// Allow for the private ingress's 8 s deadline plus transport time. A client
// timeout says nothing about whether the transaction committed.
export const inquiryResponseTimeoutMs = 15_000;

export async function postInquiry(body: URLSearchParams) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), inquiryResponseTimeoutMs);
  try {
    const response = await fetch("/api/public-inquiries", {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json" },
      body: body.toString(),
      credentials: "same-origin",
      redirect: "error",
      signal: controller.signal,
    });
    // Keep the deadline through the last byte, including a stalled JSON body.
    const result = await response.json() as { kind?: string; location?: string; state?: RequestState };
    if (controller.signal.aborted) throw new Error("inquiry-timeout");
    return { status: response.status, result };
  } finally {
    clearTimeout(timer);
  }
}
