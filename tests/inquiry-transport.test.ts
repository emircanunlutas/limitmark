import assert from "node:assert/strict";
import test from "node:test";
import { inquiryResponseTimeoutMs, postInquiry } from "../src/lib/inquiry-transport";

for (const stall of ["headers", "body"] as const) {
  // A bound on each case turns a regression that never aborts into a failure instead of a hung suite.
  test(`inquiry stops waiting on stalled ${stall} without an automatic retry`, { timeout: 5_000 }, async t => {
    t.mock.timers.enable({ apis: ["setTimeout"] });
    let signal: AbortSignal;
    const request = t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
      signal = init.signal!;
      const stalled = () => new Promise<never>((_, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason), { once: true });
      });
      return stall === "headers" ? stalled() : { status: 200, json: stalled };
    });

    const result = postInquiry(new URLSearchParams());
    await Promise.resolve(); // let the second case begin consuming the body
    t.mock.timers.tick(inquiryResponseTimeoutMs - 1);
    assert.equal(signal!.aborted, false);
    t.mock.timers.tick(1);
    await assert.rejects(result, { name: "AbortError" });
    t.mock.timers.tick(inquiryResponseTimeoutMs);
    assert.equal(request.mock.callCount(), 1);
  });
}

test("a response that finishes decoding after abort cannot confirm the inquiry", { timeout: 5_000 }, async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const decoded = Promise.withResolvers<{ kind: string }>();
  t.mock.method(globalThis, "fetch", async () => ({ status: 200, json: () => decoded.promise }));
  const result = postInquiry(new URLSearchParams());
  await Promise.resolve();
  t.mock.timers.tick(inquiryResponseTimeoutMs);
  decoded.resolve({ kind: "persisted" });
  await assert.rejects(result, /inquiry-timeout/);
});

test("a settled inquiry clears its timer on both success and malformed JSON", { timeout: 5_000 }, async t => {
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const signals: AbortSignal[] = [];
  t.mock.method(globalThis, "fetch", async (_url: string, init: RequestInit) => {
    signals.push(init.signal!);
    return signals.length === 1 ? Response.json({ kind: "persisted" }) : new Response("{");
  });
  assert.deepEqual(await postInquiry(new URLSearchParams()), { status: 200, result: { kind: "persisted" } });
  await assert.rejects(postInquiry(new URLSearchParams()), SyntaxError);
  t.mock.timers.tick(inquiryResponseTimeoutMs);
  assert.equal(signals.length, 2);
  assert.ok(signals.every(signal => !signal.aborted));
});
