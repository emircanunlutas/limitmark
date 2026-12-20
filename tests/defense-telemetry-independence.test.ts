/**
 * An accounting failure must not change a defensive decision. With an event channel whose collector never
 * acknowledges (window and queue saturated, every later event dropped), the Plane front gives the same verdicts and the same responses
 * as with a healthy channel, and it never blocks.
 */
import assert from "node:assert/strict";
import http from "node:http";
import test from "node:test";
import { BoundedEventChannel } from "../defense/core/ledger";
import { createSyntheticOrigin } from "../defense/origin/synthetic-origin";
import { createFront } from "../defense/plane/front";

type Answer = { status: number; outcome: string | undefined };

function request(port: number, method: string, target: string, headers: Record<string, string> = {}, body?: string): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const req = http.request({ host: "127.0.0.1", port, method, path: target, headers: { host: `127.0.0.1:${port}`, ...headers }, agent: false }, (res) => {
      res.resume();
      res.on("end", () => resolve({ status: res.statusCode ?? 0, outcome: res.headers["x-ba0-outcome"] as string | undefined }));
    });
    req.on("error", reject);
    req.end(body);
  });
}

async function verdicts(acknowledging: boolean): Promise<{ answers: Answer[]; dropped: number }> {
  const origin = createSyntheticOrigin({ instance: "protected", onObservation: () => undefined });
  const originPort = await origin.listen();
  const channel: BoundedEventChannel = new BoundedEventChannel({ send: (frame) => { if (acknowledging) setImmediate(() => channel.acknowledge(channel.stats().sent)); void frame; } },
    { queueCap: 4, windowCap: 2, maxFrameEvents: 2 });
  const front = createFront({ upstream: { host: "127.0.0.1", port: originPort }, emit: (event) => channel.emit(event) });
  const port = await front.listen();
  try {
    const answers: Answer[] = [];
    for (let round = 0; round < 3; round++) {
      answers.push(await request(port, "GET", "/"));
      answers.push(await request(port, "GET", "/../etc/passwd"));
      answers.push(await request(port, "TRACE", "/"));
      answers.push(await request(port, "POST", "/api/public-inquiries", { "content-type": "application/json", "content-length": "2" }, "{}"));
    }
    return { answers, dropped: channel.stats().dropped };
  } finally {
    await front.close();
    await origin.close();
  }
}

test("a saturated, never-acknowledged event channel changes no verdict and no response", async () => {
  const healthy = await verdicts(true);
  const starved = await verdicts(false);
  assert.equal(healthy.dropped, 0);
  assert.ok(starved.dropped > 0, "the starved channel really dropped events");
  assert.deepEqual(starved.answers, healthy.answers);
  assert.ok(healthy.answers.some((answer) => answer.outcome === "proxied"));
  assert.ok(healthy.answers.some((answer) => answer.outcome === "rejected"));
});
