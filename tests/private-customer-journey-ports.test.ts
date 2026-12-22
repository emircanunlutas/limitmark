import assert from "node:assert/strict";
import crypto from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";
import test from "node:test";
import { journeyPorts } from "./support/customer-journey-ports";

test("the journey probes a distinct pair outside Linux's automatic range and releases both ports", async t => {
  const { browserPort, ingressPort } = await journeyPorts();
  assert.notEqual(browserPort, ingressPort);
  if (process.platform === "linux") {
    const [low, high] = readFileSync("/proc/sys/net/ipv4/ip_local_port_range", "utf8").trim().split(/\s+/).map(Number);
    for (const port of [browserPort, ingressPort]) assert.ok(port < low || port > high);
  }
  for (const port of [0, 0, 0, browserPort, ingressPort]) {
    const server = createServer().listen(port, "127.0.0.1");
    t.after(() => { server.close(); });
    await once(server, "listening");
  }
});

test("a busy second journey port releases the first and retries a bounded number of times", async t => {
  const { browserPort, ingressPort } = await journeyPorts();
  const occupied = createServer().listen(ingressPort, "127.0.0.1");
  t.after(() => { occupied.close(); });
  await once(occupied, "listening");
  const pick = t.mock.method(crypto, "randomInt", () => browserPort);
  await assert.rejects(journeyPorts, /Unable to allocate a loopback port pair/);
  assert.equal(pick.mock.callCount(), 16);
  const released = createServer().listen(browserPort, "127.0.0.1");
  t.after(() => { released.close(); });
  await once(released, "listening");
});
