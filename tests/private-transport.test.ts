import assert from "node:assert/strict";
import { EventEmitter, once } from "node:events";
import http from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import { PrivateReadPool } from "../defense/transport/private-read-pool";
import { receiveRelayBody, RelayBody } from "../defense/transport/relay-body";

test("ordinary payloads transfer the same buffers, enrollment coalesces once, every length stays bounded", () => {
  const writes: Buffer[] = [];
  const take = (part?: Buffer) => { if (part) writes.push(part); };
  const target = { write: take, end: take } as unknown as http.ServerResponse;
  const first = Buffer.from("one"), second = Buffer.from("two");
  const body = new RelayBody(6);
  body.end(target);
  assert.equal(writes.length, 0);
  assert.ok(body.append(first));
  assert.equal(body.contiguous(), first);
  assert.ok(body.append(second));
  assert.equal(body.append(Buffer.from("!")), false);
  body.end(target);
  assert.equal(writes[0], first);
  assert.equal(writes[1], second);
  const view = body.contiguous();
  assert.equal(view.toString(), "onetwo");
  body.end(target);
  assert.equal(writes[2], view);
});

test("fragment fallback preserves order and exposes only initialized bytes, including after growth", () => {
  const body = new RelayBody(9000);
  const parts = Array.from({ length: 33 }, (_, i) => Buffer.from([i]));
  for (const part of parts) assert.ok(body.append(part));
  assert.deepEqual(body.contiguous(), Buffer.concat(parts));
  for (const part of [Buffer.alloc(5000, 1), Buffer.alloc(3967, 2)]) {
    parts.push(part);
    assert.ok(body.append(part));
    assert.deepEqual(body.contiguous(), Buffer.concat(parts));
  }
  assert.equal(body.append(Buffer.from([1])), false);
  assert.equal(body.length, 9000);
});

test("no partial release on incomplete framing, abort or overflow, even with late events", () => {
  for (const mode of ["ok", "incomplete", "abort", "oversize"]) {
    const upstream = Object.assign(new EventEmitter(), { complete: mode !== "incomplete", destroy() {} });
    const outcomes: string[] = [];
    receiveRelayBody(upstream as unknown as http.IncomingMessage, 3,
      body => outcomes.push(body.contiguous().toString()), reason => outcomes.push(reason));
    upstream.emit("data", Buffer.from("one"));
    assert.deepEqual(outcomes, []);
    if (mode === "oversize") upstream.emit("data", Buffer.from("!"));
    if (mode === "abort") upstream.emit("aborted");
    upstream.emit("end");
    upstream.emit("error", new Error("late"));
    assert.deepEqual(outcomes, [mode === "ok" ? "one" : mode === "oversize" ? "error" : "reset"]);
  }
});

test("a truncated response fails once and the next GET uses a clean connection", async t => {
  const agent = new PrivateReadPool();
  let calls = 0, connections = 0;
  const server = http.createServer((_req, res) => {
    calls++;
    if (calls === 2) {
      res.writeHead(200, { "content-length": 9 });
      res.write("part");
      res.socket!.end();
    } else res.end(String(calls));
  }).on("connection", () => connections++).listen(0, "127.0.0.1");
  t.after(() => { agent.destroy(); server.close(); });
  await once(server, "listening");
  const port = (server.address() as AddressInfo).port;
  function read() {
    assert.ok(agent.available());
    return new Promise<string>((resolve, reject) => {
      http.get({ host: "127.0.0.1", port, agent }, response => {
        receiveRelayBody(response, 16, body => resolve(body.contiguous().toString()), resolve);
      }).once("error", reject);
    });
  }
  assert.equal(await read(), "1");
  assert.equal(await read(), "reset");
  assert.equal(await read(), "3");
  assert.equal(connections, 2);
  agent.destroy();
  assert.equal(agent.available(), false);
});
