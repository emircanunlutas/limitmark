/**
 * DC2012-F1 on the REAL producer/consumer path: the Origin Boundary process (defense/boundary/main.ts) under continuous loopback traffic,
 * with a collector that acknowledges each frame only when the next one arrives (so its channel is never quiescent while traffic flows).
 * Fenced FINs, as the continuous SegmentRouter sends them, must answer drained with a valid delivery target that this side has already
 * received, while later events keep arriving. After the traffic stops, the unfenced FIN (final shutdown) still drains strictly and every
 * event arrived exactly once, in order.
 */
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { generateKeyPairSync } from "node:crypto";
import path from "node:path";
import test from "node:test";
import { Worker } from "node:worker_threads";
import { parseFinalityReport } from "../defense/core/finality";
import { parseDrainTarget } from "../defense/core/ledger";

const ROOT = path.resolve(__dirname, "..");
const b64 = (buffer: Buffer) => buffer.toString("base64url");
type Reply = { type: "fin_result"; drained: boolean; channel: { sent: number; queued: number; unacknowledged: number; dropped: number; received: number }; finality?: unknown; drainTarget?: unknown };

test("real Boundary: fenced checkpoints drain to their target under continuous traffic; the final strict drain still holds", { timeout: 30_000 }, async () => {
  const p = generateKeyPairSync("ed25519");
  const b = generateKeyPairSync("ed25519");
  const child = fork(path.join(ROOT, "defense", "boundary", "main.ts"), [], {
    execArgv: process.execArgv, cwd: ROOT, stdio: ["ignore", "ignore", "pipe", "ipc"], serialization: "json",
  });
  let received = 0;
  let lastSeq = 0;
  let gaps = 0;
  let unacked = 0; // events of the newest frame, acknowledged only when the next frame arrives (or after a quiet period)
  let idle: NodeJS.Timeout | undefined;
  let finished: ((reply: Reply) => void) | null = null;
  const ack = () => child.connected && child.send({ type: "ack", received: received - unacked });
  let load: Worker | undefined;
  try {
    const port = await new Promise<number>((resolve, reject) => {
      child.once("exit", code => reject(new Error(`boundary exited early: ${code}`)));
      child.on("message", (message: { type: string; port?: number; events?: { seq: number }[] }) => {
        if (message.type === "ready") resolve(message.port!);
        else if (message.type === "events") {
          for (const event of message.events!) { if (event.seq !== lastSeq + 1) gaps++; lastSeq = event.seq; }
          unacked = 0;
          ack(); // everything before this frame
          received += message.events!.length;
          unacked = message.events!.length;
          clearTimeout(idle);
          idle = setTimeout(() => { unacked = 0; ack(); }, 25); // a delayed ACK once traffic pauses
        } else if (message.type === "fin_result") {
          // Frames before the answer arrived first (one ordered IPC channel): capture this side's counts at the answer.
          finished?.({ ...(message as unknown as Reply), routerReceived: received, routerLastSeq: lastSeq } as Reply);
        }
      });
      child.send({
        type: "init", appPort: 9, publicKeyP: b64(p.publicKey.export({ type: "spki", format: "der" })), kidP: "pb-f1", boundaryId: "boundary-f1",
        privateKeyB: b64(b.privateKey.export({ type: "pkcs8", format: "der" })), kidB: "ba-f1", appId: "app-f1",
        limits: { replayCapacity: 1024, bodyDeadlineMs: 1000, forwardTimeoutMs: 1000, baLifetimeMs: 2000 },
      });
    });
    // Load runs in its own thread so this thread only ingests and acknowledges, like the router. Unauthenticated GETs: each is refused
    // by the Boundary before any forward, with its events.
    load = new Worker(`
      const http = require("node:http"); const { parentPort, workerData } = require("node:worker_threads");
      const agent = new http.Agent({ keepAlive: true, maxSockets: 64 });
      let sent = 0, answered = 0, running = true;
      const timer = setInterval(() => { for (let i = 0; running && i < 8; i++) { sent++;
        http.get({ host: "127.0.0.1", port: workerData.port, path: "/", agent }, res => { res.resume(); res.on("end", () => answered++); }).on("error", () => undefined); } }, 5);
      parentPort.on("message", () => { running = false; clearInterval(timer); setTimeout(() => { agent.destroy(); parentPort.postMessage({ sent, answered }); }, 200); });
    `, { eval: true, workerData: { port } });
    // Also returns what this side had received when it sent the FIN: every such event was emitted before the Boundary handled the fence.
    const fin = (fence?: { segment: number; id: number }) => new Promise<Reply & { routerReceived: number; routerLastSeq: number; floor: { received: number; lastSeq: number } }>(resolve => {
      const floor = { received, lastSeq };
      finished = (reply => resolve({ ...reply, floor } as never)) as never;
      child.send({ type: "fin", ...(fence && { fence }) });
    });

    await new Promise(resolve => setTimeout(resolve, 300));
    let withLaterPending = 0;
    for (let id = 1; id <= 5; id++) {
      const started = performance.now();
      const reply = await fin({ segment: 1, id });
      const ms = performance.now() - started;
      const target = parseDrainTarget(reply.drainTarget);
      assert.equal(reply.drained, true, `fence ${id} drained`);
      assert.ok(ms < 1_000, `fence ${id} answered after ${ms.toFixed(0)} ms`);
      assert.ok(target, `fence ${id} carries a valid delivery target`);
      assert.equal(reply.channel.dropped, 0);
      assert.equal(reply.channel.sent, reply.routerReceived, "ordered IPC: the answer follows every frame it counts");
      assert.ok(reply.routerReceived >= target.count && reply.routerLastSeq >= target.lastSeq, "every pre-fence event arrived here first");
      assert.ok(target.lastSeq >= reply.floor.lastSeq && target.count >= reply.floor.received, "the target was captured at the fence, not before it");
      assert.ok(reply.floor.lastSeq > 0, "traffic was flowing when the fence was sent");
      assert.ok(reply.channel.received >= target.count);
      const report = parseFinalityReport(reply.finality);
      assert.ok(report && report.segment === 1 && report.id === id, "finality report answers exactly this fence");
      if (reply.channel.queued + reply.channel.unacknowledged > 0) withLaterPending++;
      await new Promise(resolve => setTimeout(resolve, 40));
    }
    assert.ok(withLaterPending >= 1, "at least one checkpoint finished with later events still pending (not mere quiescence)");

    const running = load;
    const traffic = await new Promise<{ sent: number; answered: number }>(resolve => { running.once("message", resolve); running.postMessage("stop"); });
    await running.terminate();
    load = undefined;
    assert.ok(traffic.answered > 100, `load answered ${traffic.answered}`);
    await new Promise(resolve => setTimeout(resolve, 100));
    const last = await fin();
    assert.equal(last.drained, true, "final strict drain after traffic stops");
    assert.equal(last.drainTarget, undefined, "an unfenced FIN carries no delivery target");
    assert.deepEqual([last.channel.queued, last.channel.unacknowledged, last.channel.dropped], [0, 0, 0]);
    assert.equal(last.routerReceived, last.channel.sent);
    assert.equal(gaps, 0, "every event arrived exactly once, in sequence order");
  } finally {
    clearTimeout(idle);
    await load?.terminate();
    if (child.connected) child.send({ type: "stop" });
    await new Promise(resolve => { if (child.exitCode !== null) resolve(null); else { child.once("exit", resolve); setTimeout(() => { child.kill(); resolve(null); }, 2_000); } });
  }
});
