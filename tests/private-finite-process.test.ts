import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { once } from "node:events";
import { join } from "node:path";
import { Socket } from "node:net";
import { test, type TestContext } from "node:test";
import { ownershipCase, privateVolume, rejectSerialGap } from "./fixtures/private-finite-control";
import type { LaneDecision } from "../defense/core/lanes";
import type { FiniteLanesOwner } from "../lab/defense/private-browser/finite-lanes";
import { FinitePeer } from "../lab/defense/private-browser/finite-peer";
import { finiteProfile, type FiniteRole } from "../lab/defense/private-browser/finite-profile";
import type { FiniteReplaySnapshot } from "../lab/defense/private-browser/finite-replay";

const generation = "a".repeat(32);
const linux = { skip: process.platform !== "linux", timeout: 25_000 };
const budget = { gatewayConnections: 96, gatewayActive: 24, gatewayWaiting: 32, ingressInFlight: 32 };

test("a generation claim excludes any second supervisor and pins the original marker", linux, t => {
  const { storage, volume, marker } = privateVolume(t);
  assert.throws(() => storage.claimFiniteGeneration({ ...volume, inode: volume.inode + 1n }, randomUUID(), 1));
  assert(!fs.existsSync(marker));
  const first = storage.claimFiniteGeneration(volume, randomUUID(), 1);
  const bytes = fs.readFileSync(marker);
  assert.throws(() => storage.claimFiniteGeneration(volume, randomUUID(), 2), { code: "EEXIST" });
  assert.deepEqual(fs.readFileSync(marker), bytes);
  first.check();
  first.release();
  assert(!fs.existsSync(marker));
  const second = storage.claimFiniteGeneration(volume, randomUUID(), 1);
  fs.unlinkSync(marker);
  fs.writeFileSync(marker, bytes, { mode: 0o600, flag: "wx" });
  assert.throws(second.check, /Lost finite generation/);
  assert.throws(second.release, /Lost finite generation/);
  assert(fs.existsSync(marker));
});

for (const fault of ["prepare", "activate", "abort", "drain", "reconciliation", "clean"] as const) {
  test("generation marker follows the actual supervisor through " + fault, linux, t => ownershipCase(t, fault));
}

test("main replay thread rejects a skipped serial before calling the owner", rejectSerialGap);

async function launch(t: TestContext, role: FiniteRole, threaded = false) {
  let signal!: (reason: Error) => void;
  const failure = new Promise<Error>(r => { signal = r; });
  const peer = new FinitePeer("owner", signal, threaded ? 2 : undefined);
  t.after(() => peer.terminate());
  const profile = finiteProfile({ family: "credited", groups: 2, budget, tiers: { replayIoThreads: threaded ? 2 : 0 } });
  await peer.command({ type: "init", role, generation, profile }, "ready");
  async function start(worker: number) {
    const transferred = threaded ? peer.pipe(worker) : undefined;
    const child = fork(join(process.cwd(), "tests/fixtures/private-finite-worker.ts"), [role], {
      env: { NODE_ENV: "test" }, execArgv: ["--import", "tsx"], stdio: ["ignore", "ignore", "inherit", "ipc", transferred ?? "pipe"],
    });
    transferred?.destroy();
    // A transferred pipe has no local close notification. Authoritative EOF is checked on the owner.
    const closed = once(child, "exit");
    child.once("exit", (code, signal) => {
      if (code) t.diagnostic("worker exit " + (code ?? signal));
      if (pending) { const reject = pending; pending = undefined; reject("failed"); }
    });
    t.after(async () => {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      await closed;
    });
    let pending: ((value: unknown) => void) | undefined;
    const wait = () => new Promise(resolve => { assert.equal(pending, undefined); pending = resolve; });
    child.on("message", (msg: { type: string; value?: unknown }) => {
      if (msg.type === "finite_alive") return;
      if (msg.type === "finite_bound") {
        assert.deepEqual(msg, { type: "finite_bound", role, worker, generation, profile });
        return;
      }
      assert.ok(pending);
      const done = pending;
      pending = undefined;
      done(msg.type === "answer" ? msg.value : msg);
    });
    const ready = wait();
    if (!threaded) {
      const pipe = child.stdio[4];
      assert.ok(pipe instanceof Socket);
      assert.equal((await peer.command({ type: "bind", worker }, "bound", pipe)).worker, worker);
    } else assert.throws(() => peer.pipe(worker));
    assert.deepEqual(await ready, { type: "ready", worker, generation });
    return {
      async ask(op: string, n?: number, link = n) {
        const answer = wait();
        child.send({ op, n, link });
        return answer;
      },
      async close() {
        child.send({ op: "close" });
        assert.deepEqual(await closed, [0, null]);
      },
      async lose() { child.kill("SIGKILL"); await closed; },
    };
  }
  const a = await start(0);
  const b = await start(1);
  return {
    a, b, peer, failure,
    async finish() {
      await peer.command({ type: "drain" }, "draining");
      const close = Promise.all([a.close(), b.close()]);
      const final = await peer.command({ type: "finish" }, "final");
      await close;
      assert.equal(final.role, role);
      assert.equal(final.generation, generation);
      assert.ok(Array.isArray(final.channels) && final.channels.length === 2 && final.channels.every(channel =>
        channel.hello && channel.closed && channel.requests === channel.responses && !channel.pending));
      await peer.stop();
      return final.snapshot;
    },
  };
}

test("finite budgets require the exact deployment total and are frozen before any fork", () => {
  const allocation = { ...budget };
  const profile = finiteProfile({ family: "documents", groups: 2, budget: allocation });
  allocation.gatewayActive++;
  assert.equal(profile.budget.gatewayActive, 24);
  assert.ok(Object.isFrozen(profile) && Object.isFrozen(profile.budget) && Object.isFrozen(profile.tiers));
  assert.throws(() => finiteProfile({ family: "documents", groups: 2 }));
  assert.throws(() => finiteProfile({ family: "documents", tiers: { replayIoThreads: 2 } }));
  assert.throws(() => finiteProfile({ family: "documents", tiers: { replayIoThreads: -1 } }));
  assert.throws(() => finiteProfile({ family: "documents", groups: 2, budget: allocation }));
  assert.throws(() => finiteProfile({ family: "documents", tiers: { frameEvents: 3000, unackedEvents: 2000 } }));
  assert.throws(() => finiteProfile({ family: "form", tiers: { appConnections: 4 } }));
  assert.throws(() => finiteProfile({ family: "form", tiers: { replayCapacity: 15 } }));
  assert.throws(() => finiteProfile({ family: "form", get groups(): number { return assert.fail("read getter"); } }), /Invalid/);
});

for (const role of ["pb", "ba"] as const) for (const threaded of [false, true]) {
  test("finite " + role + (threaded ? " split" : " direct") + " reservations race across independent verifier PIDs", linux, async t => {
    const { a, b, finish } = await launch(t, role, threaded);
    const race = await Promise.all([a.ask("reserve", 1), b.ask("reserve", 1)]);
    assert.deepEqual([...race].sort(), ["replayed", "reserved"]);
    const [winner, loser] = race[0] === "reserved" ? [a, b] : [b, a];
    assert.equal(await winner.ask("commit"), "settled");
    assert.equal(await loser.ask("reserve", 1, 3), "replayed");
    if (role === "ba") assert.equal(await loser.ask("reserve", 2, 1), "replayed");
    assert.equal(await loser.ask("reserve", 2, 3), "reserved");
    assert.equal(await loser.ask("burn"), "settled");
    assert.equal(await winner.ask("reserve", 2, 3), "replayed");
    const final = await finish() as FiniteReplaySnapshot;
    assert.equal(final.failed, false);
    assert.equal(final.openTickets, 0);
    assert.ok(final.workers.every(w => w.disconnected && !w.openTickets));
    assert.equal(final.replay.committed, role === "pb" ? 1 : 2);
    assert.equal(final.replay.burned, final.replay.committed);
    assert.equal(final.replay.replayRejected, role === "pb" ? 3 : 4);
  });
}

test("one issuer-independent policy owner sequences two Plane processes and protects the global budget", linux, async t => {
  const { a, b, finish } = await launch(t, "plane");
  const enrollments = await Promise.all([a.ask("enroll"), b.ask("enroll")]) as { kind: string }[];
  assert.deepEqual(enrollments.map(row => row.kind).sort(), ["L2_ENROLLED", "L2_ENROLL_SKIPPED"]);
  const rows: LaneDecision[] = [];
  for (let i = 0; i < 5; i++) {
    const op = i < 2 ? "spend" : "unknown";
    rows.push(...await Promise.all([a.ask(op), b.ask(op)]) as LaneDecision[]);
  }
  rows.sort((a, b) => a.policySeq! - b.policySeq!);
  assert.deepEqual(rows.map(row => row.policySeq), Array.from({ length: 10 }, (_, i) => i + 3));
  assert.ok(rows.slice(0, 3).every(row => row.lane === "credited" && row.outcome === "admitted"));
  assert.ok(rows.slice(3).every((row, i) => row.lane === "unverified" && row.lseq === i + 1));
  const final = await finish() as ReturnType<FiniteLanesOwner["snapshot"]>;
  assert.equal(final.failed, false);
  assert.equal(final.pending, 0);
  assert.equal(final.ledger.committedLive, 3);
  assert.equal(final.policySeq, 12);
  assert.equal(final.filter.inserts, 1);
  assert.ok(final.workers.every(w => w.disconnected && !w.pending));
  const unverified = rows.slice(3);
  const elapsed = unverified.at(-1)!.dt! - unverified[0].dt!;
  const admitted = unverified.filter(row => row.outcome === "admitted").length;
  assert.ok(admitted >= 3 && admitted <= 3 + Math.floor(elapsed / 1_000));
  assert.equal(final.decisions["mutation.unverified.admitted"], admitted);
  assert.equal(final.decisions["mutation.unverified.shed"] ?? 0, 7 - admitted);
});

for (const threaded of [false, true]) {
  test("a lost verifier invalidates the generation with " + (threaded ? "split" : "direct") + " I/O", linux, async t => {
    const { a, failure, peer } = await launch(t, "ba", threaded);
    assert.equal(await a.ask("reserve", 8), "reserved");
    await a.lose();
    assert.match((await failure).message, /unavailable/);
    await assert.rejects(peer.command({ type: "drain" }, "draining"));
  });
}
