/** Test-only dependency isolation. Run the checkout's unchanged control modules against an isolated Linux tmpfs. */
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import fs from "node:fs";
import path from "node:path";
import type { TestContext } from "node:test";
import { compileFunction } from "node:vm";
import { ModuleKind, ScriptTarget, transpileModule } from "typescript";
import { assertEvidenceSafe } from "../../lab/evidence/redact";
import * as profileModule from "../../lab/defense/private-browser/finite-profile";
import * as inventory from "../../lab/defense/private-browser/finite-inventory";
import * as documents from "../../lab/defense/private-browser/finite-documents";
import { requireFinite } from "../../lab/defense/private-browser/finite-plan";
import type { FinitePlan } from "../../lab/defense/private-browser/finite-plan";

type Storage = typeof import("../../lab/defense/private-browser/document-storage");
type Supervisor = typeof import("../../lab/defense/private-browser/finite-supervisor");
type Io = typeof import("../../lab/defense/private-browser/finite-io");

// No writes to the checkout, changes to require.cache or process-wide patches.
// Read the actual module even when a regression probe has overlaid a different version.
function isolated<T>(name: "document-storage" | "finite-supervisor" | "finite-io", imports: Record<string, unknown>): T {
  const filename = path.join(process.cwd(), "lab", "defense", "private-browser", name + ".ts");
  const { outputText } = transpileModule(fs.readFileSync(filename, "utf8"), {
    compilerOptions: { target: ScriptTarget.ES2022, module: ModuleKind.CommonJS, esModuleInterop: true },
  });
  const output = {};
  compileFunction(outputText, ["exports", "require"], { filename })(output, (key: string) => {
    assert(Object.hasOwn(imports, key), "unexpected dependency " + key);
    return imports[key];
  });
  return output as T;
}

const root = "/document-windows";
export function privateVolume(t: TestContext) {
  const dir = fs.mkdtempSync("/dev/shm/finite-test-");
  const marker = path.join(dir, ".finite-active");
  t.after(() => {
    if (fs.existsSync(marker)) fs.unlinkSync(marker);
    fs.rmdirSync(dir);
  });
  const stat = fs.lstatSync(dir, { bigint: true });
  assert.notEqual(stat.dev, fs.statSync("/", { bigint: true }).dev);
  const volume = { device: stat.dev, inode: stat.ino };
  function resolve(name: string) {
    if (name === root) return dir;
    assert.equal(name, root + "/.finite-active");
    return marker;
  }
  // Only the two literal names exist in this file-system view. Exclusive creation,
  // fsync, uid, mode, device, inode, ctime and replacement checks use real syscalls.
  const disk = {
    constants: fs.constants, fsyncSync: fs.fsyncSync, closeSync: fs.closeSync,
    statSync(name: string) { assert.equal(name, "/"); return fs.statSync(name, { bigint: true }); },
    lstatSync(name: string) { return fs.lstatSync(resolve(name), { bigint: true }); },
    realpathSync(name: string) { assert.equal(fs.realpathSync(resolve(name)), resolve(name)); return name; },
    accessSync(name: string, mode: number) { fs.accessSync(resolve(name), mode); },
    openSync(name: string, flags: string | number, mode?: number) { return fs.openSync(resolve(name), flags, mode); },
    writeFileSync(file: string | number, data: string, options?: fs.WriteFileOptions) {
      fs.writeFileSync(typeof file === "string" ? resolve(file) : file, data, options);
    },
    unlinkSync(name: string) { fs.unlinkSync(resolve(name)); },
  };
  const storage = isolated<Storage>("document-storage", {
    "node:fs": disk, "node:crypto": {}, "node:path": path, "./finite-documents": documents,
    "../../evidence/redact": { assertEvidenceSafe },
  });
  assert.equal(storage.WINDOW_ROOT, root);
  return { storage, volume, marker };
}

type Fault = "prepare" | "activate" | "abort" | "drain" | "reconciliation" | "clean";

/** Inject peer and persistence outcomes, keeping the real ownership and supervisor control flow. */
export async function ownershipCase(t: TestContext, fault: Fault) {
  const { storage, volume, marker } = privateVolume(t);
  const present = () => fs.existsSync(marker);
  const profile = profileModule.finiteProfile({ family: "documents" });
  const runId = randomUUID();
  const generation = "d".repeat(32);
  const emergency = new AbortController();
  const assignment = { operations: 1, submissions: 0, windowId: randomUUID(), browserPort: 18643 };
  const member = { worker: 0, runId, assignment, type: "init", device: String(volume.device), inode: String(volume.inode) };
  const plan = { profile, generation, total: 1, members: [member], emergency: emergency.signal, current() {} };
  let activated = false, terminated = 0, stopped = 0, reconciled = false;
  class Peer {
    private role?: string;
    constructor(private readonly kind: string) {}
    pipe() { return {}; }
    async command({ type, role }: { type: string; role?: string }) {
      assert(present());
      if (type === "init") {
        this.role = role;
        if (fault === "prepare" && this.kind === "group") throw new Error("preparation failed");
      }
      if (type === "bind") return { worker: 0 };
      if (type === "activate") {
        activated = true;
        if (fault === "activate") throw new Error("activation interrupted");
      }
      if (type === "drain" && fault === "drain") throw new Error("drain failed");
      if (type !== "finish") return {};
      if (this.kind === "group") {
        return { result: { worker: 0, generation, runId, summary: { operations: 1, posts: 0 },
          proofs: { totals: { records: 1 } }, mutated: [] } };
      }
      return { role: this.role, generation, snapshot: { failed: false, capacity: profile.tiers.replayCapacity, workers: [{}] },
        channels: [{ worker: 0, hello: true, closed: true, pending: 0, requests: 1, responses: 1 }] };
    }
    async terminate() { await Promise.resolve(); assert(present()); terminated++; }
    async stop() { assert(present()); stopped++; }
  }
  const { startFiniteWindow } = isolated<Supervisor>("finite-supervisor", {
    "./document-storage": storage,
    "../../../tests/support/test-database-guard": { async verifyDisposableDatabase() {} },
    "./inquiry-reconciliation": {
      async readQuiescentInquiryIds() { assert(present()); return new Set(); },
      reconcileInquiries() {
        assert(present() && stopped === 4);
        reconciled = true;
        return { status: fault === "reconciliation" ? "invalid" : "reconciled", created: 0 };
      },
    },
    "./finite-proof-audit": { reconcileProofs: () => ({ records: 1, mutated: 0, shed: 0 }) },
    "./finite-accounting": { reconcilePolicy: () => ({ decisions: 1, enrolled: 0, alreadyEnrolled: 0, credited: 0, unverified: 0 }) },
    "./finite-plan": { finitePlan: () => plan, requireFinite },
    "./finite-profile": profileModule,
    "./finite-peer": { FinitePeer: Peer },
    "./finite-inventory": inventory,
  });
  const opening = startFiniteWindow({} as FinitePlan);
  if (fault === "prepare" || fault === "activate") {
    await assert.rejects(opening, fault === "prepare" ? /preparation failed/ : /activation interrupted/);
  } else {
    const session = await opening;
    assert(present());
    if (fault === "abort") {
      emergency.abort();
      await assert.rejects(session.finished, /stopped before reconciliation/);
    } else if (fault === "clean") {
      await session.close();
    } else {
      await assert.rejects(session.close(), fault === "drain" ? /drain failed/ : /Inconsistent finite window/);
    }
  }
  assert.equal(activated, fault !== "prepare");
  assert.equal(reconciled, fault === "clean" || fault === "reconciliation");
  assert.equal(terminated, fault === "clean" ? 0 : 4);
  const retain = activated && fault !== "clean";
  assert.equal(present(), retain);
  if (retain) {
    assert.equal(JSON.parse(fs.readFileSync(marker, "utf8")).runId, runId);
    assert.throws(() => storage.claimFiniteGeneration(volume, randomUUID(), 1), { code: "EEXIST" });
  } else storage.claimFiniteGeneration(volume, randomUUID(), 1).release();
}

export function rejectSerialGap() {
  const thread = new EventEmitter();
  const responses: object[] = [];
  const calls: unknown[] = [];
  class Worker {
    on = thread.on.bind(thread);
    once = thread.once.bind(thread);
    postMessage(message: object) { responses.push(message); }
  }
  const { startReplayIo } = isolated<Io>("finite-io", {
    "node:net": {}, "node:path": path, "node:worker_threads": { isMainThread: true, Worker },
    "../../evidence/manifest": { REPOSITORY_ROOT: process.cwd() }, "./finite-wire": {},
  });
  let ready = false;
  const profile = profileModule.finiteProfile({ family: "documents", tiers: { replayIoThreads: 1 } });
  startReplayIo({ generation: "f".repeat(32), role: "pb", profile }, (_, input) => calls.push(input),
    () => assert.fail("unexpected close"), () => { ready = true; }, () => { throw new Error("I/O stopped"); });
  thread.emit("message", { kind: "ready" });
  assert(ready);
  const send = (serial: number) => thread.emit("message", { kind: "operation", worker: 0, serial, input: serial });
  send(1);
  assert.deepEqual(calls, [1]);
  assert.throws(() => send(3), /I\/O stopped/);
  assert.deepEqual(calls, [1]);
  assert.equal(responses.length, 1);
}
