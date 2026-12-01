/**
 * The continuous runtime's evidence-store bound: every segment directory under `<root>/segments` (from any runtime) counts, plus the
 * free space of the filesystem holding it.
 */
import { statfs } from "node:fs/promises";
import path from "node:path";
import { Worker } from "node:worker_threads";
import type { StoreVerdict } from "./segments";

export type StoreLimits = { maxBytes: number; maxSegments: number; minFreeBytes: number };
export type StoreUsage = { bytes: number; segments: number; freeBytes: number };

/*
 * The traversal is one synchronous pass on a dedicated thread (store-traversal.mjs). A retained store holds thousands of entries
 * (retention.py prunes only above 3,072 segments) and the runtime rescans it every five seconds. Asynchronous fs calls cost a
 * promise and a libuv-pool round trip per entry, on the runtime's event loop and in the pool that also carries evidence journal
 * writes; that overhead, not the filesystem, dominated the scan. Synchronous calls on the dedicated thread avoid both and never block
 * the event loop. Every scan still lstat()s every current entry: no size, timestamp or listing is cached between scans.
 */
const TRAVERSAL_ENTRY = path.join(__dirname, "store-traversal.mjs");
// The thread holds one directory listing at a time; a heap overrun fails the scan closed rather than growing without bound.
const TRAVERSAL_LIMITS = { maxOldGenerationSizeMb: 64, maxYoungGenerationSizeMb: 16 };

type Reply = { id: number; bytes?: number; segments?: number; error?: { code?: string; message: string } };
type Waiter = { resolve: (usage: { bytes: number; segments: number }) => void; reject: (error: Error) => void };
type Traversal = { worker: Worker; pending: Map<number, Waiter> };

let traversal: Traversal | undefined;
let nextId = 0;

function startTraversal(): Traversal {
  // No inherited loader flags: the thread runs only store-traversal.mjs and node: built-ins.
  const worker = new Worker(TRAVERSAL_ENTRY, { execArgv: [], resourceLimits: TRAVERSAL_LIMITS });
  const state: Traversal = { worker, pending: new Map() };
  // A failed or exited thread rejects every pending scan (the runtime fails closed); the next scan starts a fresh thread.
  const fail = (error: Error) => {
    if (traversal === state) traversal = undefined;
    for (const waiter of state.pending.values()) waiter.reject(error);
    state.pending.clear();
  };
  worker.on("message", (reply: Reply) => {
    const waiter = state.pending.get(reply.id);
    if (!waiter) return;
    state.pending.delete(reply.id);
    // An idle thread never keeps the runtime alive; a pending scan does, as a pending fs call would.
    if (state.pending.size === 0) worker.unref();
    if (reply.error) waiter.reject(Object.assign(new Error(reply.error.message), reply.error.code === undefined ? {} : { code: reply.error.code }));
    else waiter.resolve({ bytes: reply.bytes as number, segments: reply.segments as number });
  });
  worker.on("error", error => fail(error));
  worker.on("exit", code => fail(new Error(`store traversal thread exited with code ${code}`)));
  worker.unref();
  return state;
}

function traverse(segmentsDir: string): Promise<{ bytes: number; segments: number }> {
  const state = traversal ??= startTraversal();
  return new Promise((resolve, reject) => {
    const id = nextId++;
    state.pending.set(id, { resolve, reject });
    state.worker.ref();
    state.worker.postMessage({ id, segmentsDir });
  });
}

/** Ends the traversal thread; pending scans reject and the next scan starts a fresh thread. For tests and orderly shutdown. */
export async function stopStoreTraversal(): Promise<void> {
  const state = traversal;
  if (!state) return;
  traversal = undefined;
  await state.worker.terminate();
}

/** Bytes and segment directories under `<root>/segments`, and free bytes on that filesystem. Entries removed during the scan are skipped. */
export async function scanStore(root: string): Promise<StoreUsage> {
  const { bytes, segments } = await traverse(path.join(root, "segments"));
  const fs = await statfs(root);
  return { bytes, segments, freeBytes: fs.bavail * fs.bsize };
}

export function storeVerdict(usage: StoreUsage, limits: StoreLimits): StoreVerdict {
  if (usage.bytes >= limits.maxBytes) return { ok: false, reason: "store-bytes" };
  if (usage.segments >= limits.maxSegments) return { ok: false, reason: "store-segments" };
  if (usage.freeBytes < limits.minFreeBytes) return { ok: false, reason: "filesystem-free" };
  return { ok: true };
}
