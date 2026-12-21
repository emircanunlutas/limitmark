import fs from "node:fs";
import { createHash } from "node:crypto";
import { finiteId, finiteGroupStock } from "./finite-documents";
import { join } from "node:path";
import { assertEvidenceSafe } from "../../evidence/redact";
import type { DocumentPermits } from "./document-permits";

// One stable, supervisor-pinned bind across launches. Never select a fresh spend root per evidence run.
export const WINDOW_ROOT = "/document-windows";
export type WindowVolume = { device: bigint; inode: bigint };
const MIN_FREE = 2n * 1024n ** 3n + 16n * 1024n ** 2n;

function directory(path: string, device: bigint, inode?: bigint) {
  const stat = fs.lstatSync(path, { bigint: true });
  if (!stat.isDirectory() || stat.dev !== device || (inode !== undefined && stat.ino !== inode)
    || stat.mode & 0o077n || stat.uid !== BigInt(process.geteuid!()) || fs.realpathSync(path) !== path) {
    throw new Error("Document storage identity mismatch");
  }
  fs.accessSync(path, fs.constants.W_OK | fs.constants.X_OK);
  return stat.ino;
}

function syncDirectory(path: string) {
  const fd = fs.openSync(path, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
  try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function publish(path: string, name: string, value: unknown) {
  assertEvidenceSafe(value);
  const fd = fs.openSync(join(path, name), "wx", 0o600);
  try {
    fs.writeFileSync(fd, JSON.stringify(value) + "\n");
    fs.fsyncSync(fd);
  } finally { fs.closeSync(fd); }
  syncDirectory(path);
}

/** Host validation of the dedicated volume, mount and independent supervisor is required in addition. */
export function claimDocumentDirectory(volume: WindowVolume, permits: DocumentPermits) {
  return claim(volume, permits.windowId, {
    schema: "private-document-window-v1", windowRef: "window." + permits.windowId, runId: permits.runId,
    visitor: permits.visitor, gateRefs: permits.operations.map(id => "gate." + id), expectedDocument: permits.expectedBody,
    expires: new Date(permits.expiresAtMs).toISOString(),
  });
}

/**
 * A generation is the global replay and policy domain on this pinned volume.
 * Window ids alone do not exclude two supervisors with disjoint assignments.
 * Consume the marker exclusively and retain it if a live cohort cannot close.
 * A timestamp or a dead PID is never evidence that the children have drained.
 */
export function claimFiniteGeneration(volume: WindowVolume, firstRunId: string, groups: number) {
  const { device, inode } = volume;
  if (typeof device !== "bigint" || typeof inode !== "bigint" || device <= 0n || inode <= 0n ||
      fs.statSync("/", { bigint: true }).dev === device || !finiteId(firstRunId) ||
      !Number.isSafeInteger(groups) || groups < 1 || groups > 128) throw new Error("Invalid finite generation");
  directory(WINDOW_ROOT, device, inode);
  const name = ".finite-active";
  const path = join(WINDOW_ROOT, name);
  publish(WINDOW_ROOT, name, { schema: "private-finite-active-v1", runId: firstRunId, groups });
  const pin = fs.lstatSync(path, { bigint: true });
  let released = false;
  function check() {
    directory(WINDOW_ROOT, device, inode);
    const here = fs.lstatSync(path, { bigint: true });
    if (released || !here.isFile() || here.dev !== device || here.nlink !== 1n || here.ino !== pin.ino ||
        here.uid !== BigInt(process.geteuid!()) || (here.mode & 0o7777n) !== 0o600n ||
        here.ctimeNs !== pin.ctimeNs || here.size !== pin.size) throw new Error("Lost finite generation");
  }
  check();
  return {
    check,
    release() {
      check();
      released = true;
      // Remove only this supervisor's temporary marker. All spent windows remain immutable.
      fs.unlinkSync(path);
      syncDirectory(WINDOW_ROOT);
    },
  };
}

/** Each member consumes a durable, unique window in the same supervisor-pinned volume. */
export function claimFiniteDirectory(volume: WindowVolume, plan: {
  windowId: string; runId: string; visitor: string; family: string; groups: number; operations: number; manifestSha256: string; expiresAtMs: number;
}) {
  if (!finiteId(plan.windowId) || !finiteId(plan.runId) || plan.windowId === plan.runId
    || !Number.isSafeInteger(plan.operations) || plan.operations < 1 || plan.operations > finiteGroupStock(plan.family, plan.groups)
    || !/^[a-f0-9]{64}$/.test(plan.manifestSha256)) throw new Error("Invalid finite window");
  return claim(volume, plan.windowId, {
    schema: "private-finite-window-v1", windowRef: "window." + plan.windowId, runId: plan.runId, visitor: plan.visitor,
    family: plan.family, operations: plan.operations, manifestSha256: plan.manifestSha256, expires: new Date(plan.expiresAtMs).toISOString(),
  });
}

function claim({ device, inode }: WindowVolume, windowId: string, manifest: object) {
  if (typeof device !== "bigint" || typeof inode !== "bigint" || inode <= 0n || device <= 0n
    || fs.statSync("/", { bigint: true }).dev === device) throw new Error("Expected a dedicated document volume");
  const path = join(WINDOW_ROOT, windowId);
  assertEvidenceSafe(manifest);
  // Only the path strings are fixed. Recheck each pinned file on every check.
  const files = {
    "spent.json": join(path, "spent.json"),
    "gateway.jsonl": join(path, "gateway.jsonl"),
    "journal.jsonl": join(path, "journal.jsonl"),
  } as const;
  type PinnedName = keyof typeof files;
  const pinned = new Map<PinnedName, fs.BigIntStats>();
  function verify(name: PinnedName, stat: fs.BigIntStats) {
    const saved = pinned.get(name);
    if (!stat.isFile() || stat.dev !== device || stat.nlink !== 1n || stat.uid !== BigInt(process.geteuid!())
      || (stat.mode & 0o7777n) !== 0o600n || (saved && (stat.ino !== saved.ino || stat.birthtimeNs !== saved.birthtimeNs
        || stat.size < saved.size || (name === "spent.json" && stat.ctimeNs !== saved.ctimeNs)))) {
      throw new Error("Document evidence identity mismatch");
    }
    pinned.set(name, stat);
  }
  function checkRoot() {
    directory(WINDOW_ROOT, device, inode);
    const space = fs.statfsSync(WINDOW_ROOT, { bigint: true });
    if (space.bavail * space.bsize < MIN_FREE) throw new Error("Insufficient document storage");
  }
  checkRoot();
  // No recursion, cleanup or resume. A collision, failed sync or crash consumes the entire window.
  fs.mkdirSync(path, { mode: 0o700 });
  syncDirectory(WINDOW_ROOT);
  const claimed = directory(path, device);
  function check() {
    checkRoot();
    directory(path, device, claimed);
    for (const name of pinned.keys()) verify(name, fs.lstatSync(files[name], { bigint: true }));
  }
  publish(path, "spent.json", manifest);
  verify("spent.json", fs.lstatSync(files["spent.json"], { bigint: true }));
  return {
    path, check,
    beforeListen() {
      check();
      // The gateway writer and the collector must have created both files before admission.
      for (const name of ["gateway.jsonl", "journal.jsonl"] as const) {
        const fd = fs.openSync(files[name], fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
        try {
          const stat = fs.fstatSync(fd, { bigint: true });
          if (!stat.isFile() || stat.dev !== device || stat.size !== 0n || stat.nlink !== 1n) {
            throw new Error("Invalid document evidence file");
          }
          if (name === "journal.jsonl") fs.fchmodSync(fd, 0o600);
          verify(name, fs.fstatSync(fd, { bigint: true }));
          fs.fsyncSync(fd);
        } finally { fs.closeSync(fd); }
      }
      syncDirectory(path);
    },
    async verifyClosed(name: "gateway.jsonl" | "journal.jsonl", bytes: number, digest: string) {
      check();
      const fd = fs.openSync(files[name], fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      try {
        const stat = fs.fstatSync(fd, { bigint: true });
        if (!pinned.has(name) || !Number.isSafeInteger(bytes) || bytes < 1 || stat.size !== BigInt(bytes)) {
          throw new Error("Finite evidence size mismatch");
        }
        verify(name, stat);
        fs.fsyncSync(fd);
        const hash = createHash("sha256");
        for await (const chunk of fs.createReadStream("", { fd, autoClose: false, start: 0, end: bytes - 1 })) hash.update(chunk);
        const after = fs.fstatSync(fd, { bigint: true });
        verify(name, after);
        check();
        if (after.ctimeNs !== stat.ctimeNs || hash.digest("hex") !== digest) throw new Error("Finite evidence mismatch");
      } finally { fs.closeSync(fd); }
    },
    readClosed(name: "gateway.jsonl" | "journal.jsonl") {
      check();
      const fd = fs.openSync(files[name], fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      try {
        const stat = fs.fstatSync(fd, { bigint: true });
        const limit = name === "gateway.jsonl" ? 1_048_576n : 8_388_608n;
        if (!pinned.has(name) || stat.size > limit) {
          throw new Error("Invalid closed document evidence");
        }
        verify(name, stat);
        fs.fsyncSync(fd);
        return fs.readFileSync(fd);
      } finally { fs.closeSync(fd); }
    },
    publish(name: "journey.json" | "window.json", value: unknown) { check(); publish(path, name, value); },
  };
}
