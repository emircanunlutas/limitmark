import fs from "node:fs";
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
export function claimDocumentDirectory({ device, inode }: WindowVolume, permits: DocumentPermits) {
  if (typeof device !== "bigint" || typeof inode !== "bigint" || inode <= 0n || device <= 0n
    || fs.statSync("/", { bigint: true }).dev === device) throw new Error("Expected a dedicated document volume");
  const path = join(WINDOW_ROOT, permits.windowId);
  const manifest = {
    schema: "private-document-window-v1", windowRef: "window." + permits.windowId, runId: permits.runId,
    visitor: permits.visitor, gateRefs: permits.operations.map(id => "gate." + id), expectedDocument: permits.expectedBody,
    expires: new Date(permits.expiresAtMs).toISOString(),
  };
  assertEvidenceSafe(manifest);
  const pinned = new Map<string, fs.BigIntStats>();
  function verify(name: string, stat: fs.BigIntStats) {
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
    for (const name of pinned.keys()) verify(name, fs.lstatSync(join(path, name), { bigint: true }));
  }
  publish(path, "spent.json", manifest);
  verify("spent.json", fs.lstatSync(join(path, "spent.json"), { bigint: true }));
  return {
    path, check,
    beforeListen() {
      check();
      // The gateway writer and the collector must have created both files before admission.
      for (const name of ["gateway.jsonl", "journal.jsonl"]) {
        const fd = fs.openSync(join(path, name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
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
    readClosed(name: "gateway.jsonl" | "journal.jsonl") {
      check();
      const fd = fs.openSync(join(path, name), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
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
