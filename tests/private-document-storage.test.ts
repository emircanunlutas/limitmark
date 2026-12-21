import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import { join } from "node:path";
import test, { type TestContext } from "node:test";
import { DocumentPermits } from "../lab/defense/private-browser/document-permits";
import { claimDocumentDirectory, WINDOW_ROOT } from "../lab/defense/private-browser/document-storage";
import { assertEvidenceSafe, EvidenceViolation } from "../lab/evidence/redact";

const volume = { device: 22n, inode: 51n };
const ticketSha256 = "d".repeat(64);
const streams = ["gateway.jsonl", "journal.jsonl"] as const;

// A fresh in-memory mount per test. No path or descriptor is ever delegated to the host.
// Stats are snapshots. An open descriptor continues to refer to its original inode.
function mount(t: TestContext) {
  if (!process.geteuid) {
    Object.defineProperty(process, "geteuid", { configurable: true, value: () => 1000 });
    t.after(() => { delete process.geteuid; });
  }
  const uid = BigInt(process.geteuid!());
  let nextInode = volume.inode;
  let nextFd = 100;
  const state = { free: 3n * 1024n ** 3n, writable: true, failSync: "", swapOnOpen: "", reads: 0 };
  const synced: string[] = [];
  const inspected: string[] = [];
  const windowId = randomUUID();
  const path = join(WINDOW_ROOT, windowId);
  const file = (name: string) => join(path, name);
  function entry(name: string, mode: number, directory = false) {
    return { name, directory, uid, mode: BigInt(mode), dev: volume.device, ino: nextInode++,
      nlink: 1n, birthtimeNs: 1n, ctimeNs: 1n, data: Buffer.alloc(0) as Buffer };
  }
  type Entry = ReturnType<typeof entry>;
  const files = new Map([[WINDOW_ROOT, entry(WINDOW_ROOT, 0o700, true)]]);
  const handles = new Map<number, Entry>();
  const get = (name: string) => {
    const item = files.get(name);
    if (!item) throw new Error("ENOENT");
    return item;
  };
  const create = (name: string, mode: number, directory = false) => {
    if (files.has(name)) throw new Error("EEXIST");
    files.set(name, entry(name, mode, directory));
  };
  const stat = (item: Entry) => ({
    ...item, size: BigInt(item.data.length), isDirectory: () => item.directory, isFile: () => !item.directory,
  });
  t.mock.method(fs, "statSync", (name: string) => { assert.equal(name, "/"); return { dev: 1n }; });
  t.mock.method(fs, "lstatSync", (name: string) => {
    inspected.push(name);
    return stat(get(name));
  });
  t.mock.method(fs, "realpathSync", (name: string) => get(name).name);
  t.mock.method(fs, "accessSync", (name: string, mode: number) => {
    assert.ok(get(name).directory);
    assert.equal(mode, fs.constants.W_OK | fs.constants.X_OK);
    if (!state.writable) throw new Error("EACCES");
  });
  t.mock.method(fs, "statfsSync", (name: string) => {
    assert.equal(name, WINDOW_ROOT);
    return { bavail: state.free / 4096n, bsize: 4096n };
  });
  t.mock.method(fs, "mkdirSync", (name: string, options: { mode: number }) => {
    assert.equal(name, path);
    assert.deepEqual(options, { mode: 0o700 });
    create(name, options.mode, true);
  });
  t.mock.method(fs, "openSync", (name: string, flags: string | number, mode?: number) => {
    if (typeof flags === "string") {
      assert.equal(flags, "wx");
      assert.equal(mode, 0o600);
      create(name, mode);
    }
    if (name === state.swapOnOpen) files.set(name, entry(name, 0o600));
    const fd = nextFd++;
    handles.set(fd, get(name));
    return fd;
  });
  t.mock.method(fs, "fstatSync", (fd: number) => stat(handles.get(fd)!));
  t.mock.method(fs, "fchmodSync", (fd: number, mode: number) => { handles.get(fd)!.mode = BigInt(mode); });
  t.mock.method(fs, "writeFileSync", (fd: number, contents: string) => { handles.get(fd)!.data = Buffer.from(contents); });
  t.mock.method(fs, "readFileSync", (fd: number) => { state.reads++; return handles.get(fd)!.data; });
  t.mock.method(fs, "closeSync", (fd: number) => { assert.ok(handles.delete(fd)); });
  t.mock.method(fs, "fsyncSync", (fd: number) => {
    const { name } = handles.get(fd)!;
    if (name === state.failSync) throw new Error("EIO");
    synced.push(name);
  });
  t.after(() => { assert.equal(handles.size, 0, "all descriptors closed even on failure"); });

  function grant(visitor = "synthetic", check: () => void = () => {}) {
    const permits = new DocumentPermits({
      windowId, visitor, expiresAtMs: Date.now() + 120_000,
      expectedBody: { bytes: 512, sha256: "a".repeat(64) },
      operations: [{ operationId: randomUUID(), ticketSha256 }],
    }, new AbortController().signal, check);
    t.after(() => permits.dispose());
    return permits;
  }
  function claim() {
    return claimDocumentDirectory(volume, grant());
  }
  function prepare(permits = grant()) {
    const store = claimDocumentDirectory(volume, permits);
    create(file("gateway.jsonl"), 0o600);
    create(file("journal.jsonl"), 0o644); // Collector's initial mode with a typical umask.
    return store;
  }
  function ready() {
    const store = prepare();
    store.beforeListen();
    return store;
  }
  return { files, file, get, path, state, synced, inspected, grant, claim, prepare, ready };
}

test("document storage exclusively spends the fixed window, syncs the manifest and publishes redacted evidence", t => {
  const { path, file, get, synced, grant, claim } = mount(t);
  assert.equal(WINDOW_ROOT, "/document-windows");
  const permits = grant();
  const store = claimDocumentDirectory(volume, permits);
  assert.equal(store.path, path);
  assert.equal(get(path).mode, 0o700n);
  const marker = get(file("spent.json"));
  assert.equal(marker.mode, 0o600n);
  const manifest = JSON.parse(marker.data.toString());
  assertEvidenceSafe(manifest);
  assert.deepEqual(manifest, {
    schema: "private-document-window-v1", windowRef: "window." + permits.windowId, runId: permits.runId,
    visitor: permits.visitor, gateRefs: permits.operations.map(id => "gate." + id),
    expectedDocument: permits.expectedBody, expires: new Date(permits.expiresAtMs).toISOString(),
  });
  assert.ok(!marker.data.includes(ticketSha256));
  assert.deepEqual(synced, [WINDOW_ROOT, file("spent.json"), path]);
  assert.throws(claim, /EEXIST/);
  assert.throws(() => store.publish("window.json", { authorization: "forbidden" }), EvidenceViolation);
  const summary = { runId: permits.runId, windowRef: manifest.windowRef, counts: permits.counts };
  store.publish("window.json", summary);
  store.publish("journey.json", { runId: permits.runId, complete: false });
  assert.equal(get(file("window.json")).data.toString(), JSON.stringify(summary) + "\n");
  assert.equal(get(file("journey.json")).mode, 0o600n);
  assert.deepEqual(synced.slice(-4), [file("window.json"), path, file("journey.json"), path]);
  assert.throws(() => store.publish("window.json", {}), /EEXIST/);
});

test("unsafe manifest, root filesystem, wrong mount, ownership and permissions fail before spending", t => {
  const { grant, get, files, claim } = mount(t);
  assert.throws(() => claimDocumentDirectory(volume, grant("z".repeat(40))), EvidenceViolation);
  assert.throws(() => claimDocumentDirectory({ ...volume, device: 1n }, grant()), /dedicated/);
  assert.throws(() => claimDocumentDirectory({ ...volume, device: 23n }, grant()), /identity/);
  assert.throws(() => claimDocumentDirectory({ ...volume, inode: 52n }, grant()), /identity/);
  const root = get(WINDOW_ROOT);
  root.uid++;
  assert.throws(claim, /identity/);
  root.uid--;
  root.mode = 0o750n;
  assert.throws(claim, /identity/);
  assert.equal(files.size, 1);
});

for (const failure of ["mount", "spent.json", "directory", ...streams]) {
  test("document storage never resumes after failed startup sync of " + failure, t => {
    const { file, state, path, ready, claim } = mount(t);
    state.failSync = failure === "mount" ? WINDOW_ROOT : failure === "directory" ? path : file(failure);
    assert.throws(ready, /EIO/);
    state.failSync = "";
    assert.throws(claim, /EEXIST/);
  });
}

test("startup rejects missing, nonempty, shared or permissive evidence files before admission", t => {
  const { prepare, file, get, files } = mount(t);
  const store = prepare();
  const audit = get(file("gateway.jsonl"));
  audit.data = Buffer.from("prior evidence");
  assert.throws(store.beforeListen, /Invalid document evidence/);
  audit.data = Buffer.alloc(0);
  audit.nlink++;
  assert.throws(store.beforeListen, /Invalid document evidence/);
  audit.nlink--;
  audit.mode = 0o640n;
  assert.throws(store.beforeListen, /identity/);
  audit.mode = 0o600n;
  files.delete(file("journal.jsonl"));
  assert.throws(store.beforeListen, /ENOENT/);
});

test("storage checks guard free space, write access and the original directory for the entire window", t => {
  const { state, get, claim, ready, path } = mount(t);
  state.free = 0n;
  assert.throws(claim, /Insufficient/);
  state.free = 2n * 1024n ** 3n + 16n * 1024n ** 2n;
  state.writable = false;
  assert.throws(claim, /EACCES/);
  state.writable = true;
  const store = ready();
  state.free -= 4096n;
  assert.throws(store.check, /Insufficient/);
  state.free += 4096n;
  state.writable = false;
  assert.throws(() => store.publish("journey.json", {}), /EACCES/);
  state.writable = true;
  get(path).ino++;
  assert.throws(store.check, /identity/);
});

test("each check inspects the current pinned files and catches shrinkage from the latest observation", t => {
  const { prepare, file, path, inspected, get } = mount(t);
  const store = prepare();
  inspected.length = 0;
  store.check();
  const initial = [WINDOW_ROOT, path, file("spent.json")];
  assert.deepEqual(inspected, initial);
  store.beforeListen();
  const journal = get(file("journal.jsonl"));
  for (const size of [100, 120]) {
    inspected.length = 0;
    journal.data = Buffer.alloc(size);
    store.check();
    assert.deepEqual(inspected, [...initial, ...streams.map(file)]);
  }
  journal.data = Buffer.alloc(110);
  assert.throws(store.check, /identity/);
});

test("restoring volume access cannot rearm a window after a failed storage check", t => {
  const { grant, prepare, state, claim } = mount(t);
  const permits = grant("synthetic", () => store.check());
  const store = prepare(permits);
  store.beforeListen();
  assert.equal(permits.live(), true);
  state.writable = false;
  assert.equal(permits.charge(), false);
  assert.equal(permits.signal.reason, "storage");
  state.writable = true;
  store.check();
  assert.equal(permits.charge(), false);
  assert.equal(permits.counts.charged, 0);
  assert.throws(claim, /EEXIST/);
});

for (const name of ["spent.json", ...streams]) {
  test("document storage detects relinking, replacement, tampering and deletion of " + name, t => {
    const { file, get, files, ready, claim } = mount(t);
    const store = ready();
    const item = get(file(name));
    assert.equal(item.mode, 0o600n);
    for (const key of ["ino", "birthtimeNs", "nlink", "dev", "uid", "mode"] as const) {
      item[key]++;
      assert.throws(store.check, /identity/, key);
      item[key]--;
    }
    if (name === "spent.json") {
      item.ctimeNs++;
      assert.throws(store.check, /identity/);
    } else {
      item.data = Buffer.from("valid growth\n");
      store.check();
      item.data = Buffer.alloc(0);
      assert.throws(store.check, /identity/);
    }
    files.delete(file(name));
    assert.throws(store.check, /ENOENT/);
    assert.throws(claim, /EEXIST/);
  });
}

for (const name of streams) {
  test("closed " + name + " rejects an inode swapped between path validation and descriptor open", t => {
    const { file, state, ready } = mount(t);
    const store = ready();
    state.swapOnOpen = file(name);
    assert.throws(() => store.readClosed(name), /identity/);
    assert.equal(state.reads, 0);
  });

  test("closed " + name + " must be pinned, synchronized and within its byte bound before reading", t => {
    const { file, get, prepare, state, synced, path } = mount(t);
    const store = prepare();
    assert.throws(() => store.readClosed(name), /Invalid closed/);
    store.beforeListen();
    assert.deepEqual(synced.slice(-3), [file("gateway.jsonl"), file("journal.jsonl"), path]);
    const item = get(file(name));
    const tooLarge = Buffer.alloc(name === "gateway.jsonl" ? 1_048_577 : 8_388_609);
    item.data = tooLarge.subarray(0, -1);
    state.failSync = file(name);
    assert.throws(() => store.readClosed(name), /EIO/);
    assert.equal(state.reads, 0);
    state.failSync = "";
    assert.deepEqual(store.readClosed(name), item.data);
    item.data = tooLarge;
    assert.throws(() => store.readClosed(name), /Invalid closed/);
    assert.equal(state.reads, 1);
  });
}
