import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { chmod, copyFile, link, lstat, mkdir, mkdtemp, open, readFile, readdir, realpath, rmdir, unlink } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const checkout = fileURLToPath(new URL("../../../../", import.meta.url));
const runCategories = ["measurements", "logs", "prometheus", "dashboards", "database", "configuration", "images"];
const finalCategories = ["prometheus", "dashboards", "configuration"];
const outcomes = new Set(["completed", "failed", "terminated", "unknown"]);
const metadata = ["SHA256SUMS", "manifest.json", "payload", "plan.json"];
const shaPattern = /^[a-f0-9]{64}$/;
const idPattern = /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,79}$/;
const forbiddenName = /^(?:\.git|\.env(?:\..*)?|secrets?|credentials?|con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i;
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const json = (value) => JSON.stringify(value, null, 2) + "\n";

function requireThat(condition, message) {
  if (!condition) throw new Error(message);
}

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function keysAre(value, keys) {
  return object(value) && Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}

function portablePath(relative) {
  requireThat(typeof relative === "string" && relative.length <= 500 &&
    relative.split("/").every((element) => /^[a-zA-Z0-9_.-]{1,120}$/.test(element) &&
      !element.startsWith(".") && !element.endsWith(".") && !forbiddenName.test(element)),
  "Evidence paths must be portable, relative, and outside credential folders");
  return relative;
}

function identifier(value) {
  return typeof value === "string" && idPattern.test(value) && !forbiddenName.test(value);
}

function locatedUnder(candidate, root) {
  const relative = path.relative(root, candidate);
  return relative === "" || (!path.isAbsolute(relative) && relative.split(path.sep)[0] !== "..");
}

function separated(first, second) {
  return !locatedUnder(first, second) && !locatedUnder(second, first);
}

function ordered(values, key) {
  return [...values].sort((left, right) => key(left) < key(right) ? -1 : Number(key(left) > key(right)));
}

function rejectOverlap(paths) {
  const folded = paths.map((value) => value.toLowerCase());
  const exact = new Set(folded);
  requireThat(exact.size === folded.length, "Evidence paths collide");
  for (const relative of folded) {
    const parents = relative.split("/");
    while (parents.length > 1) {
      parents.pop();
      requireThat(!exact.has(parents.join("/")), "Evidence paths overlap");
    }
  }
}

function planFrom(value) {
  requireThat(keysAre(value, ["schemaVersion", "runId", "exportId", "scope", "disposition", "captures", "unavailable", "databaseNotApplicable"]),
    "Invalid capture plan fields");
  const { schemaVersion, runId, exportId, scope, disposition, captures, unavailable, databaseNotApplicable } = value;
  requireThat(schemaVersion === 1 && identifier(runId) && identifier(exportId), "Invalid export identity");
  requireThat(scope === "run" || scope === "final", "Invalid export scope");
  requireThat(outcomes.has(disposition), "Invalid experiment disposition");
  const categories = scope === "run" ? runCategories : finalCategories;
  requireThat(Array.isArray(captures) && captures.length > 0 && Array.isArray(unavailable), "Invalid capture inventory");
  requireThat(databaseNotApplicable === null || (scope === "run" && typeof databaseNotApplicable === "string" &&
    databaseNotApplicable.trim().length > 0), "A database waiver requires an explicit reason in a run plan");
  for (const capture of captures) {
    requireThat(keysAre(capture, ["category", "path"]) && categories.includes(capture.category), "Invalid capture");
    portablePath(capture.path);
  }
  rejectOverlap(captures.map((capture) => capture.path));
  const omitted = new Set();
  for (const item of unavailable) {
    requireThat(keysAre(item, ["category", "reason"]) && categories.includes(item.category) &&
      typeof item.reason === "string" && item.reason.trim() && !omitted.has(item.category), "Invalid unavailable category");
    omitted.add(item.category);
  }
  const captured = new Set(captures.map((capture) => capture.category));
  for (const category of categories) {
    const waived = category === "database" && databaseNotApplicable !== null;
    const planned = captured.has(category) || omitted.has(category);
    requireThat(waived !== planned,
      "Each required category needs capture paths, an unavailable reason, or an applicable database waiver: " + category);
  }
  return {
    schemaVersion, runId, exportId, scope, disposition,
    captures: ordered(captures.map(({ category, path: relative }) => ({ category, path: relative })), (entry) => entry.path),
    unavailable: ordered(unavailable.map(({ category, reason }) => ({ category, reason })), (entry) => entry.category),
    databaseNotApplicable,
  };
}

async function statIfPresent(filename) {
  try {
    return await lstat(filename);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

async function directoryRoot(directory) {
  const absolute = path.resolve(directory);
  requireThat((await lstat(absolute)).isDirectory(), "Expected a local directory without a symlink");
  return realpath(absolute);
}

async function mkdirDirect(directory) {
  try {
    await mkdir(directory);
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
  requireThat((await lstat(directory)).isDirectory(), "Expected a real package directory");
}

function safeRegular(stat, name) {
  requireThat(stat?.isFile(), "Expected a regular file: " + name);
}

async function readRegular(filename) {
  safeRegular(await lstat(filename), path.basename(filename));
  return readFile(filename);
}

async function digest(filename) {
  safeRegular(await lstat(filename), path.basename(filename));
  const handle = await open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat({ bigint: true });
    safeRegular(before, path.basename(filename));
    const hash = createHash("sha256");
    let bytes = 0;
    for await (const chunk of handle.createReadStream({ autoClose: false })) {
      bytes += chunk.length;
      hash.update(chunk);
    }
    const after = await handle.stat({ bigint: true });
    requireThat(before.mtimeNs === after.mtimeNs && before.ctimeNs === after.ctimeNs && after.size === BigInt(bytes),
      "Evidence file changed while hashing: " + path.basename(filename));
    return { bytes, sha256: hash.digest("hex") };
  } finally {
    await handle.close();
  }
}

async function inspectRelative(root, relative) {
  let current = root;
  const elements = portablePath(relative).split("/");
  for (const [index, element] of elements.entries()) {
    current = path.join(current, element);
    const stat = await statIfPresent(current);
    if (!stat) return null;
    if (index === elements.length - 1) return { filename: current, stat };
    requireThat(stat.isDirectory(), "Evidence path contains a symlink or a file used as a directory");
  }
  throw new Error("Empty path");
}

async function inventoryTree(root, relative = "", sealed = false) {
  const location = relative ? await inspectRelative(root, relative) : { filename: root, stat: await lstat(root) };
  if (!location) return [];
  if (!relative) requireThat(location.stat.isDirectory(), "Payload root must be a real directory");
  if (!location.stat.isDirectory()) {
    safeRegular(location.stat, relative);
    return [relative];
  }
  const inventory = [];
  const names = await readdir(location.filename);
  const folded = names.map((name) => name.toLowerCase());
  requireThat(new Set(folded).size === names.length, "Evidence tree has case-insensitive name collisions");
  if (sealed && relative) requireThat(names.length > 0, "Sealed payload contains an unexpected empty directory");
  for (const name of names) {
    const child = relative ? relative + "/" + name : name;
    inventory.push(...await inventoryTree(root, portablePath(child), sealed));
  }
  return inventory;
}

function captureCategory(plan, relative) {
  return plan.captures.find((entry) => relative === entry.path || relative.startsWith(entry.path + "/"))?.category;
}

function sumsText(planBytes, manifestBytes, files) {
  return [
    sha256(manifestBytes) + "  manifest.json",
    sha256(planBytes) + "  plan.json",
    ...files.map((file) => file.sha256 + "  payload/" + file.path),
  ].join("\n") + "\n";
}

async function putExclusive(temp, destination, prepare, matches) {
  try {
    await prepare(temp);
    await chmod(temp, 0o600);
    const handle = await open(temp, "r+");
    try {
      await handle.sync();
    } finally {
      await handle.close();
    }
    try {
      await link(temp, destination);
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      requireThat(await matches(destination), "Existing evidence differs and was preserved: " + path.basename(destination));
    }
  } finally {
    if (await statIfPresent(temp)) await unlink(temp);
  }
}

async function putBytes(stage, destination, bytes) {
  await putExclusive(path.join(stage, "part"), destination, async (temp) => {
    const handle = await open(temp, "wx");
    try {
      await handle.writeFile(bytes);
    } finally {
      await handle.close();
    }
  }, async (current) => (await readRegular(current)).equals(bytes));
}

function ensureMatch(actual, expected) {
  requireThat(actual.bytes === expected.bytes && actual.sha256 === expected.sha256,
    "Evidence bytes differ: " + expected.path);
}

async function storeFile(stage, source, payload, expected) {
  const parts = expected.path.split("/");
  let directory = payload;
  const filename = parts.pop();
  for (const part of parts) {
    directory = path.join(directory, part);
    await mkdirDirect(directory);
  }
  const destination = path.join(directory, filename);
  if (await statIfPresent(destination)) {
    ensureMatch(await digest(destination), expected);
    return;
  }
  const location = await inspectRelative(source, expected.path);
  safeRegular(location?.stat, expected.path);
  await putExclusive(path.join(stage, "part"), destination, async (temp) => {
    await copyFile(location.filename, temp, constants.COPYFILE_EXCL);
    ensureMatch(await digest(temp), expected);
  }, async (current) => {
    ensureMatch(await digest(current), expected);
    return true;
  });
}

function missingCaptures(plan, paths) {
  return plan.captures
    .filter((entry) => !paths.some((relative) => relative === entry.path || relative.startsWith(entry.path + "/")))
    .map((entry) => entry.path);
}

function samePaths(first, second) {
  return json(ordered(first, (value) => value)) === json(ordered(second, (value) => value));
}

function manifestFrom(value, plan, planBytes) {
  requireThat(keysAre(value, ["schemaVersion", "runId", "exportId", "planSha256", "status", "files"]) &&
    value.schemaVersion === 1 && value.runId === plan.runId && value.exportId === plan.exportId &&
    value.planSha256 === sha256(planBytes) &&
    value.status === (plan.unavailable.length ? "incomplete" : "complete") &&
    Array.isArray(value.files) && value.files.length > 0, "Invalid export manifest");
  for (const file of value.files) {
    requireThat(keysAre(file, ["path", "category", "bytes", "sha256"]) &&
      captureCategory(plan, portablePath(file.path)) === file.category && file.category !== undefined &&
      Number.isSafeInteger(file.bytes) && file.bytes >= 0 && typeof file.sha256 === "string" &&
      shaPattern.test(file.sha256), "Invalid manifest entry");
  }
  const paths = value.files.map((file) => file.path);
  rejectOverlap(paths);
  requireThat(missingCaptures(plan, paths).length === 0, "Manifest omits a planned capture");
  return value;
}

function identity(plan) {
  return {
    runId: plan.runId, exportId: plan.exportId, scope: plan.scope, disposition: plan.disposition,
    unavailable: plan.unavailable, databaseNotApplicable: plan.databaseNotApplicable,
  };
}

export async function verifyEvidence(directory, expectedHash) {
  try {
    requireThat(expectedHash === undefined || (typeof expectedHash === "string" &&
      shaPattern.test(expectedHash)), "Invalid expected manifest SHA-256");
    return await inspectPackage(await directoryRoot(directory), expectedHash);
  } catch (error) {
    return { status: "invalid", integrity: "failed", anchored: false, reason: error.message };
  }
}

async function inspectPackage(directory, expectedHash) {
  const names = await readdir(directory);
  requireThat(names.every((name) => metadata.includes(name)), "Unexpected package metadata");
  if (!names.includes("SHA256SUMS")) {
    const plan = names.includes("plan.json")
      ? planFrom(JSON.parse(await readRegular(path.join(directory, "plan.json"))))
      : null;
    const relativePaths = names.includes("payload") ? await inventoryTree(path.join(directory, "payload")) : [];
    return {
      status: "incomplete", integrity: "unsealed", anchored: false, ...(plan ? identity(plan) : {}),
      missingCaptures: plan ? missingCaptures(plan, relativePaths) : null,
      reason: "Export has not committed SHA256SUMS",
    };
  }

  requireThat(samePaths(names, metadata), "Sealed package metadata is missing");
  const planBytes = await readRegular(path.join(directory, "plan.json"));
  const plan = planFrom(JSON.parse(planBytes));
  const manifestBytes = await readRegular(path.join(directory, "manifest.json"));
  const manifestSha256 = sha256(manifestBytes);
  requireThat(expectedHash === undefined || expectedHash === manifestSha256, "Manifest SHA-256 differs from custody anchor");
  const manifest = manifestFrom(JSON.parse(manifestBytes), plan, planBytes);
  const sums = await readRegular(path.join(directory, "SHA256SUMS"));
  requireThat(sums.equals(Buffer.from(sumsText(planBytes, manifestBytes, manifest.files))), "SHA256SUMS does not match the manifest");
  const payload = path.join(directory, "payload");
  const actualPaths = await inventoryTree(payload, "", true);
  requireThat(samePaths(actualPaths, manifest.files.map((file) => file.path)), "Payload files differ from manifest inventory");
  for (const file of manifest.files) {
    const current = await inspectRelative(payload, file.path);
    safeRegular(current?.stat, file.path);
    ensureMatch(await digest(current.filename), file);
  }
  return {
    ...identity(plan), status: manifest.status, integrity: "verified", anchored: expectedHash !== undefined,
    manifestSha256, checkedFiles: manifest.files.length,
    configurationPaths: manifest.files.filter((file) => file.category === "configuration").map((file) => file.path),
  };
}

export async function exportEvidence(value, source, root, onCaptured = () => {}) {
  const plan = planFrom(value);
  const sourceRoot = await directoryRoot(source);
  const custodyRoot = await directoryRoot(root);
  requireThat(separated(sourceRoot, custodyRoot), "Capture and custody roots must be disjoint");
  requireThat(separated(custodyRoot, await realpath(checkout)), "Evidence export must stay outside the Git checkout");
  const runDirectory = path.join(custodyRoot, plan.runId);
  await mkdirDirect(runDirectory);
  const packageDirectory = path.join(runDirectory, plan.exportId);
  await mkdirDirect(packageDirectory);
  const stage = await mkdtemp(path.join(custodyRoot, ".p32r-stage-"));
  try {
    const planBytes = Buffer.from(json(plan));
    await putBytes(stage, path.join(packageDirectory, "plan.json"), planBytes);
    if (await statIfPresent(path.join(packageDirectory, "SHA256SUMS"))) {
      const sealed = await inspectPackage(packageDirectory);
      return { ...sealed, packageDirectory, reused: true };
    }
    const payload = path.join(packageDirectory, "payload");
    await mkdirDirect(payload);
    const manifestPath = path.join(packageDirectory, "manifest.json");
    if (!await statIfPresent(manifestPath)) {
      const expectedPaths = [];
      for (const entry of plan.captures) {
        expectedPaths.push(...await inventoryTree(sourceRoot, entry.path));
      }
      rejectOverlap(expectedPaths);
      const missing = missingCaptures(plan, expectedPaths);
      if (missing.length) {
        return {
          status: "incomplete", integrity: "unsealed", anchored: false, ...identity(plan),
          packageDirectory, missingCaptures: missing,
        };
      }
      const files = [];
      for (const relative of ordered(expectedPaths, (item) => item)) {
        const location = await inspectRelative(sourceRoot, relative);
        safeRegular(location?.stat, relative);
        files.push({ path: relative, category: captureCategory(plan, relative), ...await digest(location.filename) });
      }
      const manifest = {
        schemaVersion: 1, runId: plan.runId, exportId: plan.exportId, planSha256: sha256(planBytes),
        status: plan.unavailable.length ? "incomplete" : "complete", files,
      };
      await putBytes(stage, manifestPath, Buffer.from(json(manifestFrom(manifest, plan, planBytes))));
    }
    const manifestBytes = await readRegular(manifestPath);
    const { files } = manifestFrom(JSON.parse(manifestBytes), plan, planBytes);
    const expectedPaths = files.map((file) => file.path);
    const expectedSet = new Set(expectedPaths);
    for (const existing of await inventoryTree(payload)) {
      requireThat(expectedSet.has(existing), "Existing evidence is outside the current capture inventory: " + existing);
    }
    for (const file of files) {
      await storeFile(stage, sourceRoot, payload, file);
      await onCaptured(file);
    }
    requireThat(samePaths(await inventoryTree(payload, "", true), expectedPaths), "Payload changed before sealing");
    await putBytes(stage, path.join(packageDirectory, "SHA256SUMS"), Buffer.from(sumsText(planBytes, manifestBytes, files)));
    return { ...await inspectPackage(packageDirectory), packageDirectory, reused: false };
  } finally {
    await rmdir(stage);
  }
}

function gateEntry(entry, scope) {
  const fields = ["runId", "exportId", "manifestSha256"];
  if (scope === "final") fields.push("inventoryPath");
  requireThat(keysAre(entry, fields) && identifier(entry.runId) && identifier(entry.exportId) &&
    typeof entry.manifestSha256 === "string" && shaPattern.test(entry.manifestSha256), "Invalid custody index entry");
  if (scope === "final") portablePath(entry.inventoryPath);
  return { ...entry, scope };
}

// A restored copy that shares file identity with primary custody is not a second copy.
async function rejectSharedFiles(primaryPackage, restoredPackage, relative = "") {
  const restoredLocation = path.join(restoredPackage, relative);
  for (const entry of await readdir(restoredLocation, { withFileTypes: true })) {
    const child = relative ? path.join(relative, entry.name) : entry.name;
    if (entry.isDirectory()) {
      await rejectSharedFiles(primaryPackage, restoredPackage, child);
      continue;
    }
    const restoredStat = await lstat(path.join(restoredPackage, child), { bigint: true });
    const primaryStat = await lstat(path.join(primaryPackage, child), { bigint: true });
    requireThat(restoredStat.ino === 0n || restoredStat.dev !== primaryStat.dev || restoredStat.ino !== primaryStat.ino,
      "Restored evidence shares file identity with primary custody: " + child.split(path.sep).join("/"));
  }
}

export async function verifyGate(index, primary, restored) {
  try {
    requireThat(keysAre(index, ["schemaVersion", "runs", "final", "secondary"]) && index.schemaVersion === 1 &&
      Array.isArray(index.runs) && index.runs.length > 0, "Invalid frozen custody index");
    const secondary = index.secondary;
    requireThat(keysAre(secondary, ["target", "encryptedArchiveSha256", "restoreVerifiedAt"]) &&
      typeof secondary.target === "string" && secondary.target.trim() &&
      typeof secondary.encryptedArchiveSha256 === "string" && shaPattern.test(secondary.encryptedArchiveSha256) &&
      typeof secondary.restoreVerifiedAt === "string" && new Date(secondary.restoreVerifiedAt).toJSON() === secondary.restoreVerifiedAt,
    "Secondary restore and ciphertext receipt are required");
    requireThat(Date.parse(secondary.restoreVerifiedAt) <= Date.now(), "Secondary restore time is in the future");
    const primaryRoot = await directoryRoot(primary);
    const restoredRoot = await directoryRoot(restored);
    requireThat(separated(primaryRoot, restoredRoot), "Primary and secondary restore roots must be disjoint");
    const restoredOnPrimaryVolume = (await lstat(primaryRoot, { bigint: true })).dev ===
      (await lstat(restoredRoot, { bigint: true })).dev;
    const entries = [...index.runs.map((item) => gateEntry(item, "run")), gateEntry(index.final, "final")];
    rejectOverlap(entries.map((item) => item.runId));
    const verified = [];
    for (const entry of entries) {
      for (const root of [primaryRoot, restoredRoot]) {
        const runDirectory = path.join(root, entry.runId);
        requireThat((await statIfPresent(runDirectory))?.isDirectory(), "A custody run directory is missing or linked");
        const result = await verifyEvidence(path.join(runDirectory, entry.exportId), entry.manifestSha256);
        requireThat(result.status === "complete" && result.integrity === "verified" && result.anchored &&
          result.runId === entry.runId && result.exportId === entry.exportId && result.scope === entry.scope,
        "Custody verification failed for " + entry.runId + "/" + entry.exportId + ": " + (result.reason ?? result.status));
        if (entry.scope === "final") {
          requireThat(result.configurationPaths.includes(entry.inventoryPath), "Final resource inventory is missing");
        }
      }
      await rejectSharedFiles(path.join(primaryRoot, entry.runId, entry.exportId),
        path.join(restoredRoot, entry.runId, entry.exportId));
      verified.push({ runId: entry.runId, exportId: entry.exportId, manifestSha256: entry.manifestSha256 });
    }
    return {
      status: "custody-verified", verified,
      secondary: { ...secondary, independence: "operator-attested; not verified by this tool" },
      restoredOnPrimaryVolume, ownerDeletionApprovalRequired: true,
    };
  } catch (error) {
    return { status: "blocked", reason: error.message, ownerDeletionApprovalRequired: true };
  }
}

async function main([command, ...args]) {
  let result;
  if (command === "export" && args.length === 3) {
    result = await exportEvidence(JSON.parse(await readRegular(path.resolve(args[0]))), args[1], args[2]);
  } else if (command === "verify" && (args.length === 1 || args.length === 2)) {
    result = await verifyEvidence(...args);
  } else if (command === "gate" && args.length === 3) {
    result = await verifyGate(JSON.parse(await readRegular(path.resolve(args[0]))), args[1], args[2]);
  } else {
    throw new Error("Usage: custody.mjs export PLAN SOURCE ROOT | verify PACKAGE [MANIFEST_SHA256] | gate INDEX PRIMARY RESTORED");
  }
  process.stdout.write(json(result));
  if (result.status === "incomplete") process.exitCode = 2;
  if (result.status === "invalid" || result.status === "blocked") process.exitCode = 1;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main(process.argv.slice(2)).catch((error) => {
    process.stderr.write(error.message + "\n");
    process.exitCode = 1;
  });
}
