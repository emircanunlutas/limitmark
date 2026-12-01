// The continuous runtime's evidence-store traversal thread (started by store.ts; never imported directly).
//
// It answers each { id, segmentsDir } message with ONE synchronous pass: every directory directly under segmentsDir counts as a
// segment, and every immediate entry of each such directory is lstat()ed for its current size. Nothing is cached between scans.
// Non-directories under segmentsDir are ignored; an entry removed during the pass (ENOENT) is skipped; any other error ends the
// pass with an error reply, which store.ts turns into a rejected scan (the runtime then fails closed with store-unreadable).
// The pass is complete before its single reply is posted, so no traversal work can outlive a returned or rejected scan.
// It only reads: readdirSync and lstatSync are its only filesystem calls.
import { lstatSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { parentPort } from "node:worker_threads";

function traverse(segmentsDir) {
  let bytes = 0;
  let segments = 0;
  for (const entry of readdirSync(segmentsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    segments++;
    const directory = join(segmentsDir, entry.name);
    let files;
    try {
      files = readdirSync(directory);
    } catch (error) {
      if (error?.code === "ENOENT") continue;
      throw error;
    }
    for (const file of files) {
      let info;
      try {
        info = lstatSync(join(directory, file));
      } catch (error) {
        if (error?.code === "ENOENT") continue;
        throw error;
      }
      bytes += info.size;
    }
  }
  return { bytes, segments };
}

parentPort.on("message", ({ id, segmentsDir }) => {
  let reply;
  try {
    reply = { id, ...traverse(segmentsDir) };
  } catch (error) {
    reply = { id, error: { code: typeof error?.code === "string" ? error.code : undefined, message: String(error?.message ?? error) } };
  }
  parentPort.postMessage(reply);
});
