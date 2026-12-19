import { closeSync, constants, fstatSync, openSync, readFileSync } from "node:fs";
import { networkInterfaces } from "node:os";
import { join } from "node:path";
import { runtimeUrl, type PgLabState } from "../../postgres/lab-db";
import { startDocumentWindow } from "./customer-journey";
import type { DocumentPlan } from "./document-permits";
import { visitorCredentials } from "./staging-gateway";

// Dedicated, read-only supervisor input. No endpoint, secret or evidence path via argv.
function input(name: string, maxBytes = 16_384) {
  const fd = openSync(join("/tls", name), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.uid !== 1000 || info.nlink !== 1 || (info.mode & 0o077) || info.size < 1 || info.size > maxBytes) {
      throw new Error("Invalid window input");
    }
    return readFileSync(fd);
  } finally { closeSync(fd); }
}

async function main() {
  if (process.platform !== "linux" || process.geteuid?.() !== 1000 || process.argv.length !== 2
    || Object.keys(networkInterfaces()).join() !== "lo") throw new Error("Expected isolated document runtime");
  const stop = new AbortController();
  const halt = () => stop.abort();
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
  for (const signal of signals) process.on(signal, halt);
  try {
    const state: PgLabState = JSON.parse(input("pg.json").toString());
    if (state.version !== "17" || state.port !== 55417 || state.container !== "limitmark-lab-pg17"
      || state.database !== "limitmark_lab_pg17" || !/^[a-f0-9]{48}$/.test(state.runtimePassword)
      || !/^[a-f0-9]{64}$/.test(state.proofToken)
      || ["adminPassword", "migratorPassword", "operatorPassword"].some(name => Object.hasOwn(state, name))) {
      throw new Error("Invalid disposable database role");
    }
    const { plan, device, inode }: { plan: DocumentPlan; device: string; inode: string } =
      JSON.parse(input("window.json", 131_072).toString());
    if (![device, inode].every(id => typeof id === "string" && /^[1-9]\d{0,19}$/.test(id)) || plan.visitor !== "visitor-1") {
      throw new Error("Invalid document deployment");
    }
    const profile = await startDocumentWindow({
      plan, volume: { device: BigInt(device), inode: BigInt(inode) }, emergency: stop.signal,
      runtimeUrl: runtimeUrl(state), proof: state.proofToken, browserPort: 18643, ingressPort: 18642,
      credentials: visitorCredentials(input("visitors.json").toString()),
      browserTls: { cert: input("browser.crt"), key: input("browser.key") },
      gatewayTls: { cert: input("gateway.crt"), key: input("gateway.key"), ca: input("ingress-ca.crt") },
      ingressTls: { cert: input("server.crt"), key: input("server.key"), ca: input("client-ca.crt") },
    });
    console.log("Document window listening on " + profile.origin + " (run " + profile.runId + ")");
    const result = await profile.finished;
    console.log("Document window closed " + result.reason);
    // A clean process exit is only server closeout. Client evidence still needs independent reconciliation.
    if (result.reason !== "window-complete") process.exitCode = 1;
  } finally {
    for (const signal of signals) process.off(signal, halt);
  }
}

void main().catch(() => {
  console.error("Document window failed closed");
  process.exitCode = 1;
});
