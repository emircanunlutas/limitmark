import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { assertEvidenceSafe } from "../../evidence/redact";
import { startCustomerJourney } from "./customer-journey";
import { visitorCredentials } from "./staging-gateway";
import { encodeInquiryAudit, openGatewayAudit } from "./gateway-audit-writer";

const WINDOW_MS = 5 * 60_000;
const WATCH_INTERVAL_MS = 100;

async function main() {
  const [browserPort, ingressPort, tlsDirectory, visitorsFile, evidenceDirectory, ...extra] = process.argv.slice(2);
  const runtimeUrl = process.env.LIMITMARK_INQUIRY_RUNTIME_URL;
  const proof = process.env.TEST_DATABASE_PROOF;
  const portsValid = [browserPort, ingressPort].every(port => /^[1-9]\d{0,4}$/.test(port) && Number(port) <= 65535);
  if (!portsValid || browserPort === ingressPort || !tlsDirectory || !visitorsFile || !evidenceDirectory || extra.length || !runtimeUrl || !proof) {
    throw new Error("Invalid run configuration");
  }
  const tls = (name: string) => readFileSync(join(tlsDirectory, name));
  const credentials = visitorCredentials(readFileSync(visitorsFile, "utf8"));
  mkdirSync(evidenceDirectory, { mode: 0o700 });
  const writer = openGatewayAudit(join(evidenceDirectory, "gateway.jsonl"), encodeInquiryAudit, {
    onFailure(reason) {
      console.error("Gateway audit incomplete: " + (reason === "deadline" ? "acknowledgement deadline, durability unknown" : reason));
      process.exitCode = 1;
    },
  });
  try {
    const profile = await startCustomerJourney({
      browserPort: Number(browserPort), ingressPort: Number(ingressPort), runtimeUrl, proof, credentials, evidenceDirectory,
      browserTls: { cert: tls("browser.crt"), key: tls("browser.key") },
      gatewayTls: { cert: tls("gateway.crt"), key: tls("gateway.key"), ca: tls("ingress-ca.crt") },
      ingressTls: { cert: tls("server.crt"), key: tls("server.key"), ca: tls("client-ca.crt") },
      audit: writer.append,
    });
    let stop!: (reason: string) => void;
    const stopped = new Promise<string>(resolve => { stop = resolve; });
    const onSignal = () => stop("operator");
    process.on("SIGINT", onSignal);
    process.on("SIGTERM", onSignal);
    const timer = setTimeout(() => stop("window-ended"), WINDOW_MS);
    const watch = setInterval(() => { if (profile.chain.exited) stop("service-exited"); }, WATCH_INTERVAL_MS);
    console.log("Protected customer journey listening on " + profile.origin + " (run " + profile.runId + ")");
    let reason: string;
    let result: Awaited<ReturnType<typeof profile.close>>;
    try {
      reason = await stopped;
    } finally {
      clearTimeout(timer);
      clearInterval(watch);
      try {
        result = await profile.close();
        await writer.close();
      } finally {
        process.off("SIGINT", onSignal);
        process.off("SIGTERM", onSignal);
      }
    }
    const summary = {
      schema: "private-customer-journey-v2", runId: profile.runId, reason,
      complete: result.complete && reason !== "service-exited" && !writer.status.failure,
      drained: result.drained, mutations: result.mutations, requests: result.requests,
      ingress: result.ingress, anomalyTotal: result.verdict.anomalyTotal, journal: result.journal,
      inquiries: result.inquiries,
    };
    assertEvidenceSafe(summary);
    writeFileSync(join(evidenceDirectory, "journey.json"), JSON.stringify(summary, null, 2) + "\n", { mode: 0o600, flag: "wx" });
    if (!summary.complete) process.exitCode = 1;
  } finally {
    await writer.close();
  }
}

void main().catch(() => {
  console.error("Protected customer journey failed. Check the TLS files, disposable database and loopback ports.");
  process.exitCode = 1;
});
