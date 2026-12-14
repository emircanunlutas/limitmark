import { randomBytes, randomUUID, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { join } from "node:path";
import { REPOSITORY_ROOT } from "../../evidence/manifest";
import { verifyDisposableDatabase } from "../../../tests/support/test-database-guard";
import { staticAssetTargets } from "../browser-scope";
import { Collector, DEFAULT_COLLECTOR_LIMITS } from "../collector";
import { startDefenseChain } from "./chain";
import { createPrivateBrowserIngress, runLedger } from "./ingress";
import { readQuiescentInquiryIds, reconcileInquiries, type InquiryReconciliation } from "./inquiry-reconciliation";
import { createStagingGateway } from "./staging-gateway";

type GatewayOptions = Parameters<typeof createStagingGateway>[0];
type IngressOptions = Parameters<typeof createPrivateBrowserIngress>[0];

export async function startCustomerJourney(options: {
  browserPort: number;
  ingressPort: number;
  browserTls: GatewayOptions["browserTls"];
  gatewayTls: GatewayOptions["ingressTls"] & { cert: string | Buffer };
  ingressTls: IngressOptions["tls"];
  credentials: GatewayOptions["credentials"];
  audit: GatewayOptions["audit"];
  runtimeUrl: string;
  proof: string;
  evidenceDirectory: string;
}) {
  const assets = staticAssetTargets(REPOSITORY_ROOT);
  let journalFailed = false;
  const collector = new Collector(join(options.evidenceDirectory, "journal.jsonl"), {
    ...DEFAULT_COLLECTOR_LIMITS, maxRequests: 512,
  }, () => { journalFailed = true; });
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  const runId = randomUUID();
  const origin = "https://127.0.0.1:" + options.browserPort;
  const planeKey = randomBytes(32).toString("hex");
  let chain: Awaited<ReturnType<typeof startDefenseChain>> | undefined;
  let ingress: ReturnType<typeof createPrivateBrowserIngress> | undefined;
  let gateway: ReturnType<typeof createStagingGateway> | undefined;
  let closing: ReturnType<typeof finish> | undefined;
  let baseline: Set<string> | null = null;

  async function finish() {
    let journal: Awaited<ReturnType<Collector["closeJournal"]>>;
    let drained = false;
    let mutations: number | null = null;
    let inquiries: InquiryReconciliation | null = null;
    try {
      if (gateway?.listening) await new Promise<void>(resolve => gateway!.close(() => resolve()));
      await gateway?.drainAudit();
      await ingress?.close();
      const fins = await chain?.finish(5_000);
      drained = !!(fins?.app?.drained && fins.boundary?.drained && fins.plane?.drained);
      mutations = fins?.app?.stats.counters.stateMutations ?? null;
    } finally {
      try {
        await chain?.stop();
      } finally {
        collector.freeze();
        journal = await collector.closeJournal();
      }
    }
    // Preserve the transport closeout check even when the database can recover mutation attribution.
    if (baseline) {
      const mutated = [...collector.allRecords()].flatMap(record => record.app.filter(event => event.kind === "APP_MUTATED")).map(event => event.inquiryId);
      inquiries = reconcileInquiries(baseline, await readQuiescentInquiryIds(options.runtimeUrl), mutated);
    }
    const verdict = collector.finalize();
    const complete = drained && gateway?.auditHealthy() === true && !journalFailed && !!journal && verdict.anomalyTotal === 0 && !journal?.overflow && collector.size > 0 && inquiries?.status === "reconciled";
    return { complete, drained, mutations, requests: collector.size, ingress: ingress?.counts(), verdict, journal, inquiries };
  }

  try {
    await verifyDisposableDatabase(options.runtimeUrl, options.proof);
    baseline = await readQuiescentInquiryIds(options.runtimeUrl);
    if (!baseline) throw new Error("The disposable inquiry database is unreadable or has another writer session");
    chain = await startDefenseChain(collector, assets, undefined, "finite", {
      planeKey, app: { runtimeUrl: options.runtimeUrl, proof: options.proof, browserOrigin: origin, runId },
    });
    const ledger = runLedger(collector, runId);
    ingress = createPrivateBrowserIngress({
      port: options.ingressPort, planePort: chain.plane.port, tls: options.ingressTls,
      ledger: {
        ...ledger,
        reserve: meta => journalFailed ? null : ledger.reserve(meta),
      }, assets: new Set(assets), inquiry: {
        origin, planeKey, gatewayFingerprint: new X509Certificate(options.gatewayTls.cert).fingerprint256,
      },
    });
    await ingress.listen();
    gateway = createStagingGateway({
      ingressPort: options.ingressPort, credentials: options.credentials, audit: options.audit,
      ingressTls: options.gatewayTls, browserTls: options.browserTls, inquiryOrigin: origin,
    });
    gateway.listen(options.browserPort, "127.0.0.1");
    await once(gateway, "listening");
    return {
      origin, runId, chain, collector,
      close() { return closing ??= finish(); },
    };
  } catch (error) {
    await finish();
    throw error;
  }
}
