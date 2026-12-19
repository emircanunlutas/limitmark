import { createHash, randomBytes, randomUUID, X509Certificate } from "node:crypto";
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
import { DocumentPermits, type DocumentPlan } from "./document-permits";
import { claimDocumentDirectory, type WindowVolume } from "./document-storage";
import { encodeInquiryAudit, openGatewayAudit } from "./gateway-audit-writer";
import { verifyDocumentEvidence } from "./document-evidence";

type GatewayOptions = Parameters<typeof createStagingGateway>[0];
type IngressOptions = Parameters<typeof createPrivateBrowserIngress>[0];

type JourneyOptions = {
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
};

export async function startCustomerJourney(options: JourneyOptions) {
  return launchJourney(options);
}

async function launchJourney(options: JourneyOptions, window?: {
  permits: DocumentPermits;
  beforeListen: () => void;
  monitor: (healthy: () => boolean) => void;
}) {
  const documents = window?.permits;
  function requireLive() {
    if (documents && !documents.live()) throw new Error("Document window revoked");
  }
  requireLive();
  const assets = staticAssetTargets(REPOSITORY_ROOT);
  let journalFailed = false;
  const collector = new Collector(join(options.evidenceDirectory, "journal.jsonl"), {
    ...DEFAULT_COLLECTOR_LIMITS, maxRequests: 512,
  }, () => { journalFailed = true; documents?.fail("audit"); });
  collector.enableOriginStreams();
  collector.enableLaneStreams();
  const runId = documents?.runId ?? randomUUID();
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
    const complete = drained && gateway?.auditHealthy() === true && !journalFailed && !!journal && verdict.anomalyTotal === 0 && !journal.overflow && collector.size > 0 && inquiries?.status === "reconciled";
    return { complete, drained, mutations, requests: collector.size, ingress: ingress?.counts(), verdict, journal, inquiries };
  }

  try {
    await verifyDisposableDatabase(options.runtimeUrl, options.proof);
    requireLive();
    baseline = await readQuiescentInquiryIds(options.runtimeUrl);
    if (!baseline) throw new Error("The disposable inquiry database is unreadable or has another writer session");
    if (documents && baseline.size) throw new Error("Expected an empty document database");
    requireLive();
    chain = await startDefenseChain(collector, assets, undefined, "finite", {
      planeKey, app: { runtimeUrl: options.runtimeUrl, proof: options.proof, browserOrigin: origin, runId },
    });
    requireLive();
    const ledger = runLedger(collector, runId);
    const gatewayFingerprint = new X509Certificate(options.gatewayTls.cert).fingerprint256;
    ingress = createPrivateBrowserIngress({
      port: options.ingressPort, planePort: chain.plane.port, tls: options.ingressTls,
      ledger: {
        ...ledger,
        reserve: meta => {
          const entry = journalFailed || (documents && !documents.live()) ? null : ledger.reserve(meta);
          if (!entry) documents?.fail("audit");
          return entry;
        },
      }, assets: new Set(assets),
      ...(documents ? { documentGatewayFingerprint: gatewayFingerprint, documentReservation: id => documents.reserve(id) }
        : { inquiry: { origin, planeKey, gatewayFingerprint } }),
    });
    await ingress.listen();
    requireLive();
    gateway = createStagingGateway({
      ingressPort: options.ingressPort, credentials: options.credentials, audit: options.audit,
      ingressTls: options.gatewayTls, browserTls: options.browserTls,
      ...(documents ? { documents } : { inquiryOrigin: origin }),
    });
    window?.monitor(() => {
      const counts = ingress!.counts();
      return !chain!.exited && !journalFailed && !collector.journalOverflowed && !collector.anomalyTotalSoFar
        && !collector.channel.droppedReported && !collector.appInfo.droppedReported && !collector.boundaryInfo.droppedReported
        && !counts.tlsErrors && !counts.httpRefusals && !counts.evidenceRefusals && !counts.busyRefusals;
    });
    window?.beforeListen();
    requireLive();
    gateway.listen(options.browserPort, "127.0.0.1");
    await once(gateway, "listening");
    requireLive();
    return {
      origin, runId, chain, collector,
      close() { return closing ??= finish(); },
    };
  } catch (error) {
    await finish();
    throw error;
  }
}

type Keys = { cert: string | Buffer; key: string | Buffer };
type PeerKeys = Keys & { ca: string | Buffer };
type WindowOptions = Pick<JourneyOptions, "runtimeUrl" | "proof" | "browserPort" | "ingressPort" | "credentials"> & {
  browserTls: Keys;
  ingressTls: PeerKeys;
  gatewayTls: PeerKeys;
  plan: DocumentPlan;
  volume: WindowVolume;
  emergency: AbortSignal;
};

function keys(input: Keys, server: boolean) {
  const cert = Buffer.from(input.cert);
  const leaf = new X509Certificate(cert);
  if (server && !leaf.checkIP("127.0.0.1")) throw new Error("Expected a loopback document certificate");
  return { cert, key: Buffer.from(input.key) };
}

/**
 * Separate supervisor-only entry point. No listener, credentials, target or schedule are supplied by default.
 * A trusted supervisor must pin the volume, authorize the manifest and own an independent hard stop.
 */
export async function startDocumentWindow(options: WindowOptions) {
  const { browserPort, ingressPort, runtimeUrl, proof, credentials, plan, emergency } = options;
  const digest = credentials.get(plan.visitor);
  if (![browserPort, ingressPort].every(port => Number.isInteger(port) && port > 0 && port <= 65535)
    || browserPort === ingressPort || credentials.size !== 1 || !Buffer.isBuffer(digest) || digest.length !== 32) {
    throw new Error("Invalid document listener or visitor");
  }
  const browserTls = keys(options.browserTls, true);
  const gatewayTls = { ...keys(options.gatewayTls, false), ca: Buffer.from(options.gatewayTls.ca) };
  const ingressTls = { ...keys(options.ingressTls, true), ca: Buffer.from(options.ingressTls.ca) };
  let healthy: (() => boolean) | undefined;
  let store: ReturnType<typeof claimDocumentDirectory>;
  const permits = new DocumentPermits(plan, emergency, () => {
    store.check();
    if (healthy && !healthy()) permits.fail("service");
  });
  const { runId, windowId, visitor, operations, expectedBody } = permits;
  let writer: ReturnType<typeof openGatewayAudit<Parameters<typeof encodeInquiryAudit>[0]>>;
  try {
    store = claimDocumentDirectory(options.volume, permits);
    writer = openGatewayAudit(join(store.path, "gateway.jsonl"), encodeInquiryAudit, {
      groupCommit: true, onFailure: () => permits.fail("audit"),
    });
  } catch (error) {
    permits.dispose();
    throw error;
  }

  let acknowledged = 0;
  let end!: () => void;
  const ended = new Promise<void>(resolve => { end = resolve; });
  permits.signal.addEventListener("abort", end, { once: true });
  const watch = setInterval(() => { permits.live(); }, 100);
  let journey: Awaited<ReturnType<typeof launchJourney>>;
  try {
    journey = await launchJourney({
      browserPort, ingressPort, runtimeUrl, proof, browserTls, gatewayTls, ingressTls,
      credentials: new Map([[visitor, Buffer.from(digest)]]), evidenceDirectory: store.path,
      async audit(event) {
        await writer.append(event);
        acknowledged++;
        if (event.kind === "delivery_finished" && permits.finish(event.id) && permits.complete) end();
      },
    }, { permits, beforeListen: store.beforeListen, monitor: check => { healthy = check; } });
  } catch (error) {
    clearInterval(watch);
    permits.dispose();
    await writer.close();
    throw error;
  }

  async function closeout() {
    await ended;
    clearInterval(watch);
    // Closing the listener prevents further admission. Service exits during teardown are expected.
    healthy = undefined;
    try {
      const result = await journey.close().finally(() => writer.close());
      const closed = { acknowledged, closed: true, healthy: !writer.status.failure };
      const complete = permits.live() && permits.complete && closed.healthy && result.complete
        && result.mutations === 0 && result.requests === operations.length;
      const reason: string = complete ? "window-complete" : permits.signal.reason ?? "incomplete";
      const summary = {
        schema: "private-customer-journey-v2", runId, reason, complete, drained: result.drained,
        mutations: result.mutations, requests: result.requests, ingress: result.ingress,
        anomalyTotal: result.verdict.anomalyTotal, journal: result.journal, inquiries: result.inquiries,
      };
      const gateway = store.readClosed("gateway.jsonl");
      const journal = store.readClosed("journal.jsonl");
      const gatewaySha256 = createHash("sha256").update(gateway).digest("hex");
      if (result.journal?.sha256 !== createHash("sha256").update(journal).digest("hex")) throw new Error("Journal mismatch");
      store.publish("journey.json", summary);
      store.publish("window.json", { runId, windowRef: "window." + windowId, reason, counts: permits.counts,
        bindings: permits.bindings, writer: closed, gatewaySha256 });
      // No success verdict without separate client evidence. Reload the closed files to detect later changes.
      return {
        reason, counts: permits.counts, gatewaySha256,
        reconcile(observations: Parameters<typeof verifyDocumentEvidence>[0]["observations"]) {
          return verifyDocumentEvidence({ runId, visitor, operations, expectedBody, summary, observations, writer: closed,
            gatewaySha256, gateway: store.readClosed("gateway.jsonl"), journal: store.readClosed("journal.jsonl") });
        },
      };
    } finally { permits.dispose(); }
  }

  const finished = closeout();
  // Preserve the rejection for the supervisor even if a failure occurs before it attaches an awaiter.
  void finished.catch(() => permits.fail("audit"));
  return { runId, windowId, origin: journey.origin, finished, stop() { permits.fail("stop"); return finished; } };
}
