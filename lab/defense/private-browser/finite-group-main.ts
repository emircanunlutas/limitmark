/** One finite private group. The only input is a trusted IPC message from the deployment supervisor. */
import { randomBytes, X509Certificate } from "node:crypto";
import { once } from "node:events";
import { REPOSITORY_ROOT } from "../../evidence/manifest";
import { staticAssetTargets } from "../browser-scope";
import { startDefenseChain } from "./chain";
import { claimFiniteDirectory } from "./document-storage";
import { receiveInventory, type InventoryBatch } from "./finite-inventory";
import { openMemberLedger } from "./finite-ledger";
import { finiteDeadline, requireFinite, type MemberBoot } from "./finite-plan";
import { finiteProfile, finiteScope } from "./finite-profile";
import { groupProofs } from "./finite-proof-audit";
import { HEARTBEAT_MS } from "./finite-wire";
import { createPrivateBrowserIngress } from "./ingress";
import { createStagingGateway } from "./staging-gateway";

function fatal(): never { process.exit(80); }
function send(message: object) {
  if (!process.send || !process.connected) fatal();
  process.send(message, (err: Error | null) => { if (err) fatal(); });
}

const inventory = receiveInventory();

async function prepare(member: MemberBoot) {
  const { worker, generation, runId, proof, runtimeUrl, assignment, expiresAtMs } = member;
  const { visitor, visitorSha256, windowId, browserPort, ingressPort, operations } = assignment;
  const profile = finiteProfile(member.profile);
  const { concurrency, family } = profile;
  const scope = finiteScope(family);
  const current = finiteDeadline(expiresAtMs);
  requireFinite(member.type === "init" && /^[a-f0-9]{32}$/.test(generation) && Number.isInteger(worker)
    && worker >= 0 && worker < profile.groups && (family === "documents") === Boolean(assignment.documents)
    && /^[a-zA-Z0-9_-]{1,48}$/.test(visitor) && /^[0-9a-f]{64}$/.test(visitorSha256));
  const volume = { device: BigInt(member.device), inode: BigInt(member.inode) };
  const store = claimFiniteDirectory(volume, {
    windowId, runId, visitor, family, groups: profile.groups, operations, expiresAtMs, manifestSha256: member.manifestSha256,
  });
  let checkService: (() => boolean) | undefined;
  const live = () => {
    current();
    store.check();
    if (!process.connected || (checkService && !checkService())) fatal();
  };
  const documents = inventory.open(member, live);
  if (documents) {
    requireFinite(documents.total === operations);
    documents.signal.addEventListener("abort", fatal, { once: true });
  }

  const assets = staticAssetTargets(REPOSITORY_ROOT);
  const ledger = openMemberLedger(member, store, documents, fatal, live);
  const { collector } = ledger;
  const origin = "https://127.0.0.1:" + browserPort;
  const planeKey = randomBytes(32).toString("hex");
  const chain = await startDefenseChain(collector, assets, undefined, "finite", {
    planeKey, app: { runtimeUrl, proof, browserOrigin: origin, runId },
  }, { worker, generation, profile, fatal });
  const gatewayFingerprint = new X509Certificate(member.gatewayTls.cert).fingerprint256;
  const ingress = createPrivateBrowserIngress({
    port: ingressPort, planePort: chain.plane.port, tls: member.ingressTls,
    ledger: ledger.ledger, assets: new Set(assets), concurrency, finiteScope: scope,
    ...(documents ? { documentGatewayFingerprint: gatewayFingerprint, finiteDocuments: documents }
      : { inquiry: { origin, planeKey, gatewayFingerprint } }),
  });
  const gateway = createStagingGateway({
    ingressPort, browserTls: member.browserTls, ingressTls: member.gatewayTls, credentials: new Map([[visitor, Buffer.from(visitorSha256, "hex")]]),
    audit: ledger.audit, concurrency, finiteScope: scope,
    ...(documents ? { finiteDocuments: documents } : {
      inquiryOrigin: origin, beforeFormRelease: receipt => collector.release(receipt),
    }),
  });
  for (const event of ["drop", "tlsClientError", "clientError", "error", "connect", "upgrade"]) gateway.on(event, fatal);
  checkService = () => {
    const counts = ingress.counts();
    return !chain.exited && ledger.healthy() && gateway.auditHealthy()
      && !counts.tlsErrors && !counts.httpRefusals && !counts.evidenceRefusals && !counts.busyRefusals;
  };
  const watch = setInterval(() => { try { live(); } catch { fatal(); } }, 100);
  watch.unref();
  store.beforeListen();
  live();
  return {
    async activate() {
      live();
      await ingress.listen();
      live();
      gateway.listen(browserPort, "127.0.0.1");
      await once(gateway, "listening");
      live();
    },
    async drain() {
      live();
      requireFinite(gateway.listening);
      await new Promise<void>((resolve, reject) => gateway.close(error => error ? reject(error) : resolve()));
      await gateway.drainAudit();
      await ingress.close();
      live();
      requireFinite(!ingress.inFlight() && ingress.counts().admitted === operations);
    },
    async finish() {
      live();
      const { plane, boundary, app } = await chain.finish(10_000);
      requireFinite(plane?.drained && plane.advisory.l2 && boundary?.drained && app?.drained);
      live();
      clearInterval(watch);
      checkService = undefined;
      await chain.stop();
      const { events, openDecisions, mutated, summary } = await ledger.close();
      const proofs = documents ? collector.documentProofs() : groupProofs(collector.allRecords(), { plane, boundary, app });
      requireFinite(proofs.totals.mutated === mutated.length);
      const channels = { plane: plane.channel, boundary: boundary.channel, app: app.channel };
      const report = { worker, runId, summary, proofs, channels, ingress: ingress.counts() };
      store.publish("journey.json", { schema: "private-finite-journey-v1", ...report });
      return { ...report, generation, events, openDecisions, mutated, l2: plane.advisory.l2 };
    },
  };
}

export type GroupResult = Awaited<ReturnType<Awaited<ReturnType<typeof prepare>>["finish"]>>;
if (process.platform !== "linux" || !process.send) fatal();
process.once("disconnect", fatal);
setInterval(() => send({ type: "finite_alive" }), HEARTBEAT_MS).unref();
let next = "init";
let group: Awaited<ReturnType<typeof prepare>>;
async function handle(command: { type: string }) {
  if (next === "init" && command?.type === "inventory") {
    send({ type: "indexed", end: inventory.append(command as InventoryBatch) });
    return;
  }
  if (!command || command.type !== next || !next) fatal();
  next = "";
  if (command.type === "init") {
    group = await prepare(command as MemberBoot);
    next = "activate";
    send({ type: "ready" });
  } else if (command.type === "activate") {
    await group.activate();
    next = "drain";
    send({ type: "active" });
  } else if (command.type === "drain") {
    await group.drain();
    next = "finish";
    send({ type: "drained" });
  } else if (command.type === "finish") {
    const result = await group.finish();
    next = "stop";
    send({ type: "final", result });
  } else if (command.type === "stop") {
    process.exit(0);
  } else fatal();
}
process.on("message", (message: { type: string }, socket) => {
  if (socket) fatal();
  void handle(message).catch(fatal);
});
