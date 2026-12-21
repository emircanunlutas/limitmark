/**
 * Explicit finite private deployment, never selected by a legacy CLI.
 * One authenticated visitor has exactly one ingress, gateway, collector and audit queue.
 * A lost group, policy owner, replay owner, audit, heartbeat or final reconciliation
 * terminates the entire generation. No worker or allocation can be replaced in place.
 */
import { claimFiniteGeneration } from "./document-storage";
import { verifyDisposableDatabase } from "../../../tests/support/test-database-guard";
import { readQuiescentInquiryIds, reconcileInquiries } from "./inquiry-reconciliation";
import { reconcileProofs } from "./finite-proof-audit";
import { reconcilePolicy } from "./finite-accounting";
import { finitePlan, requireFinite, type FinitePlan } from "./finite-plan";
import { FINITE_ROLES, type FiniteRole } from "./finite-profile";
import { initializeMember } from "./finite-inventory";
import { FinitePeer } from "./finite-peer";
import type { FiniteLanesOwner } from "./finite-lanes";
import type { GroupResult } from "./finite-group-main";
import type { FiniteReplaySnapshot } from "./finite-replay";
import type { WireCounters } from "./finite-wire";

type Policy = ReturnType<FiniteLanesOwner["snapshot"]>;
type Channel = WireCounters & { worker: number };
type FinalState = { role: FiniteRole; generation: string; snapshot: Policy | FiniteReplaySnapshot; channels: Channel[] };
type Plan = ReturnType<typeof finitePlan>;

function reconcile(plan: Plan, results: GroupResult[], finals: FinalState[]) {
  const { members, generation, total, profile } = plan;
  requireFinite(results.length === members.length && finals.length === FINITE_ROLES.length);
  for (const [worker, result] of results.entries()) {
    const { runId, assignment } = members[worker];
    requireFinite(result.worker === worker && result.runId === runId && result.generation === generation
      && result.summary.operations === assignment.operations && result.summary.posts === assignment.submissions
      && result.proofs.totals.records === assignment.operations);
  }
  for (const [index, { role, generation: ref, channels, snapshot }] of finals.entries()) {
    requireFinite(generation === ref && role === FINITE_ROLES[index] && !snapshot.failed
      && channels.length === members.length && snapshot.workers.length === members.length);
    for (const [worker, c] of channels.entries()) {
      requireFinite(c.worker === worker && c.hello && c.closed && c.pending === 0 && c.requests === c.responses
        && Number.isSafeInteger(c.requests) && c.requests >= 1);
    }
  }
  const [lane, boundary, application] = finals;
  const pb = boundary.snapshot as FiniteReplaySnapshot;
  const ba = application.snapshot as FiniteReplaySnapshot;
  requireFinite(pb.capacity === profile.tiers.replayCapacity && ba.capacity === profile.tiers.replayCapacity);
  const proofs = reconcileProofs(pb, ba, results, profile.family === "documents" && profile.groups === 1);
  const policy = reconcilePolicy(lane.snapshot as Policy, results);
  requireFinite(proofs.records === total && policy.decisions === total);
  const posted = results.reduce((sum, m) => sum + m.summary.posts, 0);
  requireFinite((profile.family === "documents" ? 0 : total - posted) === policy.enrolled + policy.alreadyEnrolled);
  requireFinite(posted === proofs.shed + policy.credited + policy.unverified);
  if (!posted) requireFinite(!proofs.mutated && !proofs.shed);
  return { proofs, policy };
}

/** The caller owns the independent stop and explicitly closes admission after the last client result. */
export async function startFiniteWindow(input: FinitePlan) {
  requireFinite(process.platform === "linux");
  const plan = finitePlan(input);
  const { generation, members, current, emergency, profile } = plan;
  const { proof, runtimeUrl } = members[0];
  const peers = new Set<FinitePeer>();
  const groups: FinitePeer[] = [];
  let ownership: ReturnType<typeof claimFiniteGeneration> | undefined;
  let opening = false;
  let failure: Error | undefined;
  let stopRequested!: () => void;
  const stop = new Promise<void>(resolve => { stopRequested = resolve; });
  let exiting: Promise<void> | undefined;
  function abort() {
    if (failure) return;
    failure = new Error("Finite generation stopped before reconciliation");
    stopRequested();
    exiting = Promise.allSettled([...peers].map(peer => peer.terminate())).then(() => undefined);
  }
  function live() {
    if (failure) throw failure;
    requireFinite(!emergency.aborted);
    current();
    ownership?.check();
  }
  const timer = setInterval(() => { try { live(); } catch { abort(); } }, 100);
  timer.unref();
  emergency.addEventListener("abort", abort, { once: true });
  function detach() {
    clearInterval(timer);
    emergency.removeEventListener("abort", abort);
  }
  const threaded = profile.tiers.replayIoThreads > 0;
  function create(kind: "group" | "owner", topology?: ConstructorParameters<typeof FinitePeer>[2]) {
    live();
    const peer = new FinitePeer(kind, abort, topology);
    peers.add(peer);
    return peer;
  }
  try {
    await verifyDisposableDatabase(runtimeUrl, proof);
    live();
    const first = members[0];
    ownership = claimFiniteGeneration({ device: BigInt(first.device), inode: BigInt(first.inode) }, first.runId, profile.groups);
    const held = ownership;
    const initial = await readQuiescentInquiryIds(runtimeUrl);
    requireFinite(initial && !initial.size);
    const owners = FINITE_ROLES.map(role => create("owner", threaded && role !== "plane" ? profile.groups : undefined));
    await Promise.all(owners.map((owner, i) => owner.command({
      type: "init", generation, profile, role: FINITE_ROLES[i],
    }, "ready")));
    // Bound simultaneous startup. No listener is opened until every immutable binding is acknowledged.
    for (let offset = 0; offset < members.length; offset += 4) {
      const batch = members.slice(offset, offset + 4);
      for (const { worker } of batch) {
        const group = create("group", threaded ? [owners[1].pipe(worker), owners[2].pipe(worker)] : undefined);
        groups.push(group);
        await Promise.all(owners.map(async (owner, index) => {
          if (threaded && index !== 0) return;
          const reply = await owner.command({ type: "bind", worker }, "bound", group.pipe(FINITE_ROLES[index]));
          requireFinite(reply.worker === worker);
        }));
      }
      await Promise.all(batch.map(member => initializeMember(groups[member.worker], member, live)));
    }
    live();
    opening = true;
    await Promise.all(groups.map(group => group.command({ type: "activate" }, "active")));
    live();

    async function closeout(baseline: Set<string>) {
      try {
        await stop;
        live();
        await Promise.all(groups.map(group => group.command({ type: "drain" }, "drained", undefined, 30_000)));
        live();
        await Promise.all(owners.map(owner => owner.command({ type: "drain" }, "draining")));
        const results = await Promise.all(groups.map(async group => {
          const reply = await group.command({ type: "finish" }, "final", undefined, 60_000);
          return reply.result as GroupResult;
        }));
        live();
        const finals = await Promise.all(owners.map(async owner =>
          await owner.command({ type: "finish" }, "final") as unknown as FinalState));
        await Promise.all([...peers].map(peer => peer.stop()));
        live();
        const { proofs, policy } = reconcile(plan, results, finals);
        const final = await readQuiescentInquiryIds(runtimeUrl);
        const inquiries = reconcileInquiries(baseline, final, results.flatMap(group => group.mutated));
        requireFinite(inquiries.status === "reconciled" && inquiries.created === proofs.mutated);
        live();
        held.release();
        return {
          proofs, policy, inquiries,
          owners: finals.map(({ role, snapshot, channels }) => ({ role, snapshot, channels })),
          groups: results.map(({ worker, runId, summary, proofs, channels, ingress }) =>
            ({ worker, runId, summary, proofs, channels, ingress })),
        };
      } catch (error) {
        abort();
        await exiting;
        throw error;
      } finally { detach(); }
    }

    const finished = closeout(initial);
    void finished.catch(() => undefined);
    return {
      generation, profile,
      members: members.map(({ worker, runId, assignment }) => ({
        worker, runId, windowId: assignment.windowId, browserPort: assignment.browserPort,
      })),
      finished,
      close() { stopRequested(); return finished; },
      stop() { abort(); return finished; },
    };
  } catch (error) {
    abort();
    await exiting;
    detach();
    // Before activation no visitor could have spent a decision. Per-member claims stay spent.
    if (!opening) ownership?.release();
    throw error;
  }
}
