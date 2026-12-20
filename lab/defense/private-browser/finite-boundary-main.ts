/** Finite loopback entry, with the original Boundary and its ordinary event channel. */
import { importPrivateKey, importPublicKey } from "../../../defense/core/hop-proof";
import { BOUNDARY_FINALITY_KINDS, ProducerFinality } from "../../../defense/core/finality";
import { BoundedEventChannel, type BoundaryEvent } from "../../../defense/core/ledger";
import { createBoundary, type Boundary } from "../../../defense/boundary/boundary";
import type { BoundaryControl, BoundaryMessage } from "../../../defense/boundary/protocol";
import { finiteReplayPort } from "./finite-replay";
import { finiteScope } from "./finite-profile";
import { connectAuthority } from "./finite-wire";

const { binding: { profile }, transport } = connectAuthority("pb");
const send = (m: BoundaryMessage) => process.send!(m, (error: Error | null) => { if (error) transport.fatal(); });
const finality = new ProducerFinality(BOUNDARY_FINALITY_KINDS);
let boundary: Boundary | undefined;
let channel: BoundedEventChannel<BoundaryEvent> | undefined;
let finishing = false;
async function handle(raw: BoundaryControl) {
  if (raw.type === "init" && !boundary) {
    if (!raw.readOnlyAssets || raw.limits.replayCapacity !== profile.tiers.replayCapacity) transport.fatal();
    const producer = new BoundedEventChannel<BoundaryEvent>({ send: frame => { send(frame); } }, raw.channel);
    channel = producer;
    boundary = createBoundary({
      appPort: raw.appPort,
      keyP: importPublicKey(raw.publicKeyP), kidP: raw.kidP, boundaryId: raw.boundaryId,
      keyB: importPrivateKey(raw.privateKeyB), kidB: raw.kidB, appId: raw.appId,
      limits: raw.limits, readOnlyAssets: raw.readOnlyAssets, privateInquiry: raw.privateInquiry,
      finiteScope: finiteScope(profile.family), maxConnections: profile.tiers.boundaryConnections,
      privateReadSockets: profile.tiers.boundaryReadSockets, sharedReplay: finiteReplayPort("pb", transport),
      emit: event => { finality.observe(event); return producer.emit(event); },
      admit: nonce => finality.admit(nonce),
    });
    send({ type: "ready", port: await boundary.listen() });
  } else if (raw.type === "ack" && channel) {
    channel.acknowledge(raw.received);
  } else if (raw.type === "fin" && raw.fence === undefined && channel && boundary && !finishing) {
    finishing = true;
    await boundary.drainPrivate();
    const drained = await channel.drain(3_000);
    send({ type: "fin_result", drained, channel: channel.stats(), stats: boundary.stats() });
  } else if (raw.type === "stop") {
    await boundary?.close();
    process.exit(0);
  } else transport.fatal();
}
process.on("message", (message: BoundaryControl) => { void handle(message).catch(transport.fatal); });
process.on("disconnect", transport.fatal);
