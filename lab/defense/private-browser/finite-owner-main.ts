/** A single, keyless policy or replay owner. No listener, request handler, credential or signer. */
import { Socket } from "node:net";
import { PRIVATE_INQUIRY_L2 } from "../../../defense/plane/inquiry-credit";
import { FINITE_ROLES, finiteProfile, type FiniteInput, type FiniteRole } from "./finite-profile";
import { FiniteLanesOwner } from "./finite-lanes";
import { startReplayIo } from "./finite-io";
import { FiniteReplayOwner } from "./finite-replay";
import { HEARTBEAT_MS, serveAuthority, type WireCounters } from "./finite-wire";

function fatal(): never { process.exit(79); }
function send(message: object) {
  if (!process.send || !process.connected) fatal();
  process.send(message, (err: Error | null) => { if (err) fatal(); });
}
type Boot = { type: "init"; generation: string; role: FiniteRole; profile: FiniteInput };
function start(boot: Boot) {
  const { role, generation } = boot;
  if (boot.type !== "init" || !FINITE_ROLES.includes(role) || !/^[a-f0-9]{32}$/.test(generation)) fatal();
  const profile = finiteProfile(boot.profile);
  const state = role === "plane"
    ? new FiniteLanesOwner({ ...PRIVATE_INQUIRY_L2, mono: () => performance.now() }, profile.tiers.laneSlots)
    : new FiniteReplayOwner(role, profile.tiers.replayCapacity);
  const sockets = new Map<number, () => WireCounters>();
  const threaded = role !== "plane" && profile.tiers.replayIoThreads > 0;
  let online = false;
  function ready() {
    if (online) fatal();
    online = true;
    send({ type: "ready" });
  }
  let draining = false;
  let finishing = false;
  let finished = false;
  function publish() {
    try {
      if (sockets.size !== profile.groups) return;
      const channels = [...sockets].map(([worker, count]) => ({ worker, ...count() })).sort((a, b) => a.worker - b.worker);
      if (channels.some(ch => !ch.closed)) return; // EOF can follow a worker's exit notice.
      if (!channels.every(ch => ch.hello && !ch.pending && ch.responses === ch.requests)) fatal();
      const snapshot = state.snapshot();
      if (snapshot.failed || finished) fatal();
      finished = true;
      send({ type: "final", generation, role, snapshot, channels });
    } catch { fatal(); }
  }
  process.on("message", (m: { type: string; worker: number }, socket) => {
    try {
      if (!online) fatal();
      if (!threaded && m.type === "bind" && !draining && socket instanceof Socket && Number.isSafeInteger(m.worker)
        && m.worker >= 0 && m.worker < profile.groups && !sockets.has(m.worker)) {
        const worker = m.worker;
        const info = serveAuthority(socket, { generation, worker, role, profile },
          input => state.handle(worker, input), fault => {
            state.disconnect(worker);
            if (fault || !draining) fatal();
            if (finishing) publish();
          }, fatal);
        sockets.set(worker, info);
        send({ type: "bound", worker });
      } else if (m.type === "drain" && !draining && !socket && (threaded || sockets.size === profile.groups)) {
        draining = true;
        send({ type: "draining" });
      } else if (m.type === "finish" && draining && !finishing && !socket) {
        finishing = true;
        publish();
      } else if (m.type === "stop" && finished && !socket) {
        process.exit(0);
      } else fatal();
    } catch { fatal(); }
  });
  setInterval(() => send({ type: "finite_alive" }), HEARTBEAT_MS).unref();
  if (threaded) {
    startReplayIo({ generation, role, profile }, (worker, input) => state.handle(worker, input),
      (worker, counters) => {
        state.disconnect(worker);
        if (!draining || sockets.has(worker) || !counters.closed) fatal();
        sockets.set(worker, () => counters);
        if (finishing) publish();
      }, ready, fatal);
  } else ready();
}

if (!process.send || process.platform !== "linux") fatal();
process.once("disconnect", fatal);
process.once("message", (init: Boot) => {
  try { start(init); } catch { fatal(); }
});
