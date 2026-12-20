/** Linux process-boundary fixture. No credentials, listener, signer, key or outbound connection. */
import { createHash } from "node:crypto";
import { closeSync } from "node:fs";
import { RETAIN_BA_MS, RETAIN_PB_MS } from "../../defense/core/hop-admission";
import type { ReplayTicket } from "../../defense/core/replay-guard";
import { finiteLanesPort } from "../../lab/defense/private-browser/finite-lanes";
import { finiteReplayPort } from "../../lab/defense/private-browser/finite-replay";
import type { FiniteRole } from "../../lab/defense/private-browser/finite-profile";
import { connectAuthority } from "../../lab/defense/private-browser/finite-wire";

process.once("disconnect", () => process.exit(1));
const role = process.argv[2] as FiniteRole;
const { binding, transport } = connectAuthority(role);
const lane = role === "plane" ? finiteLanesPort(transport) : undefined;
const replay = role === "plane" ? undefined : finiteReplayPort(role, transport);
const id = (n: number) => String(n).padStart(22, "A");
const token = createHash("sha256").update("finite-test").digest("base64url");
let open: ReplayTicket | undefined;

function execute(message: { op: string; n: number; link: number }) {
  switch (message.op) {
    case "reserve": {
      if (open) process.exit(1);
      const iat = Date.now();
      const requests = role === "pb"
        ? [{ key: "pb:" + id(message.n), retainMs: RETAIN_PB_MS }]
        : [{ key: "ba:" + id(message.n), retainMs: RETAIN_BA_MS }, { key: "ln:" + id(message.link), retainMs: RETAIN_PB_MS }];
      const result = replay!.reserve(requests, requests.map(() => ({ iat, exp: iat + 1500 })));
      if (!result.ok) return result.reason;
      open = result.ticket;
      return "reserved";
    }
    case "commit":
    case "burn":
      open![message.op]();
      open = undefined;
      return "settled";
    case "enroll": return lane!.enroll(token);
    case "spend": return lane!.record(lane!.decide("mutation", token));
    case "unknown": return lane!.record(lane!.decide("mutation", null));
    case "close":
      closeSync(4);
      process.exit(0);
    default: return transport.fatal();
  }
}
process.on("message", message => process.send!({ type: "answer", value: execute(message as Parameters<typeof execute>[0]) }));
process.send!({ type: "ready", worker: binding.worker, generation: binding.generation });
