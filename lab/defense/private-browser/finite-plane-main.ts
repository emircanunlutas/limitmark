import { startPlane } from "../../../defense/plane/runtime";
import { finiteLanesPort } from "./finite-lanes";
import { finiteScope } from "./finite-profile";
import { connectAuthority } from "./finite-wire";

const { binding: { profile }, transport } = connectAuthority("plane");
startPlane({
  finite: {
    scope: finiteScope(profile.family),
    lanes: finiteLanesPort(transport),
    maxConnections: profile.tiers.planeConnections,
    privateReadSockets: profile.tiers.planeReadSockets,
  },
});
