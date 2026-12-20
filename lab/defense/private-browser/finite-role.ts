import { closeSync } from "node:fs";
import type { ChildProcess } from "node:child_process";
import { isDeepStrictEqual } from "node:util";
import type { FiniteBinding } from "./finite-wire";
import { authorityDescriptor, type FiniteRole } from "./finite-profile";
import { HEARTBEAT_MS, HEALTH_LIMIT_MS } from "./finite-wire";

export type Cohort = Omit<FiniteBinding, "role"> & { fatal: () => never };
export type RoleLaunch = { readonly fd: number; attach(child: ChildProcess): void };

/** Transfer exactly one pipe to the selected role. Never retain an extra copy across shutdown. */
export function launchRole(role: FiniteRole, cohort: Cohort): RoleLaunch {
  const { fatal, worker, generation, profile } = cohort;
  if (process.platform !== "linux" || !process.connected) throw new Error("Expected a finite group supervisor");
  const fd = authorityDescriptor(role);
  let used = false;
  return {
    fd,
    attach(child) {
      if (used) fatal();
      used = true;
      closeSync(fd);
      let pulse = performance.now();
      let ready = false;
      let bound = false;
      const timer = setInterval(() => {
        if (ready && performance.now() - pulse > HEALTH_LIMIT_MS) fatal();
      }, HEARTBEAT_MS);
      timer.unref();
      child.on("message", raw => {
        const type = (raw as { type?: string })?.type;
        if (type === "finite_bound") {
          if (bound || !isDeepStrictEqual(raw, { type, role, worker, generation, profile })) fatal();
          bound = true;
        }
        if (type === "ready") {
          if (ready || !bound) fatal();
          ready = true;
        }
        if (type === "ready" || type === "finite_alive") pulse = performance.now();
      });
      child.once("exit", (code, signal) => {
        clearInterval(timer);
        if (code !== 0 || signal !== null) fatal();
      });
      child.on("error", fatal);
    },
  };
}
