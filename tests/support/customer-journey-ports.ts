import crypto from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer } from "node:net";

// The journey needs its browser origin before the chain starts. Its children bind port 0 in the meantime.
// Keep the test pair outside Linux's automatic range so those listeners cannot reclaim either port.
const [low, high] = process.platform === "linux"
  ? readFileSync("/proc/sys/net/ipv4/ip_local_port_range", "utf8").trim().split(/\s+/).map(Number)
  : [32_768, 65_535];
const [first, last] = low - 16_384 >= 65_535 - high ? [16_384, low - 1] : [Math.max(16_384, high + 1), 65_535];

export async function journeyPorts() {
  if (!(first < last)) throw new Error("No test port pair outside the automatic port range");
  for (let attempt = 0; attempt < 16; attempt++) {
    const browserPort = crypto.randomInt(first, last);
    const ingressPort = browserPort + 1;
    const probes = [createServer(socket => socket.destroy()), createServer(socket => socket.destroy())];
    try {
      for (const [index, port] of [browserPort, ingressPort].entries()) {
        probes[index].listen(port, "127.0.0.1");
        await once(probes[index], "listening");
      }
      return { browserPort, ingressPort };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") throw error;
    } finally {
      await Promise.all(probes.filter(probe => probe.listening).map(probe => new Promise<void>(resolve => probe.close(() => resolve()))));
    }
  }
  throw new Error("Unable to allocate a loopback port pair for the customer journey");
}
