import http from "node:http";

/** One owner, one fixed loopback peer, one outstanding request per socket.
 * A GET carries fresh request credentials even when its transport is reused.
 * Callers check availability synchronously before dispatch. Never queue behind
 * a slow read (the inner hops may outlive a cancelled ingress request).
 */
export class PrivateReadPool extends http.Agent {
  private closed = false;

  constructor(maxSockets = 16) {
    if (!Number.isSafeInteger(maxSockets) || maxSockets < 1 || maxSockets > 512) throw new Error("Invalid private read pool size");
    // All three servers keep idle connections for 5s. The agent removes
    // timed-out free sockets. Active calls retain their own absolute deadlines.
    super({ keepAlive: true, maxSockets, maxFreeSockets: Math.min(maxSockets, 4), timeout: 4_000 });
  }

  available(): boolean {
    return !this.closed && Object.values(this.sockets).every(group => !group || group.length < this.maxSockets);
  }

  override destroy() {
    this.closed = true;
    super.destroy();
  }
}
