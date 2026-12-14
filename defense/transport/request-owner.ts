import http from "node:http";
import type { Socket } from "node:net";
import type { EgressErrorKind } from "../core/ledger";
import { receiveRelayBody, type RelayBody } from "./relay-body";

// Node may never assign a socket (or emit "close") on a pipelined response
// behind a closing response. Watch the connection once for all such owners.
const pending = new WeakMap<Socket, Set<() => void>>();

export function responseClosed(res: http.ServerResponse): Promise<void> {
  const socket = res.req.socket;
  if (res.destroyed || socket.destroyed || res.writableFinished) return Promise.resolve();
  return new Promise(resolve => {
    let callbacks = pending.get(socket);
    if (!callbacks) {
      const group = new Set<() => void>();
      callbacks = group;
      pending.set(socket, group);
      socket.once("close", () => {
        pending.delete(socket);
        for (const close of group) close();
      });
    }
    function close() {
      callbacks!.delete(close);
      res.off("close", close);
      resolve();
    }
    callbacks.add(close);
    res.once("close", close);
  });
}

/** The response can disappear during an asynchronous commit. A terminal
 * event must follow BOTH the application work and the response disposition. */
export async function serveOwnedResponse(
  res: http.ServerResponse, work: () => Promise<void>, failed: () => void, terminal: (finished: boolean) => void,
) {
  const closed = responseClosed(res);
  if (!res.destroyed && !res.req.socket.destroyed) {
    try { await work(); } catch { failed(); }
  }
  await closed;
  terminal(res.writableFinished);
}

/** Closing the listener alone does not wait for asynchronous handlers or their terminal events. */
export class RequestOwners {
  private readonly tasks = new Set<Promise<void>>();

  track(task: Promise<void>) {
    this.tasks.add(task);
    const remove = () => this.tasks.delete(task);
    void task.then(remove, remove);
  }

  async drain() {
    while (this.tasks.size) await Promise.allSettled([...this.tasks]);
  }
}

type RelayResult = { ok: true; response: http.IncomingMessage; payload: RelayBody } | { ok: false; kind: EgressErrorKind };

function errorKind(error: NodeJS.ErrnoException): EgressErrorKind {
  if (error.code === "ECONNREFUSED") return "refused";
  if (error.code === "ECONNRESET" || error.code === "EPIPE" || /socket hang up/.test(error.message)) return "reset";
  return error.code === "ETIMEDOUT" ? "timeout" : "error";
}

/** One call owns a ClientRequest until a complete bounded message or the
 * first failure. Never destroy a socket after it can return to the pool.
 * Only a private GET follows its caller's lifetime. Writes remain independent.
 */
export function relayRequest(
  options: http.RequestOptions, body: Uint8Array | null, limit: number, timeoutMs: number,
  cancel: Promise<void> | undefined, dispatched?: () => void,
): Promise<RelayResult> {
  return new Promise(resolve => {
    let settled = false;
    const request = http.request(options, response => {
      if (settled) return response.destroy();
      receiveRelayBody(response, limit, payload => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve({ ok: true, response, payload });
      }, fail);
    });
    function fail(kind: EgressErrorKind) {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      request.destroy();
      resolve({ ok: false, kind });
    }
    const timer = setTimeout(() => fail("timeout"), timeoutMs);
    request.on("error", error => fail(errorKind(error)));
    void cancel?.then(() => fail("cancelled"));
    dispatched?.();
    request.end(body?.length ? body : undefined);
  });
}
