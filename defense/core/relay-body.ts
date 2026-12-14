import type { IncomingMessage, ServerResponse } from "node:http";

/**
 * Keep the full-response integrity barrier without flattening each hop.
 * IncomingMessage supplies immutable-for-us buffers. Hand them to HTTP only
 * after framing and size checks pass. Limit both retained references and
 * downstream writes, even when the peer fragments the body into tiny pieces.
 */
export class RelayBody {
  private parts: Buffer[] = [];
  private slab?: Buffer;
  private size = 0;

  constructor(private readonly limit: number) {}

  get length() { return this.size; }

  append(chunk: Buffer): boolean {
    if (chunk.length > this.limit - this.size) return false;
    if (!this.slab && this.parts.length === 32) {
      this.slab = Buffer.allocUnsafe(this.limit);
      let offset = 0;
      for (const part of this.parts) offset += part.copy(this.slab, offset);
      this.parts = [];
    }
    if (this.slab) chunk.copy(this.slab, this.size);
    else this.parts.push(chunk);
    this.size += chunk.length;
    return true;
  }

  /** Only form enrollment needs a contiguous view. Reuse that view for delivery. */
  contiguous(): Buffer {
    if (this.slab) return this.slab.subarray(0, this.size);
    if (this.parts.length !== 1) this.parts = [Buffer.concat(this.parts, this.size)];
    return this.parts[0];
  }

  end(res: ServerResponse) {
    if (this.slab) return res.end(this.slab.subarray(0, this.size));
    for (let i = 0; i < this.parts.length - 1; i++) res.write(this.parts[i]);
    return res.end(this.parts.at(-1));
  }
}

export function receiveRelayBody(
  response: IncomingMessage, limit: number,
  complete: (body: RelayBody) => void, fail: (reason: "error" | "reset") => void,
) {
  const body = new RelayBody(limit);
  let done = false;
  function stop(reason: "error" | "reset") {
    if (done) return;
    done = true;
    response.destroy();
    fail(reason);
  }
  response.on("data", (chunk: Buffer) => {
    if (!done && !body.append(chunk)) stop("error");
  });
  response.once("error", () => stop("reset"));
  response.once("aborted", () => stop("reset"));
  response.once("end", () => {
    if (done) return;
    if (!response.complete) return stop("reset");
    done = true;
    complete(body);
  });
}
