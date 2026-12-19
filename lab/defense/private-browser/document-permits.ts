import { createHash, randomUUID } from "node:crypto";
import type { IncomingMessage } from "node:http";

export const DOCUMENT_TICKET_HEADER = "x-limitmark-operation";
const HEADERS = new Set(["authorization", "host", "user-agent", "accept", "accept-encoding", "connection", DOCUMENT_TICKET_HEADER]);
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const SHA = /^[a-f0-9]{64}$/;
const hash = (input: string | Buffer) => createHash("sha256").update(input).digest("hex");

export type DocumentPlan = {
  windowId: string;
  expiresAtMs: number;
  visitor: string;
  expectedBody: { bytes: number; sha256: string };
  // The trusted supervisor supplies only digests of windowId + "." + fresh 32-byte base64url tickets.
  operations: readonly { operationId: string; ticketSha256: string }[];
};

type Failure = "stop" | "expired" | "storage" | "service" | "budget" | "authorization" | "transport" | "audit" | "response";

/** Process-local half of a window already consumed in durable storage. No ticket can return to the pool. */
export class DocumentPermits {
  readonly runId = randomUUID();
  readonly windowId: string;
  readonly visitor: string;
  readonly expiresAtMs: number;
  readonly expectedBody: Readonly<DocumentPlan["expectedBody"]>;
  readonly operations: readonly string[];
  private readonly deadline: number;
  private readonly halted = new AbortController();
  private readonly tickets = new Map<string, string>();
  private readonly steps = new Map<string, number>();
  private readonly authorized = new Set<string>();
  private readonly dispatched = new Set<string>();
  private readonly reserved = new Map<string, string>();
  private readonly delivered = new Set<string>();
  private charged = 0;

  constructor(plan: DocumentPlan, private readonly emergency: AbortSignal, private readonly storage: () => void) {
    const { windowId, expiresAtMs, visitor, expectedBody, operations } = plan;
    const now = Date.now();
    const { bytes, sha256 } = expectedBody;
    if (!(emergency instanceof AbortSignal) || emergency.aborted || typeof windowId !== "string" || !UUID.test(windowId)
      || !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= now || expiresAtMs > now + 300_000
      || typeof visitor !== "string" || !/^[a-zA-Z0-9_-]{1,48}$/.test(visitor)
      || !Number.isInteger(bytes) || bytes < 256 || bytes > 262_144 || typeof sha256 !== "string" || !SHA.test(sha256)
      || !Array.isArray(operations) || operations.length < 1 || operations.length > 512) {
      throw new Error("Invalid document window");
    }
    this.deadline = performance.now() + (expiresAtMs - now);
    this.windowId = windowId;
    this.expiresAtMs = expiresAtMs;
    this.visitor = visitor;
    this.expectedBody = Object.freeze({ bytes, sha256 });
    const ids = new Set<string>();
    for (const { operationId, ticketSha256 } of operations) {
      if (typeof operationId !== "string" || !UUID.test(operationId) || operationId === windowId || operationId === this.runId
        || ids.has(operationId) || typeof ticketSha256 !== "string" || !SHA.test(ticketSha256) || this.tickets.has(ticketSha256)) {
        throw new Error("Invalid document authorization");
      }
      ids.add(operationId);
      this.steps.set(operationId, ids.size);
      this.tickets.set(ticketSha256, operationId);
    }
    this.operations = Object.freeze([...ids]);
    emergency.addEventListener("abort", this.onStop, { once: true });
  }

  private readonly onStop = () => this.fail("stop");
  dispose() { this.emergency.removeEventListener("abort", this.onStop); }
  get signal() { return this.halted.signal; }
  get counts() {
    return { charged: this.charged, consumed: this.operations.length - this.tickets.size,
      reserved: this.reserved.size, delivered: this.delivered.size };
  }
  get complete() { return !this.signal.aborted && this.delivered.size === this.operations.length; }
  get bindings() {
    return Array.from(this.reserved, ([id, receipt]) => ({ gateRef: "gate." + id, receipt }));
  }
  receipt(id: string) { return this.reserved.get(id); }

  fail(reason: Failure): false {
    this.halted.abort(reason);
    return false;
  }

  live() {
    if (this.signal.aborted) return false;
    if (this.emergency.aborted) return this.fail("stop");
    try { this.storage(); } catch { return this.fail("storage"); }
    if (Date.now() >= this.expiresAtMs || performance.now() >= this.deadline) return this.fail("expired");
    return !this.signal.aborted;
  }

  /** Charge parsed requests before the gateway retains any pending decision, including denials. */
  charge() {
    if (!this.live()) return false;
    if (this.charged >= this.operations.length) return this.fail("budget");
    this.charged++;
    return true;
  }

  take(req: IncomingMessage, visitor: string | undefined): string | undefined {
    if (!this.live() || visitor !== this.visitor || req.method !== "GET" || req.url !== "/" || req.httpVersion !== "1.1"
      || req.headers.host !== "127.0.0.1:" + req.socket.localPort
      || Object.entries(req.headersDistinct).some(([name, values]) => !HEADERS.has(name) || values?.length !== 1)) return;
    const ticket = req.headersDistinct[DOCUMENT_TICKET_HEADER]?.[0];
    if (!ticket || !ticket.startsWith(this.windowId + ".")) return;
    const token = ticket.slice(this.windowId.length + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token) || Buffer.from(token, "base64url").toString("base64url") !== token) return;
    const key = hash(ticket);
    const id = this.tickets.get(key);
    if (!id) return;
    // Synchronous spend before the first await. Authorization still needs the durable visitor_authorized ACK.
    this.tickets.delete(key);
    this.authorized.add(id);
    return id;
  }

  dispatch(id: string) {
    if (!this.live() || !this.authorized.delete(id)) return this.fail("authorization");
    this.dispatched.add(id);
    return true;
  }

  reserve(id: string) {
    if (!this.live() || !this.dispatched.delete(id)) {
      this.fail("authorization");
      return null;
    }
    return {
      step: this.steps.get(id)!,
      bind: (receipt: string) => {
        // Only count an actual ledger reservation. Keep its join even on a subsequent STOP before headers.
        if (this.reserved.has(id) || receipt !== this.runId + ".r" + (this.reserved.size + 1)) return this.fail("audit");
        this.reserved.set(id, receipt);
        return this.live();
      },
    };
  }

  accepts(id: string, receipt: string | undefined, body: Buffer) {
    return this.live() && receipt !== undefined && this.reserved.get(id) === receipt && body.length === this.expectedBody.bytes
      && hash(body) === this.expectedBody.sha256 && body.toString("utf8").toLowerCase().includes("resilience testing");
  }

  /** Called only after the terminal delivery record is durable. */
  finish(id: string) {
    if (!this.live() || !this.reserved.has(id) || this.delivered.has(id)) return this.fail("response");
    this.delivered.add(id);
    return true;
  }
}
