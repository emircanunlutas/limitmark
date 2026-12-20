import { createHash } from "node:crypto";
import type { IncomingMessage } from "node:http";
import { DOCUMENT_TICKET_HEADER, type DocumentPlan } from "./document-permits";

export const FINITE_REQUESTS_PER_GROUP = 120_000;
export const FINITE_MAX_MS = 1_200_000;
export const finiteId = (id: unknown): id is string =>
  typeof id === "string" && /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id);
const digest = (value: unknown) => typeof value === "string" && /^[a-f0-9]{64}$/.test(value);
const hash = (input: string | Buffer) => createHash("sha256").update(input).digest("hex");
const headers = new Set(["authorization", "host", "user-agent", "accept", "accept-encoding", "connection", DOCUMENT_TICKET_HEADER]);
type Page = "/" | "/gizlilik";
type Failure = Parameters<import("./document-permits").DocumentPermits["fail"]>[0];
export type FiniteDocumentPlan = {
  bodies: Readonly<Record<Page, Readonly<DocumentPlan["expectedBody"]>>>;
  operations: readonly (DocumentPlan["operations"][number] & { page: Page })[];
};
type Step = { step: number; page: Page; state: "authorized" | "dispatched" | "reserved" | "verified" | "delivered"; receipt?: string };

/** Additional finite profile only. The historical single-document permits and limits never pass through here. */
export class FiniteDocuments {
  private readonly halt = new AbortController();
  private readonly tickets = new Map<string, { id: string; step: number; page: Page }>();
  private readonly steps = new Map<string, Step>();
  private readonly bodies: FiniteDocumentPlan["bodies"];
  private charged = 0;
  private bound = 0;
  private sent = 0;
  readonly total: number;
  readonly operations: readonly string[];

  constructor(
    plan: FiniteDocumentPlan, readonly visitor: string, readonly windowId: string, readonly runId: string,
    private readonly check: () => void,
  ) {
    if (!finiteId(windowId) || !finiteId(runId) || windowId === runId || typeof check !== "function"
      || typeof visitor !== "string" || !/^[a-zA-Z0-9_-]{1,48}$/.test(visitor)
      || !Array.isArray(plan.operations) || !plan.operations.length || plan.operations.length > FINITE_REQUESTS_PER_GROUP) {
      throw new Error("Invalid finite documents");
    }
    const body = (page: Page) => {
      const { bytes, sha256 } = plan.bodies[page];
      if (!Number.isSafeInteger(bytes) || bytes < 256 || bytes > 262_144 || !digest(sha256)) throw new Error("Invalid finite body");
      return Object.freeze({ bytes, sha256 });
    };
    this.bodies = Object.freeze({ "/": body("/"), "/gizlilik": body("/gizlilik") });
    const ids = new Set<string>();
    for (const { operationId: id, ticketSha256: ticket, page } of plan.operations) {
      if (!finiteId(id) || id === windowId || id === runId || ids.has(id) || !digest(ticket) || this.tickets.has(ticket)
        || (page !== "/" && page !== "/gizlilik")) throw new Error("Invalid finite operation");
      ids.add(id);
      this.tickets.set(ticket, { id, step: ids.size, page });
    }
    this.total = ids.size;
    this.operations = Object.freeze([...ids]);
  }

  get signal() { return this.halt.signal; }
  get counts() {
    return { charged: this.charged, consumed: this.total - this.tickets.size, reserved: this.bound, delivered: this.sent };
  }
  get complete() { return !this.signal.aborted && this.sent === this.total; }
  fail(reason: Failure): false { this.halt.abort(reason); return false; }
  live() {
    if (this.signal.aborted) return false;
    try { this.check(); } catch { return this.fail("service"); }
    return !this.signal.aborted;
  }
  charge() {
    if (!this.live()) return false;
    if (this.charged >= this.total) return this.fail("budget");
    this.charged++;
    return true;
  }

  take(req: IncomingMessage, visitor: string | undefined) {
    if (!this.live() || visitor !== this.visitor || req.method !== "GET" || req.httpVersion !== "1.1"
      || req.headers.host !== "127.0.0.1:" + req.socket.localPort
      || Object.entries(req.headersDistinct).some(([key, values]) => !headers.has(key) || values?.length !== 1)) return;
    const ticket = req.headersDistinct[DOCUMENT_TICKET_HEADER]?.[0];
    if (!ticket?.startsWith(this.windowId + ".")) return;
    const token = ticket.slice(this.windowId.length + 1);
    if (!/^[A-Za-z0-9_-]{43}$/.test(token) || Buffer.from(token, "base64url").toString("base64url") !== token) return;
    const key = hash(ticket);
    const op = this.tickets.get(key);
    if (!op || op.page !== req.url || this.steps.size >= this.charged) return;
    this.tickets.delete(key);
    this.steps.set(op.id, { step: op.step, page: op.page, state: "authorized" });
    return op.id;
  }

  dispatch(id: string) {
    const entry = this.steps.get(id);
    if (!this.live() || entry?.state !== "authorized") return this.fail("authorization");
    entry.state = "dispatched";
    return true;
  }

  reserve(id: string, target: string) {
    const entry = this.steps.get(id);
    if (!this.live() || entry?.state !== "dispatched" || target !== entry.page) {
      this.fail("authorization");
      return null;
    }
    entry.state = "reserved";
    return {
      step: entry.step,
      bind: (receipt: string) => {
        if (entry.receipt !== undefined || receipt !== this.runId + ".r" + (this.bound + 1)) return this.fail("audit");
        entry.receipt = receipt;
        this.bound++;
        return this.live();
      },
    };
  }

  receipt(id: string) { return this.steps.get(id)?.receipt; }
  bytes(id: string) { return this.bodies[this.steps.get(id)!.page].bytes; }
  accepts(id: string, receipt: string | undefined, body: Buffer) {
    const entry = this.steps.get(id);
    if (!this.live() || !receipt || entry?.state !== "reserved" || receipt !== entry.receipt) return false;
    const expected = this.bodies[entry.page];
    if (body.length !== expected.bytes || hash(body) !== expected.sha256) return false;
    entry.state = "verified";
    return true;
  }
  finish(id: string) {
    const entry = this.steps.get(id);
    if (!this.live() || entry?.state !== "verified" || !entry.receipt) return this.fail("response");
    entry.state = "delivered";
    this.sent++;
    return true;
  }
}
