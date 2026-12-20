import { createHash } from "node:crypto";
import { finiteGroupStock, FiniteDocuments, stagedDocuments, type FiniteDocumentPlan } from "./finite-documents";
import { requireFinite, type MemberBoot } from "./finite-plan";
import type { FinitePeer } from "./finite-peer";

export const DOCUMENT_BATCH = 4096;
export type InventoryBatch = {
  type: "inventory"; runId: string; windowId: string; total: number; offset: number;
  rows: FiniteDocumentPlan["operations"];
};
type Init = MemberBoot & { inventorySha256?: string };

/** Keep the same absolute startup deadline. At most one batch in flight on each private control pipe. */
export async function initializeMember(peer: Pick<FinitePeer, "command">, member: MemberBoot, live: () => void) {
  const deadline = performance.now() + 70_000;
  const remaining = () => {
    live();
    const ms = Math.floor(deadline - performance.now());
    requireFinite(ms > 0);
    return ms;
  };
  const { assignment, runId } = member;
  const { documents, windowId, operations: total } = assignment;
  if (!documents || total <= DOCUMENT_BATCH) return peer.command(member, "ready", undefined, remaining());
  const hash = createHash("sha256");
  for (let offset = 0; offset < total; offset += DOCUMENT_BATCH) {
    const rows = documents.operations.slice(offset, offset + DOCUMENT_BATCH);
    const batch: InventoryBatch = { type: "inventory", runId, windowId, total, offset, rows };
    hash.update(JSON.stringify(batch));
    const reply = await peer.command(batch, "indexed", undefined, remaining());
    requireFinite(reply.end === offset + rows.length);
  }
  const init: Init = { ...member, inventorySha256: hash.digest("hex"),
    assignment: { ...assignment, documents: { bodies: documents.bodies, operations: [] } } };
  return peer.command(init, "ready", undefined, remaining());
}

/** An index alone cannot start a group. Require the exact contiguous input and the final manifest binding. */
export function receiveInventory() {
  const hash = createHash("sha256");
  let pending: { runId: string; windowId: string; total: number; index: ReturnType<typeof stagedDocuments> } | undefined;
  let next = 0, closed = false;
  return {
    append(batch: InventoryBatch) {
      requireFinite(!closed);
      closed = true;
      const { runId, windowId, total, rows, offset } = batch;
      requireFinite(batch.type === "inventory" && offset === next && total > DOCUMENT_BATCH && offset < total
        && Array.isArray(rows) && rows.length === Math.min(total - offset, DOCUMENT_BATCH));
      pending ??= { runId, windowId, total, index: stagedDocuments(windowId, runId, total) };
      requireFinite(pending.runId === runId && pending.windowId === windowId && pending.total === total);
      hash.update(JSON.stringify(batch));
      pending.index.append(rows);
      next += rows.length;
      closed = false;
      return next;
    },
    open(member: Init, live: () => void) {
      requireFinite(!closed);
      closed = true;
      const { runId, profile: { family, groups }, assignment, inventorySha256 } = member;
      const { visitor, windowId, documents, operations: total } = assignment;
      requireFinite((family === "documents") === Boolean(documents) && total <= finiteGroupStock(family, groups));
      if (!pending) {
        requireFinite(inventorySha256 === undefined && (!documents || (total <= DOCUMENT_BATCH && documents.operations.length === total)));
        return documents && new FiniteDocuments(documents, visitor, windowId, runId, live, groups);
      }
      requireFinite(documents && Array.isArray(documents.operations) && !documents.operations.length && next === total
        && pending.total === total && pending.runId === runId && pending.windowId === windowId && hash.digest("hex") === inventorySha256);
      const result = pending.index.seal(documents.bodies, visitor, live, groups);
      pending = undefined;
      return result;
    },
  };
}
