import { requiredLedgerCapacity } from "../core/lanes";
import type { L2Params } from "./l2-protocol";

// Only the finite, authenticated inquiry chain uses this policy. The lifetime
// starts on delivery. A genuine form survives a two-minute review, then
// ages out on the second generation boundary (at most four minutes).
const epochMs = 120_000;
const credited = Object.freeze({ capacity: 16, refillPerSecond: 8 });

export const PRIVATE_INQUIRY_L2: L2Params = Object.freeze({
  // A 60x longer generation needs at least 60x the bits at the same render
  // rate. Round up to a power of two. Both arrays together use 128 KiB.
  filterBits: 2 ** 19,
  filterHashes: 7,
  epochMs,
  credited,
  unverified: Object.freeze({ capacity: 3, refillPerSecond: 1 }),
  maxUses: 3,
  // Cover the entire two-generation admission bound, even if the upstream
  // request limit fails. The ledger allocates only on first credited use.
  ledgerCapacity: requiredLedgerCapacity(credited.capacity, credited.refillPerSecond, epochMs),
  stage: Object.freeze({ timeoutMs: 50, maxConcurrent: 64 }),
});
