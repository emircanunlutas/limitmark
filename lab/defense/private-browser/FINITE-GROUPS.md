# Finite private process groups

[The existing browser entry points](README.md) and [document windows](DOCUMENT-WINDOW.md) retain their limits. The separate Linux library [startFiniteWindow](finite-supervisor.ts) takes an explicit [FinitePlan](finite-plan.ts). It has no CLI, network control endpoint, environment switch, traffic generator or deployment permission. It binds only the assigned loopback ports. Its caller must already own the private path, enrollment, build, guest charge ledger, disposable database, evidence volume, expiry and independent stop. Use a single deployment on a pinned volume and exclusive database. A new volume or a second host would create a separate protection domain.

## Layout

A generation has one supervisor and three authority processes. Each group adds four processes.

| Process | Owns |
|---|---|
| Group | One authenticated visitor with one gateway queue, ingress, durable audit, journal and collector |
| Plane | Its PB signing key, its normal L1 and L2 evaluators, sequence and event channel |
| Boundary | Its own PB verification, BA signing key, sequence and event channel |
| Application Guard and Next.js | BA and lineage signature verifications, request binding, handler and event channel |
| Global Plane authority | One JourneyLanes instance for enrollment, admission budgets, credit uses, epochs and fairness |
| Global Boundary authority | All PB replay entries in this generation |
| Global application authority | All BA and lineage replay entries, reserved and settled as an atomic pair |

Each group constructs a separate trust root. Its signer receives the corresponding private key. The replay authorities receive verified identifiers and signed time windows only. The Plane authority sees the projected operation and eligible token. No authority is an HTTP service. All three signature checks run in the appropriate verifier on every admission. No grant is reused.

Each worker confirms its role, generation, number and immutable profile before serving. Commands are sequenced over an inherited descriptor. One outstanding command per pipe and one answer per sequence are allowed. No reconnect or resubmission is available. A worker checks its own time fence both before and after a shared reservation. Uncertain grants and settlements cannot authorize execution. The optional replay I/O threads handle descriptors. A single main thread per role still makes every decision.

## Allocation

Use [finiteProfile](finite-profile.ts) at startup. It freezes the resolved settings. One group is the default. More than one requires the exact aggregate counts in `budget`. One authenticated visitor and credential digest can appear only once. Reconnects use the same group's queue. No request header selects a worker or adjusts an allocation.

| Resource per group | Default |
|---|---:|
| Gateway connections, active, waiting | 48, 12, 16 |
| Waiting per visitor, pipeline per socket | 12, 8 |
| Admission tokens, mTLS sockets | 76, 12 |
| Ingress connections, in flight, read pool | 32, 16, 16 |
| Audit records, bytes, sealed group limit | 88, 32,768, 16 |
| Plane, Boundary and application connections | 512, 512, 256 |
| Plane and Boundary read pools | 16 each |
| Shape and lane evaluation slots | 64 each |
| Queued, unacknowledged and frame events per producer | 4,096, 2,048, 256 |

The shared replay capacity defaults to the existing retention formula. The number of optional I/O threads per replay owner defaults to zero. [Allocation validation](finite-concurrency.ts) computes the token total and enforces audit headroom and socket relationships. Visitor and pipeline bounds may only tighten. There are at most 128 groups and 14,400,000 operations per deployment. Each group can hold up to 120,000 operations. A single group serving only documents can hold up to 1,800,000, enough for a two-minute linear ramp and two-minute plateau at 10,000/s. The input limit alone says nothing about achievable throughput. Connection limits, admission rates, credit, timeouts and per-visitor caps stay unchanged.

The [control pipe](finite-inventory.ts) transfers larger document plans in batches of up to 4,096 entries within the original startup deadline. Each batch has one acknowledgement. Missing or repeated entries, reordered batches, changed bindings or a digest mismatch invalidate preparation. No listener opens during transfer. The supervisor still takes a complete snapshot and enforces deployment-wide uniqueness before startup. Provision memory for both the original inventory and its validated snapshot.

The [document collector](finite-document-collector.ts) validates each completed lifecycle, both proof links and its natural admission before releasing the detailed in-memory record. It keeps every spent nonce, both sets of proof tags, exact event attribution and the journal. Incomplete records are bounded by ingress slots plus all three producers' queue and acknowledgement limits. Duplicate, late or missing evidence invalidates the group. It has no intermediate checkpoint or success result. Final producer and owner counters, durable gateway deliveries, journal hashes and the complete independent join are still required. Inquiry runs retain the full records until FIN.

The [document profile](finite-documents.ts) binds each ticket to a visitor, window, operation, exact page, receipt, size and SHA-256. Only `/` and `/gizlilik` are eligible. Every form release waits for the corresponding enrollment disposition. Form and enrollment are separate observations of the same protected read path. Credited and transaction profiles require actual submissions. They retain the existing admission rates, use limits and database semantics. An attempt rate and a successful mutation rate must be reported separately.

## Durable gateway audit

Each group has one FIFO writer. All families default to `concurrency.auditFlushMs = 0`. The writer starts I/O as soon as the descriptor is free and can still group rows already waiting. To allow more rows to join a batch, set an integer delay from 1 through 5 ms at startup. Set `concurrency.auditGroup = 1` for one write and one sync per row with no batching delay.

With a positive delay, the writer starts one fixed window when the descriptor is free and the first row is waiting. Arrivals cannot restart it. A row arriving at or after the monotonic cutoff goes into the next batch even if the timer callback is delayed. A full group, close request or insufficient time before the oldest acknowledgment deadline starts the write immediately. Event-loop scheduling, prior I/O and storage can take longer than the window. Every row keeps its original deadline from enqueue.

The writer seals a FIFO prefix before writing it. The rows remain charged to the byte and record limits until their own sync succeeds and their acknowledgments are released in order. Later rows require another sync. A failed or short write, sync error, overflow or expired deadline latches failure and rejects all unacknowledged rows. The existing delivery checks, file readback and final reconciliation still apply.

## End of a window

The supervisor verifies the disposable database, acquires an exclusive marker on its pinned volume and requires an empty, quiescent baseline. Every group's window is spent before activation. A competing supervisor cannot use alternative window IDs to multiply the budgets. A preparation failure before activation releases the marker after termination. Existing spend records remain consumed.

After the last client completion, call `close()` and await the result. Admission closes before the group drains its audit, ingress, producers and channels. The groups verify closed file sizes and hashes, join independent counters to every request and publish local summaries. Global reconciliation checks owner snapshots, sequence continuity, both issuances, all three verifications, execution counts and newly committed inquiry IDs. Only the resolved supervisor result represents a successful close. Retain the raw guest and client evidence for an independent end-to-end join.

Use `stop()` or the supplied abort signal for emergency termination. Loss of a peer, heartbeat, authority exchange, evidence, binding or deadline invalidates the generation. An abort after activation starts retains `.finite-active`. Preserve the failed evidence and establish that all workers, listeners and transactions are gone before recovering the volume. Never treat an expired timestamp as proof of shutdown. No window can be resumed.

The application controller must still collect independent process telemetry, enforce the preapproved aggregate rate and duration, verify routing and generator headroom, and stop on external conditions. A successful local FIN alone cannot establish a deployment's capacity.
