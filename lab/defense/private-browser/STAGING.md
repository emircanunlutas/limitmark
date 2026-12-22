# Private staging browser gateway

Run this profile on an isolated engineering host with a fresh instance of the [private browser chain](README.md). Build the accepted product with default build flags and closed intake. Allocate separate ports, TLS credentials, evidence and custody from the operational deployment. Use the existing isolated app-slot topology for a persistent instance.

The browser connects to the HTTPS gateway over an authorized SSH forward. The gateway accepts a unique visitor alias and randomly generated 32-byte base64url password through the browser's HTTP Basic prompt. It forwards bodyless GETs to the fixed loopback ingress with its own mTLS credential. The ingress, Plane, Origin Boundary and guarded app impose the existing release-local scope. Public links in the standard build use native document navigation, which matches this read profile. Use the default link mode for staging. Inter ships as immutable build assets through the same authenticated path as CSS and JavaScript.

## Check browser continuity locally

Run `npm run build`, `npx playwright install chromium`, then `npm run test:private-browser-continuity -- PATH_TO_REPORT.json` from the checkout. The test uses temporary loopback listeners, synthetic TLS credentials and a closed-intake build. Desktop and mobile Chromium exercise links, a page fragment and browser history. The test checks console and network errors, both Inter subsets used by Turkish pages, visitor denial and the application and gateway records behind each browser receipt. Set `BROWSER_EXECUTABLE` to use an installed Chromium-based browser.

## Provision and start

- Bind both ends to IPv4 loopback. Use the same gateway port locally and remotely. The browser certificate must have an IP SAN for `127.0.0.1` and a chain the browser trusts. The ingress certificate needs its own trust chain and IP SAN. Use a staging-only client CA for the ingress and issue the gateway a client-auth certificate.
- Provide `browser.crt`, `browser.key`, `ingress-ca.crt`, `gateway.crt` and `gateway.key` in an owner-only directory. Keep the gateway's client key separate from the ingress server. Give each visitor a separate random password and store a JSON object mapping aliases to their lowercase SHA-256 password digests. Restart with a new audit file to revoke a credential. Basic credentials can remain cached until the browser context closes.
- Run the gateway as an unprivileged process. Restrict access to its TLS and visitor files and to the staging host. Use the existing private SSH route to forward only the gateway port. The app and ingress must have no alternate browser-facing listeners.

```sh
node --import tsx lab/defense/private-browser/staging-gateway.ts 18643 18642 /secure/gateway-tls /secure/visitors.json /secure/new-gate.jsonl
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18643:127.0.0.1:18643 engineering-host
```

Open `https://127.0.0.1:18643/`. Confirm an empty 401 without credentials and a 200 with them. The gateway forces private, no-store on every response and strips validators.

The gateway holds up to 12 active requests through delivery. Validated bodyless GETs can wait in FIFO order for up to 500 ms before dispatch. At most 16 requests wait globally, with up to 12 per visitor and one per socket. Four browsers opening six connections each can fit their initial fan-out without raising the upstream work ceiling. The wait budget covers multiple ordinary service turns and caps added delay under contention. POSTs require an immediate slot. Full queues and expired waits return 503 with `Retry-After: 1`. An abandoned wait ends without an ingress reservation. Each pooled browser connection still authorizes every request.

### Private mTLS pool

Each gateway has one pool for its fixed loopback ingress. It can keep up to 12 idle sockets within its existing mTLS socket allocation (12 by default). Smaller allocations also cap idle retention. The gateway and ingress advertise a five-second keep-alive. The gateway drops idle sockets after four seconds.

Each authenticated socket has two upper bounds, **1,000 requests with ±10% jitter and 60 seconds from the verified TLS handshake**. The ingress draws one integer uniformly from 900 through 1,100 at that handshake. The last permitted request completes with `Connection: close`. Activity never extends the age limit.

When preparing a response at age **55 seconds or later**, the ingress starts draining the socket. The five-second lead exceeds the gateway's four-second idle timeout. A socket last offered for reuse before 55 seconds can time out of the pool before the 60-second cutoff. This avoids racing a gateway read against an unannounced idle close. At 60 seconds the ingress closes any remaining idle socket and rejects new work even if its timer runs late.

Once draining starts, no further request can reserve work on that socket. Admitted requests finish in order under their original eight-second response deadlines. Only the last admitted response signals `Connection: close` so earlier responses cannot strand queued work. If its headers have already gone out, the socket closes after the last write. Once idle or finished writing, the ingress ends its side and allows the peer one second to close before destroying the socket. A late request cannot extend this grace period. The gateway does not retry a request.

In the [12-idle comparison](https://github.com/emircanunlutas/limitmark/pull/133) (run `idle2212-8a78674704`), the pool retired sockets together every 16 waves. Slow reads clustered in the very next wave. In the last 10,000 reads per group, waves 17, 33, 49 and so on accounted for 6.24% of reads but **96.0%** of observations at or above the interval p99 with one group of 12 and **86.6%** with two groups of six (medians of four local windows per layout). This clustering does not establish the cost of the handshakes alone. A higher limit reduces their frequency and independent jitter spreads replacements across waves. The trade-off is more requests on one authenticated channel. The age bound limits that exposure even at low rates.

The old cap of four was a resource bound only. The [original pooling change](https://github.com/emircanunlutas/limitmark/pull/100) records no security threshold at four. Retaining a full wave of 12 avoids reopening up to eight connections on the next wave. The trade-off is up to eight more idle connections per gateway, each holding TLS state, a descriptor at each end and an ingress connection slot. Active request and connection limits stay unchanged.

In an earlier local comparison on `d5c89ed` (run `steady2112-74ef073531`), four matched pairs per layout served 21,000 protected reads per group with a minimal handler and fixed 16-request retirement. Raising only the idle cap from 4 to 12 cut full handshakes from 14,004 to 1,320 in the single group. Median paired service CPU per read fell 17.3% and throughput rose 43.6% with one group of 12. With two groups of six, CPU fell 8.3% and throughput rose 9.3%, but median paired p99 latency rose 0.90 ms. These local results establish no deployment capacity.

Each gateway constructs its own client TLS context once from its fixed ingress CA, certificate and key. Rotate credentials by replacing the gateway. Every new socket performs a full TLS 1.3 handshake without session resumption, verifies the ingress and presents the gateway certificate. The ingress checks authority and authorizes every request before reserving evidence, including on reused sockets. Unfinished exchanges are destroyed on deadline or reset and the pool is destroyed when the gateway closes.

## Observation and custody

The gate JSONL records a generated ID per request, visitor aliases for successful authorization, and the ingress status and receipt where available. `gateway_queued` records a wait entered. `gateway_cancelled` records a wait that ended without dispatch, with `cancellation` set to `connection-closed` when the visitor connection closed or `earlier-response-failed` when an earlier failed response on the same connection is closing it. Expired and refused waits are `gateway_refused` with an `admissionRefusal` reason. Join ingress receipts to finalized chain evidence with `verify.ts`. Delivery events describe the server-side response stream. For a GET the gateway asks for an early receipt over mTLS. Once the Plane opens the record (HTTP 102), ingress can return its reservation (HTTP 103). Neither informational response reaches the browser. A disconnect before final headers then cancels the unfinished GET and records a single `delivery_reset` with that receipt and no final status. The ingress may already have finished writing, so join the receipt to its journal independently. A conflicting final receipt fails closed as `upstream_failure`. Before a reservation is known, or for a POST, the gateway still waits for the ingress outcome or deadline. After final headers, attribution and delivery retain their separate audit records. In all cases the active slot is held until terminal audit acknowledgement. Requests pipelined behind a response already marked to close the connection are skipped. Malformed requests that Node refuses before the handler runs have no gate record. Save browser observations for client-side delivery evidence.

```sh
python3 -B lab/defense/private-browser/staging_observation.py /secure/gate.jsonl --cgroup runtime=/sys/fs/cgroup/PATH
```

The observation command reports cumulative per-file counts with explicit zeros and reads the accepted PR96 cgroup v2 counters for the supplied component directories. Missing counters remain null. Select the correct cgroup for each process using the host's process or container metadata. Shared cgroups give aggregate resource measurements. Take file and sample timestamps into account when comparing snapshots. The gate counts are private staging telemetry.

Stop the gateway before withdrawing the ingress. Archive the closed gate file, browser observations and observation snapshots with a manifest under private operator custody. Use the existing finalized-run custody transfer for the chain journal and summary, with a dedicated staging destination. Retain their original bytes for receipt verification. The gateway journal uses a new owner-only filename and synchronous append with fsync. Loss of audit writes withdraws gateway admission until restart. Choose a bounded run and a dedicated quota for gateway evidence. The gate log does not use the chain's segment sealing protocol.

## Protected customer inquiry profile

Use a separate finite run on a trusted engineering host with synthetic data and a disposable PostgreSQL database. The profile adds the exact same-origin form POST at /api/public-inquiries. It uses the staging visitor credential for customer access, the designated gateway certificate at ingress, local Plane dispatch authentication, and the existing L1 and L2 admission, signed hops and guarded application. Existing read routes remain available. PostgreSQL verifies the disposable database marker at startup. The writer role can insert inquiries, events and pending outbox entries. The operator role can read inquiry details via the existing admin repository.

### Customer review time

The [inquiry credit policy](../../../defense/plane/inquiry-credit.ts) applies only to this finite profile. Within the same running Plane a successfully enrolled form retains its credit through a two-minute review, subject to the three-use limit. Its generation expires at the second rotation after delivery, at most four minutes later. A POST never refreshes it. When membership lapses or the three uses run out, the unverified budget applies. Neither lane can draw from the other. Credit confers no authentication, proof, or right to exceed an admission limit. Restarting the Plane discards the local key and all credits.

The longer window also lets a visitor retain more unused forms. The two keyed Bloom arrays occupy 128 KiB in total. Membership remains probabilistic. The ledger can hold 1,937 first-use records, covering the burst of 16 plus eight admissions per second across 240 seconds with one spare. It refuses a new credited allocation on exhaustion. The read-only profiles and historical measurement settings keep their existing lifetimes.

### Gateway audit group commit

This profile's launcher departs from the original durable-writer contract (CR1 C-1: one append and one fsync per record, no batching). It opts into group commit. The read-only gateway CLI keeps one write and one fsync per record.

- **What is grouped.** When a write starts, up to 16 records already queued, in FIFO order, share one contiguous write and one fsync. There is no collection timer, so a lone record waits no longer than before. Records that arrive after the write starts join a later group. Only one filesystem operation is outstanding at a time, and the 88-record and 32 KiB bounds still count every grouped record until its own acknowledgement.
- **When a record is acknowledged.** Only after the write that contains it and the following fsync have both succeeded. Acknowledgements go out one record at a time, in FIFO order, one microtask apart, and each is checked against that record's own deadline. A gateway continuation therefore runs before the next acknowledgement and still decides on current state. A record whose deadline has passed is never acknowledged, even if its bytes are durable.
- **What a failure does.** A write error, short write, fsync error, deadline, bound or invariant failure latches the writer for good and rejects every record not yet acknowledged, including records the failed group has already made durable. There are no retries. The gateway stays latched until restart and answers 503.
- **What the file proves.** A shared fsync is not an atomic multi-record transaction. After a failure or a process kill, the file can hold several complete records that were never acknowledged, or a torn tail. File contents never prove that a record was acknowledged or authorized. A run counts only with a successful finalizer, a healthy writer, a drain and reconciliation. A failed file is never repaired, truncated or reused, because the writer opens with `wx`.
- **Historical results.** CR1's per-record mechanism, its measurements and its qualification results, including failures, keep their original definitions. Grouping is a new mechanism, not a reinterpretation of them.

### Automated acceptance

With the production build, Chromium and Docker available:

~~~sh
npm run test:private-customer-journey -- NEW_EVIDENCE_DIRECTORY
~~~

The command uses its own loopback listeners, ephemeral certificates and PostgreSQL 17 lab. It removes the database after the run. Set BROWSER_EXECUTABLE to use an installed Chromium-based browser. Run test:private-browser-continuity separately to verify the default closed profile. The GitHub workflow runs both journeys.

The test follows a real browser from the homepage through form validation to submission and confirmation. It verifies retry behavior, a same-token change, an invalid field at the application, duplicate form fields at L1, size and origin checks, anonymous access, customer access to the admin route, and direct access to the Plane, app and ingress. The test checks the operator record and the single database transaction's inquiry, audit event and pending outbox row. Keep journey.json and journal.jsonl together. The report records every observed receipt and the matching gateway events. Its journal digest covers the original bytes. A second run relays the writer's PostgreSQL connection and discards one COMMIT acknowledgement. The visitor sees an unconfirmed result and resends the form. PostgreSQL keeps one inquiry. The run reports the missing transport observation and remains incomplete. The test recovers the committed attribution from a fresh operator process. It also kills the app before and after COMMIT, kills the launcher after COMMIT, restarts the journey, and forces the final outbox insert to roll back.

### Inquiry reconciliation

The protected app records the run ID and a tag from its verified boundary proof in the existing PostgreSQL `inquiry_received` event. The inquiry, event and pending notification commit together with synchronous local WAL commit. The event stores no form fields, submission token, fingerprint or proof. An identical retry confirms the original inquiry and keeps its original attribution.

The app emits `APP_MUTATED` after PostgreSQL acknowledges the COMMIT. The finite launcher still compares newly created inquiry IDs with the journal observations at closeout. A missing, extra or repeated observation keeps the run incomplete. The `unattributed` field in `journey.json` refers to missing `APP_MUTATED` observations. Only one run at a time may use the writer role.

After interruption, stop the writer and use the separate operator session with `LIMITMARK_INQUIRY_OPERATOR_URL` and `TEST_DATABASE_PROOF`. The launcher prints the run ID at startup. With no arguments the recovery command lists committed protected attributions across the disposable database. Supply a run ID to scope the read, and optionally the surviving chain journal from that run.

~~~sh
npm run lab:inquiry-recover
npm run lab:inquiry-recover -- RUN_ID
npm run lab:inquiry-recover -- RUN_ID EVIDENCE_DIRECTORY/journal.jsonl
~~~

The recovery report gives the original inquiry and audit event references, run ID and boundary tag. When a journal is supplied, it lists matching `APP_MUTATED` rows by their existing record IDs and reports unmatched rows, repeated matches and a partial final line. Compare the digest against the journal bytes used for recovery. The comparison is read-only and can be repeated. It does not establish receipt delivery, missing IPC events, or run completeness. Keep the original journals and any closeout summary. Pre-P4.1 entries lack the protected attribution fields and are not listed. A malformed or repeated attribution, or a damaged complete journal line, fails the command instead of producing a partial report. The writer role can insert audit events, so recovered attribution is only as trustworthy as the protected app and its writer credential; a boundary tag can be checked against the boundary's `APP_PROOF_ISSUED` row in the same journal. Recover before discarding the disposable database.

### Manual browser and operator

1. Prepare a fresh database with npm run lab:db:up -- 17 --inquiry PRIVATE_STATE_DIRECTORY. Keep pg17.json in an owner-only directory. Use the generated runtime password for lab_runtime and the operator password for lab_inquiry_operator. The corresponding loopback URLs are postgres://ROLE:PASSWORD@127.0.0.1:55417/limitmark_lab_pg17. Set TEST_DATABASE_PROOF from proofToken in each trusted session. Give the launcher LIMITMARK_INQUIRY_RUNTIME_URL and the separate operator session LIMITMARK_INQUIRY_OPERATOR_URL. Give the visitor only their gateway Basic credentials.
2. Use the TLS and visitor file conventions above. Put the ingress server certificate and key in server.crt and server.key, and its client trust chain in client-ca.crt. The profile pins the leaf in gateway.crt for writes. Use a separate trusted browser profile and forward only the loopback browser port if working remotely.
3. Run npm run lab:customer-journey -- BROWSER_PORT INGRESS_PORT TLS_DIRECTORY VISITOR_DIGESTS NEW_EVIDENCE_DIRECTORY. Open the printed address, authenticate and submit synthetic fields. The launcher closes after five minutes or on Ctrl+C. A finite run can reserve up to 512 chain records.
4. Join the browser's X-LimitMark-Receipt to gateway.jsonl and then to the r-number at the end of the receipt in journal.jsonl. For a new inquiry, its APP_MUTATED row contains inquiryRef in the form inquiry.UUID. Use that UUID with npm run lab:inquiry-detail -- UUID in the operator session. Operator output contains inquiry fields. Keep it separate from request evidence. An identical retry returns confirmation without a second mutation. Check the inquiries section of journey.json. An unattributed inquiry has no inquiryRef in the journal; use its listed UUID.
5. After the launcher stops and the operator finishes, remove the database with npm run lab:db:down -- 17 --inquiry PRIVATE_STATE_DIRECTORY.

The inquiry run has its own evidence summary. The existing read-only verifier still expects zero mutations for the standard profile. The finite journey uses loopback processes on one trusted host, with no notification sender or browser admin routes. Public provider integration and the persistent Unix app slot require separate validation.
