# Private browser delivery through the defense chain

This integration serves the built LimitMark read journey from an isolated engineering host to a browser on another machine. The operator uses an already authorized SSH tunnel. Mutual TLS authenticates the browser before it can send an HTTP request to the entry point.

```text
Browser → local SSH forward → HTTPS ingress on host loopback
  → Plane (L1/L2) → Origin Boundary → built Next.js
       └── acknowledged defensive streams → collector journal
```

The ingress accepts bodyless GETs for its exact loopback authority, constructs its own upstream metadata, and forwards to one fixed local Plane. The Plane makes the initial route and lane decisions. The Boundary authenticates the request and checks the signed method and exact target against its local read-only scope before issuing an app proof. An authenticated out-of-scope request receives an empty 403 without contacting the app. The scope is set at startup from the fixed document list and the validated assets of the release. The app still derives its assets from its own build and checks its route scope before invoking Next.js. The deployment starts with intake closed. Any non-GET, framing header or upgrade is refused at ingress. Each finite run has a five-minute window, bounded concurrent requests, and a 512-record collector cap. When no collector record can be reserved, the ingress answers an empty 503 before the Plane and counts it as an `evidenceRefusals` edge refusal, separately from `busyRefusals` (closing, in-flight or connection limits). For continuous operation, see [Run continuously with segmented evidence](#run-continuously-with-segmented-evidence).

## Private read ownership and trust

Each private GET owns one unfinished upstream request per hop. Losing the downstream response cancels that request through the ingress, Plane and Boundary. The socket becomes reusable only after a complete bounded response. A cancellation racing completion cannot recall bytes already sent or undo a committed inquiry. The app waits for its handler, including any transaction callback, before emitting its terminal event. Finite closeout drains senders before receivers. Continuous checkpoints retain the producer fence.

A full private read pool returns 503. Plane records `EGRESS_FAILED` with `busy` after PB issuance. Boundary records `ob.read_pool_full` with the verified hop and PB tag before admission and BA issuance. A missing app receipt is excused for this Boundary refusal only with the matching proof, ordered refusal, consistent status and no downstream activity. A Boundary BA signing failure remains anomalous. A Plane PB signing failure remains an explicit `EGRESS_FAILED` with its failure stage, never a pool refusal. Neither failure is retried.

PB and BA bind requests. Responses rely on the trusted producers, isolated local transports and HTTP/1.1 framing with one outstanding exchange per upstream connection. An upstream that intentionally supplies a well-framed unsolicited response after reassignment could substitute bytes. The trusted app can already choose the content of each render. No visitor credentials, cookies or per-visitor connection state are passed to the app. Form submission tokens are per render. Private POSTs on the signed hops use one-shot transport. Reassess response authentication before introducing an untrusted peer or personalized pooled reads.

## Start and connect

1. On the isolated engineering host, use a clean, credential-free Git checkout. Install locked dependencies with `npm ci` and run `npm run build` there with the default build flags. Use the same checkout for the commands below.
2. Outside the checkout, provision a short-lived server certificate with an IP SAN of `127.0.0.1` and the server-auth purpose. Put it and its key in the host TLS directory as `server.crt` and `server.key`. Put the public, dedicated run CA for client verification there as `client-ca.crt`. Issue a client-auth certificate from that CA and keep the client key and CA signing key off the host. Configure the client to trust the server's issuing CA.
3. Start the host program with unused port and a new evidence directory. Keep it out of the SSH session's hangup, for example with `setsid` or a terminal multiplexer: SIGHUP ends it without a summary. Open the SSH forward with the **same port** on the client and server ends.

```sh
node --import tsx lab/defense/private-browser/run.ts 18443 /secure/run-tls /secure/new-run-evidence
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18443:127.0.0.1:18443 engineering-host
```

4. Open `https://127.0.0.1:18443/` in a fresh browser context with the client certificate so cached responses from an earlier run cannot supply stale receipts. Observe the homepage, an immutable stylesheet and the privacy page or closed intake. Use the network panel to record each selected response's status and `X-LimitMark-Receipt`. A GET of the excluded `/admin` route is an attribution control. TLS and HTTP entry-point refusals have aggregate counters and no Plane receipt.
5. Send SIGINT or SIGTERM to the host process ID alone once the client is done, for example `kill -INT <pid>`. A terminal Ctrl-C signals the whole process group: the defensive children exit first and the run is recorded as incomplete. Stop the forward. The host stops ingress, drains all three defensive streams and writes a journal plus `summary.json`. A run with missing evidence or anomalous accounting returns a failure status. Copy the evidence directory to the verifier and supply the observations as a JSON array of objects with `receipt` and `status` fields.

```sh
node --import tsx lab/defense/private-browser/verify.ts /secure/run-evidence /secure/client-observations.json
```

The verifier checks the journal's hash, size and line count against its summary. The summary must claim a complete record finalized by process exit for a finite run or an established producer fence for a continuous segment. The verifier then joins client statuses to application responses, L1 refusals or authenticated Boundary scope refusals. A scope refusal requires the Boundary's refusal to match the Plane's hop and proof tag, a consistent 403 and an empty application stream. Responses outside these lifecycle shapes are reported as `other-plane-response`. The ingress relays the Plane's response header set and records response completion at the TLS socket. Browser observations establish what the client received. The journal uses run-local identifiers and fixed route categories. Keep the journal and summary together. SSH access, local process isolation, and operator custody of keys and evidence define the trust boundaries.

## Isolate the guarded application on Linux

The optional fourth runner argument is an absolute directory for a one-use Unix socket. Start the application worker first. Give the worker and supervisor separate PID, mount and network namespaces on the same Linux kernel. Mount a fresh service-UID-owned directory (0700) at both ends, read-only at the supervisor. Use the same immutable build in both containers. The app worker needs only loopback, the run directory and writable temporary storage. Put the ingress TLS files and evidence directory exclusively on the supervisor side.

```text
Entry container                                App container (loopback only)
mTLS ingress → Plane → Origin Boundary ───────→ guarded Next.js
                       TCP to local listener    accepts on private Unix socket
collector ←──────────────────────────────────── app events over inherited IPC
```

The supervisor owns a loopback TCP relay that streams bytes to a fixed filesystem Unix socket created by the guarded app. The relay pins the socket inode before serving. Only the connected Unix IPC stream crosses the launch socket via SCM_RIGHTS. The worker checks the channel family, type, peer UID on the launch connection, release identity and namespace cookie. It closes and unlinks the launch listener after accepting one connection. The app inherits the IPC stream and opens its own Unix HTTP listener. Trust rests on the operator's exclusive mount, service UID and image custody. The checkout exchange detects deployment mistakes. Request identity still comes from Plane and Boundary signatures, and the app receives only verification keys. Its sequence numbers, acknowledgements, counters and drain result travel directly to the collector.

```sh
# App container
python3 lab/defense/private-browser/app-slot.py serve /slot
# Supervisor container, once /slot/app-slot.sock exists
node --import tsx lab/defense/private-browser/run.ts 18443 /tls /out/run /slot
```

Each worker accepts one launch and waits up to 60 seconds for connection. App exit propagates to the supervisor. Loss of the supervising connection stops the app. Use a new private directory and fresh run keys on restart. A worker killed without cleanup (SIGKILL, an OOM kill or a host reset) while it waits leaves its `app-slot.sock` in the directory, so the next start takes an exclusive lock on the run directory and, only while holding it, removes a leftover that is a socket of the service UID with no listener in the network namespace. A second worker on a directory that another worker holds, a leftover that is not a socket, and a socket that something listens on are refused with an error and left untouched. The lock is released by the kernel when its holder exits, so a restart policy recovers by itself. A worker that predates this behaviour holds no lock; never run one beside a current worker on the same directory. Stop the old container first. The three-argument command above remains the single-host deployment. Both paths retain the existing read-only ingress contract.

### Reproduce the container integration

From the candidate repository in Bash with Docker, Git and Node available, build from a new shallow checkout so the image contains only committed source and the one release's Git metadata. The build installs the locked dependencies. All verification containers run without external network access or published ports.

```sh
sha=$(git rev-parse HEAD)
context=$(mktemp -d)
git -C "$context" init -q
git -C "$context" fetch --depth=1 --no-tags "$PWD" "$sha"
git -C "$context" checkout -q --detach FETCH_HEAD
docker build -f "$context/lab/defense/private-browser/Dockerfile" -t "lm-app-slot:$sha" "$context"

bash tests/private-app-slot.sh "lm-app-slot:$sha" ../slot-read read
bash tests/private-app-slot.sh "lm-app-slot:$sha" ../slot-loss app-loss
for mode in shared-net app-term supervisor-loss stale-slot legacy; do
    bash tests/private-app-slot.sh "lm-app-slot:$sha" "../slot-$mode" "$mode"
done
```

The checks use a fresh directory for each result and remove their containers and run volumes on exit. The read test saves the client observations, reconciled decisions, journal, summary and isolation observations. The app-loss test kills the app container after two responses and checks that the run is incomplete. The shared-net test intentionally places both processes in one network namespace and requires startup rejection before ingress is ready. The stale-slot test kills the waiting app container with SIGKILL, requires its endpoint to remain in the volume, starts the same container again, requires it to listen once more without any change to the directory, and then takes the read path. This topology shares a kernel and a trusted Docker operator. Deployment across independent machines requires another transport.

## Deposit a finalized run on a second Linux machine

The collector host can send a completed summary and journal to a private evidence custodian using OpenSSH and Python 3. Provision a dedicated receiver account and a mode-0700 store on a local filesystem with hard-link and directory-fsync support. Install the receiver script outside the store. Pin the receiver host key from a trusted management channel. Give the sender a dedicated SSH identity and configure its host alias with IdentitiesOnly and the pinned known-hosts file.

Scope the account's authorized key to the sender's private address and this forced command (substitute deployment paths and the public key).

```text
from="SENDER_PRIVATE_IP",restrict,command="/usr/bin/python3 -I /opt/limitmark/deposit.py receive /private/store" ssh-ed25519 PUBLIC_KEY
```

On the collector, run the following after the normal private-browser runner finalizes.

```sh
python3 lab/defense/private-browser/deposit.py send /private/run custodian-alias
```

The receiver reads the summary once as strict UTF-8 JSON, refusing duplicate keys, non-finite numbers and non-integer counts, and checks the journal length, line count and digest against it. It atomically links the completed bundle under the canonical run UUID, syncs the directory and returns the bundle digest over the authenticated session. Repeat the command after an uncertain delivery. Identical bytes get the same receipt. A different bundle for an occupied UUID fails. Each bundle starts with a four-byte big-endian summary length followed by the original summary and journal bytes. Store browser observations separately for reconciliation. The custodian trusts the sender's claims about events and completion. Store administrators retain write access. Set retention and storage quotas appropriate to the deployment.

## Run continuously with segmented evidence

`run.ts` stays the finite verification run: one process lifetime, one journal, one exhaustive summary. An operational wrapper that restarts it every five minutes has an availability gap, new keys and cold processes at every rotation, and it refuses every request after the 512th record of a window. `continuous.ts` starts the same ingress, Plane, Boundary and guarded app (`chain.ts`, shared with `run.ts`) once and keeps them running. It records evidence in consecutive segments instead.

```sh
# App container, as above
python3 lab/defense/private-browser/app-slot.py serve /slot
# Supervisor container; EVIDENCE_ROOT is an existing directory owned by the service UID, kept across restarts
node --import tsx lab/defense/private-browser/continuous.ts 18443 /tls /evidence /slot
```

Exact open document and build-asset GETs that cannot enroll journey credit get their Layer 2 decision directly from the release-local classifier. They do not wait for the stateful Layer 2 evaluator or take one of its slots. The form document still uses the evaluator and retains its existing degraded-read and enrollment rules. The finite verifier also keeps its existing evaluator path. Every request still requires Layer 1 and evidence admission, and authorized reads still traverse the Boundary and the guarded app with fresh proofs. There is no cached decision or remote policy lease.

Each sealed summary includes `continuous.readContinuity`, an advisory sample of cumulative Plane counters at the checkpoint. The counters distinguish local open reads from evaluator traffic, sheds and errors. Requests using the evaluator still record their individual Layer 2 decisions and any degradation in the journal. A null advisory means unavailable observation. The counters cover the Plane lifetime and a checkpoint can include work for the next segment, so use the journal to assign outcomes to a segment. Neither the counters nor a period without evaluator traffic establishes evaluator health.

### Evidence segments

Each segment is an ordinary `private-browser-v1` directory under `EVIDENCE_ROOT/segments/<UTC open time>-<runtime>-<sequence>/` with `journal.jsonl` and, once sealed, `summary.json`. It has its own `runId`, so receipts (`<segment runId>.<rid>`) and the custodian (`deposit.py`) work unchanged; `verify.ts` joins a segment's receipts only when its completeness is final. The summary adds `continuous`: the runtime's `runId`, the segment sequence, the previous segment's `runId`, the open, admission-close and seal times, the checkpoint attempts, the verifiers' clock-step readings and the segment limits. It also adds `finality`: the contract (`producer-fence-v1`), whether finality was established, the fenced segment, the fence attempts, what the ingress and each producer still had in progress at the last fence, the arrivals each producer refused because their segment was already fenced, and the post-seal rows. Missing links in the chain show where a segment was not deposited.

- **Admission.** Every request the ingress forwards has exactly one record, in the segment that was open when it arrived, and a correlation id that carries that segment's number. Without an open segment the ingress refuses with an empty 503 (`evidenceRefusals`) before the Plane. No request is forwarded unrecorded.
- **Closing admission.** A segment closes after `--segment-seconds` (300; a segment that recorded nothing stays open), when the next request would exceed `--segment-records` (1024) or the 6 MiB soft journal size (8 MiB is the collector's hard cap), when the evidence store reaches its bound, or at shutdown. A new segment opens at once. If two closed segments are still waiting to be sealed, the runtime refuses requests until one is sealed (`segment-backpressure`).
- **Sealing and producer finality.** Segments are sealed one at a time, in order. The runtime waits for the segment's requests to complete at the ingress (at most 10 s, more than the ingress's 8 s deadline). It then FENCES the segment at the Plane, the Boundary and the app with a FIN that carries the fence; the processes keep serving. At the instant a process handles the fence it starts refusing, before any processing and without any event, every later arrival of a request of that segment or an earlier one (a delayed or duplicated delivery). In the same instant it reports how many of the segment's requests it is still processing, and captures its event channel's delivery target (`drainTarget`: last sequence number, drops, and the cumulative acknowledgement that covers every earlier event). Its fenced drain then completes once that target is acknowledged, even while later events keep flowing; the router independently checks that it has itself received the target, so a premature or inconsistent answer is channel loss. The unfenced FIN of final shutdown and the finite run keep the strict drain (nothing queued or unacknowledged). An acknowledgement proves delivery to the router, not durable storage. The fence is retried every 250 ms for up to 10 s while anything of the segment is in progress. **Finality** is established when every process answered this exact fence (segment and attempt id) with nothing in progress and a drained queue, and the ingress has nothing of the segment in flight. From then on no event can be attributed to a request of the segment under the contract (`defense/core/finality.ts`, `producer-fence-v1`). A segment whose finality cannot be established in time is sealed with `producer_not_final` and is never complete. A missing, stale, mismatched or overflowed finality report, a missing or failed checkpoint, exhausted drain retries, or inconsistent counters marks every live segment incomplete and stops admission synchronously. The runtime exits for supervisor recovery; it never reuses a timed-out, uncorrelated FIN. Lifecycle validation follows the final journal flush, including faults received during that write. The summary, including its `finality` record, is written atomically.
- **Stream integrity.** The streams outlive segments, so the runtime checks them. A sequence gap, a reported drop or a process exit is recorded in every segment live at that moment. The same applies to a checkpoint whose counters disagree with what was received, because the lost event cannot be placed more precisely. An anomaly that occurs while no segment is live goes to the next segment. An event for an in-progress request of an earlier segment that was sealed WITHOUT finality is expected: it is journaled in the live segment as a post-seal row (no `rid`, so it is never joined to a receipt) and counted in its `finality.postSeal`. An event attributed to a request of a FINAL segment breaks the contract: it is a `finality_violation` in every live segment, the violated segment gets a `finality-violation.json` marker when it is still on disk and is listed in `status.json`, and the runtime stops.
- **Completeness.** `complete` is true only when finality was established, the segment was not ended by a process exit, every checkpoint drained, no state mutation was counted, the segment recorded at least one request, and it has zero anomalies. A segment can also be incomplete (anomalies, no finality or a failed checkpoint), empty (no request and no anomaly, only at shutdown or a storage suspension), unfinalized (still being written), or abandoned (no summary from a runtime that is gone, for example after SIGKILL).

**Finality and its limits.** The fence closes the gap a queue drain left open: after a Plane egress failure, the Boundary and the app could still admit and execute a request whose segment was already sealed as complete (reproduced with the real processes). They now refuse it unprocessed. The guarantee holds for the processes of one runtime under the trust model below: the producers implement the contract, the collector host and its process isolation are trusted, and IPC is ordered and reliable while connected. It does not hold against a compromised producer or host administrator. A violation of the contract is detected, recorded and fails the runtime closed, but it cannot retract a copy that custody already stored: the custodian is a byte store, and the violated segment is identified by the runtime's status, its marker and monitoring. `verify.ts` refuses a segment directory that carries the marker (`finality-violated`). Segments written before this contract claim completeness without a finality record; `verify.ts` reports them as `complete-unfenced` (bytes verified, completeness unresolved) and never joins them, and retention holds them as `unresolved`.

### Resource boundaries and failure behaviour

| Boundary | Default | Option | At the boundary |
|---|---|---|---|
| Segment admission time | 300 s | `--segment-seconds` (10–3600) | next segment opens |
| Records per segment | 1024 | `--segment-records` (16–4096) | next segment opens |
| Journal per segment | 6 MiB soft, 8 MiB hard | — | next segment opens; hard cap overflow makes it incomplete |
| Closed segments awaiting seal | 2 | — | requests refused (`segment-backpressure`) |
| Evidence store bytes (all `segments/`) | 1015 MiB | `--store-mib` | admission suspended (`evidence-storage`) |
| Evidence store segments | 4032 | `--store-segments` | admission suspended |
| Free space on the store filesystem | 5120 MiB | `--min-free-mib` | admission suspended |
| Ingress concurrency | 16 in flight, 32 connections | — | `busyRefusals` (503 or dropped connection) |
| [Ingress connection reuse](STAGING.md#private-mtls-pool) | 1,000 requests ±10% per socket or 60 s from the verified TLS handshake, whichever comes first | — | Signal close on replies from 55 s. Drain admitted requests under their existing 8 s deadlines, then bound the wait for peer closure to 1 s. |

The store is checked every 5 s. Removed entries are skipped during a scan; unreadable entries fail the scan and suspend admission rather than undercounting evidence. While admission is suspended, the processes keep running, the refusals are counted, and admission resumes on its own once every bound is met again. The runtime never deletes evidence. If a defensive process exits, or a summary cannot be written, the runtime stops: it closes the ingress, seals what it has as `service-exited` (never complete) and exits 1, so the supervisor starts a fresh runtime with new keys and a new runtime id. There is no in-process restart of a defensive process. SIGTERM or SIGINT seals every segment as `operator` and exits 0 if finalization succeeds; a failure during operator shutdown escalates the exit to 1. A usage error exits 64; a runtime that cannot start exits 70.

The hop keys and replay fences live for the whole runtime instead of one five-minute window. Proof lifetimes, replay retention and L2 epochs are unchanged and bounded by time, not by uptime. Keys remain in their owning processes and authenticated startup IPC; no key is written to evidence, environment or command arguments. A longer runtime extends exposure if a signing process is compromised, so this profile still trusts the private collector host and its process isolation. A wall/monotonic clock offset change above 250 ms latches `ob.clock_step` at both hop verifiers: subsequent proofs are refused until an operator or component-failure restart creates fresh verifier state and keys. Merely restoring wall time does not clear the fault. This prevents old proofs becoming valid again after monotonic replay retention expires; it adds no scheduled restart.

### Live status

`EVIDENCE_ROOT/status.json` (schema `private-browser-continuous-status-v1`) is rewritten every 5 s and at every segment event. It reports the runtime identity and state, the admission state and suspension reason, the cumulative ingress counts (`admitted`, `httpRefusals`, `busyRefusals`, `evidenceRefusals`, `tlsErrors`, `inFlight`), the open and closed segments, the last sealed segment, segment totals by outcome, refusal totals by cause (`suspended`, `backpressure`, `ledger`), stream counters, and store usage, verdict and limits. It is an operational view, not evidence. Only sealed summaries and their journals are evidence.

Store admission requires an observation younger than 10 seconds, measured on the monotonic clock from the beginning of traversal and including the free-space check. The runtime still starts an uncached scan every five seconds, on a schedule anchored at the first scan's start. An update that finds the single scan slot busy is deferred until the slot frees, never dropped or overlapped, so scans are never more frequent than every five seconds. An observation is therefore replaced before it expires only while a scan plus its scheduling delay takes under five seconds. An expired observation suspends new admission with `store-stale`, including across rotation. Every suspension seals the open segment; a segment that recorded nothing is held by retention as `empty` and counts against the store bound until an operator acts. The listener waits up to one freshness window for its first observation and refuses requests while the store cannot be measured. A failed scan reports `store-unreadable`. A scan that takes the full freshness window cannot authorize admission and occupies the only scan slot until it settles. A subsequent fresh, under-limit result resumes admission without restarting the defensive chain. A permanently blocked operation can leave admission suspended indefinitely.

The status file reports `observation` (`missing`, `current`, `stale`, `unavailable`), monotonic `ageMs`, scan state (`idle`, `running`, `overdue`), `scanAgeMs` and `maxAgeMs`. Ages are null without a corresponding observation or active scan. Counters are present only for a current observation. During recovery, a running scan alongside a stale or unavailable observation leaves admission suspended until the scan returns an eligible result. Use the existing `updatedAt` timestamp to check the freshness of the status file itself.

### Custody and local retention

`retention.py` runs as root on the collector host, outside the runtime container:

```sh
python3 -I lab/defense/private-browser/retention.py /var/lib/EVIDENCE_ROOT --inventory /var/lib/metrics/inventory.json \
    --deposit custodian-alias --account sender-user
```

One pass classifies every segment and deposits complete ones, oldest first, through `deposit.py send` as the sender account. Authoritative receipts, the custody index, prune intents and lock live in the host-only sibling `EVIDENCE_ROOT.retention` (or `--state`), outside the runtime container's writable mount. State directories require operator ownership, mode 0700, and trusted ancestry; the inventory also requires a trusted host parent. Segment inputs are pinned and opened without following file symlinks. Legacy per-segment `custody.json` files never authorize deletion: an authenticated, idempotent redeposit must acquire the receipt into host-only state. Historical files are preserved.

When `segments/` exceeds 768 MiB or 3072 directories, the pass deletes the oldest deposited segments down to 512 MiB and 2048, but only those whose authoritative receipt still matches the local bytes at pruning. It persists an fsynced `.prune-intents/` transaction containing the original file hashes in host-only state, then appends the identity and receipt digest once to its `custody-index.jsonl` (fsynced) before deleting. An interrupted deletion resumes from that intent without duplicate index entries; any changed or unexpected remaining file is preserved as `prune_pending` for operator inspection. Index reads have bounded line buffers, and a torn final append is repaired before retrying. Concurrent passes are refused by a host file lock. Deletion authority requires a FINAL completeness claim: a continuous segment needs an established producer-fence record for its own segment. A continuous segment that claims completeness without one (written before the fence contract) is `unresolved`, and a segment carrying the runtime's `finality-violation.json` marker is `finality_violated`; both are held, never deposited and never pruned, whatever receipt exists. A prune intent records the finality its deletion rested on; an intent without it is never resumed and stays `prune_pending`. The marker lives in the runtime-writable mount, so it can only add holds, never authorize a deletion. Undeposited, incomplete, empty, unfinalized, abandoned, unresolved, violated and mismatched segments are never deleted. A summary-free segment is classified as unfinalized only while its matching runtime status is no more than 20 seconds old; stale status causes an abandoned classification, without deletion. These segments count against the runtime's store bound, so persistent custody failure ends in refused requests rather than lost evidence. The inventory JSON is for the host sampler. Local host administrators remain trusted.

### Reproduce the continuous container integration

`tests/private-continuous.sh` runs the same container topology as `tests/private-app-slot.sh` with 15-second segments. `continuity` reads `/` and `/admin` across several segment boundaries, then stops with SIGTERM. It requires the same app container throughout, every segment sealed complete, final for its own fence and chained, and every receipt reconciled by `verify.ts`. The real-producer finality scenarios (late delivery to the Boundary and to the app, a duplicate delivery to the Plane, rotations with unchanged processes) run with `node --import tsx --test tests/private-continuous-finality.integration.ts` against a production build. `app-loss` kills the app and requires an incomplete `service-exited` segment and exit status 1. `storage` starts one segment below the store's segment bound, requires evidence refusals once it is reached, and requires admission to resume after directories are removed.

```sh
for mode in continuity app-loss storage seal-failure; do
    bash tests/private-continuous.sh "lm-app-slot:$sha" "../continuous-$mode" "$mode"
done
```

Segment evidence is engineering evidence of what this deployment recorded. It is not a capacity measurement, and the ingress limits above are not product capacity.
