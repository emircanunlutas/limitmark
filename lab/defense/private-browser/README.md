# Private browser delivery through the defense chain

This integration serves the built LimitMark read journey from an isolated engineering host to a browser on another machine. The operator uses an already authorized SSH tunnel. Mutual TLS authenticates the browser before it can send an HTTP request to the entry point.

```text
Browser → local SSH forward → HTTPS ingress on host loopback
  → Plane (L1/L2) → Origin Boundary → built Next.js
       └── acknowledged defensive streams → collector journal
```

The ingress accepts bodyless GETs for its exact loopback authority, constructs its own upstream metadata, and forwards to one fixed local Plane. The Plane keeps ownership of route admission. The exact assets of the current build are used at both ends of the chain. The deployment starts the built Next app with intake closed. Any non-GET, framing header or upgrade is refused at ingress. Each run has a five-minute window, bounded concurrent requests, and a 512-record collector cap.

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

The verifier checks the journal hash, record count and observation identities before joining statuses and distinguishing application responses from L1 refusals. It names either decision only when the request's whole Plane, Boundary and application lifecycle has that shape, with no event of another outcome; any other response is reported as `other-plane-response`. The ingress relays exactly the Plane's response header set, so it neither adds nor hides a response policy the chain delivers. The ingress records response completion at the TLS socket. The browser observations establish what the client received. The journal uses run-local identifiers and fixed route categories. Keep the journal and summary together. The checksum detects changes to the journal relative to its summary. The run remains engineering evidence for the read journey, with SSH access, local process isolation, and operator custody of keys and evidence as its trust boundaries.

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

Each worker accepts one launch and waits up to 60 seconds for connection. App exit propagates to the supervisor. Loss of the supervising connection stops the app. Use a new private directory and fresh run keys on restart. The three-argument command above remains the single-host deployment. Both paths retain the existing read-only ingress contract.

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
for mode in shared-net app-term supervisor-loss legacy; do
    bash tests/private-app-slot.sh "lm-app-slot:$sha" "../slot-$mode" "$mode"
done
```

The checks use a fresh directory for each result and remove their containers and run volumes on exit. The read test saves the client observations, reconciled decisions, journal, summary and isolation observations. The app-loss test kills the app container after two responses and checks that the run is incomplete. The shared-net test intentionally places both processes in one network namespace and requires startup rejection before ingress is ready. This topology shares a kernel and a trusted Docker operator. Deployment across independent machines requires another transport.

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
