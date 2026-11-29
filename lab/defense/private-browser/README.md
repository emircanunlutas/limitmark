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
