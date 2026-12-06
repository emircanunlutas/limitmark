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

## Observation and custody

The gate JSONL records a generated ID per request, visitor aliases for successful authorization, and the ingress status and receipt where available. A 401 from the gate has no ingress receipt. A downstream status alone cannot identify its refusal stage. Join receipt-bearing outcomes to finalized chain evidence with `verify.ts`. Delivery events describe the server-side response stream. A visitor who leaves before the ingress answers keeps its admission slot until the ingress outcome is known, so the receipt is recorded with a `delivery_reset`. Requests pipelined behind a response that ends the connection are neither decided, forwarded nor audited, and malformed requests that Node refuses before the handler runs have no gate record. Save browser observations for client-side delivery evidence.

```sh
python3 -B lab/defense/private-browser/staging_observation.py /secure/gate.jsonl --cgroup runtime=/sys/fs/cgroup/PATH
```

The observation command reports cumulative per-file counts with explicit zeros and reads the accepted PR96 cgroup v2 counters for the supplied component directories. Missing counters remain null. Select the correct cgroup for each process using the host's process or container metadata. Shared cgroups give aggregate resource measurements. Take file and sample timestamps into account when comparing snapshots. The gate counts are private staging telemetry.

Stop the gateway before withdrawing the ingress. Archive the closed gate file, browser observations and observation snapshots with a manifest under private operator custody. Use the existing finalized-run custody transfer for the chain journal and summary, with a dedicated staging destination. Retain their original bytes for receipt verification. The gateway journal uses a new owner-only filename and synchronous append with fsync. Loss of audit writes withdraws gateway admission until restart. Choose a bounded run and a dedicated quota for gateway evidence. The gate log does not use the chain's segment sealing protocol.
