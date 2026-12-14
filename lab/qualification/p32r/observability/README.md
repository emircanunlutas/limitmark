# P3.2R campaign observability

| UID | Dashboard |
| --- | --- |
| `p32r-health` | Application and request outcomes |
| `p32r-latency` | Legitimate-user latency and admission |
| `p32r-resources` | Resource utilization and monitoring overhead |
| `p32r-integrity` | Audit and measurement integrity |

## Local setup and access

Use Node 22, Python 3.11+ and Docker Compose. Run commands in this directory. Set `P32R_METRICS_DIR` to a private directory outside the checkout and `P32R_GRAFANA_ADMIN_FILE` to an owner-only file containing a unique generated password. Use an empty metrics directory for a fresh test. The Docker secret initializes the Grafana database. Keep the Grafana data volume and administrative credentials in owner custody.

```powershell
node build-dashboards.mjs --check
python -B -m unittest -v
docker compose --project-name p32r-campaign-observability up -d
docker compose --project-name p32r-campaign-observability exec -T prometheus promtool check config /etc/prometheus/prometheus.yml
python -B verify-viewer.py $env:P32R_GRAFANA_ADMIN_FILE
```

Wait for Grafana `/api/health` before the viewer test. It creates and removes a random local Viewer account, checks that anonymous requests and administrative actions are refused, and queries each provisioned panel as that viewer. For regular use create a dedicated Viewer in the Grafana organization, confirm the user's organization role, and open `http://127.0.0.1:13300`. Only the Grafana host port is published. The role is for trusted viewers with read access to the whole lab Prometheus datasource.

On a separately approved operations host, set `P32R_GRAFANA_PORT=3000` to publish Grafana on that host's `127.0.0.1:3000`. Use an existing authorized administrative SSH path.

```text
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:13300:127.0.0.1:3000 OPS_SSH_ALIAS
```

The operations host runs Grafana and Prometheus. In an approved future private topology write target descriptors outside the checkout and mount the directory as `P32R_TARGETS_DIR`. Each target is an authorized private Node Exporter endpoint with label `role` equal to `sut` or `generator`. Node Exporter listens on the designated private metrics interface with access restricted to the operations host. The included local target uses role `synthetic`. Collect expensive reconciliation, snapshot and transfer activity during cooldown.

## Data conversion

Use separate sampler and closeout filenames in a dedicated textfile directory outside custody evidence. One process writes each file. The sampler converter does a bounded read of the last complete record. The existing guard remains responsible for stop decisions. Run live conversion in a separate low-priority, resource-accounted unit outside the product cgroups.

```text
python -B convert.py sample run-id /private/run/evidence /private/textfile/run-id-sample.prom
python -B convert.py closeout run-id /private/run/evidence /private/textfile/run-id-closeout.prom --reads /private/run/evidence/client/window.jsonl --gateway /private/run/evidence/gateway/gateway.jsonl --reconciliation /private/verified-reconciliation.json
```

Supply the tmpfs gateway copy if the run used tmpfs. Repeat `--reads` and `--browser` for separately recorded windows. Use the accepted `reconcile.py` and `db-compare.py` to generate optional `--reconciliation` and `--db-comparison` inputs. Exit code 2 denotes missing, malformed or incomplete requested measurements. The converter publishes independent valid sources and a source integrity indicator for each requested input. A malformed JSONL record invalidates that closeout source. A gateway event that repeats for one request, belongs to no open authorized request, or repeats a receipt also invalidates the gateway source. The live sampler tolerates one in-flight partial tail and live graphs require a successful source parse, a healthy exporter and a clean textfile scrape. Source time must precede or equal converter time. Both ages must be in [0, 15) seconds at query time and the converter scrape age in [0, 10) seconds. These bounds allow two missed 5-second updates at most. Only a 1 on Current live inputs is positive evidence. A zero or absent series is unavailable. The source_ok metric records parsing alone. Historical imports and closeout metrics cannot authorize live observations.

Optional `--checks` JSON carries `observedAt` (timezone-aware ISO timestamp) and any available evidence for `clockOffsetSeconds` (absolute), `leaseRemainingSeconds`, `observedSpendUsd`, `estimatedSpendUsd`, `fsyncProbeP99Seconds` and `hostIdChanged`. Populate values only from available records. Provider access and watchdog actions remain subject to prospective owner decisions.

Use `--historical` when importing prior evidence. The scrape timestamp is the import time and the age panel uses the original timestamp. Live panels require a fresh source. Retire old textfiles from the scrape directory after verification and preserve them in custody. Prometheus otherwise continues scraping old snapshots as unchanged gauges.

## Measurement interpretation and evidence

- Labels omit paths, visitor aliases, receipts and provider identifiers. A gateway route class requires an exact client receipt join. Other routes remain unknown.
- Gateway queue-to-outcome timing measures requests with both queue entry and terminal gateway evidence. Direct dispatch lacks a queue timestamp. Gateway delivered rate is a descriptive average over the gateway audit span. Client timings include transport.
- The baseline has no gateway fsync timing or authoritative live waiting-queue depth. Sampled ingress in-flight and final gateway queue counts have separate series. System and cgroup device measurements can overlap.
- Prometheus and Node Exporter process CPU and residency, converter CPU and wall time, and Linux peak converter RSS are visible separately from product cgroups. For qualification, use dedicated cgroup or unit measurements for Grafana and the baseline sampler, and compare matching monitoring-on/off windows. Full PID and process start-time attribution remains in raw evidence.
- Preserve the stopped Prometheus data directory with its WAL, or coordinate an owner-controlled snapshot. Keep its web admin API disabled during ordinary operation. Verify a restored copy with the pinned image before custody gates and hash the dashboard definitions separately.

[Grafana provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/) · [Grafana security configuration](https://grafana.com/docs/grafana/latest/setup-grafana/configure-security/) · [Prometheus configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/)

## Live freshness regression check

Run the dashboard generator with --check. Run node test-freshness.mjs and redirect its output to freshness.json outside the checkout. Use promtool test rules on that file with the pinned Prometheus version. The cases evaluate the generated panel queries and verify both suppression and the current-input indicator. A recent scrape cannot make an old source current.
