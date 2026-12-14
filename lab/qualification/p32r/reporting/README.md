# P3.2R experiment summaries and morning reports

Use Python 3.11 or newer. The reporter reads a local evidence inventory and writes to standard output. Supply the expected runs in advance so a run with missing evidence stays visible. Store the private plan and report in evidence custody.

~~~sh
python3 -B lab/qualification/p32r/reporting/report.py experiment PRIVATE_ROOT PRIVATE_PLAN.json
python3 -B lab/qualification/p32r/reporting/report.py morning PRIVATE_ROOT PRIVATE_PLAN.json --format markdown
python3 -B -m unittest discover -s lab/qualification/p32r/reporting -p test_report.py
~~~

The morning command accepts the same plan with multiple runs. It keeps results per environment class and experiment. Call it after evidence collection or from the operator's local reporting schedule. A successful command exit means the report was produced. Automation can evaluate the structured per-run findings. The reporter reads watchdog results and has no process, listener, scheduler, or provider control.

## Plan

This example declares four expected files. Use evidence paths relative to the evidence root with forward slashes. List expected sources so an absent required measurement stays visible. Keep each source in its original format.

~~~json
{
  "schema": "p32r-report-plan-v1",
  "campaignId": "local-rehearsal",
  "runs": [
    {
      "runId": "ordinary-reads",
      "class": "local",
      "sources": {
        "closeout": "ordinary-reads/closeout.json",
        "watchdog": "ordinary-reads/evidence/guard-stop.txt",
        "reconciliation": "ordinary-reads/reconciliation.json"
      },
      "clients": [
        {
          "kind": "read",
          "path": "ordinary-reads/client/reads.jsonl",
          "transport": "loopback",
          "scope": "application"
        }
      ]
    }
  ]
}
~~~

| Plan source | Input |
| --- | --- |
| Client kind `read` | Accepted `reads.mjs` JSONL. The reporter checks the schedule slots and terminal counters, groups outcomes by HTTP status, and reports nearest-rank latency for observed 200 responses without request errors. |
| Client kind `browser` | Accepted `browser.mjs` JSON. The reporter checks the expected initial and returning journeys for each browser context and reports status and failure classes. |
| `watchdog` | The one-line `guard-stop.txt` event from `guard.sh`. For watchdog-only fixtures use an empty `clients` list. |
| `closeout` | Required independent runner or operator record. Format below. Record the actual shutdown result and timestamps at closeout. |
| `reconciliation` | Accepted `reconcile.py` output after receipt and journal verification. Run it on the same client files the plan declares. The reporter requires its client receipt count to equal the receipts in the declared application clients, every client receipt to name a joined chain segment, and every segment to be sealed. Queue-entry to outcome percentiles apply to requests observed entering the gateway queue. `deliveredWithoutClientObservation` may include startup or other independently scoped traffic. |
| `chainStatus` | Accepted continuous chain `status.json`. |
| `sampler` | Accepted `sample.py` JSONL. The reporter derives observed peak CPU cores per product cgroup from counter differences, memory peaks, free-disk minimum, audit-byte growth, and host steal peak where available. |
| `database` | Accepted `db-compare.py` independent comparison after an inquiry block. |
| `gatewayState` | The gateway container's `gate.state.json` (`docker inspect -f '{{json .State}}'`) that `stack.sh` preserves at closeout. The gateway exits 0 only after draining every evidence token and its audit writer. A nonzero exit code (audit latch, acknowledgement deadline with durability unknown, or SIGKILL after the stop timeout), an OOM kill, or a gateway still running makes the run `incomplete`. An abnormal exit also makes termination `abnormal`, whatever the runner's closeout says. Docker death or error and an exit before the requested stop are abnormal even with code zero. A normal gateway needs a stopped, exited container with PID zero, no pause or restart, and a finish time inside the closeout interval on the same host clock. Missing or inconsistent terminal evidence leaves termination unknown unless an abnormal stop is already established. |
| `custody` | Captured output of the custody verifier for the copy checked. The reporter displays that result and the manifest identity. An anchored complete result also needs the run's `package` field, the package directory relative to the evidence root. The reporter then checks the package manifest against the anchored hash, run and export IDs, and requires every report input other than `custody` and `context` to match a preserved file by SHA-256 and size. Each `inputs` entry records the SHA-256 and size that was read. Use the custody verifier to verify bytes and the custody procedure to gate teardown. |
| `context` | Operator-recorded additional evidence with explicit provenance. Format below. |

Set `class` to `local`, `cloud-vm`, or `bare-metal`. A `cloud-vm` or `bare-metal` run is `incomplete` unless it declares `watchdog`, `sampler`, `reconciliation`, `chainStatus`, `custody`, `gatewayState` and at least one client. A `local` run evaluates only the declared files. Set `transport` to `loopback` or `ssh-forward`, and client `scope` to `application` or `reference`. Client latency through a forward is transport-influenced. The gateway queue series and its sample count have their own fields. A zero-size latency sample leaves the percentiles missing. A measured zero is present when its source supports it. JSON `null` and Markdown `missing` denote unavailable measurements. Estimates carry their own provenance and a raw source pointer. A single laboratory window supports a local observation only.

## Closeout and context

Record closeout through the runner that performs the operator's scheduled stop. Preserve the timestamps and closeout separately from `guard-stop.txt`. The guard records `watchdog-signal` for any signal it receives. The reporter calls this a corroborated scheduled signal when the independent record reports a successful scheduled closeout and its shutdown interval overlaps the guard timestamp, allowing for the marker's one-second resolution.

~~~json
{
  "schema": "p32r-closeout-v1",
  "stopRequestedAt": "2026-01-01T00:01:00+00:00",
  "finishedAt": "2026-01-01T00:01:01+00:00",
  "outcome": "normal",
  "exitCode": 0,
  "reason": "scheduled-closeout"
}
~~~

For abnormal closes, record `outcome` as `abnormal` and a stable reason slug. The source files identify product, instrumentation, transport, or infrastructure symptoms where possible. An unexplained signal and client failures without corroborating evidence remain unattributed.

Context metrics use an object with `schema` set to `p32r-context-v1` and a `metrics` array. Each entry supplies `name`, numeric `value`, `unit`, `provenance` (`measured`, `estimate`, or `missing`), and a relative `source`. For example, report a spend projection with `estimate` and a preserved local cost record. For unavailable data use `null` as the value, with an optional evidence pointer.

The `validation` field evaluates evidence and schedule accounting for the files declared in the plan. It reads `incomplete` when expected evidence is absent or unfinished, `invalid` when completed evidence fails consistency checks or shows generator or instrumentation invalidity, and `valid` when those checks pass. When both a gap and an inconsistency occur, `incomplete` retains the invalidating finding in `anomalies`. `termination` is `normal`, `abnormal`, or `unknown`. A measured product stop can be valid evidence and have abnormal termination. Apply the campaign methodology and commissioning gates when interpreting that evidence.
