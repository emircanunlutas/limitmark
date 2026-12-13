# P3.2R independent preparation acceptance

Date: 2026-12-12. Reviewer: Claude. The implementer's packet is in [`handover/codex/p32r-bare-metal/`](../../codex/p32r-bare-metal/), and its tools are in [`lab/qualification/p32r/`](../../../lab/qualification/p32r/).

**Verdict: accepted after bounded corrections.** The first commit on this branch imports Codex's packet unchanged. Each correction below is a separate commit.

This file is the sanitized summary. Raw evidence (run archives, logs, the host inventory and per-run manifests) stays in owner custody and is not committed. It covers 15 rehearsal runs, all secret-scanned with 0 hits and all with verified byte manifests.

## Baseline and provenance checks

- **Baseline:** master `d74e2c044773603417f735eaa6f58be43cff5a85` (tree `846a8972c4db730dba85937bc04fab26ed673eae`), with post-merge CI run 48967638823 green. Re-verified on GitHub.
- **Packet integrity:** all 136 evidence files and all 19 tools match their manifests.
- **Image archives:** both match their recorded SHA-256.
- **Images:** three were checked: accepted `d74e2c04`, pre-PR101 `8edd373f` and pre-PR100 `3c1adafe`. In each:
  - HEAD commit and tree match;
  - the work tree and index are clean, with no untracked files;
  - it is a shallow single-commit clone with no remote;
  - Node is v22.23.3, the user is `node` (UID 1000), and the base image is pinned by digest.
- **Startup 502s:** a harness sequencing issue. Load began before the ingress was listening, because the anonymous 401 the harness waited for does not depend on the upstream. The authenticated-canary readiness check fixes it and held in every rehearsal startup.

## Corrections

| # | Severity | Defect, demonstrated with the original tools | Correction, re-run with the corrected tools |
| --- | --- | --- | --- |
| F1 | High | With components hung, systemd's default 90 s `TimeoutStopSec` SIGKILLed the guard's stop. The app was left running and the tmpfs audit was not archived. | `TimeoutStopSec=300`, plus a container stop timeout of 45 s. A full stop now takes 96 s. |
| F2 | High | The guard had no ordering against `docker.service`. On host shutdown the guard's stop failed, containers were left behind, and the tmpfs gateway audit was lost. | `After=docker.service`. The audit is archived and the containers removed; nothing restarts after boot. |
| F3 | High | Containers run as `1000:1000` and own the run's keys and evidence. The RUNBOOK's forwarding account was the first host account, so it got UID 1000. | `up` refuses while host UID or GID 1000 exists. The forwarding account becomes a system user. |
| F4 | Medium | Closing the generator's terminal killed the client with no end row. | SIGHUP writes an `operator-hangup` end row. Generator phases also run as bounded transient units. |
| F5 | Medium | The METHOD stop rules were not enforced: wrong credentials ran silently, and sustained refusals did not stop. | `unexpected-status` and `sustained-refusal` rules. Overload plans declare `"overload": true`. |
| F6 | Medium | The rate cap of 200 blocked METHOD's 1.3× reference check above about 153 requests/s. | Cap raised to 300. This is a harness limit, not a capacity figure. |
| F7 | Low | The canary receipt was not recorded, so segment 1 could not be verified, and one transport error aborted startup. | Receipt recorded and retried. Segment 1 now verifies. |
| F8 | Low | A sampler crash left an empty guard reason. | Guard records `watchdog-error`. |

## Rehearsal

The rehearsal ran on a disposable Ubuntu 24.04.5 under WSL2 with systemd, using the accepted image and Codex's restricted forward. The generator ran in a separate network namespace under its own account. The scripts are in [`rehearsal/`](rehearsal/); numbering follows execution order, and superseded attempts are kept.

**Passed:**
- Forward policy: only the gateway port is reachable; no shell, `-W`, `-R` or sftp; `from=` is enforced.
- Full flow with export, verification and reconciliation: 15,450 admitted requests equal 15,450 gateway receipts, which equal 15,449 client receipts plus the canary. Mismatches: 0.
- Guard stops on hung components, lease expiry, sampler hang and crash, disk headroom, an unexpected listener and host shutdown. No residue after any of them.
- Session loss: operator pty, no-pty session, generator, and tunnel.
- Browser journeys through the forward: 2 and 4 contexts with the audit on tmpfs. At 8 contexts the gateway answered with `queue-full`, as expected beyond PR100's four-context envelope.

**Storage-bound:** with the durable audit on the rehearsal's loop-file disk, fsync p50 was 97.75 ms. The gateway does at least three synchronous fsyncs per request, which caps it at about 3.4 requests/s.

**What this rehearsal cannot validate:**
- Physical NVMe and fsync, controller flush and true power loss.
- EPYC SMT/NUMA layout, frequency and thermals, Ubuntu's own kernel, and AppArmor.
- Real WAN RTT and loss, the SSH forward over a WAN TCP stream, NAT and provider firewalls.
- The real generator's CPU.
- The inquiry/PostgreSQL profile, which was not rehearsed on Linux.

## Method recommendations

- **M1:** Keep sshd, the sampler, dockerd and journald off the application cpuset (`AllowedCPUs=` on `system.slice`, `user.slice` and `init.scope`), or record per-CPU contamination.
- **M2:** Treat fsync latency on the data NVMe as the go/no-go. Durable throughput is at most 1/(3 × fsync), and that limit is serial on the gateway's event loop.
- **M3:** The generator's fresh-connection headroom is measured before rental. See [PREFLIGHT.md](PREFLIGHT.md).
- **M4:** With the containerd snapshotter, image layers stay on the OS disk; only volumes and bind mounts follow `data-root`.
- **M5:** An empty final segment exits 1 under the accepted verifier. Classify it as its own stratum.
- **M6:** At high rates, spread load across aliases; per-alias admission (`visitor-wait-limit`) refuses single-alias overload.
- **M7:** Count `upstream_failure` in every durable-audit window. One occurred before admission under the rehearsal disk's fsync stall and did not recur on tmpfs. Its mechanism is not isolated.

## Runbook amendments

1. Create the forwarding account with `useradd --system`. Remove any provider default user at UID 1000 from the console.
2. On a fresh 24.04 host, `sshd -t` needs `/run/sshd`. Use `ssh.service` rather than `ssh.socket`, so the listener set is predictable.
3. Pass `--no-pager` to `systemctl` over `ssh -tt`.
4. Put Docker's `data-root` on the data mount, with `RequiresMountsFor`. Keep about 10 GB free under `/var/lib/containerd` for images.
5. Run the generator tunnel and every phase as `systemd-run` units with `RuntimeMaxSec`. An encrypted key needs an agent socket passed in.
6. Overload plans set `"overload": true`. Feed the canary receipt to the verifier as its own stratum.
7. Run the fsync probe first, right after mounting.
