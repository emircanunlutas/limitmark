# P3.2R generator preflight harness

This harness qualifies a candidate load generator before any server is rented. Everything runs on the generator host itself, using loopback only.

| Process | CPUs | Role |
| --- | --- | --- |
| Fixed-size TLS reference | One SMT sibling pair | Stands in for the server |
| Generator | The other pair | `reads.mjs`, Node 22.23.3 |
| Restricted SSH forward | ssh on the generator pair, sshd on the reference pair | Same policy as the campaign forward: `restrict,port-forwarding,permitopen`, `AllowTcpForwarding local`, `PermitTTY no`, `MaxSessions 0` |

Every process runs as an unprivileged system account (`p32r-gen`): no sudo, no docker group. TLS, visitor and SSH material is created per preflight and shredded afterwards.

Results are in [../PREFLIGHT.md](../PREFLIGHT.md). Raw window files stay in owner custody.

| File | Role |
| --- | --- |
| `01-boot-inventory.sh`, `01b-units.sh`, `02-idle-sample.py` | Read-only boot workload inventory and a 300 s idle CPU sample, before any change |
| `10-setup.sh` | Root, once. Creates the account, installs Node 22.23.3 against `SHASUMS256.txt` and the tools verified against `tools-manifest.json`, and creates the preflight TLS/SSH material and a loopback-only sshd config. It expects the staged files in `/tmp/p32r-pf`. |
| `pf.py` | Root orchestrator. Modes: `RESULTS quick`; `RESULTS` (full matrix); `RESULTS sweep PATH MODE SECONDS RATES [PROCS] [NODE_FLAGS]`. |
| `30-diag.sh` | Post-matrix diagnostics: non-stopping sweeps, `--trace-gc`, a heap flag |
| `20-nagle.sh` | First forward-latency check. **Its latency rows are invalid**: the reference was not stopped between measurements. Its strace section is valid. Kept as run. |
| `21-nodelay.sh` | Corrected rerun. Identifies the socket that lacks `TCP_NODELAY` and compares response sizes. |
| `40-cleanup.sh` | Shreds the preflight secrets and removes the results. Keeps the account and the verified Node and tools. |
| `analyze.py`, `gc-corr.py` | Markdown summary of windows; alignment of scheduler-late skips with V8 GC pauses |
| `reads-preflight.diff`, `reference-preflight.diff` | The only differences from the accepted tools: the rate cap is raised to 2000, and the reference port is configurable |

The raised-cap copies are not committed. Build them by applying the diffs to `lab/qualification/p32r/tools/`. Never use them for campaign phases.

## Harness revisions

| Run | `pf.py` revision |
| --- | --- |
| Quick validation | `a7737399…`. It was staged before two fixes, the `chown` group and the clean-check precedence, and was not retained. Neither defect affected that run: there were no errors, and the plan files stayed readable. |
| Matrix | `99e62ca1…`, the first commit of this directory |
| Diagnostics | `0620de01…`, which adds `sweep` |

## How a window is judged

**Generator-valid, as METHOD's reference arm defines it.** All of these must hold:
- zero skipped slots;
- the schedule completes;
- peak per-second generator CPU under 0.8 cores and event-loop p99 under 25 ms;
- reference, ssh and sshd each under 0.8 cores;
- every response a 200.

`limits` names whichever failed: generator, reference, ssh-transport or errors.

PREFLIGHT.md §5 proposes a bounded schedule-loss rule as an owner decision.

**CPU accounting:**
- Generator CPU comes from `wait4` rusage; reference, ssh and sshd CPU from `/proc/<pid>/stat`.
- Background is host busy time minus all of those.
- Steal comes from `/proc/stat`.
