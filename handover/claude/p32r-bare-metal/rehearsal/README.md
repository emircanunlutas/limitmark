# P3.2R deployment, watchdog and teardown rehearsal scripts

These are the scripts used for the independent rehearsal on a disposable Ubuntu 24.04 under WSL2. They are kept as engineering history, including superseded attempts.

**Layout the scripts assume:**
- `/opt/lm-p32r/tools` (corrected) and `/opt/lm-p32r/tools-original` (as delivered);
- data mount `/mnt/lm-p32r`;
- generator network namespace `gen`;
- accounts `p32r-operator`, `p32r-gen` and `lm-p32r-forward`.

Never run them on a shared host.

| Scripts | Purpose |
| --- | --- |
| 01–02b | Node with checksum; access accounts, generator namespace and sshd drop-ins |
| 03, 03b | Restricted-forward negative tests. 03b replaces 03, whose `ClearAllForwardings` check was invalid. |
| 04–11 | Run inspection, generator preparation, tunnel, read window with ssh/sshd CPU, diagnosis, fsync probe, export with secret scan, accepted verifier per segment |
| 12–15 | Defect demonstrations on the original tools: guard stop with hung components, operator and generator hangup. 15 replaces 14, which signalled the wrong process. |
| 16 | Forwarding account recreated as a system UID |
| 17–31 | Corrected tools: stop rules, refusal rule, generator units, disk headroom, reference arm, lease and sampler hang, shutdown, listener boundary, browser arm, 260 requests/s reference, sampler crash |

Results are summarized in [../ACCEPTANCE.md](../ACCEPTANCE.md). Logs and run archives stay in owner custody.
