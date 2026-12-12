# P3.2R bare-metal qualification tools

These tools run a private, closed-intake capacity qualification of the accepted staging browser topology on one dedicated host. Load comes from a separate generator through a restricted SSH forward.

| Document | Content |
| --- | --- |
| [`handover/codex/p32r-bare-metal/METHOD.md`](../../../handover/codex/p32r-bare-metal/METHOD.md) | Experimental protocol, estimands and stop conditions |
| [`handover/codex/p32r-bare-metal/RUNBOOK.md`](../../../handover/codex/p32r-bare-metal/RUNBOOK.md) | Rehearsal, commissioning, run and close-out commands |
| [`handover/claude/p32r-bare-metal/ACCEPTANCE.md`](../../../handover/claude/p32r-bare-metal/ACCEPTANCE.md) | Independent acceptance, corrections and runbook amendments |
| [`handover/claude/p32r-bare-metal/PREFLIGHT.md`](../../../handover/claude/p32r-bare-metal/PREFLIGHT.md) | Generator preflight: limits by workload mode, transport mechanism, proposed validity rule |

## History

Codex prepared the packet. The first commit imports it unchanged; each later commit corrects one defect found in independent acceptance. `tools-manifest.json` always matches the tools at the same commit. Verify it with:

```bash
python3 -B tools/manifest.py verify tools tools-manifest.json
```

## Layout and use

The tools expect the packet layout used by the RUNBOOK: `tools/` next to a clean, detached `src/` checkout of the accepted commit. Two files depend on that layout:
- `local-smoke.mts` imports `../src/tests/...`;
- `browser.mjs` takes a dependency checkout path as an argument.

Run them from such a packet, not from this tree.

| Tool | Role |
| --- | --- |
| `stack.sh` | Closed-intake `up` and `stop` on the host under test, with a guard as a systemd transient unit |
| `guard.sh`, `sample.py` | 2-hour lease and resource/listener/finality watchdog |
| `topology.py`, `inventory.sh`, `tls.sh` | SMT-complete cpusets, host inventory, per-run TLS |
| `reads.mjs` | Open-loop fixed-route client: fresh or reused connections, METHOD stop rules |
| `reference.mjs` | Fixed-size TLS reference server, for transport and generator headroom |
| `browser.mjs` | Playwright browser journeys with 2, 4 or 8 contexts |
| `reconcile.py`, `pairs.py`, `db-compare.py`, `db-verify.sql` | Independent joins and estimators |
| `manifest.py` | Byte manifests for evidence custody |
| `ssh-server.match`, `ssh-forward.conf` | Restricted forward, sshd drop-in and client config (placeholders only) |

The rate limits in `reads.mjs` and the generator thresholds are workload screening limits of the harness. They are not measurements of product capacity.

Keep raw run evidence, visitor credentials, keys and image archives in owner custody. Never commit them here.
