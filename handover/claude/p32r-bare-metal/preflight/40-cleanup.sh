#!/usr/bin/env bash
# Remove preflight-only secrets and results from the VM (root). Keeps the p32r-gen system account (nologin, no keys, no sudo,
# no docker group) and /opt/lm-p32r-gen (pinned Node 22.23.3 and manifest-verified tools) for the campaign. Touches nothing else.
set -uo pipefail
for u in p32r-preflight p32r-preflight-quick p32r-diag p32r-nagle; do systemctl is-active --quiet $u && { echo "unit $u still active"; exit 1; }; done
pgrep -u p32r-gen -a && { echo "p32r-gen processes still running"; exit 1; } || echo "no p32r-gen processes"
for p in 2222 18643 28643; do [[ -z $(ss -H -ltn "( sport = :$p )") ]] || { echo "listener on $p"; exit 1; }; done; echo "no preflight listeners"
PF=/home/p32r-gen/pf
shred -u $PF/tls.key $PF/visitors.json $PF/ssh/host_ed25519 $PF/ssh/client_ed25519 2>/dev/null
rm -rf -- $PF /root/p32r-results.jsonl /root/p32r-results-quick.jsonl /root/p32r-results-diag.jsonl /tmp/p32r-*
ls -la /home/p32r-gen; ls /opt/lm-p32r-gen /opt/lm-p32r-gen/tools /opt/lm-p32r-gen/pf
id p32r-gen; sudo -l -U p32r-gen 2>&1 | tail -1; getent group docker
echo "remaining p32r paths (outside /opt/lm-p32r-gen and the empty home):"; find /etc /home /root /tmp /var/tmp /usr/local /run/systemd/transient -name "*p32r*" 2>/dev/null | grep -v "^/home/p32r-gen$"
