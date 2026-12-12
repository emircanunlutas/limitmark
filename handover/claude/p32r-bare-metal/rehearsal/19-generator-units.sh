#!/usr/bin/env bash
# Generator work as bounded transient units: survives loss of the launching session, ends on its own.
set -euo pipefail
id=$1; G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
bash /opt/lm-p32r/rehearsal/06-tunnel.sh stop >/dev/null
plan=$out/unit-window-plan.json
printf '{"seconds":40,"rate":20,"maxInFlight":32,"mode":"fresh","traffic":[{"visitor":"visitor-1","route":"/"},{"visitor":"visitor-2","route":"/gizlilik"}]}\n' > "$plan"
chown p32r-gen:p32r-gen "$plan"
common=(--quiet --property=User=p32r-gen --property=NetworkNamespacePath=/run/netns/gen --property=Type=exec)
systemd-run "${common[@]}" --unit "p32r-gen-$id-tunnel" --property=RuntimeMaxSec=150 \
  /usr/bin/ssh -N -F $G/.ssh/limitmark-p32r-forward.conf p32r-generator
sleep 2
systemd-run "${common[@]}" --unit "p32r-gen-$id-window" --property=RuntimeMaxSec=100 \
  /usr/local/bin/node $G/tools/reads.mjs "$out/unit-window.jsonl" "$plan" "$P/browser-ca.crt" "$P/visitors.json"
echo "launched at $(date -u +%T)"
