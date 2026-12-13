#!/usr/bin/env bash
# Browser arm through the restricted forward: generator netns, unprivileged generator account, 2/4/8 contexts.
set -uo pipefail
id=$1; G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
install -d -o p32r-gen -g p32r-gen -m 700 "$out"
systemctl reset-failed "p32r-gen-$id-tunnel" 2>/dev/null
systemd-run --quiet --unit "p32r-gen-$id-tunnel" --property=User=p32r-gen --property=NetworkNamespacePath=/run/netns/gen \
  --property=Type=exec --property=RuntimeMaxSec=900 /usr/bin/ssh -N -F $G/.ssh/limitmark-p32r-forward.conf p32r-generator
sleep 2
for n in 2 4 8; do
  ip netns exec gen runuser -u p32r-gen -- env PLAYWRIGHT_BROWSERS_PATH=/opt/lm-p32r/pw/browsers \
    /usr/local/bin/node $G/tools/browser.mjs /opt/lm-p32r/pw "$P/browser-leaf.crt" "$P/visitors.json" "$out/browser-$n.json" $n
  echo "contexts=$n exit=$?"
  python3 -c '
import json, sys, collections
d = json.load(open(sys.argv[1])); r = d["responses"]
print(" browser", d["browser"], "responses", len(r), "status", dict(collections.Counter(x["status"] for x in r)),
      "types", dict(collections.Counter(x["type"] for x in r)), "receipts", sum(1 for x in r if x.get("receipt")))
print(" journeys", len(d["journeys"]), "failures", d["failures"][:5], "blocked", d.get("blocked", "n/a"))
' "$out/browser-$n.json"
  sleep 5
done
systemctl stop "p32r-gen-$id-tunnel"
