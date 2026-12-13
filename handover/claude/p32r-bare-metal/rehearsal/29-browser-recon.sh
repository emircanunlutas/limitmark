#!/usr/bin/env bash
# Reverse-coverage join for the f1/f2 browser runs.
set -uo pipefail
T=/opt/lm-p32r/tools; G=/home/p32r-gen
for spec in "f1-browser gateway" "f2-browser gateway-tmpfs"; do
  set -- $spec; id=$1; run=/mnt/lm-p32r/p32r-$id; out=$G/out-$id
  python3 -c 'import json,sys
for n in (2, 4, 8):
    with open(sys.argv[1] + "/browser-%d.jsonl" % n, "w") as f:
        for r in json.load(open(sys.argv[1] + "/browser-%d.json" % n))["responses"]:
            f.write(json.dumps({"kind": "request", "visitor": r["visitor"], "route": r["route"], "receipt": r.get("receipt"), "status": r["status"]}) + "\n")' "$out"
  python3 -B $T/reconcile.py "$run/evidence/chain/segments" /tmp/rec-$id.json $out/browser-{2,4,8}.jsonl --gateway "$run/evidence/$2/gateway.jsonl" >/dev/null
  echo "== $id reconcile exit=$?"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); g=d["gateway"]
print(" admitted",d["admitted"],"clientReceipts",d["clientReceipts"],{k:(len(v) if isinstance(v,list) else v) for k,v in g.items() if k in ("refusals","deliveredWithoutClientObservation","gatewayWithoutChain","chainWithoutGateway","clientWithoutGateway","clientVsGatewayStatus")})
print(" events",g["eventCounts"])' /tmp/rec-$id.json
  cp /tmp/rec-$id.json "$run/evidence/browser-reconcile.json"
done
