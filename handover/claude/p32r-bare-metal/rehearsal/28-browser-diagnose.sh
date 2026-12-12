#!/usr/bin/env bash
# Classify the f1-browser 502/503s: event-loop stall around the 502, reverse coverage, then a single-factor tmpfs rerun.
set -uo pipefail
T=/opt/lm-p32r/tools; G=/home/p32r-gen
gaps() { python3 - "$1" <<'PY'
import json, sys, datetime as dt
rows = [json.loads(l) for l in open(sys.argv[1])]
ts = lambda r: dt.datetime.fromisoformat(r["at"].replace("Z", "+00:00")).timestamp()
i = next(k for k, r in enumerate(rows) if r["kind"] == "upstream_failure")
win = [r for r in rows if ts(rows[i]) - 6 <= ts(r) <= ts(rows[i]) + .5]
print("events in the 6 s before the 502:", len(win), "max gap %.3f s" % max(ts(b) - ts(a) for a, b in zip(win, win[1:])))
prev = [r for r in rows[:i] if r["kind"] == "delivery_finished"]
print("last delivery_finished before 502 at", prev[-1]["at"], "502 at", rows[i]["at"], "authorized at",
      next(r["at"] for r in rows if r["id"] == rows[i]["id"] and r["kind"] == "visitor_authorized"))
PY
}
tojsonl() { python3 -c 'import json,sys
for n in sys.argv[2:]:
    with open(sys.argv[1] + "/browser-%s.jsonl" % n, "w") as f:
        for r in json.load(open(sys.argv[1] + "/browser-%s.json" % n))["responses"]: f.write(json.dumps({"kind": "request", "visitor": r["visitor"], "route": r["route"], "receipt": r.get("receipt"), "status": r["status"]}) + "\n")' "$@"; }
recon() { local id=$1 g=$2 run=/mnt/lm-p32r/p32r-$1; tojsonl $G/out-$id 2 4 8
  python3 -B $T/reconcile.py "$run/evidence/chain/segments" /tmp/rec-$id.json $G/out-$id/browser-{2,4,8}.jsonl --gateway "$g" >/dev/null; echo "reconcile exit=$?"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); g=d["gateway"]; print("admitted",d["admitted"],"clientReceipts",d["clientReceipts"],{k:(len(v) if isinstance(v,list) else v) for k,v in g.items() if k in ("refusals","deliveredWithoutClientObservation","gatewayWithoutChain","chainWithoutGateway","clientWithoutGateway","clientVsGatewayStatus")},"eventCounts",g["eventCounts"])' /tmp/rec-$id.json; }
echo "== f1-browser (nvme audit on the rehearsal loop file)"; gaps /mnt/lm-p32r/p32r-f1-browser/evidence/gateway/gateway.jsonl
bash $T/stack.sh stop /mnt/lm-p32r f1-browser >/dev/null; echo "f1 stop exit=$?"
recon f1-browser /mnt/lm-p32r/p32r-f1-browser/evidence/gateway/gateway.jsonl
echo "== f2-browser (same image/topology/tunnel; gateway audit on tmpfs)"
bash $T/stack.sh up /mnt/lm-p32r f2-browser sha256:fc24f0440f51945d92ffb33d4f325cc45f34d74252b9c84d8caf2b0b91483275 2-5 d74e2c044773603417f735eaa6f58be43cff5a85 846a8972c4db730dba85937bc04fab26ed673eae tmpfs >/dev/null
bash /opt/lm-p32r/rehearsal/05-generator-prep.sh f2-browser $T >/dev/null
bash /opt/lm-p32r/rehearsal/26-browser-run.sh f2-browser
bash $T/stack.sh stop /mnt/lm-p32r f2-browser >/dev/null; echo "f2 stop exit=$?"
recon f2-browser /mnt/lm-p32r/p32r-f2-browser/evidence/gateway-tmpfs/gateway.jsonl
