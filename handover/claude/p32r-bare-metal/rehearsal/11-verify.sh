#!/usr/bin/env bash
# Accepted verifier per segment (RUNBOOK export step 2), inside the accepted image, evidence read-only.
set -uo pipefail
id=$1; image=$2
run=/mnt/lm-p32r/p32r-$id; obs=$(mktemp -d /root/p32r-obs.XXXX); trap 'rm -rf -- "$obs"' EXIT
python3 - "$run/evidence" "$obs" <<'PY'
import json, sys
from pathlib import Path
ev, out = Path(sys.argv[1]), Path(sys.argv[2])
rows = [json.loads(l) for f in sorted((ev / "client").glob("*.jsonl")) for l in open(f)]
seen = [{"receipt": r["receipt"], "status": r["status"]} for r in rows if r.get("kind") == "request" and r.get("receipt")]
# Startup canary as its own stratum, when stack.sh recorded its receipt.
run_txt = dict(l.strip().split("=", 1) for l in open(ev / "run.txt") if "=" in l)
if run_txt.get("canaryReceipt"): seen.append({"receipt": run_txt["canaryReceipt"], "status": int(run_txt["authorizedCanary"])})
for summary in sorted((ev / "chain/segments").glob("*/summary.json")):
    run_id = json.loads(summary.read_text())["runId"]
    (out / f"{summary.parent.name}.json").write_text(json.dumps([o for o in seen if o["receipt"].startswith(run_id + ".")]))
PY
chmod 755 "$obs"; chmod 644 "$obs"/*
for seg in "$run"/evidence/chain/segments/*/; do
  name=$(basename "$seg")
  result=$(docker run --rm --network none --read-only --tmpfs /tmp -v "$seg:/e:ro" -v "$obs:/o:ro" "$image" \
    node --import tsx lab/defense/private-browser/verify.ts /e "/o/$name.json" 2>&1); code=$?
  printf '%s exit=%s observations=%s %s\n' "$name" "$code" "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))))' "$obs/$name.json")" \
    "$(printf '%s' "$result" | python3 -c 'import json,sys
t=sys.stdin.read()
try:
  d=json.loads(t); print({k:d[k] for k in d if not isinstance(d[k],(list,dict))} | {k:len(d[k]) for k in d if isinstance(d[k],list)})
except Exception: print(t.strip().splitlines()[-1][:220])')"
done
