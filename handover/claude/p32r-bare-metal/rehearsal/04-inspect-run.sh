#!/usr/bin/env bash
# Inspect a run: ownership, certificate purposes, guard samples. No secret values are printed.
set -uo pipefail
run=/mnt/lm-p32r/p32r-$1
echo "== ownership (name only)"
find "$run" -maxdepth 2 \( -path "$run/evidence/chain/*" \) -prune -o -printf '%M %u:%g %p\n' | sed "s|$run|RUN|" | sort -k3
echo "== certificate purposes"
cd "$run"
openssl verify -purpose sslserver -CAfile control/browser-ca.crt control/browser-leaf.crt
openssl x509 -in control/browser-leaf.crt -noout -ext subjectAltName,extendedKeyUsage,keyUsage | tr -s ' \n' ' '; echo
openssl verify -purpose sslclient -CAfile chain-tls/client-ca.crt gateway-tls/gateway.crt
openssl verify -purpose sslserver -CAfile gateway-tls/ingress-ca.crt chain-tls/server.crt
openssl x509 -in control/browser-ca.crt -noout -dates -subject
cmp -s control/browser-leaf.crt gateway-tls/browser.crt && echo "browser leaf matches gateway cert"
ls "$run/control"
echo "== guard"
systemctl show "p32r-$1-guard" -p ActiveState -p RuntimeMaxUSec -p TimeoutStopUSec -p KillMode -p After -p MainPID
wc -l "$run/evidence/samples.jsonl"; head -c 300 "$run/evidence/samples.jsonl"; echo
python3 - "$run/evidence/samples.jsonl" <<'PY'
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1])]
r=rows[-1]
print("samples",len(rows),"elapsedS",round(r["elapsedS"],1),"memAvailGiB",round(r["hostMemoryAvailable"]/2**30,2),"freeGiB",round(r["freeBytes"]/2**30,1),"audit",r["auditBytes"],"listeners",r["listeners"])
for g,v in r["groups"].items(): print(g, "mem MiB", int(v["memory.current"])//2**20, "procs", len(v["processes"]), "cpuset", v["cpuset.cpus.effective"], "labels", sorted({l for p in v["processes"] for l in p["labels"]}))
print("schedstat present:", all(p["schedstat"] for v in r["groups"].values() for p in v["processes"]))
PY
