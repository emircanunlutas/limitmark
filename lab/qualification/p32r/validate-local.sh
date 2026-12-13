#!/usr/bin/env bash
set -euo pipefail
# Optional local acceptance smoke. The caller supplies the already installed accepted image.
umask 077
set -o noclobber
shopt -s nullglob dotglob
interfaces=(/sys/class/net/*)
if [[ ${#interfaces[@]} != 1 || ${interfaces[0]} != /sys/class/net/lo ]]; then
    echo 'Expected a network namespace with only loopback' >&2
    exit 1
fi
existing=(/evidence/*)
if (( ${#existing[@]} )); then
    echo 'Expected an empty private evidence directory' >&2
    exit 1
fi
root=/tmp/p32r-local
mkdir -p "$root"/{control,chain-tls,gateway-tls}
sed -e 's/ -o 1000 -g 1000//g' -e '/^chown /d' /tools/tls.sh > "$root/provision-tls.sh"
bash "$root/provision-tls.sh" "$root"
git show -s --format='%H %T' HEAD > /evidence/source.txt
node --import tsx lab/defense/private-browser/run.ts 18642 "$root/chain-tls" /evidence/chain >/evidence/chain.log 2>&1 &
chain=$!
node --import tsx lab/defense/private-browser/staging-gateway.ts 18643 18642 "$root/gateway-tls" "$root/gateway-tls/visitors.json" /evidence/gateway.jsonl >/evidence/gateway.log 2>&1 &
gate=$!
cleanup() {
  kill -TERM "$gate" "$chain" 2>/dev/null || true
  wait "$gate" || true
  wait "$chain" || true
}
trap cleanup EXIT
for _ in {1..50}; do
  if grep -q '"ready":true' /evidence/chain.log && grep -Fq 'Staging gateway ready' /evidence/gateway.log; then break; fi
  kill -0 "$chain" "$gate"
  sleep .2
done
grep -q '"ready":true' /evidence/chain.log
grep -Fq 'Staging gateway ready' /evidence/gateway.log
# Retain only the status of the expected anonymous refusal. Request stays in the container namespace.
status=$(curl --noproxy '*' --cacert "$root/control/browser-ca.crt" --max-time 3 -sS -o /dev/null -w '%{http_code}' https://127.0.0.1:18643/)
test "$status" = 401
printf '%s\n' "$status" > /evidence/anonymous.status
printf '%s\n' '{"seconds":3,"rate":2,"maxInFlight":2,"mode":"reuse","traffic":[{"visitor":"visitor-1","route":"/"},{"visitor":"visitor-2","route":"/gizlilik"}]}' > /evidence/phase.json
node /tools/reads.mjs /evidence/reads.jsonl /evidence/phase.json "$root/control/browser-ca.crt" "$root/control/visitors.json"
requested_at=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
kill -TERM "$gate"
wait "$gate"
kill -TERM "$chain"
wait "$chain"
finished_at=$(date -u +'%Y-%m-%dT%H:%M:%S.%NZ')
printf '{"schema":"p32r-closeout-v1","stopRequestedAt":"%s","finishedAt":"%s","outcome":"normal","exitCode":0,"reason":"scheduled-closeout"}\n' "$requested_at" "$finished_at" > /evidence/closeout.json
trap - EXIT
node -e 'const fs=require("node:fs");const assert=require("node:assert/strict");const rows=fs.readFileSync("/evidence/reads.jsonl","utf8").trim().split("\n").map(JSON.parse);const requests=rows.filter(row=>row.kind==="request");assert.equal(requests.length,6);assert(requests.every(x=>x.status===200&&!x.error&&x.receipt));assert.equal(JSON.parse(fs.readFileSync("/evidence/chain/summary.json")).complete,true);console.log("six authorized ordinary reads with receipts, clean finite collector closeout");'
