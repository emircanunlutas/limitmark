#!/usr/bin/env bash
# Reference arm (RUNBOOK): fixed-size TLS server on SUT loopback, dedicated unprivileged UID, gateway stopped; same tunnel/client.
set -uo pipefail
id=$1; size=$2; run=/mnt/lm-p32r/p32r-$id
[[ -z $(ss -H -ltn 'sport = :18643') ]] || { echo "18643 busy"; exit 1; }
getent passwd p32r-ref >/dev/null || useradd --system --no-create-home --shell /usr/sbin/nologin p32r-ref
t=$(mktemp -d /run/p32r-ref.XXXXXX); chown p32r-ref: "$t"; chmod 700 "$t"
install -m 400 -o p32r-ref "$run/gateway-tls/browser.crt" "$run/gateway-tls/browser.key" "$run/control/visitors.json" "$t/"
runuser -u p32r-ref -- node /opt/lm-p32r/tools/reference.mjs "$t/browser.crt" "$t/browser.key" "$t/visitors.json" "$size" > "$t.log" 2>&1 & ref=$!
for _ in $(seq 1 50); do grep -q '"ready":true' "$t.log" 2>/dev/null && break; sleep .1; done
head -1 "$t.log"
bash /opt/lm-p32r/rehearsal/06-tunnel.sh start >/dev/null
for w in "ref$size-fresh-50 fresh 20 50" "ref$size-reuse-50 reuse 20 50" "ref$size-fresh-150 fresh 15 150"; do
  set -- $w; echo "== $1"; bash /opt/lm-p32r/rehearsal/07-read-window.sh "$id" $1 $2 $3 $4 64; sleep 3
done
bash /opt/lm-p32r/rehearsal/06-tunnel.sh stop >/dev/null
kill -TERM $ref; wait $ref; tail -1 "$t.log"
rm -rf -- "$t" "$t.log"; echo "reference temp files removed"
