#!/usr/bin/env bash
# Targeted check of the low-rate latency through the restricted SSH forward (run after pf.py, never concurrently).
# H: the forward's SSH transport runs without TCP_NODELAY (no interactive session under restrict/-N), so a response
#    split into more than one SSH channel packet (>32 KiB) waits for a delayed ACK. Prediction: 40981 B is slow at low
#    rates and 12465 B is not; on the direct path neither is slow.
set -uo pipefail
B=/opt/lm-p32r-gen; PF=/home/p32r-gen/pf; N=$B/node/bin/node; O=$PF/out
as() { runuser -u p32r-gen -- env HOME=/home/p32r-gen "$@"; }
command -v strace >/dev/null && echo "strace present" || echo "strace absent"
if command -v strace >/dev/null; then
  as taskset -c 1,3 strace -f -qq -e trace=setsockopt -o /tmp/p32r-sshd.strace /usr/sbin/sshd -D -e -f $PF/ssh/sshd_config 2>/dev/null & sshd=$!
else as taskset -c 1,3 /usr/sbin/sshd -D -e -f $PF/ssh/sshd_config 2>/dev/null & sshd=$!; fi
sleep 1
if command -v strace >/dev/null; then
  as taskset -c 0,2 strace -f -qq -e trace=setsockopt -o /tmp/p32r-ssh.strace /usr/bin/ssh -N -F $PF/ssh/client.conf p32r-local & t=$!
else as taskset -c 0,2 /usr/bin/ssh -N -F $PF/ssh/client.conf p32r-local & t=$!; fi
sleep 2
measure() { # path size mode rate
  local path=$1 size=$2 mode=$3 rate=$4 port label
  [[ $path == direct ]] && port=18643 || port=28643
  label=nagle-$path-$size-$mode-$rate
  as taskset -c 1,3 env REF_PORT=$port $N $B/pf/reference-preflight.mjs $PF/tls.crt $PF/tls.key $PF/visitors.json $size > /tmp/p32r-ref.log 2>&1 & local ref=$!
  for _ in $(seq 1 50); do grep -q '"ready":true' /tmp/p32r-ref.log 2>/dev/null && break; sleep .1; done; sleep .5
  printf '{"seconds":20,"rate":%s,"maxInFlight":64,"mode":"%s","traffic":[{"visitor":"visitor-1","route":"/"}]}\n' $rate $mode > $O/$label-plan.json
  chown p32r-gen:p32r-gen $O/$label-plan.json
  # The direct path needs the generator on the reference port; reads-preflight.mjs always targets 18643, so direct uses port 18643 itself.
  as taskset -c 0,2 $N $B/pf/reads-preflight.mjs $O/$label.jsonl $O/$label-plan.json $PF/tls.crt $PF/visitors.json > /dev/null
  kill $ref; wait $ref 2>/dev/null
  python3 -I -c 'import json,sys,math
rows=[json.loads(l) for l in open(sys.argv[1])]
r=sorted(x["fullMs"] for x in rows if x["kind"]=="request" and x.get("status")==200)
q=lambda p: round(r[max(0,math.ceil(len(r)*p)-1)],2)
print(sys.argv[2], "n", len(r), "stop", rows[-1].get("stopReason"), "fullMs p10", q(.1), "p50", q(.5), "p90", q(.9), "p99", q(.99))' $O/$label.jsonl $label
  sleep 1
}
for size in 40981 12465; do for rate in 10 50; do measure ssh $size reuse $rate; done; done
measure ssh 12465 fresh 10; measure ssh 40981 fresh 10
kill $t; wait $t 2>/dev/null
# Direct path: stop the forward first so 18643 is free for the reference.
for size in 40981 12465; do measure direct $size reuse 10; done
[[ -f /tmp/p32r-ssh.strace ]] && { echo "ssh client setsockopt calls (TCP level):"; grep -E 'SOL_TCP|IPPROTO_TCP' /tmp/p32r-ssh.strace | sed -E 's/^[0-9]+ +//; s/= 0$//' | sort | uniq -c | sed 's/^/  /'; rm -f /tmp/p32r-ssh.strace; }
kill $sshd; wait 2>/dev/null; rm -f /tmp/p32r-ref.log
[[ -f /tmp/p32r-sshd.strace ]] && { echo "sshd setsockopt calls (TCP level):"; grep -E 'SOL_TCP|IPPROTO_TCP' /tmp/p32r-sshd.strace | sed -E 's/^[0-9]+ +//; s/= 0$//' | sort | uniq -c | sed 's/^/  /'; rm -f /tmp/p32r-sshd.strace; }
echo done
