#!/usr/bin/env bash
# Corrected rerun of 20-nagle.sh (whose reference was not stopped between measurements: its latency rows are invalid).
# 1) Which sockets get TCP_NODELAY: trace sshd and ssh with accept/connect/setsockopt per pid, so the transport fd is identified.
# 2) Size comparison through the forward at 25 requests/s reuse, with the reference stopped by name between sizes.
set -uo pipefail
B=/opt/lm-p32r-gen; PF=/home/p32r-gen/pf; N=$B/node/bin/node; O=$PF/out
stopref() { pkill -u p32r-gen -f reference-preflight.mjs; for _ in $(seq 1 50); do pgrep -u p32r-gen -f reference-preflight.mjs >/dev/null || return 0; sleep .1; done; echo "reference did not stop"; exit 1; }
startref() { # port size
  runuser -u p32r-gen -- env HOME=/home/p32r-gen REF_PORT=$1 taskset -c 1,3 $N $B/pf/reference-preflight.mjs $PF/tls.crt $PF/tls.key $PF/visitors.json $2 > /tmp/p32r-ref.log 2>&1 &
  for _ in $(seq 1 50); do grep -q '"ready":true' /tmp/p32r-ref.log 2>/dev/null && return 0; sleep .1; done; echo "reference not ready: $(cat /tmp/p32r-ref.log)"; exit 1; }
window() { # label rate
  printf '{"seconds":20,"rate":%s,"maxInFlight":64,"mode":"reuse","traffic":[{"visitor":"visitor-1","route":"/"}]}\n' $2 > $O/$1-plan.json; chown p32r-gen:p32r-gen $O/$1-plan.json
  runuser -u p32r-gen -- env HOME=/home/p32r-gen taskset -c 0,2 $N $B/pf/reads-preflight.mjs $O/$1.jsonl $O/$1-plan.json $PF/tls.crt $PF/visitors.json >/dev/null
  python3 -I -c 'import json,sys,math
rows=[json.loads(l) for l in open(sys.argv[1])]; r=sorted(x["fullMs"] for x in rows if x["kind"]=="request" and x.get("status")==200)
b=[x["bytes"] for x in rows if x["kind"]=="request"]; q=lambda p: round(r[max(0,math.ceil(len(r)*p)-1)],2)
print(sys.argv[2], "n", len(r), "bytes", min(b), max(b), "stop", rows[-1].get("stopReason"), "p10", q(.1), "p50", q(.5), "p90", q(.9), "p99", q(.99))' $O/$1.jsonl $1; }
stopref
runuser -u p32r-gen -- env HOME=/home/p32r-gen taskset -c 1,3 strace -f -qq -e trace=accept,accept4,connect,setsockopt -o /tmp/p32r-sshd.strace /usr/sbin/sshd -D -e -f $PF/ssh/sshd_config 2>/dev/null &
sleep 1
runuser -u p32r-gen -- env HOME=/home/p32r-gen taskset -c 0,2 strace -f -qq -e trace=connect,setsockopt -o /tmp/p32r-ssh.strace /usr/bin/ssh -N -F $PF/ssh/client.conf p32r-local &
for _ in $(seq 1 50); do [[ -n $(ss -H -ltn '( sport = :18643 )') ]] && break; sleep .1; done
for size in 40981 12465; do startref 28643 $size; window nd-ssh-$size-reuse-25 25; stopref; done
pkill -u p32r-gen -x ssh; pkill -u p32r-gen -x sshd; sleep 1
for size in 40981 12465; do startref 18643 $size; window nd-direct-$size-reuse-25 25; stopref; done
echo "== sshd: accept results and TCP-level setsockopt by pid/fd (first 12 lines)"
grep -E 'accept4?\(|SOL_TCP' /tmp/p32r-sshd.strace | grep -v -E 'EAGAIN|resumed>' | sed -E 's/, \{sa_family=AF_INET[^}]*\}, \[[0-9]+ => [0-9]+\]//' | head -12
echo "== sshd: TCP_NODELAY count per (pid, fd), top 6"; grep TCP_NODELAY /tmp/p32r-sshd.strace | awk '{print $1, $2}' | sed -E 's/setsockopt\(([0-9]+),.*/fd \1/' | sort | uniq -c | sort -rn | head -6
echo "== ssh: connect and TCP_NODELAY (first 8 lines)"; grep -E 'connect\(|TCP_NODELAY' /tmp/p32r-ssh.strace | head -8
rm -f /tmp/p32r-sshd.strace /tmp/p32r-ssh.strace /tmp/p32r-ref.log
pgrep -u p32r-gen -a || echo "no p32r-gen processes left"
