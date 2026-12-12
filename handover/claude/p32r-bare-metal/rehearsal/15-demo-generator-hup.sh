#!/usr/bin/env bash
# D4 (corrected): close the generator's pty master (terminal/session loss) mid-window; check evidence finalization.
set -uo pipefail
id=$1; label=$2; G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
while pgrep -u p32r-gen -f '[r]eads.mjs' >/dev/null; do sleep 2; done
plan=$out/$label-hup2-plan.json
printf '{"seconds":60,"rate":10,"maxInFlight":32,"mode":"reuse","traffic":[{"visitor":"visitor-1","route":"/"},{"visitor":"visitor-2","route":"/gizlilik"}]}\n' > "$plan"; chown p32r-gen:p32r-gen "$plan"
f=$out/$label-hup2.jsonl
ip netns exec gen runuser -u p32r-gen -- script -qfec "node $G/tools/reads.mjs $f $plan $P/browser-ca.crt $P/visitors.json" /dev/null >/dev/null 2>&1 &
sleep 15
spid=$(pgrep -u p32r-gen -x script); npid=$(pgrep -u p32r-gen -f "[r]eads.mjs $f")
echo "script=$spid node=$npid tty=$(ps -o tty= -p $npid)"
kill -9 "$spid"; echo "D4 $label: closed pty master after 15 s"; sleep 8
echo "D4 $label rows=$(wc -l < $f) requests=$(grep -c '"kind":"request"' $f) endRow=$(grep -c '"kind":"end"' $f) node-alive=$(kill -0 $npid 2>/dev/null && echo yes || echo no)"
tail -c 250 "$f"; echo
