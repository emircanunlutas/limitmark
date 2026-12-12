#!/usr/bin/env bash
# D4: the generator's controlling terminal disappears mid-window (session loss). D5: the forward disappears mid-window.
set -uo pipefail
id=$1; label=$2; G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
install -d -m 700 -o p32r-gen -g p32r-gen "$out"
plan=$out/$label-plan.json
printf '{"seconds":60,"rate":10,"maxInFlight":32,"mode":"reuse","traffic":[{"visitor":"visitor-1","route":"/"},{"visitor":"visitor-2","route":"/gizlilik"}]}\n' > "$plan"; chown p32r-gen:p32r-gen "$plan"
cmd="node $G/tools/reads.mjs $out/$label-hup.jsonl $plan $P/browser-ca.crt $P/visitors.json; echo exit=\$? > $out/$label-hup.exit"
ip netns exec gen runuser -u p32r-gen -- script -qfec "$cmd" /dev/null >/dev/null 2>&1 &
spid=$!; sleep 15
kill -9 "$spid"; echo "D4 $label: killed terminal session after 15 s"; sleep 8
f=$out/$label-hup.jsonl
echo "D4 $label rows=$(wc -l < $f) requests=$(grep -c '"kind":"request"' $f) endRow=$(grep -c '"kind":"end"' $f) exitfile=$(cat $out/$label-hup.exit 2>/dev/null || echo absent) node-alive=$(pgrep -u p32r-gen -f "[r]eads.mjs $f" >/dev/null && echo yes || echo no)"
tail -c 330 "$f"; echo
# D5: tunnel loss during a fresh-connection window.
printf '{"seconds":60,"rate":10,"maxInFlight":32,"mode":"fresh","traffic":[{"visitor":"visitor-1","route":"/"},{"visitor":"visitor-2","route":"/gizlilik"}]}\n' > "$out/$label-tunnel-plan.json"; chown p32r-gen:p32r-gen "$out/$label-tunnel-plan.json"
ip netns exec gen runuser -u p32r-gen -- node $G/tools/reads.mjs "$out/$label-tunnel.jsonl" "$out/$label-tunnel-plan.json" $P/browser-ca.crt $P/visitors.json & npid=$!
sleep 15; bash /opt/lm-p32r/rehearsal/06-tunnel.sh stop >/dev/null; echo "D5 $label: stopped tunnel after 15 s"
wait $npid; echo "D5 $label reads exit=$?"
python3 -c 'import json,sys,collections; r=[json.loads(l) for l in open(sys.argv[1])]; e=r[-1]; print({k:e.get(k) for k in ("kind","planned","issued","skipped","observed","errors","stopReason")}, collections.Counter(x.get("status") or x.get("error") for x in r if x["kind"]=="request"))' "$out/$label-tunnel.jsonl"
echo "stack still bounded: guard=$(systemctl is-active p32r-$id-guard) containers=$(docker ps -q --filter label=limitmark.p32r=$id | wc -l)"
