#!/usr/bin/env bash
# One bounded generator window through the forward, with generator ssh and SUT sshd CPU deltas from /proc.
set -uo pipefail
id=$1; name=$2; mode=$3; seconds=$4; rate=$5; inflight=${6:-32}
G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
install -d -m 700 -o p32r-gen -g p32r-gen "$out"
plan=$out/$name-plan.json
printf '{"seconds":%s,"rate":%s,"maxInFlight":%s,"mode":"%s","traffic":[{"visitor":"visitor-1","route":"/"},{"visitor":"visitor-2","route":"/gizlilik"},{"visitor":"visitor-3","route":"/test-yetkilendirmesi"},{"visitor":"visitor-4","route":"/test-talep-et"}]}\n' \
  "$seconds" "$rate" "$inflight" "$mode" > "$plan"; chown p32r-gen:p32r-gen "$plan"
ticks() { local t=0; for p in "$@"; do read -r -a f < /proc/$p/stat 2>/dev/null && t=$((t + f[13] + f[14])); done; echo $t; }
ssh_pid=$(pgrep -u p32r-gen -f '^ssh -N -F /home/p32r-gen/.ssh/limitmark-p32r-forward.conf' | head -1)
sshd_pids=$(pgrep -u lm-p32r-forward -f 'sshd' | tr '\n' ' ')
a=$(ticks $ssh_pid); b=$(ticks $sshd_pids); t0=$(date +%s.%N)
ip netns exec gen runuser -u p32r-gen -- node $G/tools/reads.mjs "$out/$name.jsonl" "$plan" "$P/browser-ca.crt" "$P/visitors.json"
code=$?
t1=$(date +%s.%N); a2=$(ticks $ssh_pid); b2=$(ticks $sshd_pids)
python3 - "$out/$name.jsonl" "$code" "$a" "$a2" "$b" "$b2" "$t0" "$t1" <<'PY'
import collections, json, sys
rows = [json.loads(l) for l in open(sys.argv[1])]
req = [r for r in rows if r["kind"] == "request"]; gen = [r for r in rows if r["kind"] == "generator"]; end = rows[-1]
wall = float(sys.argv[8]) - float(sys.argv[7])
st = collections.Counter(r.get("status") or r.get("error") for r in req)
ok = sorted(r["fullMs"] for r in req if r.get("status") == 200)
import math
q = lambda p: round(ok[max(0, math.ceil(len(ok) * p) - 1)], 1) if ok else None
print(json.dumps({"exit": int(sys.argv[2]), "end": {k: end.get(k) for k in ("planned", "issued", "skipped", "observed", "refused", "errors", "measuredSockets", "stopReason")},
  "status": dict(st), "reused": sum(1 for r in req if r.get("reused")), "resumed": sum(1 for r in req if r.get("sessionResumed")),
  "fullMs200": {"p50": q(.5), "p95": q(.95), "p99": q(.99)},
  "generatorCpuCoresMax": round(max((g["cpuCores"] for g in gen), default=0), 3), "eventLoopP99MsMax": round(max((g["eventLoopP99Ms"] for g in gen), default=0), 2),
  "sshClientCores": round((int(sys.argv[4]) - int(sys.argv[3])) / 100 / wall, 3), "sshdForwardCores": round((int(sys.argv[6]) - int(sys.argv[5])) / 100 / wall, 3)}))
PY
