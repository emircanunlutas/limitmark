#!/usr/bin/env bash
# B3: corrected client stop rules — wrong credentials (unexpected-status), refusals with and without a declared overload.
set -uo pipefail
id=$1; G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
gen() { ip netns exec gen runuser -u p32r-gen -- "$@"; }
summary() { python3 -c 'import json,sys,collections; r=[json.loads(l) for l in open(sys.argv[1])]; e=r[-1]; print(sys.argv[1].rsplit("/",1)[1], {k:e.get(k) for k in ("planned","issued","skipped","observed","refused","unexpected","errors","stopReason")}, dict(collections.Counter(x.get("status") or x.get("error") for x in r if x["kind"]=="request")))' "$1"; }
# Wrong credentials: a well-formed but wrong visitor token (simulates a stale visitors.json after a redeploy).
python3 - "$P/visitors.json" "$out/stale-visitors.json" <<'PY'
import json, os, secrets, sys
d = json.load(open(sys.argv[1])); d["visitor-1"] = secrets.token_urlsafe(32)
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600); os.write(fd, json.dumps(d).encode()); os.close(fd)
PY
chown p32r-gen:p32r-gen "$out/stale-visitors.json"
mk() { printf '{"seconds":%s,"rate":%s,"maxInFlight":%s,"mode":"%s","overload":%s,"traffic":[{"visitor":"visitor-%s","route":"/"}]}\n' "$2" "$3" "$4" "$5" "$6" "$7" > "$out/$1-plan.json"; chown p32r-gen:p32r-gen "$out/$1-plan.json"; }
mk stale 30 10 16 reuse false 1
gen node $G/tools/reads.mjs "$out/stale.jsonl" "$out/stale-plan.json" "$P/browser-ca.crt" "$out/stale-visitors.json"; echo "exit=$?"; summary "$out/stale.jsonl"
sleep 5
mk overload-undeclared 30 200 64 reuse false 2
gen node $G/tools/reads.mjs "$out/overload-undeclared.jsonl" "$out/overload-undeclared-plan.json" "$P/browser-ca.crt" "$P/visitors.json"; echo "exit=$?"; summary "$out/overload-undeclared.jsonl"
sleep 20
mk overload-declared 30 200 64 reuse true 3
gen node $G/tools/reads.mjs "$out/overload-declared.jsonl" "$out/overload-declared-plan.json" "$P/browser-ca.crt" "$P/visitors.json"; echo "exit=$?"; summary "$out/overload-declared.jsonl"
grep -o '"admissionRefusal":"[a-z-]*"' /mnt/lm-p32r/p32r-$id/evidence/gateway/gateway.jsonl | sort | uniq -c
