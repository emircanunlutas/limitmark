#!/usr/bin/env bash
# B3b: deterministic check of the sustained-refusal rule against a throwaway generator-local server refusing 40%.
set -uo pipefail
id=$1; G=/home/p32r-gen; out=$G/out-$id; P=$G/private-$id
bash /opt/lm-p32r/rehearsal/06-tunnel.sh stop >/dev/null
t=$(mktemp -d); chmod 755 "$t"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=refusal-test -addext subjectAltName=IP:127.0.0.1 -keyout "$t/k.pem" -out "$t/c.pem" 2>/dev/null
chmod 644 "$t"/*
cat > "$t/server.mjs" <<'JS'
import { createServer } from "node:https"; import { readFileSync } from "node:fs";
let n = 0;
createServer({ cert: readFileSync(process.argv[2]), key: readFileSync(process.argv[3]) }, (req, res) => {
  if (++n % 5 < 2) res.writeHead(503, { "Retry-After": "1" }).end(); else res.writeHead(200).end("ok");
}).listen(18643, "127.0.0.1");
JS
ip netns exec gen runuser -u p32r-gen -- node "$t/server.mjs" "$t/c.pem" "$t/k.pem" & s=$!; sleep 1
for overload in false true; do
  printf '{"seconds":25,"rate":20,"maxInFlight":16,"mode":"reuse","overload":%s,"traffic":[{"visitor":"visitor-1","route":"/"}]}\n' $overload > "$out/refusal-$overload-plan.json"
  chown p32r-gen:p32r-gen "$out/refusal-$overload-plan.json"
  ip netns exec gen runuser -u p32r-gen -- node $G/tools/reads.mjs "$out/refusal-$overload.jsonl" "$out/refusal-$overload-plan.json" "$t/c.pem" "$P/visitors.json"
  echo "overload=$overload exit=$?"
  python3 -c 'import json,sys; r=[json.loads(l) for l in open(sys.argv[1])]; e=r[-1]; print({k:e.get(k) for k in ("planned","issued","observed","refused","stopReason")}, "elapsedS", round(e["elapsedMs"]/1000,1))' "$out/refusal-$overload.jsonl"
done
kill $s; wait $s 2>/dev/null; rm -rf -- "$t"
bash /opt/lm-p32r/rehearsal/06-tunnel.sh start >/dev/null && echo "tunnel restored"
