#!/usr/bin/env bash
# Continuous private-browser runtime, container integration. Invoke once per mode with a new output directory.
#   continuity  reads across several 15 s segment boundaries; same app container throughout; every segment complete,
#               final for its own producer fence, chained and reconciled by verify.ts; SIGTERM seals the last segment and exits 0
#   app-loss    kills the app container; the runtime exits 1 with an incomplete service-exited segment
#   storage     starts one directory below the store's segment bound; reads are refused (evidence 503, no receipt) once
#               it is reached and admitted again after directories are removed
#   seal-failure  blocks the final summary rename staging at operator stop; evidence remains unfinalized and exit is failure
set -euo pipefail
image=${1:?local candidate image}
output=${2:?new evidence directory}
mode=${3:-continuity}
[[ "$mode" == continuity || "$mode" == app-loss || "$mode" == storage || "$mode" == seal-failure ]]
umask 077
mkdir "$output"
output=$(cd "$output" && pwd)
run="lm-cont-$(date +%s)-$$-$RANDOM"
edge="$run-edge"
app="$run-app"
volumes=()
containers=()
cleanup() {
    for c in "${containers[@]}"; do
        docker logs "$c" > "$output/${c#"$run-"}-console.txt" 2>&1 || true
        docker rm -f "$c" >/dev/null || true
    done
    for v in "${volumes[@]}"; do docker volume rm "$v" >/dev/null || true; done
}
trap cleanup EXIT
docker image inspect "$image" --format '{{.Id}}' > "$output/image-id.txt"
for name in slot tls client evidence; do
    volumes+=("$(docker volume create --name "$run-$name")")
done
runtime=(--pull never --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev --user 1000:1000)
docker run --rm "${runtime[@]}" --network none --user 0:0 --cap-add CHOWN -e MODE="$mode" \
    -v "$run-slot:/slot" -v "$run-tls:/tls" -v "$run-client:/client" -v "$run-evidence:/out" \
    "$image" sh -ec '
    umask 077
    for role in server client; do
        openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
            -subj "/CN=$role-ca" -addext "basicConstraints=critical,CA:TRUE" \
            -keyout /tmp/$role-ca.key -out /tmp/$role-ca.crt 2>/dev/null
        openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$role" \
            -keyout /tmp/$role.key -out /tmp/$role.csr 2>/dev/null
        printf "%s\n" "basicConstraints=critical,CA:FALSE" "extendedKeyUsage=${role}Auth" > /tmp/extensions
        if [ "$role" = server ]; then echo "subjectAltName=IP:127.0.0.1" >> /tmp/extensions; fi
        openssl x509 -req -in /tmp/$role.csr -CA /tmp/$role-ca.crt -CAkey /tmp/$role-ca.key \
            -days 1 -extfile /tmp/extensions -out /tmp/$role.crt 2>/dev/null
    done
    cp /tmp/server.key /tmp/server.crt /tmp/client-ca.crt /tls/
    cp /tmp/client.key /tmp/client.crt /tmp/server-ca.crt /client/
    if [ "$MODE" = storage ]; then
        # Fifteen segment directories of an earlier runtime: the bound of sixteen is reached by the first new segment.
        for i in $(seq -w 1 15); do mkdir -p /out/segments/20261101T0000${i}Z-0badc0de-0000${i}; done
    fi
    chmod 700 /slot /out /tls /client
    chown -R 1000:1000 /slot /out /tls /client'

docker run -d --name "$app" "${runtime[@]}" --network none -v "$run-slot:/slot" "$image" \
    python3 lab/defense/private-browser/app-slot.py serve /slot >/dev/null
containers+=("$app")
for _ in {1..40}; do
    if docker exec "$app" test -S /slot/app-slot.sock; then break; fi
    sleep .25
done
docker exec "$app" test -S /slot/app-slot.sock
limits=(--segment-seconds=15 --min-free-mib=512)
if [[ "$mode" == storage ]]; then limits+=(--store-segments=16); fi
docker run -d --name "$edge" "${runtime[@]}" --network none -v "$run-slot:/slot:ro" \
    -v "$run-tls:/tls:ro" -v "$run-evidence:/out" "$image" \
    node --import tsx lab/defense/private-browser/continuous.ts 18443 /tls /out /slot "${limits[@]}" >/dev/null
containers+=("$edge")
for _ in {1..80}; do
    if docker logs "$edge" 2>&1 | grep -q '"ready":true'; then break; fi
    [[ $(docker inspect -f '{{.State.Running}}' "$edge") == true ]]
    sleep .25
done
docker logs "$edge" 2>&1 | grep -q '"ready":true'
[[ $(docker exec "$edge" readlink /proc/self/ns/net) != "$(docker exec "$app" readlink /proc/self/ns/net)" ]]
identity() { docker inspect -f '{{.Id}} {{.State.StartedAt}} {{.RestartCount}}' "$1"; }
identity "$app" > "$output/app-before.txt"
identity "$edge" > "$output/edge-before.txt"

# The reader shares only the entry loopback namespace and the client credentials.
read_for() {
    docker run --rm "${runtime[@]}" --network "container:$edge" -v "$run-client:/client:ro" "$image" python3 -c '
import http.client, json, ssl, sys, time
ctx = ssl.create_default_context(cafile="/client/server-ca.crt")
ctx.load_cert_chain("/client/client.crt", "/client/client.key")
rows, end = [], time.time() + float(sys.argv[1])
while time.time() < end:
    for route in ("/", "/admin"):
        started = time.time()
        try:
            c = http.client.HTTPSConnection("127.0.0.1", 18443, context=ctx, timeout=10)
            c.request("GET", route)
            r = c.getresponse()
            body = r.read()
            rows.append(dict(route=route, status=r.status, receipt=r.getheader("x-limitmark-receipt"), at=started,
                             ms=round((time.time() - started) * 1000, 1), page=b"<html" in body))
            c.close()
        except Exception as error:
            rows.append(dict(route=route, status=None, error=type(error).__name__, at=started))
    time.sleep(0.5)
print(json.dumps(rows))' "$1"
}

if [[ "$mode" == seal-failure ]]; then
    read_for 3 > "$output/client.json"
    # A tiny, isolated write-error fixture; no exhaustion of the host filesystem and no change to historical evidence.
    docker exec "$edge" node -e '
const fs = require("fs");
const status = JSON.parse(fs.readFileSync("/out/status.json"));
fs.writeFileSync("/out/segments/" + status.evidence.open.name + "/summary.json.partial", "acceptance write-error fixture", { flag: "wx" });'
    docker kill --signal TERM "$edge" >/dev/null
    code=$(timeout 60 docker wait "$edge")
    docker cp "$edge:/out/." "$output/evidence/"
    [[ "$code" == 1 ]]
    node -e '
const fs = require("fs"), path = require("path"), assert = require("assert");
const out = process.argv[1];
const status = JSON.parse(fs.readFileSync(path.join(out, "evidence", "status.json")));
assert.equal(status.state, "stopped");
assert.equal(status.stopReason, "service-exited");
assert.equal(status.evidence.totals.sealFailures, 1);
assert.equal(status.evidence.totals.complete, 0);
const dir = path.join(out, "evidence", "segments");
assert.ok(fs.readdirSync(dir).every(name => !fs.existsSync(path.join(dir, name, "summary.json"))));
console.log(JSON.stringify({ exit: 1, stopReason: status.stopReason, sealFailures: status.evidence.totals.sealFailures, unfinalizedPreserved: true }));' "$output" > "$output/result.json"
    exit 0
fi

if [[ "$mode" == app-loss ]]; then
    read_for 3 > "$output/client.json"
    docker kill "$app" >/dev/null
    code=$(timeout 60 docker wait "$edge")
    docker cp "$edge:/out/." "$output/evidence/"
    [[ "$code" == 1 ]]
    node -e '
const fs = require("fs"), path = require("path");
const dir = path.join(process.argv[1], "evidence", "segments");
const sealed = fs.readdirSync(dir).filter(n => fs.existsSync(path.join(dir, n, "summary.json"))).map(n => JSON.parse(fs.readFileSync(path.join(dir, n, "summary.json"))));
const last = sealed.at(-1);
require("assert")(last && last.reason === "service-exited" && last.complete === false && last.anomalyCodes.includes("app_crashed"), JSON.stringify(last));
const status = JSON.parse(fs.readFileSync(path.join(process.argv[1], "evidence", "status.json")));
require("assert")(status.state === "stopped" && status.stopReason === "service-exited");
console.log(JSON.stringify({ segments: sealed.length, last: { reason: last.reason, complete: last.complete, anomalyCodes: last.anomalyCodes } }));' "$output" > "$output/result.json"
    exit 0
fi

if [[ "$mode" == storage ]]; then
    read_for 40 > "$output/client.json" &
    reader=$!
    # Wait until the bound is reached and requests are refused, then remove ten directories (what retention.py would prune).
    for _ in {1..60}; do
        if docker exec "$edge" grep -q '"suspension":"evidence-storage"' /out/status.json; then break; fi
        sleep .5
    done
    docker exec "$edge" cat /out/status.json > "$output/status-suspended.json"
    sleep 8
    docker run --rm "${runtime[@]}" --network none -v "$run-evidence:/out" "$image" \
        sh -ec 'for i in $(seq -w 1 10); do rmdir /out/segments/20261101T0000${i}Z-0badc0de-0000${i}; done'
    wait "$reader"
else
    read_for 50 > "$output/client.json"
fi
identity "$app" > "$output/app-after.txt"
identity "$edge" > "$output/edge-after.txt"
cmp "$output/app-before.txt" "$output/app-after.txt"
cmp "$output/edge-before.txt" "$output/edge-after.txt"
docker kill --signal TERM "$edge" >/dev/null
code=$(timeout 60 docker wait "$edge")
docker cp "$edge:/out/." "$output/evidence/"
[[ "$code" == 0 ]]

# Split the observations by segment and reconcile each segment's receipts with the unchanged verifier.
mkdir "$output/observations" "$output/reconciliation"
node -e '
const fs = require("fs"), path = require("path"), assert = require("assert");
const [out, mode] = process.argv.slice(1);
const rows = JSON.parse(fs.readFileSync(path.join(out, "client.json")));
const dir = path.join(out, "evidence", "segments");
const names = fs.readdirSync(dir).filter(n => !n.includes("-0badc0de-")).sort();
const summaries = names.map(n => ({ name: n, ...JSON.parse(fs.readFileSync(path.join(dir, n, "summary.json"))) }));
for (const [i, s] of summaries.entries()) {
  assert.equal(s.continuous.segment, i + 1, s.name);
  assert.equal(s.continuous.previous?.runId ?? null, i ? summaries[i - 1].runId : null, s.name);
  assert.equal(s.continuous.runtime.runId, summaries[0].continuous.runtime.runId);
  // Producer finality: every complete segment was fenced at every producer, for its own segment, with nothing in progress.
  if (s.complete) {
    assert.equal(s.finality.contract, "producer-fence-v1", s.name);
    assert.deepEqual([s.finality.established, s.finality.fence, s.finality.ingress.inFlight], [true, s.continuous.segment, 0], s.name);
    for (const producer of ["plane", "boundary", "app"]) assert.equal(s.finality.producers[producer].open, 0, s.name + " " + producer);
  }
  const mine = rows.filter(r => r.receipt?.startsWith(s.runId + ".")).map(r => ({ receipt: r.receipt, status: r.status }));
  if (mine.length) fs.writeFileSync(path.join(out, "observations", s.name + ".json"), JSON.stringify(mine));
}
const admitted = rows.filter(r => r.receipt);
assert.ok(admitted.every(r => (r.route === "/" ? r.status === 200 && r.page : r.status === 404)), "unexpected admitted response");
assert.ok(rows.every(r => r.status !== null), "a read failed at the transport");
const refused = rows.filter(r => !r.receipt);
if (mode === "continuity") {
  assert.equal(refused.length, 0, "refused reads");
  assert.ok(summaries.length >= 4, "segments " + summaries.length);
  assert.ok(summaries.every(s => s.complete === true && s.anomalyTotal === 0), "incomplete segment");
  assert.ok(summaries.slice(0, -1).every(s => s.reason === "segment-ended") && summaries.at(-1).reason === "operator");
} else {
  assert.ok(refused.length > 0 && refused.every(r => r.status === 503), "storage refusals");
  const firstRefused = refused[0].at, lastRefused = refused.at(-1).at;
  assert.ok(admitted.some(r => r.at < firstRefused) && admitted.some(r => r.at > lastRefused), "admission before and after");
  assert.ok(summaries.some(s => s.reason === "evidence-storage" && s.complete === true));
  assert.ok(summaries.every(s => s.complete === true || s.requests === 0));
}
const status = JSON.parse(fs.readFileSync(path.join(out, "evidence", "status.json")));
assert.equal(status.state, "stopped");
assert.equal(status.ingress.evidenceRefusals, refused.length);
assert.equal(status.ingress.admitted, admitted.length);
const statuses = {};
for (const r of rows) statuses[r.route + " " + r.status] = (statuses[r.route + " " + r.status] || 0) + 1;
console.log(JSON.stringify({ reads: rows.length, statuses, maxMs: Math.max(...admitted.map(r => r.ms)), segments: summaries.map(s => ({ seq: s.continuous.segment, reason: s.reason, complete: s.complete, requests: s.requests, edge: s.edge })), totals: status.evidence.totals }));
' "$output" "$mode" > "$output/result.json"
for observations in "$output"/observations/*.json; do
    name=$(basename "$observations" .json)
    docker run --rm -i "${runtime[@]}" --network none -v "$run-evidence:/out:ro" "$image" \
        sh -ec "cat > /tmp/client.json; node --import tsx lab/defense/private-browser/verify.ts /out/segments/$name /tmp/client.json" \
        < "$observations" > "$output/reconciliation/$name.json"
    node -e '
const x = JSON.parse(require("fs").readFileSync(process.argv[1]));
const rows = JSON.parse(require("fs").readFileSync(process.argv[2]));
const route = Object.fromEntries(rows.map(r => [r.receipt.split(".")[1], r.status]));
require("assert").deepEqual([x.evidence.integrity, x.evidence.completeness, x.evidence.finality], ["verified", "complete-final", "producer-fence-v1"]);
for (const m of x.matches) require("assert").equal(m.decision, route[m.rid] === 200 ? "application-response" : "plane-l1-refusal", m.rid);' \
        "$output/reconciliation/$name.json" "$observations"
done
echo "reconciled $(ls "$output/reconciliation" | wc -l) segments" >> "$output/result.json"
