#!/usr/bin/env bash
# Private Linux container integration. Invoke once per mode with a new output directory.
set -euo pipefail
image=${1:?local candidate image}
output=${2:?new evidence directory}
mode=${3:-read}
[[ "$mode" == read || "$mode" == child-loss || "$mode" == app-loss || "$mode" == shared-net || "$mode" == supervisor-loss || "$mode" == app-term || "$mode" == stale-slot || "$mode" == legacy ]]
umask 077
mkdir "$output"
run="lm-slot-$(date +%s)-$$-$RANDOM"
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
docker run --rm "${runtime[@]}" --network none --user 0:0 --cap-add CHOWN \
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
    chmod 700 /slot /out /tls /client
    chown -R 1000:1000 /slot /out /tls /client'
slot_args=()
if [[ "$mode" != legacy ]]; then
slot_args=(/slot)
docker run -d --name "$app" "${runtime[@]}" --network none -v "$run-slot:/slot" "$image" \
    python3 lab/defense/private-browser/app-slot.py serve /slot >/dev/null
containers+=("$app")
for _ in {1..40}; do
    if docker exec "$app" test -S /slot/app-slot.sock; then break; fi
    sleep .25
done
docker exec "$app" test -S /slot/app-slot.sock
if [[ "$mode" == stale-slot ]]; then
    # SIGKILL runs no cleanup, so the app dies with its endpoint still in the volume. The same container started again
    # must replace the leftover, wait for the supervisor and then take the normal read path below.
    listens='import pathlib, sys; p = sys.argv[1].encode(); rows = pathlib.Path("/proc/net/unix").read_bytes().splitlines()[1:]; sys.exit(0 if any(len(f := r.split(None, 7)) == 8 and f[7] == p and int(f[3], 16) & 0x10000 for r in rows) else 1)'
    docker kill "$app" >/dev/null
    docker run --rm "${runtime[@]}" --network none -v "$run-slot:/slot:ro" "$image" test -S /slot/app-slot.sock
    killed=$(date +%s.%N)
    docker start "$app" >/dev/null
    for _ in {1..80}; do
        if docker exec "$app" python3 -c "$listens" /slot/app-slot.sock; then break; fi
        sleep .25
    done
    docker exec "$app" python3 -c "$listens" /slot/app-slot.sock
    [[ $(docker inspect -f '{{.State.Running}}' "$app") == true ]]
    printf 'restart_to_listening_seconds %s\nrestart_count %s\n' \
        "$(python3 -c "import time; print(round(time.time() - $killed, 2))")" "$(docker inspect -f '{{.RestartCount}}' "$app")" > "$output/stale-slot.txt"
fi
fi
edge_network=none
if [[ "$mode" == shared-net ]]; then edge_network="container:$app"; fi
docker run -d --name "$edge" "${runtime[@]}" --network "$edge_network" -v "$run-slot:/slot:ro" \
    -v "$run-tls:/tls:ro" -v "$run-evidence:/out" "$image" \
    node --import tsx lab/defense/private-browser/run.ts 18443 /tls /out/run "${slot_args[@]}" >/dev/null
containers+=("$edge")
if [[ "$mode" == shared-net ]]; then
    [[ $(docker wait "$edge") != 0 && $(docker wait "$app") != 0 ]]
    docker logs "$app" 2>&1 | grep -q 'App and supervisor share a network namespace'
    if docker logs "$edge" 2>&1 | grep -q '"ready":true'; then exit 1; fi
    exit 0
fi
for _ in {1..60}; do
    if docker logs "$edge" 2>&1 | grep -q '"ready":true'; then break; fi
    [[ $(docker inspect -f '{{.State.Running}}' "$edge") == true ]]
    sleep .25
done
docker logs "$edge" 2>&1 | grep -q '"ready":true'
if [[ "$mode" != legacy ]]; then
for c in "$edge" "$app"; do
    docker inspect -f '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.Config.User}}' "$c"
    docker exec "$c" readlink /proc/self/ns/net
done > "$output/isolation.txt"
[[ $(docker exec "$edge" readlink /proc/self/ns/net) != "$(docker exec "$app" readlink /proc/self/ns/net)" ]]
docker exec "$app" sh -ec 'test ! -e /tls/server.key && test ! -d /out/run && test ! -e /var/run/docker.sock'

docker exec "$app" python3 -c '
import errno, pathlib, socket
assert not pathlib.Path("/slot/app-slot.sock").exists()
assert pathlib.Path("/slot/http.sock").is_socket()
with socket.socket() as client:
    client.settimeout(2)
    assert client.connect_ex(("127.0.0.1",18443)) == errno.ECONNREFUSED'
docker exec "$edge" cat /proc/net/tcp /proc/net/tcp6 > "$output/supervisor-tcp.txt"
docker exec -i "$app" python3 -c '
import os, pathlib, sys
pid, = pathlib.Path("/proc/1/task/1/children").read_text().split()
# Inspect the actual process created by app-slot.py, not its source text.
argv = pathlib.Path("/proc",pid,"cmdline").read_bytes().rstrip(b"\0").split(b"\0")
assert len(argv) == 2 and argv[0] == b"node" and argv[1].endswith(b"/lab/defense/next-app-bootstrap.cjs"), argv
print("Verified private Node bootstrap without preload flags")
fds = [os.readlink(p) for p in pathlib.Path("/proc",pid,"fd").iterdir()]
sockets = {fd for fd in fds if fd.startswith("socket:[")}
inet = {"socket:["+line.split()[9]+"]" for line in sys.stdin if line.split()[0]!="sl"}
assert len(sockets)>=2 and inet and sockets.isdisjoint(inet)
print("No application FD matches a supervisor TCP socket")' < "$output/supervisor-tcp.txt" >> "$output/isolation.txt"
fi

# Exercise the exact entry from the running slot image with a fresh IPC
# handshake in a separate process. This inspects the loader after bootstrap
# without preloading test code in the serving process or opening a debugger.
if [[ "$mode" == read ]]; then
    docker exec "$app" node --import tsx --test tests/private-next-bootstrap.test.ts > "$output/loader.tap"
fi

# The verifier shares only the entry loopback namespace and client credentials.
docker run --rm "${runtime[@]}" --network "container:$edge" -v "$run-client:/client:ro" \
    "$image" python3 -c '
import http.client, json, ssl
ctx = ssl.create_default_context(cafile="/client/server-ca.crt")
def request(route):
    c = http.client.HTTPSConnection("127.0.0.1", 18443, context=ctx, timeout=10)
    try:
        c.request("GET", route)
        r = c.getresponse()
        return r.status, r.getheader("x-limitmark-receipt"), r.read()
    finally:
        c.close()
try:
    request("/")
except (ssl.SSLError, ConnectionError, http.client.RemoteDisconnected):
    pass
else:
    raise RuntimeError("Ingress accepted a client without a certificate")
ctx.load_cert_chain("/client/client.crt", "/client/client.key")
rows = []
for route in ["/", "/admin"]:
    status, receipt, body = request(route)
    if route == "/":
        assert status == 200 and b"<html" in body
    else:
        assert 400 <= status < 500
    rows.append(dict(status=status, receipt=receipt))
print(json.dumps(rows))' > "$output/client.json"
if [[ "$mode" == supervisor-loss ]]; then
    docker kill "$edge" >/dev/null
    timeout 12 docker wait "$app" >/dev/null
    exit 0
elif [[ "$mode" == child-loss ]]; then
    # The real Python supervisor must report a child failure through the IPC
    # bridge. Killing the container instead would bypass that code entirely.
    docker exec "$app" python3 -c '
import os, pathlib, signal
pid, = pathlib.Path("/proc/1/task/1/children").read_text().split()
os.kill(int(pid), signal.SIGKILL)'
    [[ $(timeout 15 docker wait "$app") == 1 ]]
elif [[ "$mode" == app-term ]]; then
    docker kill --signal TERM "$app" >/dev/null
elif [[ "$mode" == app-loss ]]; then
    docker kill "$app" >/dev/null
else
    docker kill --signal TERM "$edge" >/dev/null
fi
code=$(timeout 45 docker wait "$edge")
docker cp "$edge:/out/run/." "$output/"
if [[ "$mode" == read || "$mode" == stale-slot || "$mode" == legacy ]]; then
    [[ "$code" == 0 ]]
    if [[ "$mode" == read || "$mode" == stale-slot ]]; then [[ $(timeout 15 docker wait "$app") == 0 ]]; fi
    docker run --rm -i "${runtime[@]}" --network none -v "$run-evidence:/out:ro" "$image" sh -ec '
        cat >/tmp/client.json
        node --import tsx lab/defense/private-browser/verify.ts /out/run /tmp/client.json
    ' < "$output/client.json" > "$output/reconciliation.json"
    python3 -c 'import json,sys; assert [m["decision"] for m in json.load(open(sys.argv[1]))["matches"]] == ["application-response","plane-l1-refusal"]' "$output/reconciliation.json"
else
    [[ "$code" != 0 ]]
    python3 -c 'import json,sys; s=json.load(open(sys.argv[1])); assert s["reason"]=="service-exited" and s["complete"] is False and s["drained"] is False' "$output/summary.json"
fi
