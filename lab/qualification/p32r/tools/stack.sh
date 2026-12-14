#!/usr/bin/env bash
# Dedicated Ubuntu qualification host. Run as root. Never pass secrets as arguments.
set -euo pipefail
umask 077
tool_dir=$(cd -- "$(dirname -- "$0")" && pwd)
action=${1:?up or stop}; mount_path=${2:?mount path}; id=${3:?run ID}
[[ $EUID == 0 && $id =~ ^[a-z0-9][a-z0-9-]{2,30}$ ]]
mount_path=$(realpath -e -- "$mount_path")
[[ $mount_path == /mnt/* && $mount_path != *:* && $mount_path != *[[:space:]]* ]]
mountpoint -q -- "$mount_path"
[[ $(findmnt -n -o MAJ:MIN --target "$mount_path") != "$(findmnt -n -o MAJ:MIN --target /)" ]]
run="$mount_path/p32r-$id"
prefix="p32r-$id"
stop() {
    local part name label status
    status=0
    for part in gate edge app; do
        name="$prefix-$part"
        if ! label=$(docker inspect -f '{{index .Config.Labels "limitmark.p32r"}}' "$name" 2>/dev/null); then
            docker info >/dev/null || return 1
            continue
        fi
        [[ $label == "$id" ]] || return 1
        if docker stop -t 45 "$name" >/dev/null &&
            docker logs "$name" > "$run/evidence/$part.console.txt" 2>&1 &&
            docker inspect -f '{{json .State}}' "$name" > "$run/evidence/$part.state.json"; then
            docker rm "$name" >/dev/null || status=1
        else
            status=1
        fi
    done
    if mountpoint -q -- "$run/evidence/gateway"; then
        [[ $status == 0 ]] || return 1
        local archive="$run/evidence/gateway-tmpfs"
        mkdir -p -m 700 "$archive" || return 1
        cp -a "$run/evidence/gateway/." "$archive/" || return 1
        sync -f "$archive" || return 1
        umount "$run/evidence/gateway"
    fi
    return "$status"
}
if [[ $action == stop ]]; then
    [[ -d $run/evidence && ! -L $run && ! -L $run/evidence ]]
    exec 9> "$run/control/stop.lock"
    flock -w 120 9
    stop
    exit
fi
[[ $action == up ]]
image=${4:?sha256 Docker image ID}; cpus=${5:?physical-core-aligned CPU list}; commit=${6:?commit}; tree=${7:?tree}
audit_mode=${8:-nvme}; [[ $audit_mode == nvme || $audit_mode == tmpfs ]]
[[ $image =~ ^sha256:[a-f0-9]{64}$ && $cpus =~ ^[0-9]+([,-][0-9]+)*$ ]]
case "$commit:$tree" in
    d74e2c044773603417f735eaa6f58be43cff5a85:846a8972c4db730dba85937bc04fab26ed673eae|\
    8edd373f954a467b29866d602adcfa30467cc9bc:8d8d350370f4845382778fdf73c6c748ff59be2f|\
    3c1adafec9280552d1ac29eebe387eede872edf7:4e12cc2dd04d9d14494f0e307997c5d22e154ee2) ;;
    *) exit 2 ;;
esac
[[ $(docker info --format '{{.CgroupVersion}}') == 2 ]]
[[ $(. /etc/os-release; printf '%s:%s' "$ID" "$VERSION_ID") == ubuntu:24.04 ]]
[[ -z $(ss -H -ltn '( sport = :18642 or sport = :18643 )') ]]
[[ $(docker image inspect -f '{{.Id}}' "$image") == "$image" ]]
# Containers run as 1000:1000 and own the run's keys and audit. That identity must not be a host account or group.
if getent passwd 1000 >/dev/null || getent group 1000 >/dev/null; then
    echo "Host UID/GID 1000 exists; recreate it as a system account (useradd --system) before qualification" >&2
    exit 3
fi
[[ $(docker run --rm --network none "$image" git show -s '--format=%H %T' HEAD) == "$commit $tree" ]]
mkdir -m 700 -- "$run"
trap 'stop || true' EXIT
mkdir -m 700 "$run"/{control,evidence}
install -d -m 700 -o 1000 -g 1000 "$run"/{slot,chain-tls,gateway-tls,evidence/chain,evidence/gateway}
if [[ $audit_mode == tmpfs ]]; then
    mount -t tmpfs -o size=1g,uid=1000,gid=1000,mode=0700,nosuid,nodev,noexec tmpfs "$run/evidence/gateway"
fi
bash "$tool_dir/inventory.sh" "$mount_path" > "$run/evidence/inventory.txt"
printf '%s\n' "run=$id" "commit=$commit" "tree=$tree" "image=$image" "cpus=$cpus" "gatewayAudit=$audit_mode" > "$run/evidence/run.txt"
python3 "$tool_dir/topology.py" "$cpus" > "$run/evidence/cpuset.json"
bash "$tool_dir/tls.sh" "$run"
runtime=(--pull never --stop-timeout 45 --read-only --cap-drop ALL --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev,size=512m --user 1000:1000 --cpuset-cpus "$cpus" --pids-limit 256 --label "limitmark.p32r=$id" --log-opt max-size=10m --log-opt max-file=2)
docker run -d --name "$prefix-app" "${runtime[@]}" --memory 6g --memory-swap 6g --network none \
    -v "$run/slot:/slot" "$image" python3 lab/defense/private-browser/app-slot.py serve /slot >/dev/null
for _ in {1..50}; do [[ -S $run/slot/app-slot.sock ]] && break; sleep .2; done
[[ -S $run/slot/app-slot.sock ]]
docker run -d --name "$prefix-edge" "${runtime[@]}" --memory 6g --memory-swap 6g --network host \
    -v "$run/slot:/slot:ro" -v "$run/chain-tls:/tls:ro" -v "$run/evidence/chain:/out" "$image" \
    node --import tsx lab/defense/private-browser/continuous.ts 18642 /tls /out /slot \
    --segment-seconds=60 --segment-records=4096 --store-mib=12288 --store-segments=8192 --min-free-mib=20480 >/dev/null
for _ in {1..60}; do
    if docker logs "$prefix-edge" 2>&1 | grep -Fq '"ready":true'; then break; fi
    sleep .25
done
docker logs "$prefix-edge" 2>&1 | grep -F '"ready":true' > "$run/evidence/edge-ready.txt"
# Before tsx installs the gateway handlers, Node as PID 1 can ignore TERM.
# Let Docker init forward TERM and propagate the child status, including 143.
docker run -d --init --name "$prefix-gate" "${runtime[@]}" --memory 2g --memory-swap 2g --network host --ulimit fsize=1073741824:1073741824 \
    -v "$run/gateway-tls:/tls:ro" -v "$run/evidence/gateway:/out" "$image" \
    node --import tsx lab/defense/private-browser/staging-gateway.ts 18643 18642 /tls /tls/visitors.json /out/gateway.jsonl >/dev/null
for _ in {1..50}; do
    listeners=$(ss -H -ltn '( sport = :18642 or sport = :18643 )' | awk '{print $4}' | sort)
    [[ $listeners == $'127.0.0.1:18642\n127.0.0.1:18643' ]] && break
    sleep .2
done
[[ $listeners == $'127.0.0.1:18642\n127.0.0.1:18643' ]]
printf '%s\n' "$listeners" > "$run/evidence/application-listeners.txt"
code=$(curl --noproxy '*' --cacert "$run/control/browser-ca.crt" --max-time 5 -sS -o /dev/null -w '%{http_code}' https://127.0.0.1:18643/)
[[ $code == 401 ]]
printf 'anonymous=%s\n' "$code" >> "$run/evidence/run.txt"
for _ in {1..20}; do
    canary=$(python3 -c 'import json, sys; print("user = visitor-9:" + json.load(open(sys.argv[1]))["visitor-9"])' \
        "$run/control/visitors.json" | curl --config - --noproxy '*' --cacert "$run/control/browser-ca.crt" \
        --max-time 5 -sS -o /dev/null -w '%{http_code} %header{x-limitmark-receipt}' https://127.0.0.1:18643/ || true)
    code=${canary%% *}
    [[ $code == 200 ]] && break
    printf 'canaryAttempt=%s\n' "$canary" >> "$run/evidence/run.txt"
    sleep .25
done
[[ $code == 200 ]]
# The receipt makes the startup-canary stratum joinable with the accepted verifier.
printf 'authorizedCanary=%s\ncanaryReceipt=%s\n' "$code" "${canary#* }" >> "$run/evidence/run.txt"
# Host-local time limit and resource watchdog. Operator still stops gracefully before exporting.
unit="$prefix-guard"
# Its stop sequence may need 3 x 45 s; the default 90 s TimeoutStopSec would SIGKILL it and leave components running.
# After=docker.service makes shutdown stop the guard, and so the stack, before the Docker daemon.
systemd-run --quiet --unit "$unit" --property=RuntimeMaxSec=7500 --property=Type=exec \
    --property=TimeoutStopSec=300 --property=After=docker.service \
    /bin/bash "$tool_dir/guard.sh" "$mount_path" "$id"
trap - EXIT
printf '%s\n' "$run"
