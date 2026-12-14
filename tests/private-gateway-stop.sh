#!/usr/bin/env bash
# Run as root from the repository root on a private Linux Docker host.
# No published ports. The supplied image must already contain the production build.
set -euo pipefail
umask 077
image=${1:?local private-browser image}
tools=lab/qualification/p32r/tools
grep -Fq 'docker run -d --init --name "$prefix-gate"' "$tools/stack.sh"
dir=$(mktemp -d)
cid=
cleanup() {
    if [[ -n $cid ]]; then docker rm -f "$cid" >/dev/null; fi
    rm -rf -- "$dir"
}
trap cleanup EXIT
mkdir "$dir/control"
install -d -m 700 -o 1000 -g 1000 "$dir"/{chain-tls,gateway-tls}
bash "$tools/tls.sh" "$dir"
for phase in loading immediate ready; do
    out="$dir/$phase"
    install -d -m 700 -o 1000 -g 1000 "$out"
    preload=()
    if [[ $phase == loading ]]; then
        # Make the pre-handler interval deterministic without changing the gateway.
        preload=(--import 'data:text/javascript,console.log("loading");await new Promise(r=>setTimeout(r,10000))')
    fi
    cid=$(docker run -d --init --pull never --network none --read-only --cap-drop ALL \
        --security-opt no-new-privileges --tmpfs /tmp:rw,nosuid,nodev --user 1000:1000 \
        -v "$dir/gateway-tls:/tls:ro" -v "$out:/out" "$image" node "${preload[@]}" --import tsx \
        lab/defense/private-browser/staging-gateway.ts 18643 18642 /tls /tls/visitors.json /out/gateway.jsonl)
    if [[ $phase != immediate ]]; then
        for _ in {1..50}; do
            if docker logs "$cid" 2>&1 | grep -Fq "$phase"; then break; fi
            sleep .1
        done
        docker logs "$cid" 2>&1 | grep -Fq "$phase"
    fi
    docker stop -t 4 "$cid" >/dev/null
    code=$(docker inspect -f '{{.State.ExitCode}}' "$cid")
    echo "$phase exit=$code"
    case $phase in
        loading) [[ $code == 143 && ! -e $out/gateway.jsonl ]] ;;
        immediate) [[ $code == 143 || $code == 0 ]] ;;
        ready) [[ $code == 0 && -f $out/gateway.jsonl ]] ;;
    esac
    docker rm "$cid" >/dev/null
    cid=
done
