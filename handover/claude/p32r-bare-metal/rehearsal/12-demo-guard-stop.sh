#!/usr/bin/env bash
# D1: guard stop path when two components do not exit on SIGTERM (simulated by SIGSTOP of their processes).
set -uo pipefail
tools=$1; id=$2
image=sha256:fc24f0440f51945d92ffb33d4f325cc45f34d74252b9c84d8caf2b0b91483275
bash "$tools/stack.sh" up /mnt/lm-p32r "$id" "$image" 2-5 d74e2c044773603417f735eaa6f58be43cff5a85 846a8972c4db730dba85937bc04fab26ed673eae tmpfs >/dev/null || { echo "up failed"; exit 1; }
systemctl show "p32r-$id-guard" -p TimeoutStopUSec -p After | tr '\n' ' '; echo
cg() { cat "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' "p32r-$id-$1").scope/cgroup.procs"; }
for part in edge app; do for p in $(cg $part); do kill -STOP "$p"; done; done
echo "froze edge and app processes"
t0=$(date +%s); systemctl stop --no-block "p32r-$id-guard"
for i in $(seq 0 5 160); do
  sleep 5
  printf 't=%3ss guard=%-12s containers=[%s]\n' "$(( $(date +%s) - t0 ))" "$(systemctl is-active "p32r-$id-guard")" \
    "$(docker ps --filter label=limitmark.p32r=$id --format '{{.Names}}:{{.State}}' | tr '\n' ' ')"
  [[ $(systemctl is-active "p32r-$id-guard") != active && $(systemctl is-active "p32r-$id-guard") != deactivating ]] && break
done
journalctl -u "p32r-$id-guard" --no-pager -o cat | grep -E 'Stopping|Killing|SIGKILL|timed out|Deactivated|Failed|Consumed' | tail -6
echo "guard-stop.txt: $(cat /mnt/lm-p32r/p32r-$id/evidence/guard-stop.txt 2>/dev/null)"
echo "gateway tmpfs still mounted: $(mountpoint -q /mnt/lm-p32r/p32r-$id/evidence/gateway && echo yes || echo no)"
echo "leftover: $(docker ps -a --filter label=limitmark.p32r=$id --format '{{.Names}}:{{.State}}' | tr '\n' ' ')"
echo "listeners: $(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l)"
