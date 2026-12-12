#!/usr/bin/env bash
# Thaw any frozen processes of a run and stop it with the given tools; report leftovers.
set -uo pipefail
tools=$1; id=$2
for c in $(docker ps -q --filter label=limitmark.p32r=$id); do
  for p in $(cat "/sys/fs/cgroup/system.slice/docker-$(docker inspect -f '{{.Id}}' "$c").scope/cgroup.procs" 2>/dev/null); do kill -CONT "$p" 2>/dev/null; done
done
bash "$tools/stack.sh" stop /mnt/lm-p32r "$id"; echo "stop-exit=$?"
systemctl reset-failed "p32r-$id-guard" 2>/dev/null
echo "leftover: [$(docker ps -a --filter label=limitmark.p32r=$id --format '{{.Names}}:{{.State}}' | tr '\n' ' ')] listeners=$(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l) tmpfs=$(mountpoint -q /mnt/lm-p32r/p32r-$id/evidence/gateway && echo mounted || echo none)"
