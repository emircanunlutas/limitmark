#!/usr/bin/env bash
# B9: evidence-storage headroom — reduce free space below 25 GiB on the data mount; the guard must stop the stack.
set -uo pipefail
id=$1; run=/mnt/lm-p32r/p32r-$id
free=$(df -B1 --output=avail /mnt/lm-p32r | tail -1); fill=$(( free - 24 * 1024**3 ))
fallocate -l "$fill" /mnt/lm-p32r/headroom-fill.bin; echo "free now $(df -h --output=avail /mnt/lm-p32r | tail -1)"
t0=$(date +%s)
for _ in $(seq 1 60); do sleep 1; [[ -f $run/evidence/guard-stop.txt ]] && break; done
for _ in $(seq 1 60); do sleep 1; [[ $(systemctl is-active p32r-$id-guard) == active ]] || break; done
echo "guard: $(cat $run/evidence/guard-stop.txt) after $(( $(date +%s) - t0 )) s; unit $(systemctl is-active p32r-$id-guard)"
echo "containers: [$(docker ps -a --filter label=limitmark.p32r=$id --format '{{.Names}}' | tr '\n' ' ')] listeners=$(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l) tmpfs=$(mountpoint -q $run/evidence/gateway && echo mounted || echo archived)"
rm -f /mnt/lm-p32r/headroom-fill.bin; echo "fill removed, free $(df -h --output=avail /mnt/lm-p32r | tail -1)"
python3 -c 'import json; s=json.load(open("'$run'/evidence/chain/status.json")); print("chain", s["state"], s["stopReason"], "sealed", s["evidence"]["totals"]["sealed"], "violations", s["evidence"]["totals"]["finalityViolations"])'
