#!/usr/bin/env bash
# B8: state after an abrupt SUT power loss and reboot, then operator recovery stop and evidence classification.
set -uo pipefail
id=$1; run=/mnt/lm-p32r/p32r-$id
for _ in $(seq 1 60); do systemctl is-active docker >/dev/null 2>&1 && break; sleep 1; done
echo "boot: $(systemctl is-system-running) uptime=$(cut -d. -f1 /proc/uptime)s mount=$(findmnt -no SOURCE /mnt/lm-p32r)"
echo "containers: [$(docker ps -a --filter label=limitmark.p32r=$id --format '{{.Names}}:{{.State}}:{{.Status}}' | tr '\n' ' ')]"
echo "restart policy: $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' p32r-$id-gate 2>/dev/null)"
echo "guard unit: $(systemctl is-active p32r-$id-guard)  listeners: $(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l)"
echo "gateway tmpfs: $(mountpoint -q $run/evidence/gateway && echo mounted || echo 'not mounted')  audit files: [$(ls $run/evidence/gateway 2>/dev/null | tr '\n' ' ')]"
python3 -c 'import json; s=json.load(open("'$run'/evidence/chain/status.json")); print("chain status (stale):", s["state"], "sealed", s["evidence"]["totals"]["sealed"], "open", s["evidence"]["open"] and s["evidence"]["open"].get("name"))'
echo "samples rows: $(wc -l < $run/evidence/samples.jsonl)  torn tail: $(tail -c1 $run/evidence/samples.jsonl | od -An -c | tr -d ' ')"
bash /opt/lm-p32r/tools/stack.sh stop /mnt/lm-p32r "$id"; echo "recovery stop exit=$?"
echo "after stop: containers=[$(docker ps -a --filter label=limitmark.p32r=$id --format '{{.Names}}' | tr '\n' ' ')] evidence=[$(ls $run/evidence | tr '\n' ' ')]"
for p in gate edge app; do python3 -c "import json,sys; s=json.load(open(sys.argv[1])); print(sys.argv[2], s['Status'], 'exit', s['ExitCode'], 'finished', s['FinishedAt'][:19])" $run/evidence/$p.state.json $p; done
for s in $run/evidence/chain/segments/*/; do printf '%s summary=%s journal-bytes=%s\n' "$(basename $s)" "$([[ -f $s/summary.json ]] && echo yes || echo NO)" "$(stat -c %s $s/journal.jsonl 2>/dev/null)"; done
