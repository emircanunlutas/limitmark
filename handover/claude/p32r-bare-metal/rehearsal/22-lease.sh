#!/usr/bin/env bash
# B7: lease paths with a REHEARSAL-ONLY short-lease copy (sampler window 90 s, unit RuntimeMaxSec 150 s).
set -uo pipefail
src=/opt/lm-p32r/tools; short=/opt/lm-p32r/tools-shortlease
rm -rf "$short"; cp -a "$src" "$short"
sed -i 's/if elapsed >= 7200:/if elapsed >= 90:/' "$short/sample.py"
sed -i 's/--property=RuntimeMaxSec=7500/--property=RuntimeMaxSec=150/' "$short/stack.sh"
grep -n 'elapsed >= 90' "$short/sample.py"; grep -n 'RuntimeMaxSec=150' "$short/stack.sh"
image=sha256:fc24f0440f51945d92ffb33d4f325cc45f34d74252b9c84d8caf2b0b91483275
up() { bash "$short/stack.sh" up /mnt/lm-p32r "$1" "$image" 2-5 d74e2c044773603417f735eaa6f58be43cff5a85 846a8972c4db730dba85937bc04fab26ed673eae nvme >/dev/null; }
watch() { local id=$1 t0=$2; while [[ $(systemctl is-active "p32r-$id-guard") == active || $(systemctl is-active "p32r-$id-guard") == deactivating ]]; do sleep 2; done
  echo "$id: guard ended after $(( $(date +%s) - t0 )) s, result=$(systemctl show p32r-$id-guard -p Result --value 2>/dev/null) reason=[$(cat /mnt/lm-p32r/p32r-$id/evidence/guard-stop.txt)] containers=[$(docker ps -a --filter label=limitmark.p32r=$id --format '{{.Names}}' | tr '\n' ' ')] listeners=$(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l)"; }
up c1-lease; t0=$(date +%s); echo "c1-lease up; waiting for the sampler window limit"; watch c1-lease "$t0"
up c2-sampler-hang; t0=$(date +%s)
pid=$(pgrep -f "[s]ample.py /mnt/lm-p32r/p32r-c2-sampler-hang"); kill -STOP "$pid"; echo "c2: sampler $pid stopped (hung watchdog); waiting for RuntimeMaxSec"
watch c2-sampler-hang "$t0"
journalctl -u p32r-c2-sampler-hang-guard --no-pager -o cat | grep -E 'Maximum runtime|Stopping|Deactivated|Failed|timed out' | head -4
