#!/usr/bin/env bash
# B12: a crashed sampler must still leave an explicit guard reason (corrected guard.sh) and stop the stack.
set -uo pipefail
image=sha256:fc24f0440f51945d92ffb33d4f325cc45f34d74252b9c84d8caf2b0b91483275
bash /opt/lm-p32r/tools/stack.sh up /mnt/lm-p32r g1-sampler-crash "$image" 2-5 d74e2c044773603417f735eaa6f58be43cff5a85 846a8972c4db730dba85937bc04fab26ed673eae nvme >/dev/null
t0=$(date +%s); pid=$(pgrep -f "[s]ample.py /mnt/lm-p32r/p32r-g1-sampler-crash"); kill -KILL "$pid"; echo "sampler $pid killed"
while [[ $(systemctl is-active p32r-g1-sampler-crash-guard) =~ ^(active|deactivating)$ ]]; do sleep 1; done
echo "guard ended after $(( $(date +%s) - t0 )) s result=$(systemctl show p32r-g1-sampler-crash-guard -p Result --value) reason=[$(cat /mnt/lm-p32r/p32r-g1-sampler-crash/evidence/guard-stop.txt)] containers=[$(docker ps -aq --filter label=limitmark.p32r=g1-sampler-crash | tr '\n' ' ')] listeners=$(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l)"
