#!/usr/bin/env bash
# Clean up the original-tools shutdown run, then B10: an unexpected extra listener on a qualification port stops the stack.
set -uo pipefail
bash /opt/lm-p32r/tools/stack.sh stop /mnt/lm-p32r d2-power-orig; echo "d2-power-orig recovery stop exit=$? containers=[$(docker ps -a --filter label=limitmark.p32r=d2-power-orig -q | tr '\n' ' ')]"
image=sha256:fc24f0440f51945d92ffb33d4f325cc45f34d74252b9c84d8caf2b0b91483275
bash /opt/lm-p32r/tools/stack.sh up /mnt/lm-p32r e1-listener "$image" 2-5 d74e2c044773603417f735eaa6f58be43cff5a85 846a8972c4db730dba85937bc04fab26ed673eae nvme >/dev/null
echo "restart policy: $(docker inspect -f '{{.HostConfig.RestartPolicy.Name}} stopTimeout={{.Config.StopTimeout}}' p32r-e1-listener-gate)"
python3 -c 'import socket,time; s=socket.socket(socket.AF_INET6); s.bind(("::1",18643)); s.listen(); time.sleep(30)' & l=$!
t0=$(date +%s); for _ in $(seq 1 30); do sleep 1; [[ -f /mnt/lm-p32r/p32r-e1-listener/evidence/guard-stop.txt ]] && break; done
for _ in $(seq 1 60); do [[ $(systemctl is-active p32r-e1-listener-guard) == active ]] || break; sleep 1; done
kill $l 2>/dev/null; wait $l 2>/dev/null
echo "guard: [$(cat /mnt/lm-p32r/p32r-e1-listener/evidence/guard-stop.txt)] after $(( $(date +%s) - t0 )) s containers=[$(docker ps -a --filter label=limitmark.p32r=e1-listener -q | tr '\n' ' ')] listeners=$(ss -H -ltn '( sport = :18642 or sport = :18643 )' | wc -l)"
tail -1 /mnt/lm-p32r/p32r-e1-listener/evidence/samples.jsonl | python3 -c 'import json,sys; print("last sampled listeners:", json.loads(sys.stdin.read())["listeners"])'
