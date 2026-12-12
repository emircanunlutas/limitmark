#!/usr/bin/env bash
# B4: corrected RUNBOOK step 4 — recreate the forwarding account as a system account so UID 1000 maps to no host account.
set -euo pipefail
image=sha256:fc24f0440f51945d92ffb33d4f325cc45f34d74252b9c84d8caf2b0b91483275
args=(/mnt/lm-p32r b0-uidcheck "$image" 2-5 d74e2c044773603417f735eaa6f58be43cff5a85 846a8972c4db730dba85937bc04fab26ed673eae nvme)
set +e; bash /opt/lm-p32r/tools/stack.sh up "${args[@]}"; echo "corrected up with forward=UID1000 exit=$?"; set -e
[[ ! -e /mnt/lm-p32r/p32r-b0-uidcheck ]] && echo "no run directory created"
keyline=$(cat /home/lm-p32r-forward/.ssh/authorized_keys)
userdel -r lm-p32r-forward 2>/dev/null || true
useradd --system --create-home --shell /usr/sbin/nologin lm-p32r-forward
install -d -m 700 -o lm-p32r-forward -g lm-p32r-forward /home/lm-p32r-forward/.ssh
printf '%s\n' "$keyline" > /home/lm-p32r-forward/.ssh/authorized_keys
chown lm-p32r-forward:lm-p32r-forward /home/lm-p32r-forward/.ssh/authorized_keys; chmod 600 /home/lm-p32r-forward/.ssh/authorized_keys
id lm-p32r-forward; getent passwd 1000 || echo "UID 1000: no host account"; getent group 1000 || echo "GID 1000: no host group"
sshd -T -C user=lm-p32r-forward,host=gen,addr=10.200.0.2 | grep -E '^(maxsessions|permitopen|allowtcpforwarding) '
