#!/usr/bin/env bash
# Generator client config from the packet template and negative checks of the restricted forward account.
set -uo pipefail
G=/home/p32r-gen
sed -e 's/ENTER_BARE_METAL_IP/10.200.0.1/' /opt/lm-p32r/tools-original/ssh-forward.conf > $G/.ssh/limitmark-p32r-forward.conf
printf '10.200.0.1 %s\n' "$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)" > $G/.ssh/limitmark-p32r-known_hosts
chown p32r-gen:p32r-gen $G/.ssh/limitmark-p32r-forward.conf $G/.ssh/limitmark-p32r-known_hosts
chmod 600 $G/.ssh/limitmark-p32r-forward.conf $G/.ssh/limitmark-p32r-known_hosts
stat -c '%a %U %n' $G/.ssh $G/.ssh/*
gen() { ip netns exec gen runuser -u p32r-gen -- "$@"; }
C=(-F $G/.ssh/limitmark-p32r-forward.conf -o BatchMode=yes -o ConnectTimeout=5)
echo "== T1 interactive/exec session must be refused"
gen timeout 15 ssh "${C[@]}" -o ClearAllForwardings=yes p32r-generator true; echo "exit=$?"
echo "== T2 stdio forward to 127.0.0.1:22 must be refused"
gen timeout 15 ssh "${C[@]}" -o ClearAllForwardings=yes -W 127.0.0.1:22 p32r-generator </dev/null; echo "exit=$?"
echo "== T3 remote forward must be refused (ExitOnForwardFailure)"
gen timeout 15 ssh "${C[@]}" -o ClearAllForwardings=yes -N -R 127.0.0.1:28000:127.0.0.1:22 p32r-generator; echo "exit=$?"
echo "== T4 sftp subsystem must be refused"
gen timeout 15 sftp -F $G/.ssh/limitmark-p32r-forward.conf -o BatchMode=yes -o ClearAllForwardings=yes p32r-generator </dev/null; echo "exit=$?"
echo "== T5 same key from a non-declared source address (SUT root namespace) must be refused"
timeout 15 runuser -u p32r-gen -- ssh "${C[@]}" -o ClearAllForwardings=yes -o HostName=10.200.0.1 -N -L 127.0.0.1:28001:127.0.0.1:18643 p32r-generator & p=$!
sleep 3; kill $p 2>/dev/null; wait $p; echo "exit=$?"
echo "== T6 password and keyboard-interactive not offered"
gen timeout 15 ssh -F $G/.ssh/limitmark-p32r-forward.conf -o PreferredAuthentications=password,keyboard-interactive -o PubkeyAuthentication=no -o BatchMode=yes -o ClearAllForwardings=yes p32r-generator true; echo "exit=$?"
echo "== T7 operator key cannot log in as the forward account"
gen timeout 15 ssh -F $G/.ssh/limitmark-p32r-forward.conf -o BatchMode=yes -o ClearAllForwardings=yes -o User=p32r-operator p32r-generator true; echo "exit=$?"
echo "== sshd journal (last 25 lines)"
journalctl -u ssh.service --no-pager -n 25 -o cat
