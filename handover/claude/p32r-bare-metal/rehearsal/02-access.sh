#!/usr/bin/env bash
# Rehearsal SUT access: generator namespace, restricted forward account per RUNBOOK step 4, operator account.
set -euo pipefail
R=/opt/lm-p32r/rehearsal
# Generator side: separate network namespace and its own address, standing in for a physically separate host.
ip netns add gen
ip link add p32r-sut type veth peer name p32r-gen
ip link set p32r-gen netns gen
ip addr add 10.200.0.1/30 dev p32r-sut
ip link set p32r-sut up
ip netns exec gen ip link set lo up
ip netns exec gen ip addr add 10.200.0.2/30 dev p32r-gen
ip netns exec gen ip link set p32r-gen up
# RUNBOOK step 4, literally: a locked non-sudo account with no interactive shell. First account on a fresh host.
useradd -m -s /usr/sbin/nologin lm-p32r-forward
# Generator device account (simulated separate device) and its dedicated identity, generated on that device.
useradd -m -s /bin/bash p32r-gen
runuser -u p32r-gen -- ssh-keygen -q -t ed25519 -a 64 -N "" -f /home/p32r-gen/.ssh/limitmark-p32r-generator -C limitmark-p32r-generator
# Operator account, key-only, sudo for the qualification commands.
useradd -m -s /bin/bash p32r-operator
install -d -m 700 -o p32r-operator -g p32r-operator /home/p32r-operator/.ssh
install -m 600 -o p32r-operator -g p32r-operator "$R/operator.pub" /home/p32r-operator/.ssh/authorized_keys
printf '%s\n' 'p32r-operator ALL=(root) NOPASSWD: ALL' > /etc/sudoers.d/p32r-operator
chmod 440 /etc/sudoers.d/p32r-operator
# Forward key entry exactly as RUNBOOK step 4, with the generator source address.
install -d -m 700 -o lm-p32r-forward -g lm-p32r-forward /home/lm-p32r-forward/.ssh
printf 'from="10.200.0.2",restrict,port-forwarding,permitopen="127.0.0.1:18643" %s\n' \
  "$(cut -d' ' -f1,2 /home/p32r-gen/.ssh/limitmark-p32r-generator.pub) limitmark-p32r-generator" \
  > /home/lm-p32r-forward/.ssh/authorized_keys
chown lm-p32r-forward:lm-p32r-forward /home/lm-p32r-forward/.ssh/authorized_keys
chmod 600 /home/lm-p32r-forward/.ssh/authorized_keys
# sshd: key-only, explicit listeners, the packet's Match drop-in.
printf '%s\n' 'ListenAddress 127.0.0.1:2222' 'ListenAddress 10.200.0.1:22' 'PasswordAuthentication no' \
  'KbdInteractiveAuthentication no' 'PermitRootLogin no' 'AllowAgentForwarding no' \
  'AllowUsers p32r-operator@127.0.0.1 lm-p32r-forward@10.200.0.2' > /etc/ssh/sshd_config.d/10-p32r.conf
install -m 644 /opt/lm-p32r/tools-original/ssh-server.match /etc/ssh/sshd_config.d/90-p32r-forward.conf
systemctl disable --now ssh.socket >/dev/null 2>&1 || true
sshd -t
systemctl enable --now ssh.service >/dev/null 2>&1
systemctl restart ssh.service
ss -H -ltn '( sport = :22 or sport = :2222 )'
id lm-p32r-forward; id p32r-gen; id p32r-operator
echo "--- effective forward-account options"
sshd -T -C user=lm-p32r-forward,host=gen,addr=10.200.0.2 | grep -Ei '^(allowtcpforwarding|permitopen|allowstreamlocalforwarding|allowagentforwarding|x11forwarding|permittty|permittunnel|maxsessions|authenticationmethods|passwordauthentication|kbdinteractiveauthentication|gatewayports|permitlisten|disableforwarding) '
echo "--- effective operator options"
sshd -T -C user=p32r-operator,host=localhost,addr=127.0.0.1 | grep -Ei '^(allowtcpforwarding|permitopen|maxsessions|permittty|passwordauthentication|allowagentforwarding) '
echo "--- host key (console-equivalent channel)"
cat /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
