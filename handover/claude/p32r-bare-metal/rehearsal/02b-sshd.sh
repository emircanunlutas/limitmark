#!/usr/bin/env bash
# Continuation of 02-access.sh after the missing /run/sshd on a socket-activated fresh Ubuntu 24.04.
set -euo pipefail
# sshd: key-only, explicit listeners, the packet's Match drop-in.
printf '%s\n' 'ListenAddress 127.0.0.1:2222' 'ListenAddress 10.200.0.1:22' 'PasswordAuthentication no' \
  'KbdInteractiveAuthentication no' 'PermitRootLogin no' 'AllowAgentForwarding no' \
  'AllowUsers p32r-operator@127.0.0.1 lm-p32r-forward@10.200.0.2' > /etc/ssh/sshd_config.d/10-p32r.conf
install -m 644 /opt/lm-p32r/tools-original/ssh-server.match /etc/ssh/sshd_config.d/90-p32r-forward.conf
systemctl disable --now ssh.socket >/dev/null 2>&1 || true
install -d -m 755 /run/sshd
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
