#!/usr/bin/env bash
# Isolated generator setup on the candidate VM: system account, pinned Node, verified tools, preflight-only TLS/SSH material.
set -euo pipefail
B=/opt/lm-p32r-gen; G=/home/p32r-gen; PF=$G/pf; S=/tmp/p32r-pf
getent passwd p32r-gen >/dev/null || useradd --system --create-home --home-dir "$G" --shell /usr/sbin/nologin p32r-gen
echo "account: $(id p32r-gen)"; sudo -l -U p32r-gen 2>&1 | tail -1
install -d -m 755 -o root -g root "$B" "$B/tools" "$B/pf"
v=v22.23.3; f=node-$v-linux-x64.tar.xz
if [[ ! -x $B/node/bin/node ]]; then
  d=$(mktemp -d); ( cd "$d" && curl -fsSLO "https://nodejs.org/dist/$v/$f" && curl -fsSLO "https://nodejs.org/dist/$v/SHASUMS256.txt" && grep " $f\$" SHASUMS256.txt | sha256sum -c - )
  install -d "$B/node"; tar -xJf "$d/$f" -C "$B/node" --strip-components 1 --no-same-owner; rm -rf -- "$d"
fi
echo "node: $($B/node/bin/node --version)"
install -m 644 "$S/reads.mjs" "$S/reference.mjs" "$B/tools/"
python3 - "$S/tools-manifest.json" "$B/tools" <<'PY'
import hashlib, json, sys
m = json.load(open(sys.argv[1])); files = m.get("files", m)
entries = files.items() if isinstance(files, dict) else ((e["path"], e) for e in files)
for path, e in entries:
    if path not in ("reads.mjs", "reference.mjs"): continue
    want = e["sha256"] if isinstance(e, dict) else e
    got = hashlib.sha256(open(f"{sys.argv[2]}/{path}", "rb").read()).hexdigest()
    print(path, "manifest-match" if got == want else "MISMATCH " + got)
PY
install -m 644 "$S/reads-preflight.mjs" "$S/reference-preflight.mjs" "$S/pf.py" "$B/pf/"
install -d -m 700 -o p32r-gen -g p32r-gen "$PF" "$PF/ssh" "$PF/out"
runuser -u p32r-gen -- bash -ec '
  cd ~/pf; umask 077
  [[ -f tls.key ]] || openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=p32r-preflight-reference \
    -addext subjectAltName=IP:127.0.0.1 -keyout tls.key -out tls.crt 2>/dev/null
  [[ -f visitors.json ]] || python3 -c "import json,secrets; print(json.dumps({\"visitor-%d\" % i: secrets.token_urlsafe(32) for i in range(1, 5)}))" > visitors.json
  cd ssh
  [[ -f host_ed25519 ]] || ssh-keygen -q -t ed25519 -N "" -C p32r-preflight-host -f host_ed25519
  [[ -f client_ed25519 ]] || ssh-keygen -q -t ed25519 -N "" -C p32r-preflight-client -f client_ed25519
  printf "from=\"127.0.0.1\",restrict,port-forwarding,permitopen=\"127.0.0.1:28643\" %s\n" "$(cat client_ed25519.pub)" > authorized_keys
  printf "[127.0.0.1]:2222 %s\n" "$(cut -d" " -f1,2 host_ed25519.pub)" > known_hosts
  cat > sshd_config <<CFG
Port 2222
ListenAddress 127.0.0.1
HostKey $HOME/pf/ssh/host_ed25519
PidFile $HOME/pf/ssh/sshd.pid
AuthorizedKeysFile $HOME/pf/ssh/authorized_keys
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes yes
AllowTcpForwarding local
PermitOpen 127.0.0.1:28643
AllowStreamLocalForwarding no
AllowAgentForwarding no
X11Forwarding no
PermitTTY no
PermitTunnel no
MaxSessions 0
LogLevel ERROR
CFG
  cat > client.conf <<CFG
Host p32r-local
    HostName 127.0.0.1
    Port 2222
    User p32r-gen
    IdentityFile $HOME/pf/ssh/client_ed25519
    IdentitiesOnly yes
    StrictHostKeyChecking yes
    UserKnownHostsFile $HOME/pf/ssh/known_hosts
    ForwardAgent no
    ExitOnForwardFailure yes
    ServerAliveInterval 15
    ServerAliveCountMax 3
    LocalForward 127.0.0.1:18643 127.0.0.1:28643
CFG
  /usr/sbin/sshd -t -f sshd_config && echo "sshd config ok"
'
rm -rf -- "$S"
ls -l "$PF" "$PF/ssh" | awk '{print $1, $3, $NF}'
