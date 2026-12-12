#!/usr/bin/env bash
# Per-run test roots. Only the public browser CA and scoped visitor passwords leave this host.
set -euo pipefail
umask 077
run=${1:?new stack run}
temp=$(mktemp -d "$run/control/issuer.XXXXXXXX")
trap 'rm -f -- "$temp"/*; rmdir -- "$temp"' EXIT
cd "$temp"
issue_ca() {
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -subj "/CN=P32R $1 CA" -addext 'basicConstraints=critical,CA:TRUE,pathlen:0' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -keyout "$1.key" -out "$1.crt" 2>/dev/null
}
issue_leaf() {
    local ca=$1 leaf=$2 usage=$3
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=P32R $leaf" \
        -keyout "$leaf.key" -out "$leaf.csr" 2>/dev/null
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' "extendedKeyUsage=$usage" > "$leaf.ext"
    if [[ $usage == serverAuth ]]; then printf '%s\n' 'subjectAltName=IP:127.0.0.1' >> "$leaf.ext"; fi
    openssl x509 -req -in "$leaf.csr" -CA "$ca.crt" -CAkey "$ca.key" -CAcreateserial -days 2 \
        -extfile "$leaf.ext" -out "$leaf.crt" 2>/dev/null
}
for ca in browser ingress visitor; do issue_ca "$ca"; done
issue_leaf browser browser-leaf serverAuth
issue_leaf ingress server serverAuth
issue_leaf visitor gateway clientAuth
install -m 600 -o 1000 -g 1000 server.key server.crt "$run/chain-tls/"
install -m 600 -o 1000 -g 1000 visitor.crt "$run/chain-tls/client-ca.crt"
install -m 600 -o 1000 -g 1000 gateway.crt gateway.key "$run/gateway-tls/"
install -m 600 -o 1000 -g 1000 browser-leaf.crt "$run/gateway-tls/browser.crt"
install -m 600 -o 1000 -g 1000 browser-leaf.key "$run/gateway-tls/browser.key"
install -m 600 -o 1000 -g 1000 ingress.crt "$run/gateway-tls/ingress-ca.crt"
install -m 600 browser.crt "$run/control/browser-ca.crt"
install -m 600 browser-leaf.crt "$run/control/browser-leaf.crt"
python3 - "$run" <<'PY'
import hashlib
import json
import secrets
import sys
from pathlib import Path
root = Path(sys.argv[1])
passwords = {f"visitor-{i}": secrets.token_urlsafe(32) for i in range(1, 10)}
(root / "control/visitors.json").write_text(json.dumps(passwords))
digests = {key: hashlib.sha256(value.encode()).hexdigest() for key, value in passwords.items()}
(root / "gateway-tls/visitors.json").write_text(json.dumps(digests))
PY
chown 1000:1000 "$run/gateway-tls/visitors.json"
