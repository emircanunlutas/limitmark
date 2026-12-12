#!/usr/bin/env bash
# Operator hands the generator only the public CA/leaf and the aliases it needs, then the generator opens its forward.
set -euo pipefail
id=$1; tools=${2:-/opt/lm-p32r/tools-original}
run=/mnt/lm-p32r/p32r-$id; G=/home/p32r-gen
rm -rf "$G/private-$id"; install -d -m 700 -o p32r-gen -g p32r-gen "$G/private-$id" "$G/tools"
install -m 644 -o p32r-gen -g p32r-gen "$run/control/browser-ca.crt" "$run/control/browser-leaf.crt" "$G/private-$id/"
python3 - "$run/control/visitors.json" "$G/private-$id/visitors.json" <<'PY'
import json, os, sys
source = json.load(open(sys.argv[1]))
fd = os.open(sys.argv[2], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as stream:
    json.dump({k: v for k, v in source.items() if k != "visitor-9"}, stream)
PY
chown p32r-gen:p32r-gen "$G/private-$id/visitors.json"
install -m 644 -o p32r-gen -g p32r-gen "$tools/reads.mjs" "$tools/reference.mjs" "$tools/browser.mjs" "$G/tools/"
stat -c '%a %U %n' "$G/private-$id" "$G/private-$id"/*
