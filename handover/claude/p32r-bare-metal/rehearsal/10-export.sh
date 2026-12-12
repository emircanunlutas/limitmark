#!/usr/bin/env bash
# RUNBOOK evidence export step 3 on the SUT, plus a secret scan against this run's own control values.
set -euo pipefail
id=$1; tools=${2:-/opt/lm-p32r/tools-original}
run=/mnt/lm-p32r/p32r-$id
export_dir=/root/p32r-export; install -d -m 700 "$export_dir"
# Generator observations travel with the run under their own manifest (generator custody in a real campaign).
gen=/home/p32r-gen/out-$id
if [[ -d $gen ]]; then install -d -m 700 "$run/evidence/client"; cp -a "$gen/." "$run/evidence/client/"; fi
# Secret scan: this run's visitor passwords, any private key block, the TLS key bytes.
scan=$(mktemp -d); trap 'rm -rf -- "$scan"' EXIT
python3 -c 'import json,sys; [print(v) for v in json.load(open(sys.argv[1])).values()]' "$run/control/visitors.json" > "$scan/needles"
for k in "$run"/chain-tls/*.key "$run"/gateway-tls/*.key; do grep -v -- '-----' "$k" | head -1 >> "$scan/needles"; done
hits=$(grep -rIl -F -f "$scan/needles" "$run/evidence" || true)
keys=$(grep -rIl -E 'BEGIN [A-Z ]*PRIVATE KEY' "$run/evidence" || true)
printf 'secret-scan needles=%s files=%s hits=[%s] privateKeyBlocks=[%s]\n' "$(wc -l < "$scan/needles")" "$(find "$run/evidence" -type f | wc -l)" "$hits" "$keys"
[[ -z $hits && -z $keys ]]
python3 -B "$tools/manifest.py" create "$run/evidence" "$run/evidence/manifest.json"
tar -czf "$export_dir/p32r-$id.tgz" -C "$run" evidence
sha256sum "$export_dir/p32r-$id.tgz"
