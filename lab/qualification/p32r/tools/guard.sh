#!/usr/bin/env bash
set -euo pipefail
umask 077
tool_dir=$(cd -- "$(dirname -- "$0")" && pwd)
mount_path=$1; id=$2
run="$mount_path/p32r-$id"
reason=watchdog-error
finish() {
    printf '%s %s\n' "$(date -u --iso-8601=seconds)" "$reason" > "$run/evidence/guard-stop.txt"
    bash "$tool_dir/stack.sh" stop "$mount_path" "$id"
}
trap finish EXIT
trap 'reason=watchdog-signal; exit' TERM INT
# A sampler failure must still leave an explicit reason; its traceback stays in the unit journal.
if ! reason=$(python3 "$tool_dir/sample.py" "$run" "$id") || [[ -z $reason ]]; then
    reason=watchdog-error
fi
