#!/usr/bin/env bash
# Read-only: map busy processes to units, then show the definition and recent journal of every non-stock unit that
# 01-boot-inventory.sh reported as a candidate marker. Unit names are discovered on the host, not listed here.
# (The run on 2026-12-12 named the seven discovered units explicitly; that as-run copy stays in owner custody.)
echo "## process -> unit"; ps -eo pid,user,etimes,pcpu,unit:34,comm --sort=-pcpu | head -22
mapfile -t units < <(systemctl list-units --all --no-pager --no-legend --plain 'lm-*' | awk '{print $1}')
for u in "${units[@]}"; do
  echo "## $u"; systemctl show "$u" -p Description -p User -p ExecStart -p Restart -p ActiveState -p SubState -p ActiveEnterTimestamp --no-pager | sed -E 's/ ; (start_time|stop_time|pid|code|status)=[^;]*//g' | cut -c1-260
  [[ $u == *.service ]] && { echo "## $u journal since boot"; journalctl -b -u "$u" --no-pager -o short-iso | tail -5 | cut -c1-220; }
done
