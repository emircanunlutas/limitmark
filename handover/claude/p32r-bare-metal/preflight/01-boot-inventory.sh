#!/usr/bin/env bash
# Read-only boot workload inventory of the generator candidate. Changes nothing.
set -u
sec() { printf '\n## %s\n' "$1"; }
sec host; date -u +%FT%TZ; uptime; uname -r; . /etc/os-release; echo "$PRETTY_NAME"
sec cpu; nproc; lscpu | grep -E 'Model name|Thread|Core|Socket|NUMA node\(s\)|MHz|Hypervisor'
for c in /sys/devices/system/cpu/cpu[0-9]*; do printf '%s siblings=%s\n' "${c##*/}" "$(cat $c/topology/thread_siblings_list)"; done
sec memory; free -m; df -h / | tail -1
sec running-services; systemctl list-units --type=service --state=running --no-pager --no-legend | awk '{print $1}'
sec enabled-non-default; systemctl list-unit-files --state=enabled --no-pager --no-legend | awk '{print $1}' | grep -v -E '^(apparmor|apport|cloud-|console-setup|cron|dmesg|e2scrub|getty|google-|grub|keyboard-setup|lvm2|multipathd|networkd-dispatcher|open-|pollinate|rsyslog|secureboot|setvtrgb|snap|ssh|sysstat|systemd-|ua-|ubuntu-|udisks|unattended|vgauth|chrony|irqbalance|ufw|blk-|dm-event|finalrd|iscsi|lxd|motd|rsync|thermald|wpa|ModemManager|NetworkManager|accounts-daemon|bluetooth|cups|dbus|polkit|remote-|serial-getty|uuidd|fwupd|man-db|logrotate|plymouth|tpm-|containerd|docker)' 
sec timers; systemctl list-timers --all --no-pager --no-legend | awk '{print $(NF-1), $NF}'
sec docker-containers; docker ps -a --format '{{.Names}}|{{.Image}}|{{.Status}}' 2>&1
for c in $(docker ps -aq 2>/dev/null); do docker inspect -f '{{.Name}} restart={{.HostConfig.RestartPolicy.Name}} started={{.State.StartedAt}}' "$c"; done
sec docker-images; docker images --format '{{.Repository}}:{{.Tag}} {{.ID}} {{.Size}}' 2>&1 | head -20
sec cron; for u in $(cut -d: -f1 /etc/passwd); do crontab -l -u "$u" 2>/dev/null | grep -v '^#' | sed "s/^/$u: /"; done; ls /etc/cron.d
sec listeners; ss -H -ltnup | awk '{print $1, $5, $7}' | sed 's/,fd=[0-9]*//g'
sec established; ss -H -tnp state established | awk '{print $4, $5, $6}' | sed 's/,fd=[0-9]*//g'
sec top-cpu; ps -eo pid,user,etimes,pcpu,rss,comm --sort=-pcpu | head -15
sec accounts-uid-ge-1000; getent passwd | awk -F: '$3>=1000 && $3<65534 {print $1, $3, $7}'; getent group docker
sec candidate-markers; systemctl list-units --all --no-pager --no-legend | grep -i -E 'lm-|pr8|pr9|p3|staging|custod|continuous|readiness|deposit|receiver' | awk '{print $1, $3, $4}'
ls -d /var/lib/lm-* /srv/lm-* /opt/limitmark* /opt/lm-* 2>/dev/null
sec node; command -v node && node --version; ls /opt
