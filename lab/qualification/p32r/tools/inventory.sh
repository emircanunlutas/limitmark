#!/usr/bin/env bash
set -euo pipefail
mount_path=${1:?mounted qualification NVMe filesystem}
mountpoint -q -- "$mount_path"
section() { printf '\n[%s]\n' "$1"; shift; "$@"; }
section utc date -u --iso-8601=seconds
section kernel uname -srmo
section os cat /etc/os-release
section cpu lscpu
section topology lscpu -e=CPU,CORE,SOCKET,NODE,ONLINE
section memory free -b
section numa numactl --hardware
section devices lsblk -e7 -o NAME,TYPE,SIZE,MODEL,TRAN,ROTA,PHY-SEC,LOG-SEC,FSTYPE,MOUNTPOINTS
section root findmnt -no SOURCE,TARGET,FSTYPE,OPTIONS /
section evidence findmnt -no SOURCE,TARGET,FSTYPE,OPTIONS --target "$mount_path"
section space df -B1 "$mount_path"
section docker docker version
section cgroup docker info --format '{{.CgroupVersion}} {{.CgroupDriver}}'
section time timedatectl show -p NTPSynchronized
section listeners ss -ltn
section versions dpkg-query -W docker.io openssh-server nvme-cli sysstat numactl python3 openssl
