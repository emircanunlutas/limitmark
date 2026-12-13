#!/usr/bin/env bash
# Recreate the runtime-only generator netns after a distro restart, then rebind sshd to 10.200.0.1.
set -euo pipefail
[[ -e /run/netns/gen ]] && { echo "netns present"; exit 0; }
ip netns add gen
ip link add p32r-sut type veth peer name p32r-gen
ip link set p32r-gen netns gen
ip addr add 10.200.0.1/30 dev p32r-sut
ip link set p32r-sut up
ip netns exec gen ip link set lo up
ip netns exec gen ip addr add 10.200.0.2/30 dev p32r-gen
ip netns exec gen ip link set p32r-gen up
systemctl restart ssh; sleep 1; ss -H -ltn "( sport = :22 or sport = :2222 )" | awk "{print \$4}"
