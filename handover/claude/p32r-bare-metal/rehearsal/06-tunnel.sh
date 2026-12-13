#!/usr/bin/env bash
# Start (or stop) the generator's restricted forward inside the generator namespace; print its PID.
set -uo pipefail
G=/home/p32r-gen
if [[ $1 == stop ]]; then pkill -u p32r-gen -f '[s]sh -N -F /home/p32r-gen/.ssh/limitmark-p32r-forward.conf' ; echo stopped; exit 0; fi
ip netns exec gen runuser -u p32r-gen -- bash -c "nohup ssh -N -F $G/.ssh/limitmark-p32r-forward.conf p32r-generator >$G/tunnel.log 2>&1 & echo \$!"
for _ in $(seq 1 50); do ip netns exec gen ss -H -ltn 'sport = :18643' | grep -q 127.0.0.1:18643 && break; sleep .1; done
ip netns exec gen ss -H -ltnp 'sport = :18643'
