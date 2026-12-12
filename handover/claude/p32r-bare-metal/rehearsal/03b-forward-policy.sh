#!/usr/bin/env bash
# Forward-policy checks without ClearAllForwardings, and the authorized_keys from= restriction in isolation.
set -uo pipefail
G=/home/p32r-gen
grep -v '^ *LocalForward' $G/.ssh/limitmark-p32r-forward.conf > $G/.ssh/noforward.conf
chown p32r-gen:p32r-gen $G/.ssh/noforward.conf; chmod 600 $G/.ssh/noforward.conf
gen() { ip netns exec gen runuser -u p32r-gen -- "$@"; }
C=(-F $G/.ssh/noforward.conf -o BatchMode=yes -o ConnectTimeout=5)
probe() { gen bash -c "exec 3<>/dev/tcp/127.0.0.1/$1 && echo connected-local-$1" 2>&1; }
echo "== T3 remote forward request must be refused"
gen timeout 15 ssh "${C[@]}" -N -R 127.0.0.1:28000:127.0.0.1:22 p32r-generator; echo "exit=$?"
echo "== T8 local forward to non-permitted 127.0.0.1:18642 must be administratively prohibited"
gen timeout 12 ssh "${C[@]}" -v -N -L 127.0.0.1:28642:127.0.0.1:18642 p32r-generator 2>/tmp/t8.log & p=$!
sleep 3; probe 28642; sleep 1; kill $p 2>/dev/null; wait $p 2>/dev/null
grep -E 'administratively prohibited|open failed|channel .*: open' /tmp/t8.log | head -3
echo "== T9 local forward to permitted 127.0.0.1:18643, nothing listening yet: connect refused, not prohibited"
gen timeout 12 ssh "${C[@]}" -v -N -L 127.0.0.1:28643:127.0.0.1:18643 p32r-generator 2>/tmp/t9.log & p=$!
sleep 3; probe 28643; sleep 1; kill $p 2>/dev/null; wait $p 2>/dev/null
grep -E 'administratively prohibited|open failed|Connection refused|channel .*: open' /tmp/t9.log | head -3
echo "== T10 hostname alias in the forward target (localhost:18643) must be refused by exact PermitOpen"
gen timeout 12 ssh "${C[@]}" -v -N -L 127.0.0.1:28644:localhost:18643 p32r-generator 2>/tmp/t10.log & p=$!
sleep 3; probe 28644; sleep 1; kill $p 2>/dev/null; wait $p 2>/dev/null
grep -E 'administratively prohibited|open failed' /tmp/t10.log | head -2
echo "== T5b from= in isolation: second sshd without AllowUsers, client from 10.200.0.1"
install -d -m 755 /run/sshd
/usr/sbin/sshd -D -e -p 2022 -o ListenAddress=10.200.0.1:2022 -o AllowUsers=lm-p32r-forward -o PidFile=/run/sshd-t5b.pid 2>/tmp/t5b-server.log & s=$!
sleep 1
timeout 10 runuser -u p32r-gen -- ssh "${C[@]}" -p 2022 -o HostKeyAlias=10.200.0.1 -N p32r-generator; echo "exit=$?"
kill $s; wait $s 2>/dev/null
grep -E 'not from a permitted host|from=|Accepted|Failed|denied' /tmp/t5b-server.log | head -4
