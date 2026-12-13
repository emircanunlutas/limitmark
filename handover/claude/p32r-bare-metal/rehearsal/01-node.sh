#!/usr/bin/env bash
# Install official Node v22.23.3 on the rehearsal SUT and verify the published checksum.
set -euo pipefail
cd /tmp
v=v22.23.3
curl -fsSL -o SHASUMS256.txt "https://nodejs.org/dist/$v/SHASUMS256.txt"
curl -fsSL -o "node-$v-linux-x64.tar.xz" "https://nodejs.org/dist/$v/node-$v-linux-x64.tar.xz"
grep " node-$v-linux-x64.tar.xz\$" SHASUMS256.txt | sha256sum -c -
install -d /opt/node
tar -xJf "node-$v-linux-x64.tar.xz" -C /opt/node --strip-components=1
ln -sf /opt/node/bin/node /usr/local/bin/node
node --version
