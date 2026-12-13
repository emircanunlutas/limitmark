# Rehearse, commission, run and close out P3.2R

The owner authorizes any rental separately. Run the host commands exclusively on the dedicated qualification server, after its commission check. Use the Windows host commands in PowerShell and target commands in Bash. Keep a root-only copy of control files in place until evidence checks finish. Use the phase and acceptance gates in [METHOD.md](METHOD.md) alongside this runbook.

## Reproduce local evidence

The preparation folder is `D:\LimitMark-Developing-TempFiles\product-dev\p32r-bare-metal-preparation`. Its detached checkout is `src`. Use new output names for reruns. Linux Docker Desktop, Node 22, Python ≥3.11, and installed Edge/Chromium reproduce the local checks. Postgres runs in the repo's loopback-only disposable Docker lab. Review the checkout's `package.json` first.

~~~powershell
gh api repos/emircanunlutas/limitmark/git/commits/d74e2c044773603417f735eaa6f58be43cff5a85 --jq '{sha,tree:.tree.sha,parents:[.parents[].sha]}'
git ls-remote https://github.com/emircanunlutas/limitmark.git refs/heads/master
gh run view 48967638823 -R emircanunlutas/limitmark --json headSha,headBranch,conclusion,status,url
py -3 -B tools/manifest.py verify evidence evidence-manifest.json
Set-Location src
git status --short --branch
git show -s --format='%H %T' HEAD
$env:NEXT_TELEMETRY_DISABLED='1'
$env:BROWSER_EXECUTABLE='C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe'
npm ci --no-audit --no-fund
npm run build
npm run test:private-browser-continuity -- ../browser-recheck.json
npm run test:private-customer-journey -- ../inquiry-recheck
node --import tsx ../tools/local-smoke.mts ../private-smoke-recheck
~~~

The browser and inquiry test outputs above use new paths. For continuous verification on Windows, use PR100's `tools/run-continuous.sh` wrapper with `limitmark-p32r:d74e2c04`, a new output directory, and `continuity` from `src`, under Git Bash with Docker Desktop. The wrapper only adapts Docker copy paths and Git safety. For Linux, run the accepted `bash tests/private-continuous.sh limitmark-p32r:d74e2c04 NEW_OUTPUT continuity` directly. `evidence/linux-continuous/independent-reconciliation.json` can be regenerated with `tools/reconcile.py` and the included normalized client observations. `tools/db-compare.py evidence/db-after.jsonl evidence/protected-journey-db NEW_OUTPUT.json` regenerates the independent comparison. The accepted journey test deliberately creates historical, admin-lookalike and duplicate-attribution fixtures. Cross-check each anomaly against the test source before classifying it. Use an ordinary standalone inquiry on a fresh DB for zero-unexplained-mismatch commissioning.

To rebuild the accepted OCI image, clone the nominated revision into a new shallow build context, remove origin, record its commit and tree, ensure `git status --porcelain` is empty, and run the repository Dockerfile. This keeps credentials and workstation-generated build directories outside the context. The comparison images were built locally with the same recipe and are together in `comparison-images.tar`. Verify `evidence/comparison-transfer-sha256.txt` and record the actual image IDs for each run.

~~~bash
git clone --depth 1 --no-tags --revision=d74e2c044773603417f735eaa6f58be43cff5a85 "$AUTHORIZED_GIT_SOURCE" clean-d74e2c04
git -C clean-d74e2c04 remote remove origin
git -C clean-d74e2c04 show -s --format='%H %T'
test -z "$(git -C clean-d74e2c04 status --porcelain)"
docker build --platform linux/amd64 -f clean-d74e2c04/lab/defense/private-browser/Dockerfile \
  -t limitmark-p32r:d74e2c04 clean-d74e2c04
~~~

Use the locally tested `accepted-image.tar` for the first hardware rehearsal. It is an amd64 Linux Docker save. Verify its SHA-256 against `evidence/image-transfer-sha256.txt` before and after transfer. A rebuild with the pinned Docker base and lockfile should produce equivalent application inputs. A reproducible build record need not have the same OCI ID after a rebuild, so capture the actual ID. Keep private repository images and the packet in owner custody.

## Owner authorization and server setup

1. Name the authorized generator, SSH source addresses and identities, storage volume, data custodian, date window and provider workload authorization in a private commissioning record. Keep the approved provider correspondence in owner custody. Decide whether forwarded measurements satisfy the end-to-end objective. An authorized physically independent generator and a successful headroom rehearsal are readiness prerequisites.
2. Before checkout, verify live stock, invoice currency, hourly rate, fees, projected traffic and termination behavior. Select the Lithuania EPYC 7313P, 64 GB, 250 GB OS and 1 TB NVMe plan first. Amsterdam's 4 TB model is a separate hardware condition. Select Ubuntu 24.04 LTS and the qualification-only operator **public** key in the provider panel. Complete the purchase separately after authorization. [Cherry Servers dedicated server documentation](https://www.cherryservers.com/knowledge/docs/compute/dedicated-servers)
3. Create dedicated Ed25519 identities on the operator and generator devices, each with its own passphrase and private file. Use a local SSH agent if needed and transfer only `.pub` files. Generate from the intended device before rental. Validate that its SSH directory is owner-only. Example key names and commands follow.

~~~bash
ssh-keygen -t ed25519 -a 64 -f ~/.ssh/limitmark-p32r-operator -C limitmark-p32r-operator
# Run on the generator separately.
ssh-keygen -t ed25519 -a 64 -f ~/.ssh/limitmark-p32r-generator -C limitmark-p32r-generator
~~~

4. Use the provider console to obtain the SSH host public key and fingerprint, then pin that key in the dedicated known-hosts file on each client. Restrict provider or host ingress over IPv4 and IPv6 to SSH from the declared source addresses. Keep console access available during changes. Use key-only SSH for operators and disable forwarding-agent use. For the generator, create a locked non-sudo account called `lm-p32r-forward` with no interactive shell. Install the following key entry under that account and `tools/ssh-server.match` in its own sshd drop-in. Apply the account/address permissions of OpenSSH. Validate effective options with `sshd -t` and `sshd -T -C user=lm-p32r-forward,host=<host>,addr=<generator-source>` before reload. Verify the forward, lack of shell, and denial of forwarding to other private ports using only the new host. Use the included client config with the actual pinned host. [OpenSSH server configuration](https://github.com/openssh/openssh-portable/blob/master/sshd_config.5)

~~~text
from="<GENERATOR_SOURCE_IP>",restrict,port-forwarding,permitopen="127.0.0.1:18643" ssh-ed25519 <PUBLIC_KEY> limitmark-p32r-generator
~~~

~~~bash
ssh -N -F ~/.ssh/limitmark-p32r-forward.conf p32r-generator
~~~

5. Identify OS and data disks by WWN/serial in the provider console and `lsblk`. Mount the confirmed secondary NVMe filesystem at a dedicated root-owned `/mnt/lm-p32r` by UUID in the new server's fstab. If blank, prepare the filesystem only after confirming the exact device and its contents. Record the actual mount and filesystem options. Install Ubuntu prerequisites on the new server only. Pin or record effective package versions and use the same host patch state for comparisons. Provision Node 22.23.3 on the host for reference, inquiry lab and tooling. Verify official Node release checksums and use pinned browser and Postgres images. Save `docker compose version`, `node --version`, `openssl version`, `systemd --version`, and package versions. Set the Docker daemon data root on the mounted data volume before first use and require `/mnt/lm-p32r` before starting Docker, or use a separately verified lab cluster physically on that mount. The pinned repo lab creates a named container with an anonymous data volume under Docker's data root. Confirm its actual mount with `docker inspect`, exporting only the mount source and device mapping. Save the effective PostgreSQL 17 image digest and keep it fixed.

~~~bash
sudo apt-get update
sudo apt-get install docker.io docker-compose-v2 curl git iproute2 python3 numactl nvme-cli sysstat strace openssl openssh-server
sudo docker compose version
sudo timedatectl show -p NTPSynchronized
sudo bash /opt/lm-p32r/tools/inventory.sh /mnt/lm-p32r
~~~

6. Copy the reviewed tools to a root-owned `/opt/lm-p32r/tools` and verify the tools manifest. Keep image tar and source private. Load and verify that the actual Docker image ID matches the transferred one. Run a closed-intake startup with the equivalent of two physical cores from one NUMA node, chosen from the actual topology and including sibling IDs. Accept commissioning only after listener, warm authorized, chain, NVMe and private SSH checks pass. Run the guard and verify its cadence and a controlled stop in this smoke. Use a new ID for every run.

~~~bash
sudo docker load -i /opt/lm-p32r/accepted-image.tar
image=$(sudo docker image inspect -f '{{.Id}}' limitmark-p32r:d74e2c04)
commit=d74e2c044773603417f735eaa6f58be43cff5a85
tree=846a8972c4db730dba85937bc04fab26ed673eae
sudo python3 -B /opt/lm-p32r/tools/topology.py "$CPU_LIST"
sudo bash /opt/lm-p32r/tools/stack.sh up /mnt/lm-p32r smoke-01 "$image" "$CPU_LIST" "$commit" "$tree" nvme
sudo systemctl is-active p32r-smoke-01-guard
sudo ss -ltn
~~~

The root-owned run's `control` directory contains the browser public CA/leaf and per-run visitor passwords. Copy the public files and only the aliases needed for the block over the authenticated operator channel into a mode-0700 generator directory, with mode 0600 for the visitor JSON. Pass the file paths to clients. Keep the forward on the independent generator, record its source, and confirm the anonymous 401, authenticated canary and closed intake. Do not include control files, database state, keys, SSH client configuration values, repo credentials, database statements or customer payloads in evidence. The SSH forwarding account gets no operator files. For a reference arm, use the same TLS/browser files on the SUT and run `reference.mjs` on loopback while the gateway is stopped, under a dedicated unprivileged UID with read-only access to its temporary files. Report actual RTT and reference headroom.

~~~bash
node tools/reads.mjs window-001.jsonl window-001-plan.json private/browser-ca.crt private/visitors.json
node tools/browser.mjs /path/to/dependency-checkout private/browser-leaf.crt private/visitors.json browser-2.json 2
~~~

## Inquiry profile and transactional check

Stop the closed read deployment first. Use a new per-run TLS/control directory, dedicated synthetic visitor credentials, and the existing finite launcher from [accepted STAGING.md](src/lab/defense/private-browser/STAGING.md). For its shared TLS directory use the browser leaf cert/key, gateway cert/key and ingress CA from the gateway TLS directory and the server cert/key and client CA from the chain TLS directory. Keep copies owner-only. The loaded inquiry window is capped at five minutes, 512 chain records, and one writer. Preflight closed intake before opening it. Use a planned handful of positive form submissions from the private browser, at controlled spacing, and a finite read background through the same gateway. Reserve enough chain records for all assets and closeout. Capture whether the confirmation text `Talebinizi aldık.` appeared and whether a retry was used. The accepted integration test gives exact selectors, synthetic fixtures and negative controls. Record verified transport results and preserve any ambiguous attempts. Run the launcher as an unprivileged operator with only the writer/proof variables. Run recovery and independent SQL in separate sessions.

~~~bash
umask 077
npm run lab:db:up -- 17 --inquiry "$PRIVATE_DB_STATE"
# The wrapper loads the scoped credentials into the corresponding launcher only.
node /opt/lm-p32r/tools/lab-db-env.mjs writer "$PRIVATE_DB_STATE/pg17.json" 18643 18642 "$PRIVATE_TLS" "$VISITOR_DIGESTS" "$INQUIRY_EVIDENCE"
# With the writer stopped, run the accepted read-only operator recovery with its own proof and URL.
node /opt/lm-p32r/tools/lab-db-env.mjs operator "$PRIVATE_DB_STATE/pg17.json" "$RUN_ID" "$INQUIRY_EVIDENCE/journal.jsonl" > "$EVIDENCE_DIR/operator-recovery.json"
# Independent SQL issues a read-only repeatable-read transaction.
docker exec -i limitmark-lab-pg17 sh -ec 'PGPASSWORD="$POSTGRES_PASSWORD" psql -XqAt -h 127.0.0.1 -U lab_admin -d limitmark_lab_pg17' \
  < /opt/lm-p32r/tools/db-verify.sql > "$EVIDENCE_DIR/db-after.jsonl"
python3 -B /opt/lm-p32r/tools/db-compare.py "$EVIDENCE_DIR/db-after.jsonl" "$INQUIRY_EVIDENCE" "$EVIDENCE_DIR/db-independent.json"
npm run lab:db:down -- 17 --inquiry "$PRIVATE_DB_STATE"
~~~

Take the same SQL snapshot before the writer runs. With damaged input retain the DB-only recovery and SQL result, fail the whole-journal comparison, and preserve incomplete evidence separately. The local-host repeatable-read snapshot covers committed app tables independently of the primary recovery implementation, including outbox counts. The writer role and trusted host are part of the attribution trust model. Use the historical PR101 acceptance for expected fault controls, including uncertain acknowledgement and incomplete transport. Cleanly close the intake profile and DB before restarting the closed read stack.

## Evidence export and teardown

1. Save the client and generator telemetry locally. Stop generating, allow a drain, and record the UTC closeout. Stop the selected stack in gateway → edge → app order, then collect container state and label/port inventory. An expired guard may have already stopped the stack. For a manual stop, issue the following, confirm that the guard finishes, and verify that ports 18642/18643 and any lab DB port have no listeners. Check Docker labels and never prune unrelated resources. Preserve any partial segments.

~~~bash
sudo bash /opt/lm-p32r/tools/stack.sh stop /mnt/lm-p32r smoke-01
sudo docker ps -a --filter label=limitmark.p32r=smoke-01
sudo ss -ltn
~~~

2. Reconcile the segments using `src/lab/defense/private-browser/verify.ts` and the independent `reconcile.py`. For the accepted verifier, supply each segment with a JSON array of `{receipt,status}` filtered to receipt prefix `<summary.runId>.`; include empty arrays for empty segments and preserve verifier exit codes. Verify journal bytes, finality and client/gateway coverage separately. Place plans, observations, diagnostics, and named comparisons under the evidence directory after review. If the chain aborted, archive raw partial files before analysis. Treat temp reference events, anonymous controls, and authenticated startup canaries as separate strata when comparing reverse coverage.
3. Freeze evidence, review its file inventory for secrets and use exclusive-create output paths for manifest and archive. The `gateway-tmpfs` directory contains the frozen diagnostic audit when that mode is used. Transfer the raw archive over the pinned operator SSH connection, compare the external SHA-256, extract to a new private directory and verify all inner entries. Keep both copies until the owner receives and verifies them. A checksum check covers matching bytes; use authenticated custody and recorded operator identities for provenance.

~~~bash
run=/mnt/lm-p32r/p32r-smoke-01
sudo python3 -B /opt/lm-p32r/tools/manifest.py create "$run/evidence" "$run/evidence/manifest.json"
# Choose an unused private export directory.
sudo tar -czf "$PRIVATE_EXPORT/p32r-smoke-01.tgz" -C "$run" evidence
sudo sha256sum "$PRIVATE_EXPORT/p32r-smoke-01.tgz"
# Run on the receiving machine after authenticated transfer and verified extraction.
python3 -B tools/manifest.py verify /private/received/evidence /private/received/evidence/manifest.json
~~~

4. On failed transfer keep the source and retry to a new destination. On interrupted runs capture raw evidence, status, disk and DB snapshots before cleanup, and verify archive independent of investigation. If the dedicated disk is unavailable, record that as evidence loss and preserve surviving client/host copies. Check storage and costs. Close SSH tunnels, remove the run's visitor credentials and operator-specific forwarding account/key, remove the dedicated host in the provider panel after successful custody, and confirm billing actually stops. Remove only qualification-specific files and keys whose required retention has ended. Keep VM and cloud configurations already in use outside this scope untouched.
