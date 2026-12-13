# P3.2R evidence custody

The custody CLI runs locally on Node.js 22+. It reads staged run outputs and writes byte-preserving packages under an owner-controlled directory with hard-link support, such as the campaign custody directory on D:. It performs no collection, network transfer, credential handling or teardown.

## Stage each run

Use a fresh source directory outside the repository. Gather evidence after the run stops and freeze the source while creating the manifest. Stage each normal, failed or terminated run under its own run ID. Keep evidence with any operational identifiers or synthetic inquiry details inside private custody.

| Capture category | Stage these records |
| --- | --- |
| measurements | Original sampler JSONL, immutable gateway and collector evidence, generator/client and browser observations, and report inputs |
| logs | Application, proxy, collector, exporter, watchdog and termination logs, including diagnostics and failed attempts |
| prometheus | A consistent TSDB snapshot, with recorded snapshot time and collection boundaries |
| dashboards | Grafana dashboard definitions and their versions or content hashes |
| database | Verified database dump and independent SQL exports for database blocks, with their reconciliation results |
| configuration | Configuration and inventory with credentials removed, run inputs, component limits, storage and clock details, and evidence source identities |
| images | Docker image IDs, commit/tree IDs, and SHA-256 of each image tar used. Include tar files if custody policy requires retaining the bytes. |

Use the established access and snapshot procedure on the isolated monitoring host. Keep the Prometheus admin API disabled in normal operation and record the method and time of the consistent capture. A copied live TSDB tree can contain an inconsistent view. Stage the configuration information needed to reproduce the experiment. Credentials, keys, tokens and secrets stay in separate owner custody. Review the explicit capture list and its contents before export. The path filter catches common credential directories and filesystem links. Content review remains an operator task.

Create a plan JSON beside the staged source. The example is for a read-only case with no database arm. For a database arm, set the waiver to null and add the database capture. Relative paths use forward slashes and select regular files or directory trees. A directory capture requires at least one regular file.

~~~json
{
  "schemaVersion": 1,
  "runId": "local-read-01",
  "exportId": "closeout-01",
  "scope": "run",
  "disposition": "terminated",
  "captures": [
    { "category": "measurements", "path": "raw" },
    { "category": "logs", "path": "logs" },
    { "category": "prometheus", "path": "prometheus/snapshot" },
    { "category": "dashboards", "path": "grafana" },
    { "category": "configuration", "path": "config" },
    { "category": "images", "path": "images.json" }
  ],
  "unavailable": [],
  "databaseNotApplicable": "Read-only run with no database arm"
}
~~~

`disposition` is `completed`, `failed`, `terminated` or `unknown`. It describes the run separately from export status. A failed or terminated experiment can have complete custody. If data is known lost, use a new export ID and record an `unavailable` entry such as `{"category":"measurements","reason":"Sampler terminated before flushing"}`. Keep any surviving measurement paths in that plan. This seals the survivors with status `incomplete` and preserves the reason. For final infrastructure evidence, use `scope: "final"` with the Prometheus, dashboard and configuration categories, and set `databaseNotApplicable` to null. The final configuration must include the resource inventory used for owner review.

## Export, transfer and recover

Run these commands from the checkout. `$plan`, `$source`, `$custody`, `$copy` and `$manifestHash` name private locations or receipts managed by the operator. Use a dedicated primary root under `D:\LimitMark-Developing-TempFiles\product-dev\`, as a sibling of the Git checkout.

~~~powershell
$cli = 'lab/qualification/p32r/custody/custody.mjs'
node $cli export $plan $source $custody
node $cli verify $copy $manifestHash
~~~

`export` creates `<custody>/<runId>/<exportId>/`. Preserve the returned `manifestSha256` using a separate trusted campaign receipt before a transfer. The manifest binds the plan and every path, size and hash. `SHA256SUMS` covers the manifest, plan and payload, and its presence is the final commit marker. Transfer a sealed package in a cool-down gap to a fresh destination without overwrite. Rehash it at the destination using the source manifest hash. Log the run ID, export ID, SHA-256, exact result, UTC verification time and custody location in the campaign's private ledger. Record the source manifest hash independently because a receipt obtained from the destination cannot establish its provenance.

A successful check emits `status: complete`, `integrity: verified`, and `anchored: true` when supplied the matching expected manifest hash. Exit code 2 means incomplete, including a sealed export with documented loss. Exit code 1 means invalid, a blocked gate, or an operation error. A structurally valid but unanchored check exits 0 and exposes `anchored: false`.

If a copy step terminates, keep the source and rerun `export` with the original plan and IDs. The writer freezes the expected file inventory before it copies. It rechecks any committed file and resumes missing files against their original hashes. A changed input or existing file is preserved and reported as a mismatch. If a required capture was missing before the inventory froze, stage the missing data and retry. New records or revised plans use new export IDs. The writer can leave a `.p32r-stage-*` scratch directory after a hard kill. Keep it outside transfers. After confirming the corresponding writer has exited, delete it without editing it. A file in it can be a hard link to published evidence. Reattempt an interrupted cross-volume transfer into a new destination, then rehash there.

The package writer uses atomic hard-link publication and file flushes. Use controlled, local source and destination roots without competing external changes. Process interruption is tested. Recovery from filesystem or device damage depends on independently restored copies. Verify the whole package after any such event.

## Encrypted independent backup

After OD-7 selects independent offline media, create a fresh private staging directory on encrypted storage and a new archive filename. Restrict the filesystem ACL to the operator. Keep the temporary plaintext tar and recovered plaintext in operator-only encrypted locations. Store the high-entropy archive passphrase in separate owner custody. Let GnuPG prompt for it and keep it out of shell history, arguments and evidence. [GnuPG symmetric encryption and decryption](https://gnupg.org/documentation/manuals/gnupg/Operational-GPG-Commands.html)

Use `$members` for the exact package-relative locations selected from the campaign ledger. The explicit list excludes scratch and secret directories. Include historical or incomplete packages selected for retention, as well as the complete exports used for the gate. `$plainTar`, `$encryptedLocal`, `$encryptedMedia` and `$restoredTar` must be fresh paths. `$restoredRoot` is a fresh empty directory on a trusted recovery system with owner-restricted encrypted storage.

~~~powershell
tar -cf $plainTar -C $custody @members
if ($LASTEXITCODE -ne 0) { throw 'Evidence archive creation failed' }
gpg --no-symkey-cache --cipher-algo AES256 --s2k-mode 3 --s2k-digest-algo SHA512 --s2k-count 65011712 --output $encryptedLocal --symmetric $plainTar
if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $encryptedLocal -ErrorAction SilentlyContinue; throw 'Evidence encryption failed' }
[System.IO.File]::Copy($encryptedLocal, $encryptedMedia, $false)
$original = (Get-FileHash -LiteralPath $encryptedLocal -Algorithm SHA256).Hash
$copied = (Get-FileHash -LiteralPath $encryptedMedia -Algorithm SHA256).Hash
if ($original -ne $copied) { throw 'Ciphertext verification failed' }
gpg --no-symkey-cache --output $restoredTar --decrypt $encryptedMedia
if ($LASTEXITCODE -ne 0) { Remove-Item -LiteralPath $restoredTar -ErrorAction SilentlyContinue; throw 'Evidence decryption failed' }
tar -tf $restoredTar
if ($LASTEXITCODE -ne 0) { throw 'Evidence archive listing failed' }
~~~

The S2K options pin the passphrase key derivation instead of relying on the local gpg-agent calibration, which can fall back to a low iteration count. GnuPG writes partial plaintext before it reports a modification-detection failure, so a failed decryption output is deleted and never extracted. Settle the exact GnuPG and tar builds at commissioning.

Compare the archive member listing with the selected package and manifest paths before extracting. Then `tar -xf $restoredTar -C $restoredRoot` and check the exit code. Rehash the restored packages using the original manifest anchors. Record the encrypted copy's SHA-256, destination, successful recovery time and anchored verification results. Retain the encrypted independent copy and keep the recovery passphrase available to the authorized custodian. If a local preparation or destination write fails, retain the verified sources and use a new archive filename for the retry.

## Pre-teardown evidence gate

Freeze the run roster from the campaign schedule and watchdog history, including every started or abandoned run. Choose an authoritative complete export for each run. A gap or unsealed run export blocks the gate. Keep other versions and incomplete exports under their distinct IDs. The owner or independent reviewer must reconcile the roster against the campaign records before relying on the verifier's result.

Create a private index with `schemaVersion: 1`, `runs` entries with `runId`, `exportId`, `manifestSha256`, and one `final` entry with the same fields plus the package-relative `inventoryPath` under its configuration captures. Include `secondary` with `target`, `encryptedArchiveSha256` and `restoreVerifiedAt` in ISO UTC with milliseconds after the encrypted copy and restore have been checked. Store the index and anchors apart from the archives. The gate rehashes both trees against these anchors. Independent physical or administrative custody and ciphertext verification are recorded by the operator. Separate paths alone cannot establish independent custody.

~~~powershell
node $cli gate $index $custody $restoredRoot
~~~

A `custody-verified` result confirms complete anchored packages across both roots for the declared roster, including the final snapshot, dashboards and inventory. The gate blocks a restored file that shares file identity with primary custody, such as a hard link, and a restore time in the future. It echoes the `secondary` receipt marked operator-attested and reports `restoredOnPrimaryVolume`. A same-volume restore tests the procedure only. The tool cannot verify where the encrypted copy is held or who controls it. Review the inventory covering all billable resources, then obtain explicit owner approval for the exact deletion list. The operator owns any later teardown.

## Local verification

~~~powershell
node --test lab/qualification/p32r/custody/custody.test.mjs
~~~

The tests use synthetic files, including binary snapshot data. They exercise a forcibly killed writer, retry with changed data, deferred and unrecoverable captures, altered payload and metadata after transfer, and the dual-copy gate.
