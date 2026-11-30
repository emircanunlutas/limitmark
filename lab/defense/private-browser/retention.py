#!/usr/bin/env python3
"""Custody and bounded local retention for continuous private-browser evidence segments.

Run as root on the collector host, outside the runtime container, after or between segments. One pass:

1. classify every directory under ROOT/segments (see STATES);
2. with --deposit, send complete segments oldest first through the accepted sender (deposit.py send) as the sender
   account, and keep the custodian's receipt as custody.json beside the segment;
3. when the segments exceed a high-water mark (bytes or count), delete the oldest DEPOSITED segments whose receipt
   matches the local bundle bytes, down to the low-water mark, appending each one's identity to ROOT/custody-index.jsonl
   (fsynced) before its files are removed;
4. write the inventory JSON for the host sampler.

Nothing else is ever deleted: undeposited, incomplete, empty, unfinalized and abandoned segments stay until an operator
acts, and count against the runtime's own store bound (the runtime then refuses new requests instead of losing evidence).
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import pwd
import shutil
import struct
import subprocess
import tempfile
import time

MIB = 1024 * 1024
SUMMARY_LIMIT = 16 * 1024
JOURNAL_LIMIT = 16 * 1024 * 1024
STATES = ("deposited", "complete", "incomplete", "empty", "unfinalized", "abandoned", "custody_mismatch")
SEGMENT_FILES = ("summary.json", "journal.jsonl", "custody.json", "deposit-failed")


def read_limited(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("evidence file exceeds the receiver limit")
    return data


def bundle_sha256(directory):
    """The digest the custodian returns for this directory's summary and journal (deposit.py's packet)."""
    summary = read_limited(directory / "summary.json", SUMMARY_LIMIT)
    journal = read_limited(directory / "journal.jsonl", JOURNAL_LIMIT)
    return hashlib.sha256(struct.pack(">I", len(summary)) + summary + journal).hexdigest()


def current_runtime(root):
    """The runtime id prefix used in segment names, while that runtime is not stopped; None otherwise."""
    try:
        status = json.loads((root / "status.json").read_text())
        if status.get("state") != "stopped":
            return str(status["runtime"]["runId"])[:8]
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def classify(directory, runtime):
    summary_path = directory / "summary.json"
    if not summary_path.is_file():
        parts = directory.name.split("-")
        return "unfinalized" if runtime is not None and len(parts) == 3 and parts[1] == runtime else "abandoned", None
    try:
        summary = json.loads(read_limited(summary_path, SUMMARY_LIMIT))
    except (OSError, ValueError):
        return "incomplete", None
    if (directory / "custody.json").is_file():
        try:
            receipt = json.loads((directory / "custody.json").read_text())
            if receipt.get("runId") == summary.get("runId") and receipt.get("sha256") == bundle_sha256(directory):
                return "deposited", summary
        except (OSError, ValueError, AttributeError):
            pass
        return "custody_mismatch", summary
    if summary.get("complete") is True and summary.get("journal", {}).get("overflow") is False:
        return "complete", summary
    if summary.get("requests") == 0 and summary.get("anomalyTotal") == 0:
        return "empty", summary
    return "incomplete", summary


def size_of(directory):
    total = 0
    for entry in directory.iterdir():
        try:
            total += entry.lstat().st_size
        except FileNotFoundError:
            pass
    return total


def deposit(directory, summary, alias, account, sender):
    """Sends one complete segment as the sender account and keeps the matching receipt. Raises on any failure."""
    identity = pwd.getpwnam(account)
    with tempfile.TemporaryDirectory(prefix="lm-segment-", dir="/var/tmp") as stage_name:
        stage = Path(stage_name)
        for name in ("summary.json", "journal.jsonl"):
            shutil.copyfile(directory / name, stage / name)
            os.chmod(stage / name, 0o400)
            os.chown(stage / name, identity.pw_uid, identity.pw_gid)
        os.chown(stage, identity.pw_uid, identity.pw_gid)
        result = subprocess.run(["runuser", "-u", account, "--", "env", "HOME=" + identity.pw_dir,
                                 "/usr/bin/python3", "-I", sender, "send", stage_name, alias],
                                capture_output=True, check=False, timeout=50)
    if result.returncode:
        raise ValueError("sender returned failure")
    receipt = json.loads(result.stdout)
    if receipt.get("runId") != summary["runId"] or receipt.get("sha256") != bundle_sha256(directory):
        raise ValueError("receipt does not match the local bundle")
    pending = directory / "custody.json.partial"
    pending.write_bytes(result.stdout)
    os.replace(pending, directory / "custody.json")
    (directory / "deposit-failed").unlink(missing_ok=True)


def prune(root, directory, summary):
    """Records the deposited segment in the custody index, then removes its known files and the directory."""
    entry = {"segment": directory.name, "runId": summary["runId"], "requests": summary.get("requests"),
             "sealedAt": summary.get("continuous", {}).get("sealedAt"), "receiptSha256": bundle_sha256(directory),
             "prunedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with (root / "custody-index.jsonl").open("a") as index:
        index.write(json.dumps(entry, sort_keys=True) + "\n")
        index.flush()
        os.fsync(index.fileno())
    for name in SEGMENT_FILES:
        (directory / name).unlink(missing_ok=True)
    directory.rmdir()  # Fails, and keeps the directory, if anything unexpected is in it.


def run(args):
    root = args.root
    runtime = current_runtime(root)
    segments = sorted(entry for entry in (root / "segments").iterdir() if entry.is_dir() and not entry.is_symlink())
    inventory = {state: 0 for state in STATES}
    inventory.update(deposited_this_pass=0, deposit_failures=0, pruned_this_pass=0, prune_failures=0)
    rows = []
    started = time.monotonic()
    receiver_down = False
    last_success = 0.0
    for directory in segments:
        state, summary = classify(directory, runtime)
        if state == "complete" and args.deposit and not receiver_down and time.monotonic() - started < args.budget_seconds:
            try:
                deposit(directory, summary, args.deposit, args.account, args.sender)
                state = "deposited"
                inventory["deposited_this_pass"] += 1
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                (directory / "deposit-failed").touch()
                inventory["deposit_failures"] += 1
                receiver_down = True  # One failure per pass: do not hammer an unavailable custodian.
        if state == "deposited":
            last_success = max(last_success, (directory / "custody.json").stat().st_mtime)
        rows.append([directory, state, summary, size_of(directory)])
        inventory[state] += 1

    total_bytes = sum(row[3] for row in rows)
    count = len(rows)
    if total_bytes > args.high_mib * MIB or count > args.high_segments:
        for row in rows:
            if total_bytes <= args.low_mib * MIB and count <= args.low_segments:
                break
            directory, state, summary, size = row
            if state != "deposited":
                continue
            try:
                prune(root, directory, summary)
            except (OSError, ValueError):
                inventory["prune_failures"] += 1
                continue
            total_bytes -= size
            count -= 1
            inventory["deposited"] -= 1
            inventory["pruned_this_pass"] += 1

    inventory.update(segment_bytes=total_bytes, segments=count, scan_timestamp_seconds=time.time(),
                     high_water_bytes=args.high_mib * MIB, low_water_bytes=args.low_mib * MIB,
                     high_water_segments=args.high_segments, low_water_segments=args.low_segments)
    if last_success:
        inventory["last_deposit_timestamp_seconds"] = last_success
    pending = args.inventory.with_name(args.inventory.name + ".partial")
    pending.write_text(json.dumps(inventory, sort_keys=True) + "\n")
    os.chmod(pending, 0o644)
    os.replace(pending, args.inventory)
    return inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--deposit", metavar="ALIAS", help="custodian SSH host alias; omit to only classify and prune")
    parser.add_argument("--account", help="sender account holding the custodian identity")
    parser.add_argument("--sender", default=str(Path(__file__).resolve().with_name("deposit.py")))
    parser.add_argument("--high-mib", type=int, default=768)
    parser.add_argument("--low-mib", type=int, default=512)
    parser.add_argument("--high-segments", type=int, default=3072)
    parser.add_argument("--low-segments", type=int, default=2048)
    parser.add_argument("--budget-seconds", type=int, default=100)
    args = parser.parse_args()
    if args.deposit and not args.account:
        parser.error("--deposit requires --account")
    if not (0 < args.low_mib <= args.high_mib and 0 < args.low_segments <= args.high_segments):
        parser.error("low-water marks must be positive and not above the high-water marks")
    print(json.dumps(run(args), sort_keys=True))


if __name__ == "__main__":
    main()
