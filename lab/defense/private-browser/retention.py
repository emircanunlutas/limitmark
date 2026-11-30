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
from datetime import datetime, timezone
import fcntl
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
import uuid

MIB = 1024 * 1024
SUMMARY_LIMIT = 16 * 1024
JOURNAL_LIMIT = 16 * 1024 * 1024
INDEX_LINE_LIMIT = 16 * 1024
STATES = ("deposited", "complete", "incomplete", "empty", "unfinalized", "abandoned", "custody_mismatch", "prune_pending")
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
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(status["updatedAt"].replace("Z", "+00:00"))).total_seconds()
        if status.get("state") != "stopped" and 0 <= age <= 20:
            return str(status["runtime"]["runId"])[:8]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def classify(directory, runtime):
    summary_path = directory / "summary.json"
    if not summary_path.is_file():
        parts = directory.name.split("-")
        return "unfinalized" if runtime is not None and len(parts) == 3 and parts[1] == runtime else "abandoned", None
    try:
        summary = json.loads(read_limited(summary_path, SUMMARY_LIMIT))
        if not isinstance(summary, dict):
            return "incomplete", None
        if summary.get("schema") != "private-browser-v1" or str(uuid.UUID(summary["runId"])) != summary["runId"]:
            return "incomplete", summary
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "incomplete", None
    eligible = summary.get("complete") is True and isinstance(summary.get("journal"), dict) and summary["journal"].get("overflow") is False
    if (directory / "custody.json").is_file():
        try:
            receipt = json.loads(read_limited(directory / "custody.json", SUMMARY_LIMIT))
            if eligible and receipt.get("runId") == summary.get("runId") and receipt.get("sha256") == bundle_sha256(directory):
                return "deposited", summary
        except (OSError, ValueError, AttributeError):
            pass
        return "custody_mismatch", summary
    if eligible:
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


def fsync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def indexed_once(root, entry):
    """Recover a torn final append, and never append the same prune transaction twice."""
    path = root / "custody-index.jsonl"
    with path.open("a+b") as index:
        index.seek(0)
        found = False
        newline_needed = False
        while True:
            offset = index.tell()
            line = index.readline(INDEX_LINE_LIMIT + 1)
            if not line:
                break
            if len(line) > INDEX_LINE_LIMIT:
                raise ValueError("oversized custody index entry")
            try:
                previous = json.loads(line)
            except ValueError:
                if line.endswith(b"\n"):
                    raise ValueError("corrupt custody index")
                index.seek(offset)
                index.truncate()  # An interrupted append never authorized deletion.
                newline_needed = False
                break
            if not isinstance(previous, dict):
                raise ValueError("invalid custody index entry")
            if all(previous.get(key) == entry[key] for key in ("segment", "runId", "receiptSha256")):
                found = True
            newline_needed = not line.endswith(b"\n")
        index.seek(0, os.SEEK_END)
        if not found:
            if newline_needed:
                index.write(b"\n")
            index.write((json.dumps(entry, sort_keys=True) + "\n").encode())
        index.flush()
        os.fsync(index.fileno())
    fsync_directory(root)


def finish_prune(root, intent_path):
    """Resume only a durable custody transaction; changed or unexpected bytes are preserved."""
    intent = json.loads(read_limited(intent_path, SUMMARY_LIMIT))
    entry, expected = intent["entry"], intent["files"]
    name = entry["segment"]
    if Path(name).name != name or name in (".", "..") or not set(expected).issubset(SEGMENT_FILES):
        raise ValueError("invalid prune intent")
    directory = root / "segments" / name
    if directory.is_symlink():
        raise ValueError("prune target is a symlink")
    if directory.exists():
        actual = {item.name for item in directory.iterdir()}
        if not actual.issubset(expected):
            raise ValueError("unexpected files in prune target")
        for filename in actual:
            item = directory / filename
            if item.is_symlink() or not item.is_file() or hashlib.sha256(read_limited(item, JOURNAL_LIMIT)).hexdigest() != expected[filename]:
                raise ValueError("prune target changed after custody validation")
    indexed_once(root, entry)
    if directory.exists():
        for filename in SEGMENT_FILES:
            if filename in expected:
                (directory / filename).unlink(missing_ok=True)
        directory.rmdir()
        fsync_directory(directory.parent)
    intent_path.unlink()
    fsync_directory(intent_path.parent)


def prune(root, directory, summary):
    """Validate custody at deletion, durably record intent and index, then remove exact bytes."""
    state, current = classify(directory, None)
    if state != "deposited" or current["runId"] != summary["runId"]:
        raise ValueError("segment is no longer eligible for pruning")
    files = {}
    content = {}
    for item in directory.iterdir():
        if item.name not in SEGMENT_FILES or item.is_symlink() or not item.is_file():
            raise ValueError("unexpected file in prune target")
        content[item.name] = read_limited(item, JOURNAL_LIMIT)
        files[item.name] = hashlib.sha256(content[item.name]).hexdigest()
    packet_digest = hashlib.sha256(struct.pack(">I", len(content["summary.json"])) + content["summary.json"] + content["journal.jsonl"]).hexdigest()
    receipt = json.loads(content["custody.json"])
    captured = json.loads(content["summary.json"])
    if (captured != current or receipt.get("runId") != current["runId"] or receipt.get("sha256") != packet_digest):
        raise ValueError("segment changed during custody validation")
    entry = {"segment": directory.name, "runId": current["runId"], "requests": current.get("requests"),
             "sealedAt": current.get("continuous", {}).get("sealedAt"), "receiptSha256": packet_digest,
             "prunedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    intents = root / ".prune-intents"
    intents.mkdir(exist_ok=True, mode=0o700)
    fsync_directory(root)
    intent_path = intents / (directory.name + ".json")
    if not intent_path.exists():
        pending = intent_path.with_suffix(".partial")
        with pending.open("w") as stream:
            json.dump({"entry": entry, "files": files}, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, intent_path)
        fsync_directory(intents)
    finish_prune(root, intent_path)


def run_locked(args):
    root = args.root
    runtime = current_runtime(root)
    recovered = 0
    pending_names = set()
    intents = root / ".prune-intents"
    for intent in sorted(intents.glob("*.json")) if intents.exists() else []:
        try:
            finish_prune(root, intent)
            recovered += 1
        except (OSError, ValueError, KeyError, TypeError):
            pending_names.add(intent.stem)
    segments = sorted(entry for entry in (root / "segments").iterdir() if entry.is_dir() and not entry.is_symlink())
    inventory = {state: 0 for state in STATES}
    inventory.update(deposited_this_pass=0, deposit_failures=0, pruned_this_pass=recovered, prune_failures=len(pending_names))
    rows = []
    started = time.monotonic()
    receiver_down = False
    last_success = 0.0
    for directory in segments:
        state, summary = classify(directory, runtime)
        if directory.name in pending_names:
            state = "prune_pending"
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
            except (OSError, ValueError, KeyError, TypeError):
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


def run(args):
    # A systemd timer already serializes its own service, but manual invocations must obey the same transaction boundary.
    with (args.root / "retention.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return run_locked(args)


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
