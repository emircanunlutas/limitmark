#!/usr/bin/env python3
"""Custody and bounded local retention for continuous private-browser evidence segments.

Run as root on the collector host, outside the runtime container, after or between segments. One pass:

1. classify every directory under ROOT/segments (see STATES);
2. with --deposit, send complete segments oldest first through the accepted sender (deposit.py send) as the sender
   account, and keep the custodian's receipt in host-only ROOT.retention/receipts;
3. when the segments exceed a high-water mark (bytes or count), delete the oldest DEPOSITED segments whose receipt
   matches the local bundle bytes, down to the low-water mark, appending each one's identity to ROOT.retention/custody-index.jsonl
   (fsynced) before its files are removed;
4. write the inventory JSON for the host sampler.

Nothing else is ever deleted: undeposited, incomplete, empty, unfinalized and abandoned segments stay until an operator
acts, and count against the runtime's own store bound (the runtime then refuses new requests instead of losing evidence).

Deletion authority also requires a FINAL completeness claim. A continuous segment is final only with an established
producer-fence record for its own segment (contract producer-fence-v1, defense/core/finality.ts); a finite run is final by
process exit. A continuous segment that claims completeness without that record (written before the fence contract) is
"unresolved", and a segment whose directory holds the runtime's finality-violation marker is "finality_violated": both are held,
never deposited and never pruned, whatever receipt exists. A marker can only add holds; it can never authorize a deletion.
"""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import stat
import struct
import subprocess
import tempfile
import time
import uuid

MIB = 1024 * 1024
SUMMARY_LIMIT = 16 * 1024
JOURNAL_LIMIT = 16 * 1024 * 1024
INDEX_LINE_LIMIT = 16 * 1024
STATES = ("deposited", "complete", "incomplete", "empty", "unfinalized", "abandoned", "custody_mismatch", "prune_pending",
          "unresolved", "finality_violated")
SEGMENT_FILES = ("summary.json", "journal.jsonl", "custody.json", "deposit-failed")
# Written by the runtime into a segment that a later event contradicted despite its fence. Never a SEGMENT_FILE: it blocks pruning.
VIOLATION_MARKER = "finality-violation.json"
FINALITY_CONTRACT = "producer-fence-v1"
MAX_SAFE_INTEGER = 2 ** 53 - 1
MAX_SEGMENT = 2 ** 48 - 1


def read_limited(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("expected regular evidence file")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("evidence file exceeds the receiver limit")
    return data


@contextmanager
def pinned_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        yield Path("/proc/self/fd") / str(fd)
    finally:
        os.close(fd)


def trusted_host_parent(path):
    """Metadata ancestry must not be replaceable by the runtime's distinct service UID.

    A root-owned sticky temporary directory is safe for an existing host-owned child: other users cannot replace it.
    This also permits the small isolated fixtures without granting trust to arbitrary writable directory ancestors.
    """
    directory = Path(os.path.abspath(path))
    for ancestor in (directory, *directory.parents):
        info = ancestor.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid()):
            raise ValueError("retention metadata has untrusted directory ancestry")
        writable = stat.S_IMODE(info.st_mode) & 0o022
        if writable and not (info.st_uid == 0 and info.st_mode & stat.S_ISVTX):
            raise ValueError("retention metadata ancestry is writable by another account")
    return directory


def host_state(root, configured=None):
    root = root.resolve()
    state = configured if configured is not None else root.with_name(root.name + ".retention")
    state = Path(os.path.abspath(state))
    if state.is_symlink() or state.resolve() == root or root in state.resolve().parents:
        raise ValueError("retention state must be outside the runtime evidence mount")
    trusted_host_parent(state.parent)
    state.mkdir(mode=0o700, exist_ok=True)
    info = state.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("retention state must be owned by its host operator with mode 0700")
    for name in ("receipts", ".prune-intents"):
        child = state / name
        child.mkdir(mode=0o700, exist_ok=True)
        info = child.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
            raise ValueError("unsafe retention metadata directory")
    fsync_directory(state)
    return state


def atomic_write(path, data, mode=0o600):
    trusted_host_parent(path.parent)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".retention-", delete=False) as pending:
        os.fchmod(pending.fileno(), mode)
        pending.write(data)
        pending.flush()
        os.fsync(pending.fileno())
        temporary = Path(pending.name)
    try:
        os.replace(temporary, path)
        fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def bundle_sha256(directory):
    """The digest the custodian returns for this directory's summary and journal (deposit.py's packet)."""
    summary = read_limited(directory / "summary.json", SUMMARY_LIMIT)
    journal = read_limited(directory / "journal.jsonl", JOURNAL_LIMIT)
    return hashlib.sha256(struct.pack(">I", len(summary)) + summary + journal).hexdigest()


def current_runtime(root):
    """The runtime id prefix used in segment names, while that runtime is not stopped; None otherwise."""
    try:
        status = json.loads(read_limited(root / "status.json", 4 * SUMMARY_LIMIT))
        age = (datetime.now(timezone.utc) - datetime.fromisoformat(status["updatedAt"].replace("Z", "+00:00"))).total_seconds()
        if status.get("state") != "stopped" and 0 <= age <= 20:
            return str(status["runtime"]["runId"])[:8]
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        pass
    return None


def producer_final(summary):
    """Whether a summary's completeness claim is final: by process exit (finite run) or by its own producer fence (continuous)."""
    if "continuous" not in summary:
        return True
    continuous = summary["continuous"]
    finality = summary.get("finality")
    def count(value):
        return type(value) is int and 0 <= value <= MAX_SAFE_INTEGER

    if not (isinstance(continuous, dict) and isinstance(finality, dict)
            and finality.get("contract") == FINALITY_CONTRACT and finality.get("established") is True
            and type(finality.get("fence")) is int and type(continuous.get("segment")) is int
            and 0 < finality["fence"] == continuous["segment"] <= MAX_SEGMENT
            and count(finality.get("attempts")) and finality["attempts"] > 0
            and isinstance(finality.get("ingress"), dict)
            and type(finality["ingress"].get("inFlight")) is int and finality["ingress"]["inFlight"] == 0
            and count(finality.get("postSeal")) and isinstance(finality.get("producers"), dict)):
        return False
    for name in ("plane", "boundary", "app"):
        producer = finality["producers"].get(name)
        if not (isinstance(producer, dict) and type(producer.get("open")) is int and producer["open"] == 0
                and count(producer.get("openEarlier")) and count(producer.get("fenced"))):
            return False
    return True


def classify(directory, runtime, state=None):
    state = state if state is not None else host_state(directory.parent.parent)
    with pinned_directory(directory) as pinned:
        return classify_pinned(pinned, directory.name, runtime, state)


def classify_pinned(directory, name, runtime, state):
    summary_path = directory / "summary.json"
    if os.path.lexists(directory / VIOLATION_MARKER):
        return "finality_violated", None
    if not summary_path.is_file():
        parts = name.split("-")
        return "unfinalized" if runtime is not None and len(parts) == 3 and parts[1] == runtime else "abandoned", None
    try:
        summary = json.loads(read_limited(summary_path, SUMMARY_LIMIT))
        if not isinstance(summary, dict):
            return "incomplete", None
        if summary.get("schema") != "private-browser-v1" or str(uuid.UUID(summary["runId"])) != summary["runId"]:
            return "incomplete", summary
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return "incomplete", None
    claimed = summary.get("complete") is True and isinstance(summary.get("journal"), dict) and summary["journal"].get("overflow") is False
    if claimed and not producer_final(summary):
        # A completeness claim without producer finality is not deletion authority, even when a custodian holds the same bytes.
        return "unresolved", summary
    eligible = claimed
    receipt_path = state / "receipts" / (summary["runId"] + ".json")
    if receipt_path.is_file():
        try:
            receipt = json.loads(read_limited(receipt_path, SUMMARY_LIMIT))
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


def deposit(directory, summary, alias, account, sender, state=None):
    """Sends one complete segment as the sender account and keeps the matching receipt. Raises on any failure."""
    state = state if state is not None else host_state(directory.parent.parent)
    with pinned_directory(directory) as pinned:
        return deposit_pinned(pinned, summary, alias, account, sender, state)


def deposit_pinned(directory, summary, alias, account, sender, state):
    identity = pwd.getpwnam(account)
    with tempfile.TemporaryDirectory(prefix="lm-segment-", dir="/var/tmp") as stage_name:
        stage = Path(stage_name)
        for name in ("summary.json", "journal.jsonl"):
            (stage / name).write_bytes(read_limited(directory / name, SUMMARY_LIMIT if name == "summary.json" else JOURNAL_LIMIT))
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
    atomic_write(state / "receipts" / (summary["runId"] + ".json"), result.stdout)


def fsync_directory(directory):
    fd = os.open(directory, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def indexed_once(root, entry):
    """Recover a torn final append, and never append the same prune transaction twice."""
    path = root / "custody-index.jsonl"
    fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a+b") as index:
        if not stat.S_ISREG(os.fstat(index.fileno()).st_mode):
            raise ValueError("expected regular custody index")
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
        if newline_needed:
            index.write(b"\n")
        if not found:
            index.write((json.dumps(entry, sort_keys=True) + "\n").encode())
        index.flush()
        os.fsync(index.fileno())
    fsync_directory(root)


def finish_prune(root, intent_path, state=None):
    """Resume only a durable custody transaction; changed or unexpected bytes are preserved."""
    state = state if state is not None else host_state(root)
    intent = json.loads(read_limited(intent_path, SUMMARY_LIMIT))
    entry, expected = intent["entry"], intent["files"]
    name = entry["segment"]
    if Path(name).name != name or name in (".", "..") or not set(expected).issubset(SEGMENT_FILES):
        raise ValueError("invalid prune intent")
    # An intent records the finality its deletion authority rested on. One without it (written before the fence contract) is never
    # resumed: an interrupted deletion must not complete on an unresolved completeness claim. It stays held as prune_pending.
    if intent.get("finality") not in ("process-exit", FINALITY_CONTRACT):
        raise ValueError("prune intent has no final completeness claim")
    with pinned_directory(root / "segments") as segments:
        directory = segments / name
        if directory.is_symlink():
            raise ValueError("prune target is a symlink")
        if directory.exists():
            with pinned_directory(directory) as pinned:
                identity = pinned.stat()
                actual = {item.name for item in pinned.iterdir()}
                if not actual.issubset(expected):
                    raise ValueError("unexpected files in prune target")
                for filename in actual:
                    item = pinned / filename
                    if hashlib.sha256(read_limited(item, JOURNAL_LIMIT)).hexdigest() != expected[filename]:
                        raise ValueError("prune target changed after custody validation")
                indexed_once(state, entry)
                current = directory.lstat()
                if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
                    raise ValueError("prune directory changed")
                for filename in SEGMENT_FILES:
                    if filename in expected:
                        (pinned / filename).unlink(missing_ok=True)
                directory.rmdir()
                fsync_directory(segments)
        else:
            indexed_once(state, entry)
    intent_path.unlink()
    fsync_directory(intent_path.parent)


def prune(root, directory, summary, state=None):
    """Validate custody at deletion, durably record intent and index, then remove exact bytes."""
    state = state if state is not None else host_state(root)
    with pinned_directory(directory) as pinned:
        return prune_pinned(root, pinned, directory.name, summary, state)


def prune_pinned(root, directory, name, summary, state):
    classification, current = classify_pinned(directory, name, None, state)
    if classification != "deposited" or current["runId"] != summary["runId"]:
        raise ValueError("segment is no longer eligible for pruning")
    files = {}
    content = {}
    for item in directory.iterdir():
        if item.name not in SEGMENT_FILES or item.is_symlink() or not item.is_file():
            raise ValueError("unexpected file in prune target")
        content[item.name] = read_limited(item, JOURNAL_LIMIT)
        files[item.name] = hashlib.sha256(content[item.name]).hexdigest()
    packet_digest = hashlib.sha256(struct.pack(">I", len(content["summary.json"])) + content["summary.json"] + content["journal.jsonl"]).hexdigest()
    receipt = json.loads(read_limited(state / "receipts" / (current["runId"] + ".json"), SUMMARY_LIMIT))
    captured = json.loads(content["summary.json"])
    if (captured != current or receipt.get("runId") != current["runId"] or receipt.get("sha256") != packet_digest):
        raise ValueError("segment changed during custody validation")
    entry = {"segment": name, "runId": current["runId"], "requests": current.get("requests"),
             "sealedAt": current.get("continuous", {}).get("sealedAt"), "receiptSha256": packet_digest,
             "prunedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    intents = state / ".prune-intents"
    intent_path = intents / (name + ".json")
    if not intent_path.exists():
        finality = FINALITY_CONTRACT if "continuous" in current else "process-exit"
        atomic_write(intent_path, json.dumps({"entry": entry, "files": files, "finality": finality}, sort_keys=True).encode())
    finish_prune(root, intent_path, state)


def run_locked(args, state, segments_path):
    root = args.root
    runtime = current_runtime(root)
    recovered = 0
    pending_names = set()
    intents = state / ".prune-intents"
    for intent in sorted(intents.glob("*.json")) if intents.exists() else []:
        try:
            finish_prune(root, intent, state)
            recovered += 1
        except (OSError, ValueError, KeyError, TypeError):
            pending_names.add(intent.stem)
    segments = sorted(entry for entry in segments_path.iterdir() if entry.is_dir() and not entry.is_symlink())
    inventory = {state: 0 for state in STATES}
    inventory.update(deposited_this_pass=0, deposit_failures=0, pruned_this_pass=recovered, prune_failures=len(pending_names))
    rows = []
    started = time.monotonic()
    receiver_down = False
    last_success = 0.0
    for directory in segments:
        classification, summary = classify(directory, runtime, state)
        if directory.name in pending_names:
            classification = "prune_pending"
        if classification == "complete" and args.deposit and not receiver_down and time.monotonic() - started < args.budget_seconds:
            try:
                deposit(directory, summary, args.deposit, args.account, args.sender, state)
                classification = "deposited"
                inventory["deposited_this_pass"] += 1
            except (OSError, ValueError, KeyError, subprocess.TimeoutExpired):
                inventory["deposit_failures"] += 1
                receiver_down = True  # One failure per pass: do not hammer an unavailable custodian.
        if classification == "deposited":
            last_success = max(last_success, (state / "receipts" / (summary["runId"] + ".json")).stat().st_mtime)
        rows.append([directory, classification, summary, size_of(directory)])
        inventory[classification] += 1

    total_bytes = sum(row[3] for row in rows)
    count = len(rows)
    if total_bytes > args.high_mib * MIB or count > args.high_segments:
        for row in rows:
            if total_bytes <= args.low_mib * MIB and count <= args.low_segments:
                break
            directory, classification, summary, size = row
            if classification != "deposited":
                continue
            try:
                prune(root, directory, summary, state)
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
    atomic_write(args.inventory, (json.dumps(inventory, sort_keys=True) + "\n").encode(), 0o644)
    return inventory


def run(args):
    # A systemd timer already serializes its own service, but manual invocations must obey the same transaction boundary.
    state = host_state(args.root, getattr(args, "state", None))
    fd = os.open(state / "retention.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pinned_directory(args.root) as root, pinned_directory(root / "segments") as segments:
            # Keep the segments parent pinned for the entire pass as well as each individual segment's reads.
            pinned_args = argparse.Namespace(**vars(args))
            pinned_args.root = root
            return run_locked(pinned_args, state, segments)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--state", type=Path, help="host-only mode-0700 state directory outside the evidence mount (default ROOT.retention)")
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
