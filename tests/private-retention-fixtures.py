"""Focused POSIX fixtures: no network, real evidence or resource pressure."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import tempfile
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("retention", sys.argv[1])
retention = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retention)


def fixture(root):
    directory = root / "segments" / "20261130T170000Z-134d71b1-000001"
    directory.mkdir(parents=True)
    summary = {"schema": "private-browser-v1", "runId": "00000000-0000-4000-8000-000000000001", "complete": True,
               "requests": 1, "anomalyTotal": 0, "journal": {"overflow": False}}
    data = json.dumps(summary).encode()
    journal = b'{"src":"h","rid":"r1","k":"SENT"}\n'
    (directory / "summary.json").write_bytes(data)
    (directory / "journal.jsonl").write_bytes(journal)
    digest = hashlib.sha256(struct.pack(">I", len(data)) + data + journal).hexdigest()
    (directory / "custody.json").write_text(json.dumps({"runId": summary["runId"], "sha256": digest}))
    return directory, summary


def arguments(root):
    return argparse.Namespace(root=root, inventory=root / "inventory.json", deposit=None, budget_seconds=10,
                              high_mib=768, low_mib=512, high_segments=1, low_segments=1)


class Interrupted(BaseException):
    pass


def interrupt_after_summary(root, directory, summary):
    original = Path.unlink

    def unlink(path, *args, **kwargs):
        original(path, *args, **kwargs)
        if path == directory / "summary.json":
            raise Interrupted()

    try:
        with patch.object(Path, "unlink", unlink):
            retention.prune(root, directory, summary)
    except Interrupted:
        pass
    else:
        raise AssertionError("interruption fixture did not fire")


with tempfile.TemporaryDirectory(prefix="lm-retention-regression-") as temp:
    base = Path(temp)
    root = base / "mutation"
    directory, summary = fixture(root)
    assert retention.classify(directory, None)[0] == "deposited"
    (directory / "journal.jsonl").write_bytes(b"changed after classification\n")
    try:
        retention.prune(root, directory, summary)
    except ValueError:
        pass
    else:
        raise AssertionError("changed evidence was pruned")
    assert (directory / "journal.jsonl").read_bytes() == b"changed after classification\n"
    assert not (root / "custody-index.jsonl").exists()

    root = base / "interrupted"
    directory, summary = fixture(root)
    interrupt_after_summary(root, directory, summary)
    assert not (directory / "summary.json").exists()
    assert (directory / "journal.jsonl").exists()
    inventory = retention.run(arguments(root))
    assert inventory["pruned_this_pass"] == 1 and inventory["segments"] == 0
    assert not directory.exists()
    assert len((root / "custody-index.jsonl").read_text().splitlines()) == 1
    retention.run(arguments(root))
    assert len((root / "custody-index.jsonl").read_text().splitlines()) == 1

    root = base / "interrupted-mutated"
    directory, summary = fixture(root)
    interrupt_after_summary(root, directory, summary)
    (directory / "journal.jsonl").write_bytes(b"changed during interruption\n")
    inventory = retention.run(arguments(root))
    assert inventory["prune_pending"] == 1 and inventory["prune_failures"] == 1
    assert (directory / "journal.jsonl").read_bytes() == b"changed during interruption\n"

    root = base / "unexpected"
    directory, summary = fixture(root)
    (directory / "unknown").write_bytes(b"preserve me")
    try:
        retention.prune(root, directory, summary)
    except ValueError:
        pass
    else:
        raise AssertionError("unexpected evidence was removed")
    assert (directory / "summary.json").exists() and (directory / "journal.jsonl").exists()

    root = base / "torn-index"
    directory, summary = fixture(root)
    (root / "custody-index.jsonl").write_bytes(b'{"interrupted":')
    retention.prune(root, directory, summary)
    assert len((root / "custody-index.jsonl").read_text().splitlines()) == 1
    assert json.loads((root / "custody-index.jsonl").read_text())["runId"] == summary["runId"]

    root = base / "receiver-down"
    directory, summary = fixture(root)
    (directory / "custody.json").unlink()
    args = arguments(root)
    args.deposit = "unavailable"
    args.account = "root"
    args.sender = "unused"
    with patch.object(retention, "deposit", side_effect=ValueError("receiver unavailable")):
        inventory = retention.run(args)
    assert inventory["complete"] == 1 and inventory["deposit_failures"] == 1
    assert (directory / "summary.json").exists() and not (directory / "custody.json").exists()

    root = base / "stale-status"
    directory, summary = fixture(root)
    (directory / "summary.json").unlink()
    runtime = "134d71b1-f035-4889-9d29-b09649957a37"
    status = {"state": "running", "runtime": {"runId": runtime}, "updatedAt": datetime.now(timezone.utc).isoformat()}
    (root / "status.json").write_text(json.dumps(status))
    assert retention.run(arguments(root))["unfinalized"] == 1
    status["updatedAt"] = (datetime.now(timezone.utc) - timedelta(seconds=21)).isoformat()
    (root / "status.json").write_text(json.dumps(status))
    assert retention.run(arguments(root))["abandoned"] == 1

print("7 retention regression fixtures passed")
