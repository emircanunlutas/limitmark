"""Focused POSIX fixtures: no network, real evidence or resource pressure."""
import argparse
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import struct
import sys
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("retention", sys.argv[1])
retention = importlib.util.module_from_spec(spec)
spec.loader.exec_module(retention)


FINAL = {"contract": "producer-fence-v1", "established": True, "fence": 1, "attempts": 1, "ingress": {"inFlight": 0},
         "producers": {name: {"open": 0, "openEarlier": 0, "fenced": 0} for name in ("plane", "boundary", "app")}, "postSeal": 0}


def fixture(root, trusted=True, finality=FINAL, continuous=None, null_continuous=False):
    """A continuous segment whose completeness is final (producer fence for its own segment) unless `finality` says otherwise."""
    directory = root / "segments" / "20261130T170000Z-134d71b1-000001"
    directory.mkdir(parents=True)
    summary = {"schema": "private-browser-v1", "runId": "00000000-0000-4000-8000-000000000001", "complete": True,
               "requests": 1, "anomalyTotal": 0, "journal": {"overflow": False},
               "continuous": None if null_continuous else continuous if continuous is not None else {"segment": 1}}
    if finality is not None:
        summary["finality"] = finality
    data = json.dumps(summary).encode()
    journal = b'{"src":"h","rid":"r1","k":"SENT"}\n'
    (directory / "summary.json").write_bytes(data)
    (directory / "journal.jsonl").write_bytes(journal)
    digest = hashlib.sha256(struct.pack(">I", len(data)) + data + journal).hexdigest()
    (directory / "custody.json").write_text(json.dumps({"runId": summary["runId"], "sha256": digest}))
    if trusted:
        state = retention.host_state(root)
        (state / "receipts" / (summary["runId"] + ".json")).write_text((directory / "custody.json").read_text())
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
        if path.name == "summary.json":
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
    assert not (retention.host_state(root) / "custody-index.jsonl").exists()

    root = base / "interrupted"
    directory, summary = fixture(root)
    interrupt_after_summary(root, directory, summary)
    assert not (directory / "summary.json").exists()
    assert (directory / "journal.jsonl").exists()
    inventory = retention.run(arguments(root))
    assert inventory["pruned_this_pass"] == 1 and inventory["segments"] == 0
    assert not directory.exists()
    assert len((retention.host_state(root) / "custody-index.jsonl").read_text().splitlines()) == 1
    retention.run(arguments(root))
    assert len((retention.host_state(root) / "custody-index.jsonl").read_text().splitlines()) == 1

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
    (retention.host_state(root) / "custody-index.jsonl").write_bytes(b'{"interrupted":')
    retention.prune(root, directory, summary)
    assert len((retention.host_state(root) / "custody-index.jsonl").read_text().splitlines()) == 1
    assert json.loads((retention.host_state(root) / "custody-index.jsonl").read_text())["runId"] == summary["runId"]

    root = base / "receiver-down"
    directory, summary = fixture(root, trusted=False)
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

    # Runtime-writable legacy receipts are never authoritative; reacquisition is idempotent and authenticated by the sender.
    root = base / "legacy-receipt"
    directory, summary = fixture(root, trusted=False)
    assert retention.classify(directory, None)[0] == "complete"
    try:
        retention.prune(root, directory, summary)
    except ValueError:
        pass
    else:
        raise AssertionError("untrusted local receipt authorized deletion")
    receipt = (directory / "custody.json").read_bytes()
    # A legacy predictable staging symlink must not be followed by the privileged host process.
    sentinel = base / "sentinel"
    sentinel.write_bytes(b"do not overwrite")
    (directory / "custody.json.partial").symlink_to(sentinel)
    calls = []
    def sender(*args, **kwargs):
        calls.append(1)
        return SimpleNamespace(returncode=0, stdout=receipt)
    with patch.object(retention.subprocess, "run", sender):
        account = pwd.getpwuid(os.geteuid()).pw_name
        retention.deposit(directory, summary, "receiver", account, "sender")
        retention.deposit(directory, summary, "receiver", account, "sender")
    assert len(calls) == 2 and retention.classify(directory, None)[0] == "deposited"
    assert sentinel.read_bytes() == b"do not overwrite"

    root = base / "legacy-index-symlink"
    directory, summary = fixture(root)
    (root / "custody-index.jsonl").symlink_to(sentinel)
    retention.prune(root, directory, summary)
    assert sentinel.read_bytes() == b"do not overwrite"
    assert (retention.host_state(root) / "custody-index.jsonl").is_file()

    root = base / "input-symlink"
    directory, summary = fixture(root, trusted=False)
    (directory / "journal.jsonl").unlink()
    (directory / "journal.jsonl").symlink_to(sentinel)
    with patch.object(retention.subprocess, "run", side_effect=AssertionError("must not send host symlink bytes")):
        try:
            retention.deposit(directory, summary, "receiver", account, "sender")
        except OSError:
            pass
        else:
            raise AssertionError("host symlink bytes were staged")
    assert sentinel.read_bytes() == b"do not overwrite"

    root = base / "valid-torn-index"
    directory, summary = fixture(root)
    interrupt_after_summary(root, directory, summary)
    index = retention.host_state(root) / "custody-index.jsonl"
    index.write_bytes(index.read_bytes().rstrip(b"\n"))
    inventory = retention.run(arguments(root))
    assert inventory["pruned_this_pass"] == 1 and inventory["segments"] == 0
    assert index.read_bytes().endswith(b"\n")
    assert len(index.read_text().splitlines()) == 1

    # An apparently safe final directory must not conceal a runtime-writable or symlink ancestor.
    root = base / "metadata-ancestry"
    directory, summary = fixture(root, trusted=False)
    writable = base / "writable-parent"
    writable.mkdir(mode=0o777)
    writable.chmod(0o777)
    try:
        retention.host_state(root, writable / "state")
    except ValueError:
        pass
    else:
        raise AssertionError("writable state ancestry was trusted")
    writable.chmod(0o700)
    alias = base / "state-parent-alias"
    alias.symlink_to(writable, target_is_directory=True)
    try:
        retention.host_state(root, alias / "state")
    except ValueError:
        pass
    else:
        raise AssertionError("symlink state ancestry was trusted")

    # Producer finality. A completeness claim without a fence for its own segment is never deletion authority, receipt or not.
    invalid_finality = (("legacy-unfenced", None), ("not-established", dict(FINAL, established=False)),
                        ("other-fence", dict(FINAL, fence=2)), ("other-contract", dict(FINAL, contract="drain-only")),
                        ("minimal", {"contract": "producer-fence-v1", "established": True, "fence": 1}),
                        ("missing-producers", dict(FINAL, producers=None)), ("empty-producers", dict(FINAL, producers={})),
                        ("missing-boundary", dict(FINAL, producers={name: FINAL["producers"][name] for name in ("plane", "app")})),
                        ("null-boundary", dict(FINAL, producers=dict(FINAL["producers"], boundary=None))),
                        ("open-boundary", dict(FINAL, producers=dict(FINAL["producers"], boundary={"open": 1, "openEarlier": 0, "fenced": 0}))),
                        ("negative-earlier", dict(FINAL, producers=dict(FINAL["producers"], plane={"open": 0, "openEarlier": -1, "fenced": 0}))),
                        ("unsafe-fenced", dict(FINAL, producers=dict(FINAL["producers"], app={"open": 0, "openEarlier": 0, "fenced": 2 ** 53}))),
                        ("inflight", dict(FINAL, ingress={"inFlight": 1})), ("boolean-inflight", dict(FINAL, ingress={"inFlight": False})),
                        ("missing-ingress", dict(FINAL, ingress=None)), ("zero-attempts", dict(FINAL, attempts=0)),
                        ("unsafe-attempts", dict(FINAL, attempts=2 ** 53)), ("missing-attempts", dict(FINAL, attempts=None)),
                        ("negative-postseal", dict(FINAL, postSeal=-1)), ("missing-postseal", dict(FINAL, postSeal=None)))
    for label, finality in invalid_finality:
        root = base / ("unresolved-" + label)
        directory, summary = fixture(root, finality=finality)
        assert retention.classify(directory, None)[0] == "unresolved", label
        try:
            retention.prune(root, directory, summary)
        except ValueError:
            pass
        else:
            raise AssertionError("an unresolved completeness claim was pruned: " + label)
        inventory = retention.run(arguments(root))
        assert inventory["unresolved"] == 1 and inventory["deposited"] == 0 and inventory["pruned_this_pass"] == 0, label
        assert (directory / "summary.json").exists() and (directory / "journal.jsonl").exists(), label
        assert not (retention.host_state(root) / "custody-index.jsonl").exists(), label

    root = base / "explicit-null-continuous"
    directory, summary = fixture(root, finality=None, null_continuous=True)
    assert retention.classify(directory, None)[0] == "unresolved"
    try:
        retention.prune(root, directory, summary)
    except ValueError:
        pass
    else:
        raise AssertionError("explicit null continuous bypassed finality and authorized deletion")
    assert (directory / "summary.json").exists() and (directory / "journal.jsonl").exists()
    assert retention.producer_final({}) is True  # Unchanged finite evidence contract: absent continuous field.
    earlier = dict(FINAL, producers=dict(FINAL["producers"], plane={"open": 0, "openEarlier": 2, "fenced": 0}))
    assert retention.producer_final({"continuous": {"segment": 1}, "finality": earlier}) is True

    # A violation marker (written by the runtime into a contradicted segment) holds it, whatever receipt or summary it has.
    root = base / "violated"
    directory, summary = fixture(root)
    (directory / "finality-violation.json").write_text('{"schema":"private-browser-finality-violation-v1"}\n')
    assert retention.classify(directory, None)[0] == "finality_violated"
    try:
        retention.prune(root, directory, summary)
    except ValueError:
        pass
    else:
        raise AssertionError("a violated segment was pruned")
    inventory = retention.run(arguments(root))
    assert inventory["finality_violated"] == 1 and inventory["pruned_this_pass"] == 0 and inventory["deposited"] == 0
    assert (directory / "summary.json").exists() and (directory / "finality-violation.json").exists()

    # An interrupted deletion whose intent predates the finality contract is never resumed.
    root = base / "pre-finality-intent"
    directory, summary = fixture(root)
    files = {name: hashlib.sha256((directory / name).read_bytes()).hexdigest() for name in ("summary.json", "journal.jsonl", "custody.json")}
    entry = {"segment": directory.name, "runId": summary["runId"], "requests": 1, "sealedAt": None, "receiptSha256": "0" * 64, "prunedAt": "2026-11-30T18:00:00Z"}
    (retention.host_state(root) / ".prune-intents" / (directory.name + ".json")).write_text(json.dumps({"entry": entry, "files": files}))
    inventory = retention.run(arguments(root))
    assert inventory["prune_pending"] == 1 and inventory["prune_failures"] == 1 and inventory["pruned_this_pass"] == 0
    assert (directory / "summary.json").exists() and not (retention.host_state(root) / "custody-index.jsonl").exists()
    # A current intent records the finality its deletion rested on, and resumes.
    root = base / "final-intent"
    directory, summary = fixture(root)
    interrupt_after_summary(root, directory, summary)
    intent = json.loads(next((retention.host_state(root) / ".prune-intents").glob("*.json")).read_text())
    assert intent["finality"] == "producer-fence-v1"
    assert retention.run(arguments(root))["pruned_this_pass"] == 1 and not directory.exists()

print("16 retention regression fixtures passed")
