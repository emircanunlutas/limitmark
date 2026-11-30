#!/usr/bin/env python3
"""Transfer one finalized private-browser journal to an SSH-authenticated custodian."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import uuid

SUMMARY_LIMIT = 16 * 1024
JOURNAL_LIMIT = 16 * 1024 * 1024


def bounded(stream, limit):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("evidence size exceeds receiver limit")
    return data


def unique_object(pairs):
    keys = [key for key, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate summary key")
    return dict(pairs)


def no_constant(name):
    raise ValueError("non-finite summary number")


def count(value):
    return type(value) is int and value > 0


def inspect(packet):
    if len(packet) < 4:
        raise ValueError("truncated bundle")
    size, = struct.unpack(">I", packet[:4])
    if size > SUMMARY_LIMIT:
        raise ValueError("oversized summary")
    # One strict reading: UTF-8 only, no duplicate keys, no NaN or Infinity, integer counts.
    summary = json.loads(packet[4:4 + size].decode("utf-8"), object_pairs_hook=unique_object,
                         parse_constant=no_constant)
    journal = packet[4 + size:]
    if type(summary) is not dict or type(summary.get("journal")) is not dict:
        raise ValueError("invalid summary")
    run = str(uuid.UUID(summary["runId"]))
    metadata = summary["journal"]
    if (summary["schema"] != "private-browser-v1" or run != summary["runId"]
            or summary["complete"] is not True or metadata["overflow"] is not False
            or not count(metadata["bytes"]) or not count(metadata["lines"])
            or not journal.endswith(b"\n") or len(journal) > JOURNAL_LIMIT
            or len(journal) != metadata["bytes"] or journal.count(b"\n") != metadata["lines"]
            or hashlib.sha256(journal).hexdigest() != metadata["sha256"]):
        raise ValueError("invalid finalized journal")
    return {"runId": run, "sha256": hashlib.sha256(packet).hexdigest()}


def receive(directory):
    packet = bounded(sys.stdin.buffer, 4 + SUMMARY_LIMIT + JOURNAL_LIMIT)
    receipt = inspect(packet)
    target = directory / (receipt["runId"] + ".bundle")
    with tempfile.NamedTemporaryFile(dir=directory) as staged:
        staged.write(packet)
        staged.flush()
        os.fsync(staged.fileno())
        try:
            os.link(staged.name, target)
        except FileExistsError:
            with target.open("rb") as existing:
                if existing.read(len(packet) + 1) != packet:
                    raise ValueError("run ID already has different evidence")
        fd = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    print(json.dumps(receipt))


def send(directory, host):
    with (directory / "summary.json").open("rb") as stream:
        summary = bounded(stream, SUMMARY_LIMIT)
    with (directory / "journal.jsonl").open("rb") as stream:
        packet = struct.pack(">I", len(summary)) + summary + bounded(stream, JOURNAL_LIMIT)
    expected = inspect(packet)
    result = subprocess.run(["ssh", "-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes",
                             "-oClearAllForwardings=yes", "--", host, "deposit"],
                            input=packet, stdout=subprocess.PIPE, timeout=45, check=True)
    if json.loads(result.stdout) != expected:
        raise ValueError("receiver receipt mismatch")
    print(json.dumps(expected))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("receive").add_argument("directory", type=Path)
    sender = modes.add_parser("send")
    sender.add_argument("directory", type=Path)
    sender.add_argument("host")
    args = parser.parse_args()
    if args.mode == "receive":
        receive(args.directory)
    else:
        send(args.directory, args.host)
