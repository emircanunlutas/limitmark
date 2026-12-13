"""Join read-only SQL output to surviving journal rows without altering either source."""
import collections
import json
from pathlib import Path
import re
import sys


def read(path):
    with path.open(encoding="utf-8-sig") as stream:
        for line in stream:
            if not line.endswith("\n"):
                raise ValueError(f"torn tail in {path}; preserve bytes and report unresolved comparison")
            yield json.loads(line)


def paired(database_snapshot, journey_root):
    snapshots = []
    commits = []
    for row in read(database_snapshot):
        (snapshots if row["kind"] == "snapshot" else commits).append(row)
    assert len(snapshots) == 1, "expected one transactional snapshot"
    tags = collections.defaultdict(list)
    mutations = collections.defaultdict(list)
    files = sorted(journey_root.rglob("journal.jsonl"))
    for journal in files:
        # Each accepted finite journal is in a directory with its own journey summary, when available.
        for row in read(journal):
            if row.get("k") == "APP_PROOF_ISSUED":
                tags[row["ba"]].append([journal.relative_to(journey_root).as_posix(), row["rid"]])
            if row.get("k") == "APP_MUTATED":
                mutations[(row["inquiryRef"], row["ba"])].append(
                    [journal.relative_to(journey_root).as_posix(), row["rid"]])
    expected = {(row["inquiryRef"], row["boundaryTag"]) for row in commits}
    by_inquiry = collections.Counter(row["inquiryRef"] for row in commits)
    report = []
    for row in commits:
        tag = row["boundaryTag"]
        if not re.fullmatch(r"[\w-]{16}", tag, flags=re.ASCII):
            raise ValueError("invalid boundary tag")
        report.append(row | {"boundaryProofRows": tags[tag],
                             "mutationRows": mutations[row["inquiryRef"], tag]})
    return {"database": snapshots[0], "journals": len(files), "commits": report,
            "duplicateInquiryAttributions": sorted(key for key, count in by_inquiry.items() if count > 1),
            "inquiriesWithoutSinglePendingOutbox": sorted({row["inquiryRef"] for row in commits
                if row["pending"] != 1 or row["outbox"] != 1}),
            "mutationWithoutAttribution": [list(key) for key in sorted(set(mutations) - expected)]}


if __name__ == "__main__":
    db, root, dest = map(Path, sys.argv[1:])
    report = paired(db, root)
    with dest.open("x", encoding="utf-8") as stream:
        json.dump(report, stream, indent=2)
        stream.write("\n")
