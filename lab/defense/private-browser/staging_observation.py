"""Read the private staging gate audit and the accepted cgroup v2 counters."""

import argparse
from collections import Counter
import json
from pathlib import Path

from cgroup_observation import sample_cgroup


def observe(audit: Path, cgroups: dict[str, Path]) -> dict:
    counts = Counter({
        kind: 0 for kind in (
            "visitor_denied", "visitor_authorized", "gateway_refused", "gateway_queued", "gateway_cancelled",
            "ingress_response", "upstream_failure", "ingress_receipt",
            "delivery_finished", "delivery_reset",
        )
    })
    with audit.open(encoding="utf-8") as stream:
        for line in stream:
            # A live reader can race the writer. Retry the observation if a row is partial.
            if not line.endswith("\n"):
                raise ValueError("Partial staging audit record")
            row = json.loads(line)
            kind = row["kind"]
            if kind not in counts or kind == "ingress_receipt":
                raise ValueError("Unknown staging audit record")
            counts[kind] += 1
            if kind in {"ingress_response", "delivery_reset", "upstream_failure"} and row.get("receipt"):
                counts["ingress_receipt"] += 1
    return {
        "profile": "private-staging",
        "requests": dict(counts),
        "resources": {name: sample_cgroup(path) for name, path in cgroups.items()},
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("audit", type=Path)
    parser.add_argument("--cgroup", action="append", default=[], metavar="NAME=PATH")
    args = parser.parse_args()
    paths = {}
    for label in args.cgroup:
        name, separator, path = label.partition("=")
        if not separator or not name or not path or name in paths:
            parser.error("Expected a unique NAME=PATH for each cgroup")
        paths[name] = Path(path)
    print(json.dumps(observe(args.audit, paths), sort_keys=True))
