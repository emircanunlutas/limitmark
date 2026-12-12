"""Verify complete SMT sibling groups and reserve two physical cores for host work."""
import json
import sys
from pathlib import Path


def expand(value):
    cpus = set()
    for item in value.strip().split(","):
        bounds = [int(n) for n in item.split("-")]
        if len(bounds) == 1:
            cpus.add(bounds[0])
        elif len(bounds) == 2 and bounds[0] <= bounds[1]:
            cpus.update(range(bounds[0], bounds[1] + 1))
        else:
            raise ValueError("Invalid CPU list")
    return cpus


if __name__ == "__main__":
    root = Path("/sys/devices/system/cpu")
    online = expand((root / "online").read_text())
    selected = expand(sys.argv[1])
    if not selected or not selected <= online:
        raise SystemExit("CPU selection must be nonempty and online")
    groups = {tuple(sorted(expand((root / f"cpu{cpu}/topology/thread_siblings_list").read_text()) & online))
              for cpu in online}
    if any(selected.intersection(group) and not selected.issuperset(group) for group in groups):
        raise SystemExit("Selection splits SMT siblings")
    count = sum(selected.issuperset(group) for group in groups)
    if len(groups) - count < 2:
        raise SystemExit("Reserve at least two physical cores")
    print(json.dumps({"selected": sorted(selected), "physicalCoreCount": count, "coreGroups": sorted(groups)}))
