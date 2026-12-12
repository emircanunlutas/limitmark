"""Compute a preregistered whole-pair interval from an audited per-phase metric CSV."""
import argparse
import csv
import json
import math
import random
from statistics import median

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("input", help="CSV columns pair,order,arm,value with exactly one A and one B per pair")
parser.add_argument("output")
parser.add_argument("--seed", type=int, required=True)
args = parser.parse_args()
pairs = {}
with open(args.input, encoding="utf-8-sig", newline="") as stream:
    for row in csv.DictReader(stream):
        name, order, arm, value = row["pair"], row["order"], row["arm"], float(row["value"])
        if not name or order not in {"AB", "BA"} or arm not in {"A", "B"} or not math.isfinite(value):
            raise ValueError("Invalid input row")
        pair = pairs.setdefault(name, {"order": order})
        if pair["order"] != order or arm in pair:
            raise ValueError("Inconsistent pair or repeated arm")
        pair[arm] = value
if len(pairs) < 20 or any(len(value) != 3 for value in pairs.values()):
    raise ValueError("At least 20 complete pairs required")
differences = [{"pair": name, "order": pair["order"], "B_minus_A": pair["B"] - pair["A"]}
               for name, pair in sorted(pairs.items())]
values = [item["B_minus_A"] for item in differences]
rng = random.Random(args.seed)
bootstrap = sorted(median(rng.choices(values, k=len(values))) for _ in range(10_000))
leave_one_out = [median(values[:i] + values[i + 1:]) for i in range(len(values))]
by_order = {}
for order in ("AB", "BA"):
    subset = [item["B_minus_A"] for item in differences if item["order"] == order]
    by_order[order] = {"n": len(subset), "median": median(subset) if subset else None}
with open(args.output, "x", encoding="utf-8") as stream:
    json.dump({"seed": args.seed, "medianDifference": median(values), "percentile95": [bootstrap[249], bootstrap[9749]],
               "order": by_order, "leaveOneOutRange": [min(leave_one_out), max(leave_one_out)],
               "differences": differences}, stream, indent=2)
    stream.write("\n")
