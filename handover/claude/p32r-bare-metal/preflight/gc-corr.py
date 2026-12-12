#!/usr/bin/env python3
"""Correlate reads-preflight scheduler-late skips with V8 --trace-gc pauses.
Usage: gc-corr.py WINDOW.jsonl WINDOW.stdout
V8 prints milliseconds since isolate start; the start row's Date.now() is a few tens of ms later, so the
alignment offset is estimated as the one that best matches skips to pause ends (searched over 0..300 ms)."""
import json, re, sys

rows = [json.loads(line) for line in open(sys.argv[1])]
start = rows[0]["atMs"]
skips = [(r["atMs"] - start, r["lagMs"]) for r in rows if r["kind"] == "skip"]
gc = []
for line in open(sys.argv[2]):
    m = re.search(r"\]\s+(\d+) ms: (Scavenge|Mark-Compact \(reduce\)|Mark-Compact|Minor Mark-Sweep|Mark-Sweep)\b.*? MB,(?: pooled: [\d.]+ MB,)?\s*([\d.]+) / ([\d.]+) ms", line)
    if m:
        gc.append((int(m.group(1)), m.group(2), float(m.group(3))))
kinds = {}
for _, k, p in gc:
    kinds.setdefault(k, []).append(p)
print("gc events:", {k: (len(v), round(max(v), 2), round(sum(v) / len(v), 2)) for k, v in kinds.items()})
print("skips:", len(skips))
if not skips or not gc:
    sys.exit(0)

def matches(offset, window_ms=60):
    hit = []
    for t, lag in skips:
        near = [(abs(t + offset - g[0]), g) for g in gc if -window_ms <= g[0] - (t + offset) <= window_ms and g[2] >= 5]
        hit.append(min(near)[1] if near else None)
    return hit

best = max(range(0, 301, 5), key=lambda o: sum(1 for h in matches(o) if h))
hit = matches(best)
print(f"alignment offset {best} ms; skips within 60 ms of a >=5 ms GC pause: {sum(1 for h in hit if h)}/{len(skips)}")
for (t, lag), h in zip(skips, hit):
    print(f"  skip at {t / 1000:7.3f} s lag {lag:5.1f} ms -> " + (f"{h[1]} {h[2]} ms at {h[0] / 1000:.3f} s" if h else "no GC pause >= 5 ms nearby"))
big = [g for g in gc if g[2] >= 10]
print(f"GC pauses >= 10 ms: {len(big)}; interval s: {[round((b[0] - a[0]) / 1000, 2) for a, b in zip(big, big[1:])][:12]}")
