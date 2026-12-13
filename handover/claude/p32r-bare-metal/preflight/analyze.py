#!/usr/bin/env python3
"""Summarize preflight windows (results*.jsonl) into Markdown tables. Usage: analyze.py RESULTS.jsonl [...]"""
import json, sys

rows = []
for path in sys.argv[1:]:
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        if "name" in r:
            rows.append(r)

cols = ["window", "ok", "limits", "obs", "skips (max lag ms)", "full p50/p99/max ms", "ttfb p50", "gen avg/max cores", "gen ms/req",
        "loop p99 max", "RSS MB", "ref cores", "ssh/sshd ms/req", "bg cores", "steal %", "reused"]
print("| " + " | ".join(cols) + " |")
print("|" + "---|" * len(cols))
for r in rows:
    e, g = r["end"], r["gen"]
    obs = e["observed"] or 1
    ssh_ms = (r["sshClientCores"] + r["sshdCores"]) * r["seconds"] * 1000 / obs if r["path"] == "ssh" else None
    skips = sum(r["skips"].values())
    flags = " " + " ".join(r.get("nodeFlags") or []) if r.get("nodeFlags") else ""
    cells = [r["name"] + flags, "yes" if r["valid"] else "no", ",".join(r["limits"]) or "-", e["observed"],
             f"{skips}" + (f" ({','.join(f'{k}:{v}' for k, v in r['skips'].items())})" if skips else ""),
             f"{r['fullMs']['p50']}/{r['fullMs']['p99']}/{r['fullMs']['max']}", r["ttfbMs"]["p50"],
             f"{g['coresAvg']}/{g['coresMaxSecond']}", g["cpuMsPerRequest"], g["loopP99MaxMs"], g["maxRssMB"], r["refCores"],
             "-" if ssh_ms is None else f"{ssh_ms:.2f}", r["backgroundCores"], r["stealPct"], r["reused"]]
    print("| " + " | ".join(map(str, cells)) + " |")
