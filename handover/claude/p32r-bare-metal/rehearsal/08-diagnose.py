"""Summarize client windows, gateway audit and guard samples for one run (read-only)."""
import collections, json, math, sys
from datetime import datetime
from pathlib import Path
run_id = sys.argv[1]
out = Path(f"/home/p32r-gen/out-{run_id}")
run = Path(f"/mnt/lm-p32r/p32r-{run_id}/evidence")
for f in sorted(out.glob("*.jsonl")):
    rows = [json.loads(l) for l in open(f)]
    req = [r for r in rows if r["kind"] == "request"]
    if not req: continue
    st = collections.Counter(r.get("status") or r.get("error") for r in req)
    first = req[0]["atMs"]
    timeline = collections.defaultdict(lambda: collections.Counter())
    for r in req:
        timeline[int((r["atMs"] - first) // 5000) * 5][r.get("status") or r.get("error")] += 1
    ttfb = sorted(r["ttfbMs"] for r in req if r.get("ttfbMs"))
    tls = sorted(r["tlsMs"] for r in req if r.get("tlsMs"))
    med = lambda v: round(v[len(v)//2], 1) if v else None
    print(f.name, dict(st), "end", rows[-1].get("stopReason"), "tlsMs p50", med(tls), "ttfb p50", med(ttfb),
          "per5s", {k: dict(v) for k, v in sorted(timeline.items())})
g = run / "gateway/gateway.jsonl"
kinds = collections.Counter(); events = collections.defaultdict(dict)
for l in open(g):
    r = json.loads(l); kinds[r["kind"]] += 1; events[r["id"]][r["kind"]] = r
print("gateway", dict(kinds))
lat = []
for e in events.values():
    if "visitor_authorized" in e and "ingress_response" in e:
        lat.append((datetime.fromisoformat(e["ingress_response"]["at"]) - datetime.fromisoformat(e["visitor_authorized"]["at"])).total_seconds() * 1000)
lat.sort()
if lat: print("gateway authorized->ingress_response ms p50", round(lat[len(lat)//2]), "p95", round(lat[math.ceil(len(lat)*.95)-1]), "max", round(lat[-1]), "n", len(lat))
rows = [json.loads(l) for l in open(run / "samples.jsonl")]
print("samples", len(rows))
prev = None
for r in rows[::max(1, len(rows)//12)]:
    cpu = {k: v["cpu"]["usage_usec"] for k, v in r["groups"].items()}
    thr = {k: v["cpu"]["nr_throttled"] for k, v in r["groups"].items()}
    if prev:
        dt = r["elapsedS"] - prev[0]
        rate = {k: round((cpu[k] - prev[1][k]) / 1e6 / dt, 2) for k in cpu}
        print(round(r["elapsedS"]), "cores", rate, "memAvailGiB", round(r["hostMemoryAvailable"] / 2**30, 2), "psi-cpu", (r["groups"]["edge"]["cpu.pressure"] or "").split("\n")[0][:40])
    prev = (r["elapsedS"], cpu)
