#!/usr/bin/env python3
# Read-only idle sample: host CPU incl. steal, and per-process CPU over the interval. Usage: 02-idle-sample.py SECONDS
import os, sys, time
def stat():
    v = list(map(int, open("/proc/stat").readline().split()[1:]))
    return v
def procs():
    out = {}
    for p in os.listdir("/proc"):
        if not p.isdigit(): continue
        try:
            s = open(f"/proc/{p}/stat").read(); comm = s[s.index("(")+1:s.rindex(")")]
            f = s[s.rindex(")")+2:].split(); out[int(p)] = (comm, int(f[11]) + int(f[12]))
        except Exception: pass
    return out
hz = os.sysconf("SC_CLK_TCK"); secs = int(sys.argv[1])
a, pa = stat(), procs(); time.sleep(secs); b, pb = stat(), procs()
d = [y - x for x, y in zip(a, b)]; tot = sum(d)
names = ["user","nice","system","idle","iowait","irq","softirq","steal"]
print("host %:", {n: round(100 * d[i] / tot, 2) for i, n in enumerate(names)}, "busy cores:", round((tot - d[3] - d[4]) / hz / secs, 3))
rows = sorted(((pb[p][1] - pa[p][1]) / hz / secs, p, pb[p][0]) for p in pb if p in pa and pb[p][1] > pa[p][1])[::-1][:12]
for c, p, n in rows: print(f"  {c:7.3f} cores pid={p} {n}")
