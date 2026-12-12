#!/usr/bin/env python3
"""Generator preflight on the candidate VM. Loopback reference server on one physical core, generator on the other.
Paths: direct (generator -> reference) and ssh (generator -> local restricted ssh forward -> reference).
Usage: pf.py RESULTS.jsonl [quick]
       pf.py RESULTS.jsonl sweep PATH MODE SECONDS RATE,RATE,... [PROCS] [NODE_FLAG ...]   (no stop at the first invalid rate)"""
import json, math, os, pwd, signal, socket, subprocess, sys, time, collections
B = "/opt/lm-p32r-gen"; G = "/home/p32r-gen"; PF = f"{G}/pf"; OUT = f"{PF}/out"; NODE = f"{B}/node/bin/node"
GEN, REF = "0,2", "1,3"          # SMT sibling pairs on this VM: (0,2) and (1,3)
HZ = os.sysconf("SC_CLK_TCK")
results = open(sys.argv[1], "a", buffering=1)
def emit(row): results.write(json.dumps(row) + "\n")
def popen(cmd, cpus, env=None, stdout=subprocess.PIPE):
    e = {"HOME": G, "PATH": "/usr/bin:/bin", **(env or {})}
    return subprocess.Popen(["taskset", "-c", cpus, *cmd], user="p32r-gen", group="p32r-gen", extra_groups=[], env=e,
                            stdout=stdout, stderr=subprocess.STDOUT, text=True, cwd=PF)
def ticks(pids):
    t = 0
    for p in pids:
        try:
            f = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split(); t += int(f[11]) + int(f[12])
        except OSError: pass
    return t
def host():
    v = list(map(int, open("/proc/stat").readline().split()[1:9])); return v
def pids_of(user_comm):
    out = subprocess.run(["pgrep", "-u", "p32r-gen", "-x", user_comm], capture_output=True, text=True).stdout.split()
    return [int(x) for x in out]
def wait_port(port, up=True, timeout=10):
    end = time.time() + timeout
    while time.time() < end:
        s = socket.socket(); s.settimeout(.3)
        ok = s.connect_ex(("127.0.0.1", port)) == 0; s.close()
        if ok == up: return True
        time.sleep(.1)
    return False
tunnel = {"sshd": None, "ssh": None}
def start_tunnel():
    tunnel["sshd"] = popen(["/usr/sbin/sshd", "-D", "-e", "-f", f"{PF}/ssh/sshd_config"], REF)
    assert wait_port(2222), "local sshd did not listen"
    tunnel["ssh"] = popen(["/usr/bin/ssh", "-N", "-F", f"{PF}/ssh/client.conf", "p32r-local"], GEN)
    assert wait_port(18643), "forward did not listen"
def stop_tunnel():
    for k in ("ssh", "sshd"):
        p = tunnel[k]
        if p and p.poll() is None: p.terminate(); p.wait(10)
        tunnel[k] = None
    wait_port(18643, up=False)
n = 0
TAG = "w"
def window(path, mode, rate, secs, size, phase, rep=0, procs=1, node_flags=()):
    global n; n += 1
    name = f"{TAG}{n:03d}-{path}-{mode}-{rate}-{size}-{phase}{rep or ''}" + (f"-x{procs}" if procs > 1 else "")
    port = 18643 if path == "direct" else 28643
    ref = popen([NODE, f"{B}/pf/reference-preflight.mjs", f"{PF}/tls.crt", f"{PF}/tls.key", f"{PF}/visitors.json", str(size)], REF, {"REF_PORT": str(port)})
    ready = ref.stdout.readline()
    assert '"ready":true' in ready, ready
    time.sleep(1)
    pw = pwd.getpwnam("p32r-gen")
    rates = [rate // procs + (1 if i < rate % procs else 0) for i in range(procs)]
    cpus = [GEN] if procs == 1 else ["0", "2"][:procs]
    files = []
    for i, r in enumerate(rates):
        plan = f"{OUT}/{name}-{i}-plan.json"
        with open(plan, "w") as f:
            json.dump({"seconds": secs, "rate": r, "maxInFlight": 64, "mode": mode, "traffic": [
                {"visitor": "visitor-1", "route": "/"}, {"visitor": "visitor-2", "route": "/gizlilik"},
                {"visitor": "visitor-3", "route": "/test-yetkilendirmesi"}, {"visitor": "visitor-4", "route": "/test-talep-et"}]}, f)
        os.chown(plan, pw.pw_uid, pw.pw_gid); files.append((plan, f"{OUT}/{name}-{i}.jsonl"))
    sshp = [tunnel["ssh"].pid] if tunnel["ssh"] else []
    sshdp = [p for p in pids_of("sshd") if p != tunnel["sshd"].pid] if tunnel["sshd"] else []
    h0, r0, s0, d0, w0 = host(), ticks([ref.pid]), ticks(sshp), ticks(sshdp), time.time()
    logs = [open(f"{OUT}/{name}-{i}.stdout", "w") for i in range(procs)]
    for lf in logs: os.chown(lf.name, pw.pw_uid, pw.pw_gid)
    gens = [popen([NODE, *node_flags, f"{B}/pf/reads-preflight.mjs", out, plan, f"{PF}/tls.crt", f"{PF}/visitors.json"], c, stdout=lf)
            for (plan, out), c, lf in zip(files, cpus, logs)]
    cpu_s, rss, codes = 0.0, 0, []
    for g in gens:
        _, status, ru = os.wait4(g.pid, 0); g.returncode = os.waitstatus_to_exitcode(status)
        cpu_s += ru.ru_utime + ru.ru_stime; rss = max(rss, ru.ru_maxrss); codes.append(g.returncode)
    for lf in logs: lf.close()
    h1, r1, s1, d1, w1 = host(), ticks([ref.pid]), ticks(sshp), ticks(sshdp), time.time()
    ref.terminate(); ref.wait(10)
    wall = w1 - w0; dh = [b - a for a, b in zip(h0, h1)]; tot = sum(dh)
    req, gl, skips, ends = [], [], collections.Counter(), []
    for _, out in files:
        rows = [json.loads(l) for l in open(out)]
        req += [r for r in rows if r["kind"] == "request"]; gl += [r for r in rows if r["kind"] == "generator"]
        skips.update(r["reason"] for r in rows if r["kind"] == "skip"); ends.append(rows[-1])
    end = {k: sum(e.get(k) or 0 for e in ends) for k in ("planned", "issued", "skipped", "observed", "refused", "unexpected", "errors", "measuredSockets")}
    end["maxPending"] = max(e.get("maxPending") or 0 for e in ends)
    reasons = sorted({e.get("stopReason") for e in ends}); end["stopReason"] = reasons[0] if len(reasons) == 1 else "+".join(reasons)
    ok = sorted(r["fullMs"] for r in req if r.get("status") == 200); tt = sorted(r["ttfbMs"] for r in req if r.get("ttfbMs") is not None)
    tls = sorted(r["tlsMs"] for r in req if r.get("tlsMs") is not None)
    q = lambda xs, p: round(xs[max(0, math.ceil(len(xs) * p) - 1)], 2) if xs else None
    gen_cores = cpu_s / wall
    busy = (tot - dh[3] - dh[4]) / HZ / wall
    ref_c, ssh_c, sshd_c = (r1 - r0) / HZ / wall, (s1 - s0) / HZ / wall, (d1 - d0) / HZ / wall
    row = {"name": name, "path": path, "mode": mode, "rate": rate, "procs": procs, "nodeFlags": list(node_flags), "seconds": secs, "size": size, "phase": phase, "exit": codes,
           "end": end, "skips": dict(skips), "status": dict(collections.Counter(r.get("status") or r.get("error") for r in req)),
           "reused": sum(1 for r in req if r.get("reused")), "resumed": sum(1 for r in req if r.get("sessionResumed")),
           "fullMs": {"p50": q(ok, .5), "p95": q(ok, .95), "p99": q(ok, .99), "max": q(ok, 1)}, "ttfbMs": {"p50": q(tt, .5), "p99": q(tt, .99)},
           "tlsMs": {"p50": q(tls, .5), "p99": q(tls, .99)},
           "gen": {"coresAvg": round(gen_cores, 3), "coresMaxSecond": round(max((g["cpuCores"] for g in gl), default=0), 3),
                   "loopP99MaxMs": round(max((g["eventLoopP99Ms"] for g in gl), default=0), 2), "maxRssMB": round(rss / 1024),
                   "cpuMsPerRequest": round(1000 * cpu_s / max(1, end["observed"]), 3)},
           "refCores": round(ref_c, 3), "sshClientCores": round(ssh_c, 3), "sshdCores": round(sshd_c, 3),
           "hostBusyCores": round(busy, 3), "stealPct": round(100 * dh[7] / tot, 2), "backgroundCores": round(max(0, busy - gen_cores - ref_c - ssh_c - sshd_c), 3)}
    gen_ok = end["skipped"] == 0 and end["stopReason"] == "schedule-complete" and row["gen"]["coresMaxSecond"] < .8 and row["gen"]["loopP99MaxMs"] < 25
    clean = end["errors"] == 0 and end["observed"] > 0 and row["status"] == {200: end["observed"]}
    limits = []
    if not gen_ok: limits.append("generator")
    if ref_c >= .8: limits.append("reference")
    if ssh_c >= .8 or sshd_c >= .8: limits.append("ssh-transport")
    if not clean: limits.append("errors")
    row["valid"] = not limits; row["limits"] = limits
    emit(row); return row
if len(sys.argv) > 2 and sys.argv[2] == "sweep":
    _, _, _, spath, smode, ssecs, srates, *rest = sys.argv
    sprocs = int(rest[0]) if rest and rest[0].isdigit() else 1
    sflags = tuple(rest[1:] if rest and rest[0].isdigit() else rest)
    assert spath in ("direct", "ssh") and smode in ("fresh", "reuse") and all(f.startswith("--") for f in sflags)
    TAG = f"s{int(time.time()) % 100000:05d}-"
    emit({"kind": "start", "at": time.strftime("%FT%TZ", time.gmtime()), "sweep": [spath, smode, ssecs, srates, sprocs, list(sflags)]})
    try:
        if spath == "ssh": start_tunnel()
        for r in map(int, srates.split(",")):
            window(spath, smode, r, int(ssecs), 40981, "sweep", procs=sprocs, node_flags=sflags); time.sleep(3)
    finally:
        stop_tunnel()
        emit({"kind": "end", "at": time.strftime("%FT%TZ", time.gmtime())})
    sys.exit(0)
quick = len(sys.argv) > 2 and sys.argv[2] == "quick"
LADDER = {"fresh": [50, 150] if quick else [50, 75, 100, 125, 150, 200, 260],
          "reuse": [50, 150] if quick else [50, 150, 260, 400, 500, 600, 800, 1000, 1300, 1600, 2000]}
SECS = 15 if quick else 45
emit({"kind": "start", "at": time.strftime("%FT%TZ", time.gmtime()), "node": subprocess.run([NODE, "--version"], capture_output=True, text=True).stdout.strip(),
      "quick": quick, "genCpus": GEN, "refCpus": REF})
best = {}
def ladder(path, mode):
    for r in LADDER[mode]:
        row = window(path, mode, r, SECS, 40981, "ladder"); time.sleep(3)
        if not row["valid"]: return
        best[(path, mode)] = r
try:
    for mode in ("fresh", "reuse"): ladder("direct", mode)
    if not quick:
        for mode in ("fresh", "reuse"):
            for r in (10, 100): window("direct", mode, r, 30, 40981, "latency"); time.sleep(2)
        for r in (150, 200, 260):
            row = window("direct", "fresh", r, SECS, 40981, "dual", procs=2); time.sleep(3)
            if not row["valid"]: break
    start_tunnel()
    for mode in ("fresh", "reuse"): ladder("ssh", mode)
    if not quick:
        for mode in ("fresh", "reuse"):
            for r in (10, 25, 50, 100): window("ssh", mode, r, 30, 40981, "latency"); time.sleep(2)
        points = {"fresh": best.get(("ssh", "fresh"), 50), "reuse": min(260, best.get(("ssh", "reuse"), 50))}
        for mode, r in points.items():
            for rep in (1, 2, 3): window("ssh", mode, r, SECS, 40981, "repeat", rep); time.sleep(3)
            window("ssh", mode, r, SECS, 12465, "size"); time.sleep(3)
        for mode, r in points.items(): window("ssh", mode, r, 300, 40981, "sustained"); time.sleep(3)
finally:
    stop_tunnel()
    emit({"kind": "end", "at": time.strftime("%FT%TZ", time.gmtime()), "bestValidRate": {f"{p}-{m}": r for (p, m), r in best.items()}})
