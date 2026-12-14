"""Bounded Linux sampler. Missing capabilities remain visible as missing values."""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

PROC = Path("/proc")
CGROUP = Path("/sys/fs/cgroup")


def read(path):
    try:
        return path.read_text().strip()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return None


def counters(path):
    return {k: int(v) for k, v in (line.split() for line in (read(path) or "").splitlines())}


def process(pid):
    root = PROC / str(pid)
    raw = read(root / "stat")
    if raw is None:
        return None
    name, values = raw.rsplit(") ", 1)
    stat = values.split()
    memory = {key: value.strip() for key, _, value in
              (line.partition(":") for line in (read(root / "status") or "").splitlines())
              if key in {"VmRSS", "RssAnon", "RssFile", "RssShmem", "Threads"}}
    try:
        threads = {task.name: read(task / "schedstat") for task in (root / "task").iterdir()}
    except FileNotFoundError:
        threads = {}
    # Fixed source-file label only. Never record command lines or environment values.
    argv = (read(root / "cmdline") or "").split("\0")
    entries = {
        "/private-browser/staging-gateway.ts": "gateway",
        "/private-browser/continuous.ts": "collector-ingress-relay",
        "/private-browser/app-slot.py": "app-slot",
        "/defense/plane/main-l2.ts": "plane",
        "/defense/boundary/main.ts": "boundary",
        "/defense/boundary/main-field.ts": "boundary",
        "/lab/defense/next-app-bootstrap.cjs": "guarded-next-app",
        "/lab/defense/next-app-main.ts": "guarded-next-app",  # builds before the CR2 bootstrap
    }
    labels = {label for path, label in entries.items() if any(arg.endswith(path) for arg in argv)}
    # Docker init (stack.sh runs the gateway with --init) repeats the gateway argv. It is not the workload.
    if argv[0].rsplit("/", 1)[-1] == "docker-init":
        labels = set()
    return {"pid": pid, "startTicks": stat[19], "parent": stat[1], "comm": name.partition("(")[2],
            "cpuTicks": int(stat[11]) + int(stat[12]), "labels": sorted(labels),
            "memory": memory, "schedstat": threads, "io": read(root / "io")}


def container(id, name):
    value = subprocess.check_output(["docker", "inspect", "-f", "{{.State.Pid}}",
                                     f"p32r-{id}-{name}"], timeout=3, text=True)
    pid = int(value)
    if not pid:
        raise RuntimeError("component exited")
    path = (read(PROC / str(pid) / "cgroup") or "").split("0::/")
    if len(path) != 2:
        raise RuntimeError("cgroup v2 unavailable")
    return CGROUP / path[1]


def group_snapshot(group):
    pids = (read(group / "cgroup.procs") or "").split()
    return {"cpu": counters(group / "cpu.stat"), "memory": counters(group / "memory.stat"),
            "events": counters(group / "memory.events"),
            **{name: read(group / name) for name in
               ("cpu.pressure", "memory.pressure", "memory.current", "memory.max", "io.stat",
                "io.pressure", "pids.current", "cpuset.cpus.effective")},
            "processes": [data for pid in pids if (data := process(pid))]}


def sample(run, id):
    start = time.monotonic()
    groups = {name: container(id, name) for name in ("app", "edge", "gate")}
    disk = run / "evidence"
    warned = 0
    next_check = 0
    top = []
    with (disk / "samples.jsonl").open("x", buffering=1) as stream:
        for index in range(3601):
            elapsed = time.monotonic() - start
            if elapsed >= 7200:
                return "window-time-limit"
            if not all(group.is_dir() for group in groups.values()):
                return "component-disappeared"
            if elapsed >= next_check:
                # CPU counters for host competitors. Take differences in analysis.
                top = []
                for entry in PROC.iterdir():
                    if entry.name.isdecimal() and (raw := read(entry / "stat")):
                        name, tail = raw.rsplit(") ", 1)
                        values = tail.split()
                        top.append([int(entry.name), name.partition("(")[2], int(values[19]),
                                    int(values[11]) + int(values[12])])
                next_check = elapsed + 10
            else:
                top = None
            items = {name: group_snapshot(group) for name, group in groups.items()}
            files = os.statvfs(disk)
            audit = disk / "gateway/gateway.jsonl"
            audit_size = audit.stat().st_size if audit.exists() else None
            mem = int(next(line.split()[1] for line in (PROC / "meminfo").read_text().splitlines()
                           if line.startswith("MemAvailable:"))) * 1024
            listeners = subprocess.check_output(["ss", "-H", "-ltn",
                        "( sport = :18642 or sport = :18643 )"], text=True, timeout=3)
            addresses = {line.split()[3] for line in listeners.splitlines()}
            row = {"atMs": time.time_ns() // 1_000_000, "elapsedS": elapsed,
                   "ticksPerS": os.sysconf("SC_CLK_TCK"), "hostMemoryAvailable": mem,
                   "freeBytes": files.f_bavail * files.f_frsize, "auditBytes": audit_size,
                   "groups": items, "hostProcesses": top, "listeners": sorted(addresses)}
            for field in ("stat", "schedstat", "diskstats", "net/snmp", "net/netstat", "net/dev",
                          "pressure/cpu", "pressure/memory", "pressure/io", "sys/kernel/sched_schedstats"):
                row[field] = read(PROC / field)
            stream.write(json.dumps(row, separators=(",", ":")) + "\n")
            if addresses != {"127.0.0.1:18642", "127.0.0.1:18643"}:
                return "listener-boundary"
            if any(item["events"].get("oom", 0) or item["events"].get("oom_kill", 0) for item in items.values()):
                return "cgroup-oom"
            if audit_size is None or audit_size >= 900 * 1024**2 or row["freeBytes"] < 25 * 1024**3:
                return "evidence-storage-headroom"
            raw = read(disk / "chain/status.json")
            if raw is None or json.loads(raw).get("state") != "running":
                return "chain-status"
            if (disk / "chain/finality-violation.json").exists():
                return "producer-finality"
            high_memory = mem < 4 * 1024**3 or any(
                int(item["memory.current"] or 0) >= .9 * int(item["memory.max"] or 0) for item in items.values())
            warned = warned + 1 if high_memory else 0
            if warned >= 3:
                return "memory-headroom"
            time.sleep(max(0, 2 * (index + 1) - (time.monotonic() - start)))
    return "sample-count-limit"


if __name__ == "__main__":
    print(sample(Path(sys.argv[1]), sys.argv[2]))
