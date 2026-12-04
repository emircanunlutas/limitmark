"""Read cgroup v2 resource observations for the field watchdog."""

from pathlib import Path


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return ""


def _counter(value: str) -> int | None:
    if value.isascii() and value.isdecimal():
        try:
            return int(value)
        except ValueError:
            pass
    return None


def _named_counter(snapshot: str, key: str) -> int | None:
    matches = [line.split(maxsplit=1) for line in snapshot.splitlines()]
    values = [parts[1:] for parts in matches if parts and parts[0] == key]
    if len(values) == 1 and len(values[0]) == 1:
        return _counter(values[0][0].strip())
    return None


def sample_cgroup(base: Path) -> dict[str, int | None]:
    cpu = _read(base / "cpu.stat")
    return {
        "cpuUsec": _named_counter(cpu, "usage_usec"),
        "thr": _named_counter(cpu, "nr_throttled"),
        "thrUsec": _named_counter(cpu, "throttled_usec"),
        "mem": _counter(_read(base / "memory.current").strip()),
        "peak": _counter(_read(base / "memory.peak").strip()),
        "pids": _counter(_read(base / "pids.current").strip()),
        "oomKill": _named_counter(_read(base / "memory.events.local"), "oom_kill"),
    }
