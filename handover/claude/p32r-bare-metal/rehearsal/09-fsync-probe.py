"""Append+fsync latency probe (300 events, 200-byte records), same shape as PR100's append/fsync probe."""
import os, statistics, sys, time
for d in sys.argv[1:]:
    path = os.path.join(d, f".p32r-fsync-probe-{os.getpid()}")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND, 0o600)
    lat = []
    try:
        for i in range(300):
            t = time.perf_counter(); os.write(fd, b"x" * 199 + b"\n"); os.fsync(fd); lat.append((time.perf_counter() - t) * 1000)
    finally:
        os.close(fd); os.unlink(path)
    lat.sort()
    print(f"{d}: p50 {statistics.median(lat):.2f} ms  p95 {lat[284]:.2f} ms  max {lat[-1]:.2f} ms  sum {sum(lat):.0f} ms")
