import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab/defense/private-browser"))
from cgroup_observation import sample_cgroup


class CgroupObservationTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)

    def write(self, filename, value):
        (self.base / filename).write_text(value, encoding="ascii")

    def test_reads_local_oom_kills_from_multiline_file(self):
        for count in (0, 3):
            with self.subTest(count=count):
                self.write("memory.events.local", f"low 0\nmax 12\noom 5\noom_kill {count}\noom_group_kill 0\n")
                self.assertEqual(sample_cgroup(self.base)["oomKill"], count)

    def test_missing_or_invalid_oom_counter_is_unknown(self):
        self.write("memory.events", "oom_kill 7\n")
        self.assertIsNone(sample_cgroup(self.base)["oomKill"])
        for value in ("oom 2\n", "oom_kill\n", "oom_kill -1\n", "oom_kill 1 2\n", "oom_kill 0\noom_kill 2\n"):
            with self.subTest(value=value):
                self.write("memory.events.local", value)
                self.assertIsNone(sample_cgroup(self.base)["oomKill"])

    def test_missing_or_invalid_resource_is_unknown_independently(self):
        self.write("cpu.stat", "usage_usec 200\nnr_throttled 2\nthrottled_usec invalid\n")
        self.write("memory.current", "4096\n")
        self.write("pids.current", "0\n")
        self.assertEqual(sample_cgroup(self.base), {
            "cpuUsec": 200,
            "thr": 2,
            "thrUsec": None,
            "mem": 4096,
            "peak": None,
            "pids": 0,
            "oomKill": None,
        })


if __name__ == "__main__":
    unittest.main()
