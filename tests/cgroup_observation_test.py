import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "lab/defense/private-browser"))
from cgroup_observation import sample_cgroup
from staging_observation import observe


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



    def test_staging_keeps_gate_outcomes_and_unknown_resource_samples_distinct(self):
        self.write("gate.jsonl", '{"kind":"visitor_denied"}\n'
                   '{"kind":"visitor_authorized"}\n'
                   '{"kind":"ingress_response","status":404,"receipt":"receipt"}\n')
        self.write("memory.events.local", "oom_kill_x 8\noom_group_kill 3\n")
        result = observe(self.base / "gate.jsonl", {"staging": self.base})
        self.assertEqual(result["requests"]["visitor_denied"], 1)
        self.assertEqual(result["requests"]["visitor_authorized"], 1)
        self.assertEqual(result["requests"]["ingress_receipt"], 1)
        self.assertEqual(result["requests"]["upstream_failure"], 0)
        self.assertIsNone(result["resources"]["staging"]["oomKill"])
        self.write("memory.events.local", "oom 1\noom_kill 0\n")
        self.assertEqual(observe(self.base / "gate.jsonl", {"staging": self.base})
                         ["resources"]["staging"]["oomKill"], 0)
        self.write("gate.jsonl", '{"kind":"visitor_denied"}')
        with self.assertRaisesRegex(ValueError, "Partial staging audit record"):
            observe(self.base / "gate.jsonl", {})

if __name__ == "__main__":
    unittest.main()
