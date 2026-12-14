import importlib.util
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

SPEC = importlib.util.spec_from_file_location("p32r_sample", Path(__file__).parents[1] / "tools" / "sample.py")
sample = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sample)

GATEWAY = ["node", "--import", "tsx", "lab/defense/private-browser/staging-gateway.ts", "18643", "18642", "/tls"]


class SamplerLabelTest(unittest.TestCase):
    def process(self, pid, comm, argv):
        root = self.proc / str(pid)
        (root / "task").mkdir(parents=True)
        (root / "stat").write_text(f"{pid} ({comm}) S " + " ".join(["1"] * 50))
        (root / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")
        return sample.process(pid)

    def test_docker_init_does_not_share_the_gateway_workload_label(self):
        with TemporaryDirectory() as directory:
            self.proc, previous = Path(directory), sample.PROC
            sample.PROC = self.proc
            try:
                init = self.process(1, "docker-init", ["/sbin/docker-init", "--", *GATEWAY])
                gateway = self.process(7, "node", GATEWAY)
            finally:
                sample.PROC = previous
        self.assertEqual((init["comm"], init["labels"]), ("docker-init", []))
        self.assertEqual(gateway["labels"], ["gateway"])


if __name__ == "__main__":
    unittest.main()
