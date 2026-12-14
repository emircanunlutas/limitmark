import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

import report as reporting


def closeout(outcome="normal", reason="scheduled-closeout", exit_code=0):
    return {"schema": "p32r-closeout-v1", "stopRequestedAt": "2026-01-01T00:01:00.400+00:00",
            "finishedAt": "2026-01-01T00:01:01+00:00", "outcome": outcome,
            "reason": reason, "exitCode": exit_code}


def request_rows():
    return [
        {"kind": "start", "seconds": 1, "rate": 2, "mode": "reuse", "overload": False},
        {"kind": "request", "sequence": 0, "status": 200, "ttfbMs": 0, "fullMs": 3, "receipt": "chain-a.r1"},
        {"kind": "request", "sequence": 1, "status": 200, "ttfbMs": 2, "fullMs": 4, "receipt": "chain-a.r2"},
        {"kind": "end", "planned": 2, "issued": 2, "observed": 2, "skipped": 0, "refused": 0,
         "unexpected": 0, "errors": 0, "stopReason": "schedule-complete"},
    ]


class ReportingTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.sources = {"closeout": "closeout.json"}
        self.run = {"runId": "run-a", "class": "local", "sources": self.sources,
                    "clients": [{"kind": "read", "path": "reads.jsonl", "transport": "loopback", "scope": "application"}]}
        self.plan = {"schema": "p32r-report-plan-v1", "campaignId": "local-rehearsal", "runs": [self.run]}

    def write(self, path, value):
        (self.root / path).write_text(json.dumps(value) + "\n", encoding="utf8")

    def lines(self, path, rows, tail=""):
        (self.root / path).write_text("".join(json.dumps(row) + "\n" for row in rows) + tail, encoding="utf8")

    def evaluate(self):
        return reporting.report(self.root, self.plan, "experiment")["runs"][0]

    def test_legitimate_read_with_observed_zero_and_missing_source_values(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout())
        result = self.evaluate()
        self.assertEqual((result["validation"], result["termination"]), ("valid", "normal"))
        measure = result["clients"][0]["measurement"]
        self.assertEqual((measure["planned"], measure["successful"], measure["errors"]), (2, 2, 0))
        self.assertEqual(measure["latencyMs"]["ttfbMs"], {"n": 2, "p50": 0, "p95": 2, "p99": 2})
        self.assertIsNone(result["resources"])

    def test_torn_tail_and_absent_end_are_incomplete(self):
        self.write("closeout.json", closeout())
        for tail in ('{"kind":', ""):
            with self.subTest(tail=tail):
                self.lines("reads.jsonl", request_rows()[:-1], tail)
                result = self.evaluate()
                self.assertEqual(result["validation"], "incomplete")
                self.assertEqual(result["anomalies"][0]["domain"], "instrumentation")
                self.assertIsNone(result["clients"][0]["measurement"])

    def test_duplicate_schedule_or_inconsistent_closeout_is_invalid(self):
        self.write("closeout.json", closeout())
        for rows in (
            [*request_rows()[:2], request_rows()[1], request_rows()[-1]],
            [*request_rows()[:-1], request_rows()[-1] | {"issued": 1}],
        ):
            with self.subTest(rows=rows):
                self.lines("reads.jsonl", rows)
                self.assertEqual(self.evaluate()["validation"], "invalid")

    def test_generator_drop_is_invalid_without_product_stop(self):
        self.write("closeout.json", closeout())
        rows = request_rows()
        rows[2] = {"kind": "skip", "sequence": 1, "reason": "in-flight-cap"}
        rows[3].update({"issued": 1, "observed": 1, "skipped": 1})
        self.lines("reads.jsonl", rows)
        result = self.evaluate()
        self.assertEqual((result["validation"], result["termination"]), ("invalid", "normal"))
        self.assertEqual(result["anomalies"][0]["domain"], "instrumentation")
        self.assertEqual(result["clients"][0]["measurement"]["skipReasons"], {"in-flight-cap": 1})

    def test_watchdog_product_stop_and_instrumentation_stop_are_distinct(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout("abnormal", "watchdog-stop", 1))
        self.sources["watchdog"] = "guard-stop.txt"
        for reason, domain, validity in (("cgroup-oom", "product", "valid"),
                                         ("watchdog-error", "instrumentation", "invalid")):
            with self.subTest(reason=reason):
                (self.root / "guard-stop.txt").write_text(f"2026-01-01T00:01:00+00:00 {reason}\n")
                result = self.evaluate()
                self.assertEqual((result["validation"], result["termination"]), (validity, "abnormal"))
                self.assertIn((domain, reason), [(entry["domain"], entry["reason"]) for entry in result["anomalies"]])

    def test_signal_requires_independent_time_corroboration(self):
        self.lines("reads.jsonl", request_rows())
        self.sources["watchdog"] = "guard-stop.txt"
        (self.root / "guard-stop.txt").write_text("2026-01-01T00:01:00+00:00 watchdog-signal\n")
        ambiguous = self.evaluate()
        self.assertEqual((ambiguous["validation"], ambiguous["termination"]), ("incomplete", "abnormal"))
        self.write("closeout.json", closeout())
        planned = self.evaluate()
        self.assertEqual((planned["validation"], planned["termination"]), ("valid", "normal"))
        self.assertTrue(planned["watchdog"]["corroboratedScheduledSignal"])
        (self.root / "guard-stop.txt").write_text("2026-01-01T00:00:59+00:00 watchdog-signal\n")
        self.assertEqual((self.evaluate()["validation"], self.evaluate()["termination"]), ("invalid", "abnormal"))

    def test_sampler_keeps_measured_zero_distinct_from_unobservable_values(self):
        basic = {"groups": {"app": {"memory.current": "0", "cpu": {"usage_usec": 0}}},
                 "freeBytes": 30, "auditBytes": 0}
        self.lines("samples.jsonl", [basic | {"elapsedS": 1, "stat": "cpu 1 0 0 10 0 0 0 0"},
                                     basic | {"elapsedS": 2, "stat": "cpu 1 0 0 15 0 0 0 0"}])
        result = reporting.resource_trends(self.root / "samples.jsonl")
        self.assertEqual(result["peakProductCgroupCpuCores"], {"app": 0, "edge": None, "gate": None})
        self.assertEqual(result["peakHostStealPercent"], 0)
        self.assertIsNone(result["minHostMemoryAvailableBytes"])

    def test_custody_estimates_and_missing_metrics_in_morning_cli(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout())
        self.sources.update(custody="receipt.json", context="context.json")
        self.write("receipt.json", {"status": "incomplete", "integrity": "verified", "anchored": True,
                                    "manifestSha256": "0" * 64, "runId": "run-a"})
        self.write("context.json", {"schema": "p32r-context-v1", "metrics": [
            {"name": "observedErrors", "unit": "count", "value": 0, "provenance": "measured", "source": "reads.jsonl"},
            {"name": "projectedSpend", "unit": "USD", "value": 0, "provenance": "estimate", "source": "context.json"},
            {"name": "clockOffset", "unit": "ms", "value": None, "provenance": "missing", "source": None},
        ]})
        self.write("plan.json", self.plan)
        completed = subprocess.run([sys.executable, "-B", str(Path(reporting.__file__)), "morning",
                                    str(self.root), str(self.root / "plan.json"), "--format", "markdown"],
                                   check=True, capture_output=True, text=True)
        for expected in ["1 incomplete", "0 count (measured)", "0 USD (estimate)", "clockOffset missing",
                         "Export incomplete, verified, anchored True."]:
            self.assertIn(expected, completed.stdout)

    def test_browser_report_retains_failure_domain_uncertainty_and_detects_torn_export(self):
        self.write("closeout.json", closeout())
        self.run["clients"][0].update(kind="browser", path="browser.json")
        journeys = [{"visitor": f"visitor-{index}", "pass": phase, "complete": True, "ms": 2}
                    for index in (1, 2) for phase in ("initial", "returning")]
        self.write("browser.json", {"count": 2, "startedAt": "2026-01-01T00:00:00+00:00",
                                   "endedAt": "2026-01-01T00:00:01+00:00", "journeys": journeys,
                                   "responses": [{"status": 200, "receipt": "fixture"}],
                                   "failures": [{"error": "TimeoutError"}], "blocked": []})
        result = self.evaluate()
        self.assertEqual(result["clients"][0]["measurement"]["failures"]["request-failed"], 1)
        self.assertEqual(result["anomalies"][0]["domain"], "unattributed")
        (self.root / "browser.json").write_text('{"count": 2, "endedAt": "2026-01', encoding="utf8")
        self.assertEqual(self.evaluate()["validation"], "incomplete")

    def test_receipt_reconciliation_mismatch_is_invalid_even_on_normal_closeout(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout())
        self.sources["reconciliation"] = "join.json"
        self.write("join.json", {"admitted": 2, "clientReceipts": 2, "clientVsJournalStatus": ["fixture"],
                                 "segments": [{"runId": "chain-a", "complete": True, "markedViolation": False}]})
        result = self.evaluate()
        self.assertEqual((result["validation"], result["termination"]), ("invalid", "normal"))
        self.assertEqual(result["audit"]["clientVsJournalStatus"], 1)

    def test_receipt_join_must_describe_the_declared_client_evidence(self):
        self.write("closeout.json", closeout())
        self.sources["reconciliation"] = "join.json"
        segment = {"runId": "chain-a", "complete": True, "markedViolation": False}
        join = {"admitted": 2, "clientReceipts": 2, "clientVsJournalStatus": [], "segments": [segment]}
        self.lines("reads.jsonl", request_rows())
        self.write("join.json", join)
        self.assertEqual((self.evaluate()["validation"], self.evaluate()["anomalies"]), ("valid", []))
        for name, rows, changed, expected in (
            ("foreign chain run", [row | {"receipt": row["receipt"].replace("chain-a", "chain-b")}
                                   if "receipt" in row else row for row in request_rows()], join, "invalid"),
            ("count mismatch", request_rows(), join | {"clientReceipts": 3}, "invalid"),
            ("unsealed segment", request_rows(), join | {"segments": [segment | {"complete": False}]}, "incomplete"),
        ):
            with self.subTest(name):
                self.lines("reads.jsonl", rows)
                self.write("join.json", changed)
                self.assertEqual(self.evaluate()["validation"], expected)
        rows = request_rows()
        del rows[1]["receipt"]
        self.lines("reads.jsonl", rows)
        self.write("join.json", join | {"clientReceipts": 1})
        result = self.evaluate()
        self.assertIn("successful read without receipt", [entry["reason"] for entry in result["anomalies"]])

    def test_campaign_classes_require_every_independent_source(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout())
        self.run["class"] = "cloud-vm"
        result = self.evaluate()
        self.assertEqual(result["validation"], "incomplete")
        reasons = {entry["reason"] for entry in result["anomalies"]}
        self.assertTrue({f"required {kind} evidence not declared" for kind in
                         ("watchdog", "sampler", "reconciliation", "chainStatus", "custody", "gatewayState")} <= reasons)

    def test_unexpected_gateway_exit_marks_the_run_incomplete(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout())
        self.sources["gatewayState"] = "gate.state.json"
        state = {"Status": "exited", "Running": False, "Paused": False, "Restarting": False, "OOMKilled": False,
                 "Dead": False, "Pid": 0, "ExitCode": 0, "Error": "", "FinishedAt": "2026-01-01T00:01:01Z"}
        self.write("gate.state.json", state)
        clean = self.evaluate()
        self.assertEqual((clean["validation"], clean["termination"], clean["anomalies"]), ("valid", "normal", []))
        self.assertEqual(clean["gateway"]["exitCode"], 0)
        # Audit latch or acknowledgement deadline (exit 1), SIGKILL after the stop timeout (137), or OOM.
        for change in ({"ExitCode": 1}, {"ExitCode": 137}, {"ExitCode": 137, "OOMKilled": True}):
            self.write("gate.state.json", state | change)
            result = self.evaluate()
            self.assertEqual((result["validation"], result["termination"]), ("incomplete", "abnormal"), change)
            self.assertTrue(any(entry["reason"].startswith("gateway exited abnormally") and
                                entry["source"] == "gate.state.json" for entry in result["anomalies"]))
        for change in ({"Error": "runtime error"}, {"Dead": True}, {"Status": "dead"},
                       {"OOMKilled": True}, {"Running": True, "OOMKilled": True},
                       {"ExitCode": 143}, {"FinishedAt": "2026-01-01T00:00:59Z"}):
            self.write("gate.state.json", state | change)
            result = self.evaluate()
            self.assertEqual((result["validation"], result["termination"]), ("incomplete", "abnormal"), change)
        for change in ({"Running": True, "Status": "running"}, {"Status": "created"},
                       {"Restarting": True}, {"Paused": True}, {"Pid": 123},
                       {"FinishedAt": "2026-01-01T00:01:02Z"}):
            self.write("gate.state.json", state | change)
            result = self.evaluate()
            self.assertEqual((result["validation"], result["termination"]), ("incomplete", "unknown"), change)
        # Docker's zero time is not a finish time, so it is neither an early exit nor a normal stop.
        for change in ({"ExitCode": "0"}, {"FinishedAt": "0001-01-01T00:00:00Z"}):
            self.write("gate.state.json", state | change)
            result = self.evaluate()
            self.assertEqual((result["validation"], result["termination"]), ("invalid", "unknown"), change)
        (self.root / "gate.state.json").unlink()
        self.assertEqual(self.evaluate()["termination"], "unknown")
        self.assertEqual(self.evaluate()["validation"], "incomplete")

    def test_anchored_export_must_contain_the_bytes_reported(self):
        self.lines("reads.jsonl", request_rows())
        self.write("closeout.json", closeout())
        files = []
        for name in ("reads.jsonl", "closeout.json"):
            raw = (self.root / name).read_bytes()
            files.append({"path": "measurements/" + name, "category": "measurements", "bytes": len(raw),
                          "sha256": hashlib.sha256(raw).hexdigest()})
        (self.root / "package").mkdir()
        manifest = (json.dumps({"runId": "run-a", "exportId": "e1", "files": files}) + "\n").encode()
        (self.root / "package" / "manifest.json").write_bytes(manifest)
        self.sources["custody"] = "verify.json"
        self.write("verify.json", {"runId": "run-a", "exportId": "e1", "status": "complete", "integrity": "verified",
                                   "anchored": True, "manifestSha256": hashlib.sha256(manifest).hexdigest()})
        unbound = self.evaluate()
        self.assertEqual(unbound["validation"], "incomplete")
        self.run["package"] = "package"
        bound = self.evaluate()
        self.assertEqual((bound["validation"], bound["anomalies"]), ("valid", []))
        self.assertEqual(bound["inputs"][0]["sha256"], hashlib.sha256((self.root / "closeout.json").read_bytes()).hexdigest())
        rows = request_rows()
        rows[1]["fullMs"] = 0.3
        self.lines("reads.jsonl", rows)
        self.assertEqual(self.evaluate()["validation"], "invalid")
        self.lines("reads.jsonl", request_rows())
        self.write("verify.json", json.loads((self.root / "verify.json").read_text()) | {"exportId": "e2"})
        self.assertEqual(self.evaluate()["validation"], "invalid")

    def test_evidence_pointer_cannot_escape_private_root(self):
        self.sources["closeout"] = "../escape.json"
        with self.assertRaises(reporting.Broken):
            self.evaluate()


if __name__ == "__main__":
    unittest.main()
