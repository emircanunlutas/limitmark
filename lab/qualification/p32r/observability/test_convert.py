"""Focused converter tests. Run with python -B -m unittest in this directory."""
import json
from pathlib import Path
import tempfile
import unittest

from convert import (Metrics, browser_window, chain_status, client_window, collect, gateway_window,
                     latest_sample, output_metrics, scrape_sampler)


class ConverterTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.metrics = Metrics("fixture", "historical", "closeout")

    def lines(self, name, records):
        path = self.root / name
        path.write_text("".join(json.dumps(row) + "\n" for row in records), encoding="utf-8")
        return path

    def exposition(self):
        return "".join(self.metrics.exposition())

    def test_live_torn_tail_uses_previous_complete_sample(self):
        path = self.lines("samples.jsonl", [{"atMs": 1000, "freeBytes": 0}])
        with path.open("ab") as stream:
            stream.write(b'{"atMs":')
        scrape_sampler(self.metrics, latest_sample(path))
        self.assertIn('p32r_evidence_disk_free_bytes{data_mode="historical",run="fixture",stage="closeout"} 0',
                      self.exposition())
        self.assertNotIn("p32r_host_memory_available_bytes", self.exposition())

    def test_malformed_closeout_publishes_failure_without_partial_counts(self):
        path = self.lines("gateway.jsonl", [{"kind": "visitor_denied", "id": "one", "at": "2026-12-01T00:00:00Z"}])
        with path.open("ab") as stream:
            stream.write(b'{"kind":')
        self.assertFalse(collect(self.metrics, "gateway", lambda out: gateway_window(out, path, {})))
        self.assertIn('source="gateway",stage="closeout"} 0', self.exposition())
        self.assertNotIn("p32r_gateway_events", self.exposition())

    def test_queue_timing_uses_receipt_join_only(self):
        epoch = "2026-12-01T00:00:"
        values = [
            ("visitor_authorized", "00.000", {}),
            ("gateway_queued", "00.010", {}),
            ("ingress_response", "00.017", {"receipt": "receipt-a", "status": 200}),
            ("delivery_finished", "00.018", {}),
        ]
        path = self.lines("gateway.jsonl", [
            {"at": epoch + second + "Z", "id": "one", "kind": kind, **fields}
            for kind, second, fields in values
        ])
        gateway_window(self.metrics, path, {"receipt-a": "home"})
        self.assertIn('route="home",run="fixture",stage="closeout",status="200",timing="gateway-queue-to-outcome"} 0.007',
                      self.exposition())
        self.assertIn('p32r_gateway_queued_without_outcome{data_mode="historical",run="fixture",stage="closeout"} 0',
                      self.exposition())
        self.assertNotIn("receipt-a", self.exposition())

    def test_cancelled_dispatch_has_a_receipt_and_queue_outcome_without_delivery(self):
        path = self.lines("cancelled.jsonl", [
            {"at": f"2026-12-01T00:00:00.{ms:03d}Z", "id": "one", "kind": kind, **fields}
            for ms, kind, fields in [(0, "visitor_authorized", {}), (1, "gateway_queued", {}),
                                     (8, "delivery_reset", {"receipt": "receipt-a"})]
        ])
        gateway_window(self.metrics, path, {"receipt-a": "home"})
        self.assertIn('outcome="delivery_reset",route="home"', self.exposition())
        self.assertNotIn("p32r_gateway_delivered", self.exposition())
        self.assertNotIn("receipt-a", self.exposition())

    def test_duplicated_orphaned_or_replayed_gateway_lines_fail_the_source(self):
        epoch = "2026-12-01T00:00:"

        def request(ident, receipt, second):
            return [{"at": f"{epoch}{second:02d}.000Z", "id": ident, "kind": kind, **fields} for kind, fields in (
                ("visitor_authorized", {}), ("ingress_response", {"receipt": receipt, "status": 200}),
                ("delivery_finished", {}))]
        good = request("one", "r1", 1)
        cases = {
            "duplicate": good + [good[-1]],
            "orphan": [{"at": epoch + "00.000Z", "id": "lost", "kind": "delivery_finished"}] + good,
            "repeated-kind": good[:2] + [good[1]] + good[2:],
            "replayed-receipt": good + request("two", "r1", 2),
        }
        for name, rows in cases.items():
            with self.subTest(name):
                self.metrics = Metrics("fixture", "historical", "closeout")
                path = self.lines(name + ".jsonl", rows)
                self.assertFalse(collect(self.metrics, "gateway", lambda out: gateway_window(out, path, {"r1": "home"})))
                self.assertIn('source="gateway",stage="closeout"} 0', self.exposition())
                self.assertNotIn("p32r_gateway_delivered", self.exposition())
        self.metrics = Metrics("fixture", "historical", "closeout")
        path = self.lines("good.jsonl", good + request("two", "r2", 2))
        self.assertTrue(collect(self.metrics, "gateway", lambda out: gateway_window(out, path, {"r1": "home"})))

    def test_unclosed_window_never_claims_known_zeros(self):
        path = self.lines("reads.jsonl", [
            {"kind": "start", "atMs": 1000},
            {"kind": "request", "route": "/", "error": "deadline", "fullMs": 5},
        ])
        self.assertFalse(client_window(self.metrics, path, "reads-1", {}))
        self.assertIn('status="deadline",window="reads-1"} 1', self.exposition())
        self.assertNotIn('event="planned"', self.exposition())
        self.assertNotIn("p32r_generator_drops", self.exposition())

    def test_accounted_window_preserves_zero_drops(self):
        path = self.lines("reads.jsonl", [
            {"kind": "start", "atMs": 1000},
            {"kind": "request", "route": "/", "status": 200, "receipt": "receipt-a", "fullMs": 5},
            {"kind": "end", "atMs": 1100, "planned": 1, "issued": 1, "skipped": 0, "observed": 1,
             "stopReason": "schedule-complete"},
        ])
        receipts = {}
        self.assertTrue(client_window(self.metrics, path, "reads-1", receipts))
        self.assertEqual(receipts, {"receipt-a": "home"})
        self.assertIn('reason="scheduler-late",run="fixture",stage="closeout",window="reads-1"} 0',
                      self.exposition())

    def test_browser_and_chain_emit_fixed_cardinality_labels(self):
        path = self.root / "browser.json"
        path.write_text(json.dumps({"endedAt": "2026-12-01T00:00:00Z", "journeys": [
            {"complete": True}, {"complete": False, "error": "do not export this value"},
        ], "responses": [], "failures": [], "blocked": []}), encoding="utf-8")
        browser_window(self.metrics, path, "browser-1", {})
        chain_status(self.metrics, {"schema": "private-browser-continuous-status-v1", "state": "running",
                                   "updatedAt": "2026-12-01T00:00:00Z", "store": {"bytes": 0}})
        self.assertIn('status="unknown-failure",window="browser-1"} 1', self.exposition())
        self.assertNotIn("do not export", self.exposition())
        self.assertIn("p32r_chain_running", self.exposition())
        self.assertNotIn("p32r_chain_storage_ok", self.exposition())

    def test_textfile_replacement_is_complete(self):
        target = self.root / "fixture.prom"
        target.write_text("old", encoding="utf-8")
        self.metrics.observe("source_ok", 1, source="fixture")
        output_metrics(target, self.metrics)
        self.assertEqual(target.read_text(encoding="utf-8"), self.exposition())
        self.assertEqual(list(self.root.iterdir()), [target])


if __name__ == "__main__":
    unittest.main()
