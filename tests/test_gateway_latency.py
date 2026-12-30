# -*- coding: utf-8 -*-
"""Gateway HTTP latency benchmark (G-45)."""
from __future__ import annotations

import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "benchmarks"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import gateway_latency_bench as bench  # noqa: E402


class TestGatewayLatencyBench(unittest.TestCase):
    def test_summarise_reports_percentiles(self):
        stats = bench.summarise([1.0, 2.0, 3.0, 4.0, 100.0])
        self.assertEqual(stats["count"], 5)
        self.assertEqual(stats["min_ms"], 1.0)
        self.assertEqual(stats["max_ms"], 100.0)
        self.assertGreaterEqual(stats["p99_ms"], stats["p50_ms"])
        self.assertEqual(bench.summarise([])["count"], 0)

    def test_measure_http_latency_runs_the_gateway_decision_path(self):
        result = bench.measure_http_latency(iterations=20, warmup=5)
        self.assertEqual(result["count"], 20)
        self.assertEqual(result["errors"], 0)
        self.assertIn("p95_ms", result)
        self.assertIn("p99_ms", result)
        self.assertEqual(result["targets_ms"], {"p95_ms": 10.0, "p99_ms": 25.0})
        self.assertIsInstance(result["within_budget"], bool)

    def test_cli_json_output_and_iteration_validation(self):
        out = io.StringIO()
        with redirect_stdout(out):
            rc = bench.main(["--iterations", "5", "--warmup", "1", "--out", "json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["count"], 5)
        with self.assertRaises(ValueError):
            bench.measure_http_latency(iterations=0)

    def test_gateway_sets_tcp_nodelay(self):
        from lokahi_http import make_handler
        from lokahi import Manifest, Signer
        manifest = bench._manifest()
        handler = make_handler(bench._gateway())
        self.assertTrue(handler.disable_nagle_algorithm)


if __name__ == "__main__":
    unittest.main()
