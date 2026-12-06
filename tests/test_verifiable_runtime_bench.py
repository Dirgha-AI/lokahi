# -*- coding: utf-8 -*-
"""T-316: the Verifiable Runtime Benchmark runner reproduces its claims.

Pass/fail must be deterministic from a clean checkout; timings are
reported, never asserted here.
"""
import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from benchmarks import verifiable_runtime_bench as bench  # noqa: E402


def test_benchmark_all_tasks_pass_with_expected_ids():
    results = bench.run_benchmark()
    assert results["format"] == bench.BENCH_FORMAT
    assert results["all_passed"], [(t["id"], t["detail"]) for t in results["tasks"]]
    assert [t["id"] for t in results["tasks"]] == [
        "overspend_blocked",
        "tamper_detected",
        "approval_timeout_fail_closed",
        "kill_switch_refusal_latency",
        "unmeasurable_amount_refused",
    ]
    assert results["passed"] == results["total"] == 5


def test_results_carry_provenance_fields():
    results = bench.run_benchmark()
    for field in ("date", "generated_at", "commit", "python_version", "method", "bench_version"):
        assert results[field], field
    assert results["date"] == results["generated_at"][:10]
    for task in results["tasks"]:
        assert "elapsed_ms" in task
        assert task["metrics"]


def test_tamper_and_kill_metrics_are_the_claimed_ones():
    results = bench.run_benchmark()
    by_id = {t["id"]: t for t in results["tasks"]}
    assert by_id["tamper_detected"]["metrics"]["variants_detected"] == {
        "edit": True,
        "reorder": True,
        "delete": True,
        "truncate_tail_via_checkpoint": True,
    }
    kill = by_id["kill_switch_refusal_latency"]["metrics"]
    assert kill["refused"] == kill["calls"] == 200
    assert kill["refusal_latency_us"]["median"] > 0
    assert by_id["overspend_blocked"]["metrics"]["ledger_executed_total"] == 4000.0


def test_markdown_render_includes_provenance_and_table():
    results = bench.run_benchmark()
    md = bench.render_markdown(results)
    assert results["commit"] in md
    assert results["python_version"] in md
    assert "| Task | Passed | Elapsed (ms) | Detail |" in md
    assert f"**{results['passed']}/{results['total']} tasks passed.**" in md


def test_cli_json_roundtrip():
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "benchmarks", "verifiable_runtime_bench.py"), "--json"],
        cwd=ROOT, capture_output=True, text=True, timeout=180,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["all_passed"] is True
    assert parsed["total"] == 5
