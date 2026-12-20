# -*- coding: utf-8 -*-
"""L7: in-process policy latency benchmark, deterministic workload and p99 gate.

Run: python -m pytest tests/test_policy_latency_bench.py -q
"""
import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from benchmarks import policy_latency_bench as bench  # noqa: E402


def test_workload_is_deterministic_and_mixes_golden_and_random_cases():
    first = bench.build_workload()
    second = bench.build_workload()
    assert bench.corpus_digest(first) == bench.corpus_digest(second)
    ids = [item.case_id for item in first]
    assert len(ids) == len(set(ids))
    golden = [item for item in first if not item.case_id.startswith("random-rules-")]
    randomized = [item for item in first if item.case_id.startswith("random-rules-")]
    assert len(golden) >= 20
    assert len(randomized) == bench.DEFAULT_RANDOM_RULE_SETS
    assert {"LC-001", "LC-017", "LC-018", "LC-046"}.issubset({item.case_id for item in golden})
    assert {item.kind for item in golden} == {"evaluate", "outcome", "evaluate_rules"}
    # Every request is JSON-serialisable (the external-adapter protocol).
    json.dumps([item.request for item in first], sort_keys=True)
    # A different seed changes the randomized rule corpus.
    other = bench.build_workload(seed=bench.RANDOM_SEED + 1)
    assert bench.corpus_digest(other) != bench.corpus_digest(first)


def test_percentile_and_stats_shape():
    values = [float(i) for i in range(1, 101)]
    assert bench.percentile(values, 50) == 50.5
    assert bench.percentile(values, 95) == 95.05
    assert bench.percentile(values, 99) == 99.01
    assert bench.percentile(values, 100) == 100.0
    stats = bench._latency_stats(list(values))
    assert stats["count"] == 100
    assert stats["min_ms"] == 1.0
    assert stats["max_ms"] == 100.0
    assert stats["p50_ms"] <= stats["p95_ms"] <= stats["p99_ms"] <= stats["max_ms"]


def test_p99_gate_in_process_on_standard_corpus():
    results = bench.run_benchmark(iterations=3000, warmup=200)
    latency = results["latency_ms"]
    assert results["workload"]["iterations"] == 3000
    assert results["workload"]["total_items"] == (
        results["workload"]["golden_cases"] + results["workload"]["randomized_rule_sets"]
    )
    assert latency["count"] == 3000
    assert latency["min_ms"] <= latency["p50_ms"] <= latency["p95_ms"]
    assert latency["p95_ms"] <= latency["p99_ms"] <= latency["max_ms"]
    assert results["gate"]["passed"] is True, latency
    assert results["gate"]["measured_ms"] == latency["p99_ms"]
    assert latency["p99_ms"] < bench.P99_GATE_MS, (
        f"CPU p99 {latency['p99_ms']} ms exceeded {bench.P99_GATE_MS} ms: {latency}"
    )
    # Wall-clock samples are reported alongside for transparency.
    wall = results["wall_clock_ms"]
    assert wall["count"] == 3000
    assert wall["p50_ms"] <= wall["p95_ms"] <= wall["p99_ms"] <= wall["max_ms"]


def test_report_format_and_human_table():
    results = bench.run_benchmark(iterations=300, warmup=20)
    assert results["format"] == bench.BENCH_FORMAT
    for field in (
        "bench_version", "date", "generated_at", "commit", "python_version",
        "platform", "method", "workload", "latency_ms", "wall_clock_ms",
        "gate", "external_adapter", "reproduce",
    ):
        assert results.get(field), field
    assert results["workload"]["corpus_sha256"]
    assert results["external_adapter"]["status"] == "not_run"
    assert results["external_adapter"]["label"] == bench.EXTERNAL_ADAPTER_LABEL
    assert results["external_adapter"]["stats"] is None
    json.dumps(results, sort_keys=True)

    table = bench.render_markdown(results)
    assert "| Engine | Mode | Clock | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Status |" in table
    assert "Lokahi (this repo)" in table
    assert "CPU time" in table and "wall clock" in table
    assert bench.EXTERNAL_ADAPTER_LABEL in table
    assert "not_run" in table
    assert results["workload"]["corpus_sha256"] in table
    assert results["commit"] in table
    assert "Gate: CPU p99" in table


def test_optional_external_adapter_hook_is_measured_only_when_supplied():
    class EchoAdapter:
        label = bench.EXTERNAL_ADAPTER_LABEL

        def __init__(self):
            self.seen = []

        def evaluate(self, request):
            self.seen.append(request["id"])
            return {"allowed": True}

    adapter = EchoAdapter()
    results = bench.run_benchmark(iterations=200, warmup=20, external_adapter=adapter)
    external = results["external_adapter"]
    assert external["status"] == "measured"
    assert external["label"] == bench.EXTERNAL_ADAPTER_LABEL
    assert external["stats"]["count"] == 200
    assert external["cpu_time_ms"]["count"] == 200
    assert len(adapter.seen) == 220  # 20 warmup + 200 timed
    table = bench.render_markdown(results)
    assert "measured" in table


def test_cli_json_roundtrip():
    proc = subprocess.run(
        [
            sys.executable,
            os.path.join(ROOT, "benchmarks", "policy_latency_bench.py"),
            "--iterations", "500", "--warmup", "50", "--json",
        ],
        cwd=ROOT, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    parsed = json.loads(proc.stdout)
    assert parsed["format"] == bench.BENCH_FORMAT
    assert parsed["gate"]["passed"] is True
    assert parsed["latency_ms"]["count"] == 500
    assert parsed["external_adapter"]["status"] == "not_run"


def test_latency_doc_records_methodology_and_neutral_external_row():
    doc_path = os.path.join(ROOT, "docs", "LATENCY.md")
    with open(doc_path, encoding="utf-8") as handle:
        doc = handle.read()
    assert "python benchmarks/policy_latency_bench.py --json" in doc
    assert bench.EXTERNAL_ADAPTER_LABEL in doc
    assert "not_run" in doc
    assert "p99 < 5 ms" in doc
    assert "corpus_sha256" in doc or "Corpus SHA-256" in doc
    assert "conformance/v1/cases" in doc
