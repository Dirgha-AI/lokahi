# -*- coding: utf-8 -*-
"""Rule coverage and latency benchmarking for canonical Lokahi rule IR.

Two pre-deployment measurements over a corpus of request documents (flat
``{"principal", "action", "resource", "context"}`` or OPA-style
``{"input": {...}}``):

* :func:`coverage_report` -- per-rule hit counts (matched allow, matched
  refuse, indeterminate, not matched) and the list of rules no input
  exercised. Each rule is evaluated in isolation so a refuse rule that
  short-circuits a full evaluation still lets every other rule's coverage
  be measured exactly.
* :func:`benchmark_ir` -- wall-clock latency percentiles and throughput
  for ``evaluate_ir`` over the corpus.

Standard library only; deterministic report shapes.
"""
from __future__ import annotations

import time
from typing import Any, Iterable, Mapping, Optional, Sequence

from lokahi_policy_frontends import evaluate_request

__all__ = ["coverage_report", "benchmark_ir", "render_coverage_report"]


def _rule_label(index: int, rule: Mapping[str, Any]) -> str:
    raw = rule.get("id")
    return raw if isinstance(raw, str) and raw else f"rule:{index}"


def coverage_report(ir: Mapping[str, Any], inputs: Sequence[Any]) -> dict:
    """Per-rule coverage of ``ir`` over ``inputs``."""
    if not isinstance(ir, Mapping) or not isinstance(ir.get("rules"), (list, tuple)):
        raise ValueError("policy IR must be a JSON object with a 'rules' list")
    rules = list(ir["rules"])
    requests = list(inputs)
    verdicts = {"ALLOW": 0, "REFUSE": 0, "INDETERMINATE": 0}
    labels: list[str] = []
    seen: dict[str, int] = {}
    for index, rule in enumerate(rules):
        base = _rule_label(index, rule)
        count = seen.get(base, 0)
        seen[base] = count + 1
        labels.append(base if count == 0 else f"{base}#{index}")
    per_rule: dict[str, dict[str, int]] = {
        label: {
            "matched_allow": 0, "matched_refuse": 0,
            "indeterminate": 0, "not_matched": 0,
        }
        for label in labels
    }
    for request in requests:
        details = evaluate_request(ir, request)
        verdict = details.get("verdict")
        if verdict in verdicts:
            verdicts[verdict] += 1
        for index, rule in enumerate(rules):
            label = labels[index]
            single = {"format": ir.get("format", "lokahi-rule-ir/1"), "rules": [rule]}
            try:
                result = evaluate_request(single, request)
            except Exception:  # noqa: BLE001 - a malformed rule is indeterminate
                per_rule[label]["indeterminate"] += 1
                continue
            if result["matched_allow"]:
                per_rule[label]["matched_allow"] += 1
            elif result["matched_refuse"]:
                per_rule[label]["matched_refuse"] += 1
            elif result["indeterminate"] or result["malformed"]:
                per_rule[label]["indeterminate"] += 1
            else:
                per_rule[label]["not_matched"] += 1
    uncovered = [
        label for label, counts in per_rule.items()
        if counts["matched_allow"] + counts["matched_refuse"] == 0
    ]
    total = len(per_rule)
    covered = total - len(uncovered)
    return {
        "format": "lokahi-policy-coverage/1",
        "inputs": len(requests),
        "rules": total,
        "covered_rules": covered,
        "uncovered_rules": uncovered,
        "rule_coverage": (covered / total) if total else 1.0,
        "verdicts": verdicts,
        "per_rule": per_rule,
    }


def render_coverage_report(report: Mapping[str, Any]) -> str:
    """Human-readable coverage summary."""
    lines = [
        f"policy coverage: {report['covered_rules']}/{report['rules']} rules covered "
        f"({report['rule_coverage'] * 100:.1f}%) over {report['inputs']} input(s)",
        f"  verdicts: ALLOW={report['verdicts']['ALLOW']} "
        f"REFUSE={report['verdicts']['REFUSE']} "
        f"INDETERMINATE={report['verdicts']['INDETERMINATE']}",
    ]
    for label, counts in report["per_rule"].items():
        lines.append(
            f"  {label}: allow={counts['matched_allow']} refuse={counts['matched_refuse']} "
            f"indeterminate={counts['indeterminate']} not_matched={counts['not_matched']}")
    if report["uncovered_rules"]:
        lines.append("  uncovered: " + ", ".join(report["uncovered_rules"]))
    return "\n".join(lines)


def _percentile(sorted_values: Sequence[int], fraction: float) -> int:
    if not sorted_values:
        return 0
    index = int(round((len(sorted_values) - 1) * fraction))
    return sorted_values[max(0, min(len(sorted_values) - 1, index))]


def benchmark_ir(ir: Mapping[str, Any], inputs: Sequence[Any],
                 iterations: int = 1000, warmup: int = 50) -> dict:
    """Measure ``evaluate_ir`` latency over ``inputs`` for ``iterations`` calls."""
    if not isinstance(ir, Mapping) or not isinstance(ir.get("rules"), (list, tuple)):
        raise ValueError("policy IR must be a JSON object with a 'rules' list")
    requests = list(inputs)
    if not requests:
        raise ValueError("benchmark needs at least one input")
    if not isinstance(iterations, int) or isinstance(iterations, bool) or iterations <= 0:
        raise ValueError("iterations must be a positive integer")
    if not isinstance(warmup, int) or isinstance(warmup, bool) or warmup < 0:
        raise ValueError("warmup must be a non-negative integer")
    for _ in range(warmup):
        evaluate_request(ir, requests[0])
    samples: list[int] = []
    start_all = time.perf_counter_ns()
    for i in range(iterations):
        request = requests[i % len(requests)]
        start = time.perf_counter_ns()
        evaluate_request(ir, request)
        samples.append(time.perf_counter_ns() - start)
    elapsed_ns = max(1, time.perf_counter_ns() - start_all)
    samples.sort()
    mean_ns = sum(samples) / len(samples)
    return {
        "format": "lokahi-policy-bench/1",
        "iterations": iterations,
        "inputs": len(requests),
        "rules": len(ir["rules"]),
        "latency_us": {
            "p50": round(_percentile(samples, 0.50) / 1000.0, 3),
            "p95": round(_percentile(samples, 0.95) / 1000.0, 3),
            "p99": round(_percentile(samples, 0.99) / 1000.0, 3),
            "mean": round(mean_ns / 1000.0, 3),
        },
        "ops_per_sec": round(iterations / (elapsed_ns / 1e9), 1),
    }
