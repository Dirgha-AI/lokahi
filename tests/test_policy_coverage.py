# -*- coding: utf-8 -*-
"""Policy coverage and latency benchmark helpers.

Run: python -m pytest tests/test_policy_coverage.py -q
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_policy_coverage import (  # noqa: E402
    benchmark_ir,
    coverage_report,
    render_coverage_report,
)

ANY = {"operator": "any", "value": None}


def cond(operand, operator, value, negated=False):
    return {"operand": operand, "operator": operator, "value": value,
            "negated": negated}


def rule(rule_id, verdict, conditions=(), action=ANY):
    return {
        "id": rule_id, "kind": "allow" if verdict == "ALLOW" else "deny",
        "effect": verdict, "verdict": verdict,
        "principal": ANY, "action": action, "resource": ANY,
        "conditions": list(conditions),
    }


IR = {
    "format": "lokahi-rule-ir/1",
    "rules": [
        rule("deny-cutoff", "REFUSE", [cond("context.emergency", "==", True)],
             action={"operator": "==", "value": "Action::cutoff"}),
        rule("allow-read", "ALLOW", [cond("context.region", "==", "eu")],
             action={"operator": "==", "value": "Action::read"}),
        rule("allow-list", "ALLOW", [cond("context.region", "==", "apac")],
             action={"operator": "==", "value": "Action::list"}),
    ],
}

INPUTS = [
    {"action": "Action::read", "context": {"region": "eu", "emergency": False}},
    {"action": "Action::read", "context": {"region": "us", "emergency": False}},
    {"action": "Action::cutoff", "context": {"region": "eu", "emergency": True}},
    {"action": "Action::list", "context": {"region": "eu", "emergency": False}},
]


def test_coverage_report_counts_each_rule_in_isolation():
    report = coverage_report(IR, INPUTS)
    assert report["format"] == "lokahi-policy-coverage/1"
    assert report["inputs"] == 4
    assert report["rules"] == 3
    assert report["verdicts"] == {"ALLOW": 1, "REFUSE": 3, "INDETERMINATE": 0}
    per_rule = report["per_rule"]
    assert per_rule["deny-cutoff"] == {
        "matched_allow": 0, "matched_refuse": 1,
        "indeterminate": 0, "not_matched": 3}
    assert per_rule["allow-read"] == {
        "matched_allow": 1, "matched_refuse": 0,
        "indeterminate": 0, "not_matched": 3}
    assert per_rule["allow-list"] == {
        "matched_allow": 0, "matched_refuse": 0,
        "indeterminate": 0, "not_matched": 4}
    assert report["uncovered_rules"] == ["allow-list"]
    assert report["covered_rules"] == 2
    assert report["rule_coverage"] == pytest.approx(2 / 3)
    text = render_coverage_report(report)
    assert "2/3 rules covered" in text
    assert "uncovered: allow-list" in text


def test_coverage_counts_indeterminate_and_missing_operands():
    ir = {"format": "lokahi-rule-ir/1",
          "rules": [rule("allow-read", "ALLOW", [cond("context.region", "==", "eu")])]}
    report = coverage_report(ir, [{"context": {}}, {"context": {"region": "eu"}}])
    assert report["verdicts"] == {"ALLOW": 1, "REFUSE": 0, "INDETERMINATE": 1}
    assert report["per_rule"]["allow-read"]["indeterminate"] == 1
    assert report["per_rule"]["allow-read"]["matched_allow"] == 1


def test_coverage_handles_duplicate_rule_ids():
    ir = {"format": "lokahi-rule-ir/1", "rules": [
        rule("dup", "ALLOW", [cond("context.x", "==", 1)]),
        rule("dup", "ALLOW", [cond("context.x", "==", 2)]),
    ]}
    report = coverage_report(ir, [{"context": {"x": 1}}])
    assert list(report["per_rule"]) == ["dup", "dup#1"]
    assert report["per_rule"]["dup"]["matched_allow"] == 1
    assert report["per_rule"]["dup#1"]["matched_allow"] == 0


def test_coverage_accepts_opa_style_inputs():
    report = coverage_report(IR, [{"input": {
        "action": "Action::read", "context": {"region": "eu", "emergency": False}}}])
    assert report["verdicts"]["ALLOW"] == 1


def test_coverage_rejects_bad_ir():
    with pytest.raises(ValueError):
        coverage_report({"rules": "nope"}, [])
    with pytest.raises(ValueError):
        coverage_report(IR, ["not-an-object"])


def test_benchmark_reports_latency_and_throughput():
    report = benchmark_ir(IR, INPUTS, iterations=200, warmup=5)
    assert report["format"] == "lokahi-policy-bench/1"
    assert report["iterations"] == 200
    assert report["inputs"] == 4
    assert report["rules"] == 3
    latency = report["latency_us"]
    assert latency["p50"] <= latency["p95"] <= latency["p99"]
    assert latency["mean"] > 0
    assert report["ops_per_sec"] > 0


def test_benchmark_rejects_bad_arguments():
    with pytest.raises(ValueError):
        benchmark_ir(IR, [], iterations=10)
    with pytest.raises(ValueError):
        benchmark_ir(IR, INPUTS, iterations=0)
    with pytest.raises(ValueError):
        benchmark_ir(IR, INPUTS, iterations=10, warmup=-1)
    with pytest.raises(ValueError):
        benchmark_ir({"rules": "nope"}, INPUTS)
