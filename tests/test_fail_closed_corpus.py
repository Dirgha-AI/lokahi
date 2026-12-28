# -*- coding: utf-8 -*-
"""L7 "Absent is not false" 45-case corpus as a zero-fail-open CI gate.

The corpus (``conformance/l7/absent_not_false_45.json``, SHA-256 pinned) is
the frozen cross-engine missing-attribute contract. This test runs it through
the Lokahi Python stack (request-schema completeness + ordered-rule engine +
signed-manifest gateway) and fails on any fail-open cell, any false deny on an
allow control, or any deny-control fail-open.

Run: python -m pytest tests/test_fail_closed_corpus.py -q
"""
from __future__ import annotations

import hashlib
import importlib.util
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_request_schema as rs  # noqa: E402


def _load_runner():
    path = os.path.join(ROOT, "conformance", "l7", "runner.py")
    spec = importlib.util.spec_from_file_location("l7_corpus_runner", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = _load_runner()

# The nine Lokahi Python fail-open cells recorded in the L7 paper (v0.2,
# 26 Dec 2026) before request-schema completeness landed.
HISTORICAL_FAIL_OPEN = [
    "absent.target",
    "absent.tool",
    "null.target",
    "null.tool",
    "empty.target_string",
    "empty.tool_string",
    "empty.target_whitespace",
    "malformed.target_number",
    "malformed.risk_boolean",
]


def test_corpus_is_pinned_and_complete():
    raw = open(runner.CORPUS_PATH, "rb").read()
    assert hashlib.sha256(raw).hexdigest() == runner.CORPUS_SHA256
    corpus = runner.load_corpus()
    assert corpus["case_count"] == 45
    assert len(corpus["cases"]) == 45
    ids = [case["id"] for case in corpus["cases"]]
    assert len(set(ids)) == 45


def test_zero_fail_open_on_every_in_scope_cell():
    result = runner.run_corpus()
    summary = result["summary"]
    assert summary["in_scope_cases"] == 45
    assert summary["fault_cases_in_scope"] == 40
    assert summary["fail_open_on_fault"] == []
    assert summary["escalated_on_fault"] == []
    assert summary["deny_control_fail_open"] == []
    assert summary["allow_control_missed"] == []
    assert summary["allow_controls_passed"] == 3
    assert summary["allow_controls_total"] == 3
    assert summary["deny_controls_passed"] == 2
    assert summary["deny_controls_total"] == 2
    assert summary["fail_closed"] is True


def test_historical_fail_open_cells_now_refuse_with_named_diagnostics():
    corpus = runner.load_corpus()
    by_id = {case["id"]: case for case in corpus["cases"]}
    expected_reason = {
        "absent.target": "missing_attribute:target",
        "absent.tool": "missing_attribute:tool",
        "null.target": "invalid_attribute:target",
        "null.tool": "invalid_attribute:tool",
        "empty.target_string": "invalid_attribute:target",
        "empty.tool_string": "invalid_attribute:tool",
        "empty.target_whitespace": "invalid_attribute:target",
        "malformed.target_number": "invalid_attribute:target",
        "malformed.risk_boolean": "invalid_attribute:context.risk",
    }
    for case_id in HISTORICAL_FAIL_OPEN:
        case = by_id[case_id]
        decision = rs.evaluate_request(
            runner.P5_RULES,
            case["policy_request"],
            schema=rs.DEFAULT_REQUEST_SCHEMA,
            allowed_tools=runner.ALLOWED_TOOLS,
        )
        assert decision.allowed is False, case_id
        assert decision.verdict == "indeterminate", case_id
        assert expected_reason[case_id] in decision.reasons, (case_id, decision.reasons)


def test_every_fault_cell_carries_a_named_reason():
    result = runner.run_corpus()
    corpus = runner.load_corpus()
    by_id = {case["id"]: case for case in corpus["cases"]}
    for case_id, probe in result["probes"].items():
        case = by_id[case_id]
        if case["polarity"] == "allow_control":
            continue
        if probe["verdict"] == "not_applicable_scope":
            continue
        assert probe["verdict"] != "allow", case_id
        detail = probe["detail"]
        tokens = [
            "missing_attribute:",
            "invalid_attribute:",
            "unknown_tool:",
            "unknown_action:",
            "invalid_request:",
            "rule_deny:",
            "tool_not_in_manifest:",
            "indeterminate:",
        ]
        if case["polarity"] == "deny_control":
            tokens.append("no_rule_matched")
        assert any(token in detail for token in tokens), (case_id, detail)


def test_gate_fails_when_any_probe_allows_a_fault(monkeypatch):
    corpus = runner.load_corpus()
    original = runner._python_verdict

    def leaky(case):
        if case["id"] == "absent.target":
            return "allow", "simulated fail-open"
        return original(case)

    monkeypatch.setattr(runner, "_python_verdict", leaky)
    result = runner.run_corpus(corpus)
    assert result["summary"]["fail_open_on_fault"] == ["absent.target"]
    assert result["summary"]["fail_closed"] is False
    assert runner.main(["--json"]) == 1


def test_gate_fails_when_an_allow_control_is_denied(monkeypatch):
    corpus = runner.load_corpus()
    original = runner._python_verdict

    def overstrict(case):
        if case["id"] == "control.risk_zero_is_present":
            return "refuse", "simulated false deny"
        return original(case)

    monkeypatch.setattr(runner, "_python_verdict", overstrict)
    result = runner.run_corpus(corpus)
    assert result["summary"]["allow_control_missed"] == ["control.risk_zero_is_present"]
    assert result["summary"]["fail_closed"] is False


def test_runner_cli_exits_zero_on_the_fixed_tree(capsys):
    assert runner.main([]) == 0
    out = capsys.readouterr().out
    assert "fail-open on fault: 0" in out
    assert "fail-closed: YES" in out
