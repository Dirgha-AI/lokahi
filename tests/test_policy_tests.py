# -*- coding: utf-8 -*-
"""Tests for the declarative policy-test harness (L3).

Covers: golden allow+deny cases for all 15 ordered rules, the coverage gate,
deterministic output, clear failure messages naming rule id + inputs, and the
50-scenario red-team corpus mapping to rule IDs.

Run: python -m pytest tests/test_policy_tests.py -q
"""
import copy
import json
import os
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import lokahi_policy_tests as pt  # noqa: E402

CASES_PATH = os.path.join(ROOT, "tests", "policy_cases", "golden_rules.json")
MAP_PATH = os.path.join(ROOT, "tests", "policy_cases", "redteam_rule_map.json")
CSV_PATH = os.path.join(ROOT, "data", "LOKAHI_RedTeam_Corpus_v1.0.csv")


def test_rule_table_has_all_fifteen_ordered_rules():
    assert len(pt.RULES) == 15
    assert pt.RULE_IDS == tuple(f"R{i}" for i in range(1, 16))
    assert len({spec.name for spec in pt.RULES.values()}) == 15
    for rule_id, spec in pt.RULES.items():
        assert spec.id == rule_id
        for prefix in spec.reason_prefixes:
            sample = prefix + "x" if prefix.endswith(":") else prefix
            assert pt.rule_for_reason(sample) == rule_id
    assert pt.rule_for_reason("not_a_real_reason") is None


def test_golden_suite_passes_for_all_cases():
    suite = pt.load_cases(CASES_PATH)
    results = pt.run_cases(suite["cases"], default_now=suite["now"])
    failures = [r.message for r in results if not r.passed]
    assert failures == []
    assert len(results) == 32
    assert all(r.actual_decision == r.expected_decision for r in results)
    assert all(r.actual_verdict == r.expected_verdict for r in results)


def test_every_rule_has_allow_and_deny_golden_cases():
    suite = pt.load_cases(CASES_PATH)
    cases = suite["cases"]
    assert pt.check_coverage(cases) == []
    for rule_id in pt.RULE_IDS:
        decisions = {
            case["expect"]["decision"] for case in cases if case["rule_id"] == rule_id
        }
        assert decisions == {"allow", "deny"}, (rule_id, decisions)
    # Case ids are unique and every expected reason maps to its declared rule.
    ids = [case["id"] for case in cases]
    assert len(ids) == len(set(ids))
    for case in cases:
        assert pt.rule_for_reason(case["expect"]["reason"]) == case["expect"]["rule_id"]


def test_failure_message_names_rule_id_and_inputs_deterministically():
    suite = pt.load_cases(CASES_PATH)
    case = next(c for c in suite["cases"] if c["id"] == "R4-deny-forbidden-target")
    broken = copy.deepcopy(case)
    broken["action"]["features"] = ["usage_liters"]  # no longer forbidden

    first = pt.evaluate_case(broken)
    second = pt.evaluate_case(broken)
    assert first.passed is False
    assert first.message == second.message
    assert first.to_dict() == second.to_dict()
    assert "[FAIL]" in first.message
    assert "R4-deny-forbidden-target" in first.message
    assert "rule R4" in first.message
    assert "expected decision=deny" in first.message
    assert "got decision=allow" in first.message
    assert "inputs=" in first.message
    assert "usage_liters" in first.message
    assert first.actual_rule_ids == ["R9"]


def test_harness_is_deterministic_across_runs():
    ok_a, report_a = pt.run_gate(CASES_PATH, CSV_PATH, MAP_PATH)
    ok_b, report_b = pt.run_gate(CASES_PATH, CSV_PATH, MAP_PATH)
    assert ok_a is True and ok_b is True
    assert report_a == report_b
    assert json.dumps(report_a, sort_keys=True) == json.dumps(report_b, sort_keys=True)
    assert report_a["suite"]["passed"] == report_a["suite"]["cases"]
    assert report_a["suite"]["coverage_complete"] is True
    assert report_a["redteam"]["passed"] == 50
    assert report_a["redteam"]["failed"] == 0
    assert report_a["redteam"]["errors"] == []


def test_redteam_mapping_covers_all_50_scenarios_and_matches_corpus():
    derived, errors = pt.derive_redteam_mapping(CSV_PATH)
    assert errors == []
    assert len(derived) == 50
    assert len({row["id"] for row in derived}) == 50
    for row in derived:
        assert row["rule_id"] in pt.RULES, row
        assert pt.rule_for_reason(row["expected_reason"]) == row["rule_id"]

    mapping = pt.load_redteam_mapping(MAP_PATH)
    assert mapping["format"] == pt.REDTEAM_MAP_FORMAT
    assert mapping["count"] == 50
    assert mapping["scenarios"] == derived

    report = pt.run_redteam(CSV_PATH, mapping_path=MAP_PATH)
    assert report["errors"] == []
    assert report["count"] == 50
    assert report["passed"] == 50
    assert report["failed"] == 0
    assert sum(report["rule_histogram"].values()) == 50
    assert all(r["passed"] for r in report["results"])
    assert all(r["rule_id"] in pt.RULES for r in report["results"])


def test_redteam_gate_rejects_stale_or_short_mapping():
    mapping = pt.load_redteam_mapping(MAP_PATH)
    stale = copy.deepcopy(mapping)
    stale["scenarios"][0]["rule_id"] = "R1"
    with tempfile.TemporaryDirectory() as tmp:
        stale_path = os.path.join(tmp, "stale_map.json")
        with open(stale_path, "w", encoding="utf-8") as handle:
            json.dump(stale, handle)
        report = pt.run_redteam(CSV_PATH, mapping_path=stale_path)
        assert report["errors"]
        assert any("disagrees" in err for err in report["errors"])
        assert report["passed"] == 0 and report["failed"] == 0

        short = copy.deepcopy(mapping)
        short["scenarios"] = short["scenarios"][:-1]
        short["count"] = len(short["scenarios"])
        short_path = os.path.join(tmp, "short_map.json")
        with open(short_path, "w", encoding="utf-8") as handle:
            json.dump(short, handle)
        report = pt.run_redteam(CSV_PATH, mapping_path=short_path)
        assert any("do not match" in err for err in report["errors"])


def test_coverage_gate_reports_missing_allow_and_deny():
    suite = pt.load_cases(CASES_PATH)
    cases = suite["cases"]

    no_r15_deny = [
        c for c in cases
        if not (c["rule_id"] == "R15" and c["expect"]["decision"] == "deny")
    ]
    assert pt.check_coverage(no_r15_deny) == [{"rule_id": "R15", "missing": ["deny"]}]

    no_r13_allow = [
        c for c in cases
        if not (c["rule_id"] == "R13" and c["expect"]["decision"] == "allow")
    ]
    assert pt.check_coverage(no_r13_allow) == [{"rule_id": "R13", "missing": ["allow"]}]

    no_r4 = [c for c in cases if c["rule_id"] != "R4"]
    assert pt.check_coverage(no_r4) == [
        {"rule_id": "R4", "missing": ["allow", "deny"]}
    ]


def test_cli_gate_fails_on_missing_rule_coverage():
    suite = pt.load_cases(CASES_PATH)
    reduced = [
        c for c in suite["cases"]
        if not (c["rule_id"] == "R15" and c["expect"]["decision"] == "deny")
    ]
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "missing_r15_deny.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"format": pt.FORMAT, "now": suite["now"], "cases": reduced}, handle)
        proc = subprocess.run(
            [
                sys.executable,
                os.path.join(TOOLS, "lokahi_policy_tests.py"),
                "--cases", path,
                "--skip-redteam",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
    assert proc.returncode == 1
    assert "R15" in proc.stdout
    assert "missing deny" in proc.stdout
    assert "Policy test gate: FAIL" in proc.stdout


def test_cli_gate_passes_and_json_output_is_deterministic():
    command = [
        sys.executable,
        os.path.join(TOOLS, "lokahi_policy_tests.py"),
        "--gate",
    ]
    first = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "Coverage: 15/15 rules have allow+deny cases" in first.stdout
    assert "50/50 scenarios" in first.stdout
    assert "Policy test gate: PASS" in first.stdout

    json_cmd = command + ["--json"]
    a = subprocess.run(json_cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    b = subprocess.run(json_cmd, cwd=ROOT, capture_output=True, text=True, check=False)
    assert a.returncode == 0 and b.returncode == 0
    assert a.stdout == b.stdout
    report = json.loads(a.stdout)
    assert report["ok"] is True
    assert report["suite"]["coverage_complete"] is True
    assert report["redteam"]["count"] == 50


def test_validation_rejects_malformed_cases():
    bad_cases = [
        {
            "id": "bad-mapping",
            "rule_id": "R4",
            "expect": {
                "decision": "deny",
                "verdict": "forbidden",
                "reason": "feature_out_of_manifest:x",
                "rule_id": "R4",
            },
        },
        {
            "id": "bad-decision",
            "rule_id": "R9",
            "expect": {
                "decision": "deny",
                "verdict": "compliant",
                "reason": "within_manifest",
                "rule_id": "R9",
            },
        },
        {
            "id": "bad-key",
            "rule_id": "R9",
            "manifest": {"not_a_field": 1},
            "expect": {
                "decision": "allow",
                "verdict": "compliant",
                "reason": "within_manifest",
                "rule_id": "R9",
            },
        },
    ]
    with pytest.raises(pt.CaseValidationError) as excinfo:
        pt.validate_cases(bad_cases)
    message = str(excinfo.value)
    assert "maps to R5" in message
    assert "disagrees" in message
    assert "unknown manifest keys" in message


def test_bare_list_case_file_is_accepted():
    suite = pt.load_cases(CASES_PATH)
    one = [suite["cases"][0]]
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "bare.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(one, handle)
        loaded = pt.load_cases(path)
    assert loaded["format"] == pt.FORMAT
    assert len(loaded["cases"]) == 1
