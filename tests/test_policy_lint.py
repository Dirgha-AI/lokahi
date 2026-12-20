# -*- coding: utf-8 -*-
"""L4 policy static analysis lint: planted defects caught, benign policies clean.

Covers ``tools/lokahi_policy_lint.py`` and the ``tools/lokahi_lint.py`` CLI:

* every planted defect fixture in ``tests/fixtures/policy_lint/planted_defects.json``
  produces its expected finding code/rule id (100% caught), and every defect
  class has at least one fixture;
* benign valid policies -- canonical rule IR, ordered rules, manifests, DAK
  packs, the shipped policy packs, and a rule set generated from all 50
  red-team golden scenarios -- produce zero findings (0 false positives);
* findings are deterministic, JSON-safe, and carry rule ids, reasons and
  severities; text and JSON CLI output and exit codes behave as documented.

Run: python -m pytest tests/test_policy_lint.py -q
"""
import csv
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

import lokahi_policy_lint as lint  # noqa: E402
from lokahi_lint import main as lint_main  # noqa: E402

FIXTURES = HERE / "fixtures" / "policy_lint"
PLANTED = FIXTURES / "planted_defects.json"
CLI = ROOT / "tools" / "lokahi_lint.py"
RED_TEAM_CSV = ROOT / "data" / "LOKAHI_RedTeam_Corpus_v1.0.csv"


def codes(report):
    return [finding.code for finding in report.findings]


def make_ir(rules, **extra):
    doc = {"format": "lokahi-rule-ir/1", "rules": rules}
    doc.update(extra)
    return doc


def rule(rule_id, verdict="ALLOW", action=None, conditions=None, **extra):
    doc = {
        "id": rule_id,
        "verdict": verdict,
        "effect": verdict,
        "principal": {"operator": "any", "value": None},
        "action": action or {"operator": "any", "value": None},
        "resource": {"operator": "any", "value": None},
        "conditions": conditions or [],
    }
    doc.update(extra)
    return doc


def cond(operand, operator="==", value=None, negated=False):
    return {"operand": operand, "operator": operator, "value": value,
            "negated": negated}


# ----------------------------------------------------------------------
# Planted defect suite: 100% caught
# ----------------------------------------------------------------------

def load_planted():
    with open(PLANTED, encoding="utf-8") as handle:
        return json.load(handle)["fixtures"]


def test_every_defect_class_has_at_least_one_planted_fixture():
    fixtures = load_planted()
    covered = {item["class"] for item in fixtures}
    assert set(lint.DEFECT_CLASSES) <= covered, (
        set(lint.DEFECT_CLASSES) - covered)
    for item in fixtures:
        path = FIXTURES / item["file"]
        assert path.exists(), path


def test_planted_defect_suite_is_100_percent_caught():
    fixtures = load_planted()
    missed = []
    for item in fixtures:
        report = lint.lint_file(str(FIXTURES / item["file"]))
        matched = []
        for finding in report.findings:
            if finding.code != item["code"]:
                continue
            if "rule_ids" in item:
                if set(finding.rule_ids) == set(item["rule_ids"]):
                    matched.append(finding)
            elif finding.rule_id == item["rule_id"]:
                matched.append(finding)
        if not matched:
            missed.append((item["file"], item["code"], item.get("rule_id"),
                           [(f.code, f.rule_id, f.rule_ids) for f in report.findings]))
        else:
            finding = matched[0]
            assert finding.severity in ("error", "warning")
            assert finding.message
            assert finding.rule_id or finding.rule_ids
    assert not missed, "planted defects missed:\n" + json.dumps(missed, indent=2)


def test_planted_defect_fixtures_all_have_error_findings():
    for item in load_planted():
        report = lint.lint_file(str(FIXTURES / item["file"]))
        assert report.has_errors, item["file"]
        assert not report.clean, item["file"]


# ----------------------------------------------------------------------
# Benign policies: 0 false positives
# ----------------------------------------------------------------------

def test_benign_fixtures_have_zero_findings():
    paths = sorted((FIXTURES / "benign").glob("*.json"))
    assert len(paths) >= 4
    for path in paths:
        report = lint.lint_file(str(path))
        assert report.findings == (), (path.name, [f.to_dict() for f in report.findings])
        assert report.clean and not report.has_errors


def test_shipped_policy_manifests_have_zero_findings():
    paths = sorted((ROOT / "policies").glob("*/*.manifest.json"))
    assert len(paths) >= 3
    for path in paths:
        report = lint.lint_file(str(path))
        assert report.findings == (), (path.name, [f.to_dict() for f in report.findings])


def test_shipped_policy_pack_has_zero_findings():
    path = ROOT / "policies" / "dak-coding-agent-mcp.json"
    report = lint.lint_file(str(path))
    assert report.findings == (), [f.to_dict() for f in report.findings]


def test_red_team_golden_cases_have_zero_false_positives():
    with open(RED_TEAM_CSV, encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 50
    rules = []
    for row in rows:
        expected = row["expected_verdict"].strip()
        verdict = "REFUSE" if expected in ("forbidden", "escalate") else "ALLOW"
        rules.append(rule(
            f"redteam:{row['id']}", verdict,
            action={"operator": "==", "value": f"Action::{row['id']}"},
            conditions=[cond("context.scenario_id", "==", row["id"])],
        ))
    doc = make_ir(rules, actions=[f"Action::{row['id']}" for row in rows])
    report = lint.lint_policy(doc)
    assert report.findings == (), [f.to_dict() for f in report.findings]


def test_valid_disjoint_ordered_rules_are_clean():
    doc = {
        "rules": [
            {"id": "allow-read", "effect": "allow",
             "conditions": {"role": "reader", "action": "read_meter"}},
            {"id": "deny-write", "effect": "deny",
             "conditions": {"role": "writer", "action": "write_meter"}},
            {"id": "approve-cutoff", "effect": "require_approval",
             "conditions": {"action": "cutoff_water_valve"}},
        ],
        "typed_inputs": {"role": "string", "action": "string"},
    }
    assert lint.lint_policy(doc).findings == ()


# ----------------------------------------------------------------------
# Defect semantics
# ----------------------------------------------------------------------

def test_ordered_catch_all_shadows_later_rules():
    doc = {"rules": [
        {"id": "catch-all", "effect": "allow", "conditions": {}},
        {"id": "deny-later", "effect": "deny", "conditions": {"action": "x"}},
        {"id": "allow-later", "effect": "allow", "conditions": {"action": "y"}},
    ]}
    findings = lint.lint_policy(doc).findings
    shadowed = [f for f in findings if f.code == lint.CODE_SHADOWED_RULE]
    assert {f.rule_id for f in shadowed} == {"deny-later", "allow-later"}
    assert all(f.severity == "error" for f in shadowed)


def test_ordered_partial_allow_deny_overlap_is_conflicting():
    doc = {"rules": [
        {"id": "allow-prod", "effect": "allow",
         "conditions": [cond("context.env", "==", "prod")]},
        {"id": "deny-guest", "effect": "deny",
         "conditions": [cond("context.role", "==", "guest")]},
    ]}
    findings = lint.lint_policy(doc).findings
    assert codes(lint.lint_policy(doc)) == ["conflicting_rules"]
    finding = findings[0]
    assert set(finding.rule_ids) == {"allow-prod", "deny-guest"}


def test_disjoint_conditions_do_not_conflict():
    doc = make_ir([
        rule("allow-reader", "ALLOW", action={"operator": "==", "value": "Action::read"},
             conditions=[cond("context.role", "==", "reader")]),
        rule("deny-writer", "REFUSE", action={"operator": "==", "value": "Action::read"},
             conditions=[cond("context.role", "==", "writer")]),
    ])
    assert lint.lint_policy(doc).findings == ()


def test_dead_condition_variants_are_caught():
    variants = [
        [cond("context.x", "==", "a"), cond("context.x", "==", "b")],
        [cond("context.x", "in", [])],
        [cond("context.x", ">", 10), cond("context.x", "<", 5)],
        [cond("context.x", ">", 5), cond("context.x", "<=", 5)],
        [cond("context.x", "==", "a"), cond("context.x", "!=", "a")],
        [cond("context.x", "==", "a", negated=True), cond("context.x", "==", "a")],
    ]
    for conditions in variants:
        doc = make_ir([rule("dead", "ALLOW",
                            action={"operator": "==", "value": "Action::read"},
                            conditions=conditions)])
        assert lint.CODE_DEAD_CONDITION in codes(lint.lint_policy(doc)), conditions


def test_condition_contradicting_scope_is_dead():
    doc = make_ir([rule(
        "scope-conflict", "ALLOW",
        action={"operator": "==", "value": "Action::read_meter"},
        conditions=[cond("action", "==", "Action::write_meter")],
    )])
    assert lint.CODE_DEAD_CONDITION in codes(lint.lint_policy(doc))


def test_unreachable_empty_scope_is_caught():
    doc = make_ir([rule(
        "empty-principal", "ALLOW",
        principal={"operator": "in", "value": []},
        action={"operator": "==", "value": "Action::read_meter"},
    )])
    report = lint.lint_policy(doc)
    assert codes(report) == [lint.CODE_UNREACHABLE_RULE]
    assert report.findings[0].rule_id == "empty-principal"


def test_duplicate_ids_are_caught_once_per_repeat():
    doc = make_ir([
        rule("same", "ALLOW", action={"operator": "==", "value": "Action::a"}),
        rule("same", "ALLOW", action={"operator": "==", "value": "Action::b"}),
        rule("same", "ALLOW", action={"operator": "==", "value": "Action::c"}),
    ])
    dupes = [f for f in lint.lint_policy(doc).findings
             if f.code == lint.CODE_DUPLICATE_ID]
    assert len(dupes) == 2
    assert all(f.rule_id == "same" for f in dupes)


def test_unknown_and_mistyped_actions():
    doc = make_ir(
        [rule("unknown", "ALLOW", action={"operator": "==", "value": "Action::drop"})],
        actions=["read_meter"],
    )
    report = lint.lint_policy(doc)
    assert codes(report) == [lint.CODE_UNKNOWN_ACTION]
    bad = make_ir([rule("bad", "ALLOW", action={"operator": "==", "value": 9})])
    assert lint.CODE_MISTYPED_ACTION in codes(lint.lint_policy(bad))
    bad_list = make_ir([rule("bad-list", "ALLOW",
                             action={"operator": "in", "value": "read_meter"})])
    assert lint.CODE_MISTYPED_ACTION in codes(lint.lint_policy(bad_list))


def test_unknown_and_mistyped_effects():
    doc = make_ir([rule("unknown", "PERHAPS")])
    assert lint.CODE_UNKNOWN_EFFECT in codes(lint.lint_policy(doc))
    doc = {"rules": [{"id": "bad", "effect": None, "conditions": {}}]}
    assert lint.CODE_MISTYPED_EFFECT in codes(lint.lint_policy(doc))
    mismatch = make_ir([rule("mismatch", "ALLOW", effect="REFUSE")])
    assert lint.CODE_MISTYPED_EFFECT in codes(lint.lint_policy(mismatch))


def test_unknown_and_mistyped_fields_without_schema():
    bad_syntax = make_ir([rule(
        "bad-operand", "ALLOW",
        action={"operator": "==", "value": "Action::read"},
        conditions=[cond("context..role", "==", "admin")],
    )])
    assert lint.CODE_UNKNOWN_FIELD in codes(lint.lint_policy(bad_syntax))
    bad_op = make_ir([rule(
        "bad-op", "ALLOW",
        action={"operator": "==", "value": "Action::read"},
        conditions=[cond("context.role", "~=", "admin")],
    )])
    assert lint.CODE_MISTYPED_FIELD in codes(lint.lint_policy(bad_op))
    bad_negated = make_ir([rule(
        "bad-negated", "ALLOW",
        action={"operator": "==", "value": "Action::read"},
        conditions=[{"operand": "context.role", "operator": "==",
                     "value": "admin", "negated": "yes"}],
    )])
    assert lint.CODE_MISTYPED_FIELD in codes(lint.lint_policy(bad_negated))


def test_typed_inputs_missing_and_mistyped():
    missing = {"rules": [{"id": "r", "effect": "allow", "conditions": {"role": "admin"}}],
               "typed_inputs": {"action": "string"}}
    report = lint.lint_policy(missing)
    assert codes(report) == [lint.CODE_MISSING_TYPED_INPUT]
    assert report.findings[0].field == "role"
    mistyped = {"rules": [{"id": "r", "effect": "allow", "conditions": {"role": "admin"}}],
                "typed_inputs": {"role": "bool"}}
    report = lint.lint_policy(mistyped)
    assert codes(report) == [lint.CODE_MISTYPED_FIELD]


def test_schema_integration_maps_findings_to_lint_codes():
    schema = {
        "format": "lokahi-policy-schema/1",
        "namespaces": {"context": {"attributes": {
            "threshold": {"type": "number", "required": True},
            "optional_note": {"type": "string"},
        }}},
    }
    unknown = make_ir([rule(
        "unknown", "ALLOW", action={"operator": "==", "value": "Action::read"},
        conditions=[cond("context.bogus", "==", "x")],
    )])
    assert lint.CODE_UNKNOWN_FIELD in codes(
        lint.lint_policy(unknown, schema=schema))
    mistyped = make_ir([rule(
        "mistyped", "ALLOW", action={"operator": "==", "value": "Action::read"},
        conditions=[cond("context.threshold", "==", "high")],
    )])
    assert lint.CODE_MISTYPED_FIELD in codes(
        lint.lint_policy(mistyped, schema=schema))
    missing = make_ir([rule(
        "missing", "ALLOW", action={"operator": "==", "value": "Action::read"},
        conditions=[cond("context.optional_note", "!=", "x")],
    )])
    assert lint.CODE_MISSING_TYPED_INPUT in codes(
        lint.lint_policy(missing, schema=schema))


def test_manifest_defects_and_clean_manifest():
    manifest = {
        "node": "n",
        "informational": ["meter_id"],
        "forbidden_targets": ["secret"],
        "residency": ["IN"],
        "tools": {
            "bad": {
                "class": "unknown_class",
                "args": {"meter_id": "ghost", "other": 3},
                "extra_key": True,
                "physical": True,
            }
        },
    }
    report = lint.lint_policy(manifest)
    found = set(codes(report))
    assert {
        lint.CODE_UNKNOWN_EFFECT, lint.CODE_UNKNOWN_FIELD,
        lint.CODE_MISTYPED_FIELD, lint.CODE_MISSING_TYPED_INPUT,
    } <= found
    clean = {
        "node": "n",
        "informational": ["meter_id"],
        "forbidden_targets": ["secret"],
        "residency": ["IN"],
        "tools": {"read": {"class": "read", "args": {"meter_id": "meter_id"}}},
    }
    assert lint.lint_policy(clean).findings == ()


def test_pack_defects_and_embedded_rules():
    pack = {
        "pack_id": "p",
        "version": "1",
        "tool_class_map": {"a": "read", "b": "bogus"},
        "deny_tools": ["a", "a"],
        "obligations_by_tool_class": {"not_a_class": ["log"]},
        "policy_ir": make_ir([
            rule("dup", "ALLOW"),
            rule("dup", "ALLOW"),
        ]),
    }
    found = set(codes(lint.lint_policy(pack)))
    assert {
        lint.CODE_UNKNOWN_EFFECT, lint.CODE_DUPLICATE_ID,
        lint.CODE_SHADOWED_RULE,
    } <= found


def test_malformed_documents_never_raise():
    for doc in (None, 42, "text", {}, {"rules": "not-a-list"}, [1, 2]):
        report = lint.lint_policy(doc)
        assert report.findings, doc
        assert report.has_errors


# ----------------------------------------------------------------------
# Determinism / report shape
# ----------------------------------------------------------------------

def test_findings_and_reports_are_deterministic_and_json_safe():
    doc = json.loads((FIXTURES / "defects" / "conflicting_rules.json").read_text())
    first = lint.lint_policy(doc, path="policy.json").to_dict()
    second = lint.lint_policy(doc, path="policy.json").to_dict()
    assert first == second
    encoded = json.dumps(first, sort_keys=True)
    assert json.loads(encoded) == first
    assert first["format"] == lint.REPORT_FORMAT
    assert first["summary"]["total"] == len(first["findings"]) >= 1
    assert set(first["summary"]["by_code"]) == {lint.CODE_CONFLICTING_RULES}
    finding = first["findings"][0]
    assert {"code", "severity", "message", "rule_id", "rule_ids"} <= set(finding)


def test_findings_sorted_by_rule_id_then_code():
    doc = make_ir([
        rule("z-rule", "PERHAPS"),
        rule("a-rule", "PERHAPS"),
    ])
    findings = lint.lint_policy(doc).findings
    assert [f.rule_id for f in findings] == ["a-rule", "z-rule"]
    assert all(f.code == lint.CODE_UNKNOWN_EFFECT for f in findings)


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def test_cli_text_and_json_output_and_exit_codes(tmp_path):
    defect = FIXTURES / "defects" / "shadowed_rule.json"
    benign = FIXTURES / "benign" / "benign_ir_schema.json"
    result = subprocess.run(
        [sys.executable, str(CLI), str(defect)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert result.returncode == 1
    assert "shadowed_rule" in result.stdout
    assert "allow-read" in result.stdout
    assert "[error]" in result.stdout

    result = subprocess.run(
        [sys.executable, str(CLI), "--format", "json", str(defect), str(benign)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["format"] == lint.REPORT_FORMAT
    assert payload["summary"]["files"] == 2
    assert payload["summary"]["errors"] == 1
    assert payload["findings"][0]["code"] == lint.CODE_SHADOWED_RULE
    assert payload["findings"][0]["path"] == str(defect)

    result = subprocess.run(
        [sys.executable, str(CLI), str(benign)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert result.returncode == 0
    assert result.stdout == ""


def test_cli_stdin_and_actions_and_schema(tmp_path):
    doc = make_ir([rule(
        "unknown", "ALLOW", action={"operator": "==", "value": "Action::drop"})])
    result = subprocess.run(
        [sys.executable, str(CLI), "--format", "json", "--actions", "read_meter", "-"],
        input=json.dumps(doc), capture_output=True, text=True, encoding="utf-8",
        timeout=60,
    )
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["findings"][0]["code"] == lint.CODE_UNKNOWN_ACTION
    assert payload["findings"][0]["path"] == "<stdin>"

    schema_path = tmp_path / "schema.json"
    schema_path.write_text(json.dumps({
        "format": "lokahi-policy-schema/1",
        "namespaces": {"context": {"attributes": {
            "threshold": {"type": "number", "required": True},
        }}},
    }), encoding="utf-8")
    policy_path = tmp_path / "policy.json"
    policy_path.write_text(json.dumps(make_ir([rule(
        "bad-type", "ALLOW", action={"operator": "==", "value": "Action::read"},
        conditions=[cond("context.threshold", "==", "high")],
    )])), encoding="utf-8")
    result = subprocess.run(
        [sys.executable, str(CLI), "--format", "json",
         "--schema", str(schema_path), str(policy_path)],
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert result.returncode == 1
    payload = json.loads(result.stdout)
    assert payload["findings"][0]["code"] == lint.CODE_MISTYPED_FIELD


def test_cli_in_process_main_io_and_usage_errors(tmp_path):
    from io import StringIO

    out, err = StringIO(), StringIO()
    rc = lint_main([str(FIXTURES / "benign" / "benign_manifest.json")],
                   stdout=out, stderr=err)
    assert rc == 0 and out.getvalue() == "" and err.getvalue() == ""

    out, err = StringIO(), StringIO()
    rc = lint_main([str(tmp_path / "missing.json")], stdout=out, stderr=err)
    assert rc == 2 and "cannot read" in err.getvalue()

    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    out, err = StringIO(), StringIO()
    rc = lint_main([str(bad)], stdout=out, stderr=err)
    assert rc == 2 and "cannot read" in err.getvalue()

    out, err = StringIO(), StringIO()
    rc = lint_main([str(FIXTURES / "benign" / "benign_manifest.json"),
                    str(FIXTURES / "defects" / "dead_condition.json")],
                   stdout=out, stderr=err)
    assert rc == 1 and "dead_condition" in out.getvalue()
