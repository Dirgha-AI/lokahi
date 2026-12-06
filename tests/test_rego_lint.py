# -*- coding: utf-8 -*-
"""Rego lint for "undefined is not a denial" (T-166).

Under OPA a missing field makes the referencing expression undefined --
not ``false``, not a denial -- while Lokahi's fail-closed profile turns
that undefined into REFUSE. These tests pin the four required shapes
(missing default, undefined-referencing rule, clean policy, and a policy
relying on undefined-as-deny), the deny/negation variants, the
``object.get`` guard, and the CLI.

Run: python -m pytest tests/test_rego_lint.py -q
"""
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_policy_frontends import (  # noqa: E402
    LINT_DENY_MAY_BE_UNDEFINED,
    LINT_MISSING_DEFAULT,
    LINT_UNDEFINED_REFERENCE,
    LINT_UNDEFINED_UNDER_NEGATION,
    LintFinding,
    lint_rego,
    parse_rego_to_ir,
)
import lokahi_rego_lint  # noqa: E402


def by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


def assert_undefined_trap(finding):
    assert "undefined is not a denial" in finding.message
    assert "REFUSE" in finding.message
    assert finding.line >= 1
    assert finding.severity == "warning"


# ----------------------------------------------------------------------
# Required scenario 1: missing default
# ----------------------------------------------------------------------

def test_missing_default_allow_is_flagged():
    source = (
        "package lokahi.policy\n"                              # 1
        'allow if { input.action == "read_meter" }\n'          # 2
    )
    findings = lint_rego(source)
    flagged = by_rule(findings, LINT_MISSING_DEFAULT)
    assert len(flagged) == 1
    assert flagged[0].line == 2
    assert flagged[0].name == "missing-default"
    assert_undefined_trap(flagged[0])
    assert "no default" in flagged[0].message
    # The plain comparison itself is the subset's normal form: no extra noise.
    assert by_rule(findings, LINT_UNDEFINED_REFERENCE) == []


def test_default_allow_false_satisfies_missing_default():
    source = (
        "package lokahi.policy\n"
        "default allow = false\n"
        'allow if { input.action == "read_meter" }\n'
    )
    assert by_rule(lint_rego(source), LINT_MISSING_DEFAULT) == []


# ----------------------------------------------------------------------
# Required scenario 2: undefined-referencing rule
# ----------------------------------------------------------------------

def test_undefined_referencing_rules_are_flagged():
    source = (
        "package lokahi.policy\n"                       # 1
        "\n"                                            # 2
        "default allow = false\n"                       # 3
        "\n"                                            # 4
        "allow if {\n"                                  # 5
        '    input.user.role == "admin"\n'              # 6 nested ref
        "}\n"                                           # 7
        "\n"                                            # 8
        "allow if { input.admin }\n"                    # 9 bare ref
        "\n"                                            # 10
        'allow if { role == "admin" }\n'                # 11 unbound variable
    )
    findings = lint_rego(source)
    flagged = by_rule(findings, LINT_UNDEFINED_REFERENCE)
    assert [f.line for f in flagged] == [6, 9, 11]
    for finding in flagged:
        assert_undefined_trap(finding)


def test_data_and_indexed_references_are_flagged():
    source = (
        "package lokahi.policy\n"
        "default allow = false\n"
        'allow if { input.roles[_] == "admin" }\n'
        'allow if { data.config.admins[_] == input.principal }\n'
    )
    flagged = by_rule(lint_rego(source), LINT_UNDEFINED_REFERENCE)
    assert flagged
    assert all(f.line in (3, 4) for f in flagged)


# ----------------------------------------------------------------------
# Required scenario 3: a clean policy
# ----------------------------------------------------------------------

CLEAN_REGO = """\
package lokahi.policy

default allow = false

allow if {
    input.principal == "User::alice"
    input.action == "read_meter"
    input.resource == "Meter::M-104"
}

deny if {
    input.action == "cutoff_water_valve"
}
"""


def test_clean_policy_has_no_findings():
    assert lint_rego(CLEAN_REGO) == []
    # The clean example also compiles under the supported subset.
    assert parse_rego_to_ir(CLEAN_REGO)["errors"] == []


def test_object_get_guarded_references_are_clean():
    source = (
        "package lokahi.policy\n"
        "default allow = false\n"
        "allow if {\n"
        '    action := object.get(input, "action", "")\n'
        '    action == "read_meter"\n'
        "}\n"
        "deny if {\n"
        '    banned := object.get(input, "banned", false)\n'
        "    banned == true\n"
        "}\n"
    )
    assert lint_rego(source) == []


# ----------------------------------------------------------------------
# Required scenario 4: relies on undefined-as-deny (flagged)
# ----------------------------------------------------------------------

def test_policy_relying_on_undefined_as_deny_via_negation_is_flagged():
    # `not input.banned` is true when `banned` is absent: the policy
    # grants access on a missing field instead of requiring an explicit
    # "not banned" value -- it relies on undefined behaving like a
    # satisfied condition rather than failing closed.
    source = (
        "package lokahi.policy\n"                       # 1
        "default allow = false\n"                       # 2
        "allow if {\n"                                  # 3
        '    input.principal == "User::alice"\n'        # 4
        "    not input.banned\n"                        # 5
        "}\n"                                           # 6
    )
    findings = lint_rego(source)
    flagged = by_rule(findings, LINT_UNDEFINED_UNDER_NEGATION)
    assert len(flagged) == 1
    assert flagged[0].line == 5
    assert_undefined_trap(flagged[0])
    assert "not input.banned" in flagged[0].message


def test_relying_on_undefined_allow_as_deny_is_flagged():
    # No `default allow = false`: every non-matching request is "denied"
    # only because `allow` is undefined. Under OPA that is not a denial.
    source = (
        "package lokahi.policy\n"                       # 1
        "\n"                                            # 2
        'allow if { input.principal == "User::alice" }\n'   # 3
        'allow if { input.principal == "User::bob" }\n'     # 4
    )
    findings = lint_rego(source)
    flagged = by_rule(findings, LINT_MISSING_DEFAULT)
    assert len(flagged) == 1
    assert flagged[0].line == 3
    assert "relies on undefined" in flagged[0].message
    assert_undefined_trap(flagged[0])


# ----------------------------------------------------------------------
# Deny rules whose body may be undefined
# ----------------------------------------------------------------------

def test_deny_rule_whose_body_may_be_undefined_is_flagged():
    source = (
        "package lokahi.policy\n"                       # 1
        "default allow = false\n"                       # 2
        'allow if { input.action == "read_meter" }\n'   # 3
        "deny if { input.banned }\n"                    # 4
        'deny if { input.state != "approved" }\n'       # 5
        "deny[msg] if {\n"                              # 6
        '    input.user.clearance == "revoked"\n'       # 7
        '    msg := "clearance revoked"\n'              # 8
        "}\n"                                           # 9
    )
    findings = lint_rego(source)
    flagged = by_rule(findings, LINT_DENY_MAY_BE_UNDEFINED)
    assert [f.line for f in flagged] == [4, 5, 7]
    for finding in flagged:
        assert_undefined_trap(finding)
        assert "falls through" in finding.message


# ----------------------------------------------------------------------
# Shape, determinism, and input handling
# ----------------------------------------------------------------------

def test_findings_are_sorted_deterministic_and_serialisable():
    source = 'package p\nallow if { input.user.role == "admin" }\n'
    first = lint_rego(source)
    assert first == lint_rego(source)
    assert [(f.line, f.column, f.rule_id) for f in first] == sorted(
        (f.line, f.column, f.rule_id) for f in first)
    assert first  # missing-default + nested-reference on this source
    for finding in first:
        assert isinstance(finding, LintFinding)
        as_dict = finding.to_dict()
        assert as_dict["rule_id"] == finding.rule_id
        assert as_dict["line"] == finding.line
        json.dumps(as_dict)


def test_non_string_source_is_a_type_error():
    with pytest.raises(TypeError):
        lint_rego(None)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        lint_rego(b"package p\n")  # type: ignore[arg-type]


def test_empty_and_comment_only_sources_have_no_rule_findings():
    assert lint_rego("") == []
    assert lint_rego("# nothing but a comment\n") == []


def test_reexported_from_lint_module():
    assert lokahi_rego_lint.lint_rego is lint_rego
    assert lokahi_rego_lint.LintFinding is LintFinding
    assert lokahi_rego_lint.lint_rego_source is lint_rego


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def run_cli(*args, input_text=None):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "lokahi_rego_lint.py"),
         *args],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
        input=input_text)


def test_cli_clean_file_exits_zero(tmp_path):
    policy = tmp_path / "clean.rego"
    policy.write_text(CLEAN_REGO, encoding="utf-8")
    result = run_cli(str(policy))
    assert result.returncode == 0, result.stderr
    assert result.stdout == ""


def test_cli_dirty_file_exits_one_and_reports_location(tmp_path):
    policy = tmp_path / "dirty.rego"
    policy.write_text(
        'package lokahi.policy\nallow if { input.action == "read" }\n',
        encoding="utf-8")
    result = run_cli(str(policy))
    assert result.returncode == 1, result.stderr
    assert f"{policy}:2:1: LOK001 missing-default [warning]" in result.stdout
    assert "undefined is not a denial" in result.stdout
    assert "REFUSE" in result.stdout


def test_cli_json_format(tmp_path):
    policy = tmp_path / "dirty.rego"
    policy.write_text(
        'package lokahi.policy\nallow if { input.action == "read" }\n',
        encoding="utf-8")
    result = run_cli("--format", "json", str(policy))
    assert result.returncode == 1, result.stderr
    payload = json.loads(result.stdout)
    assert len(payload) == 1
    assert payload[0]["path"] == str(policy)
    assert payload[0]["rule_id"] == "LOK001"
    assert payload[0]["line"] == 2


def test_cli_reads_stdin_dash():
    dirty = 'package p\nallow if { input.action == "read" }\n'
    result = run_cli("-", input_text=dirty)
    assert result.returncode == 1, result.stderr
    assert result.stdout.startswith("-:2:")


def test_cli_missing_file_exits_two(tmp_path):
    result = run_cli(str(tmp_path / "nope.rego"))
    assert result.returncode == 2
    assert "cannot read" in result.stderr
