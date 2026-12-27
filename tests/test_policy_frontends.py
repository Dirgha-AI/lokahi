# -*- coding: utf-8 -*-
"""Cedar/Rego subset frontends: canonical Lokahi IR, forbid/deny precedence,
robot fail-closed semantics (T-163), and the proxy banner version (L2).

Run: python -m pytest tests/test_policy_frontends.py -q
"""
import json
import os
import re
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_policy_frontends import (  # noqa: E402
    evaluate_ir,
    parse_cedar_to_ir,
    parse_rego_to_ir,
)
import mcp_stdio_proxy as proxy  # noqa: E402

VERSION_RE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def declared_version() -> str:
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        return re.search(r'^version = "(' + VERSION_RE + r')"', handle.read(), re.M).group(1)


VALID_CEDAR = """
permit(principal, action == Action::"read_meter", resource)
  when { context.meter_id == "M-104" };
@id("no-valve-cutoff")
forbid(principal, action == Action::"cutoff_water_valve", resource);
permit(principal == User::"alice",
       action in [Action::"read_meter", Action::"read_usage"],
       resource == Meter::"M-104")
  unless { context.emergency == true };
"""

VALID_REGO = """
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


def assert_robot_refuses(ir, principal="User::alice", action="Action::read_meter",
                         resource="Meter::M-104", context=None):
    """The T-163 contract: one REFUSE rule, no surviving ALLOW, default REFUSE."""
    assert ir["default"] == "REFUSE"
    assert ir["fail_closed"] is True
    assert ir["errors"], ir
    assert ir["summary"] == {"ALLOW": 0, "REFUSE": 1, "errors": len(ir["errors"])}
    assert len(ir["rules"]) == 1
    rule = ir["rules"][0]
    assert rule["kind"] == "fail_closed"
    assert rule["verdict"] == "REFUSE" and rule["effect"] == "REFUSE"
    assert evaluate_ir(ir, principal=principal, action=action,
                       resource=resource, context=context or {}) == "REFUSE"
    json.dumps(ir)  # the IR must stay JSON-serialisable


# ----------------------------------------------------------------------
# Cedar: valid compilation
# ----------------------------------------------------------------------

def test_cedar_valid_compilation():
    ir = parse_cedar_to_ir(VALID_CEDAR)
    assert ir["format"] == "lokahi-rule-ir/1"
    assert ir["source_format"] == "cedar"
    assert ir["profile"] == "robot"
    assert ir["fail_closed"] is False
    assert ir["errors"] == []
    assert ir["summary"] == {"ALLOW": 2, "REFUSE": 1, "errors": 0}

    refuse, permit, unless_permit = ir["rules"]  # forbid first
    assert refuse["kind"] == "forbid" and refuse["verdict"] == "REFUSE"
    assert refuse["id"] == "cedar:no-valve-cutoff"
    assert refuse["action"] == {"operator": "==", "value": "Action::cutoff_water_valve"}

    assert permit["kind"] == "permit" and permit["verdict"] == "ALLOW"
    assert permit["principal"] == {"operator": "any", "value": None}
    assert permit["action"] == {"operator": "==", "value": "Action::read_meter"}
    assert permit["conditions"] == [
        {"operand": "context.meter_id", "operator": "==",
         "value": "M-104", "negated": False}]

    assert unless_permit["principal"] == {"operator": "==", "value": "User::alice"}
    assert unless_permit["action"]["operator"] == "in"
    assert unless_permit["conditions"][0]["negated"] is True


def test_cedar_forbid_takes_precedence_over_permit():
    ir = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource);'
        'forbid(principal, action == Action::"read_meter", resource)'
        '  when { context.meter_id == "M-104" };')
    assert ir["errors"] == []
    assert [r["kind"] for r in ir["rules"]] == ["forbid", "permit"]
    allowed = evaluate_ir(ir, principal="User::alice", action="Action::read_meter",
                          resource="Meter::M-104", context={"meter_id": "M-001"})
    refused = evaluate_ir(ir, principal="User::alice", action="Action::read_meter",
                          resource="Meter::M-104", context={"meter_id": "M-104"})
    assert allowed == "ALLOW"
    assert refused == "REFUSE"


def test_missing_operand_plus_unconditional_permit_is_indeterminate_both_profiles():
    # Regression (red-team blocker 2): a missing condition operand must
    # fail closed (INDETERMINATE), never be skipped in favour of a later
    # unconditional permit -- in both profiles.
    source = (
        'permit(principal, action == Action::"read_meter", resource)'
        ' when { context.clearance == "approved" };'
        "permit(principal, action == Action::\"read_meter\", resource);"
    )
    for profile in ("robot", "agent"):
        ir = parse_cedar_to_ir(source, profile=profile)
        assert ir["errors"] == [], ir
        verdict = evaluate_ir(
            ir, principal="User::alice", action="Action::read_meter",
            resource="Meter::M-104", context={})
        assert verdict == "INDETERMINATE", (profile, verdict)
        # With the attribute present and matching, the same policy allows.
        assert evaluate_ir(
            ir, principal="User::alice", action="Action::read_meter",
            resource="Meter::M-104",
            context={"clearance": "approved"}) == "ALLOW"


def test_malformed_condition_and_unknown_verdict_are_indeterminate():
    # Malformed conditions (non-mapping, missing operand, unknown
    # operator) and unknown verdicts poison evaluation to INDETERMINATE;
    # an unconditional ALLOW elsewhere must not win.
    unconditional_allow = {"verdict": "ALLOW"}
    bad_rules = [
        {"verdict": "ALLOW", "conditions": ["context.clearance == approved"]},
        {"verdict": "ALLOW", "conditions": [{"operator": "==", "value": "x"}]},
        {"verdict": "ALLOW", "conditions": [
            {"operand": "context.clearance", "operator": "~=", "value": "approved"}]},
        {"verdict": "PERMIT_MAYBE"},
        {"verdict": "ALLOW", "conditions": "context.clearance == approved"},
    ]
    for bad in bad_rules:
        ir = {"format": "lokahi-rule-ir/1", "rules": [bad, unconditional_allow]}
        assert evaluate_ir(ir, context={}) == "INDETERMINATE", bad
    # A non-mapping rule entry is likewise never skipped.
    ir = {"rules": ["not-a-rule", unconditional_allow]}
    assert evaluate_ir(ir, context={}) == "INDETERMINATE"


def test_cedar_default_is_refuse_when_nothing_matches():
    ir = parse_cedar_to_ir(VALID_CEDAR)
    verdict = evaluate_ir(ir, principal="User::mallory",
                          action="Action::drop_all_records",
                          resource="Meter::M-104", context={"meter_id": "M-104"})
    assert verdict == "REFUSE"


def test_cedar_in_condition_and_rego_not_condition():
    cedar = parse_cedar_to_ir(
        'permit(principal, action, resource)'
        ' when { context.clearance in ["approved", "supervisor"] };')
    assert cedar["errors"] == []
    assert evaluate_ir(cedar, context={"clearance": "approved"}) == "ALLOW"
    assert evaluate_ir(cedar, context={"clearance": "guest"}) == "REFUSE"

    rego = parse_rego_to_ir(
        "package lokahi\n"
        'allow if { input.action == "read_meter"\n'
        "             not input.emergency }\n")
    assert rego["errors"] == []
    assert evaluate_ir(rego, action="read_meter",
                       context={"input": {"emergency": False}}) == "ALLOW"
    assert evaluate_ir(rego, action="read_meter",
                       context={"input": {"emergency": True}}) == "REFUSE"


def test_cedar_is_deterministic():
    assert parse_cedar_to_ir(VALID_CEDAR) == parse_cedar_to_ir(VALID_CEDAR)


# ----------------------------------------------------------------------
# Cedar: malformed / erroring policies fail closed in the robot profile
# ----------------------------------------------------------------------

MALFORMED_CEDAR = [
    "",
    "   \n  ",
    "garbage",
    "permit(principal, action, resource)",  # missing ';'
    'permit(principal, action == Action::"read, resource);',  # unterminated string
    'permit(principal, action, resource) when { context.meter_id == };',
    "permit(principal, action, resource) when { context.velocity + 1 > 2 };",
    'permit(principal, action, resource) when { context.a == "x" || context.b == "y" };',
    "permit(principal, action, resource) when { context.fn(context.x) == true };",
    "permit(principal, action, resource) when { };",
    '@id("dup") permit(principal, action, resource); @id("dup") forbid(principal, action, resource);',
]


@pytest.mark.parametrize("source", MALFORMED_CEDAR)
def test_cedar_malformed_robot_fails_closed(source):
    assert_robot_refuses(parse_cedar_to_ir(source, profile="robot"))


def test_cedar_valid_then_malformed_robot_discards_the_valid_rule():
    # T-163: the broken statement must not be skipped while the earlier
    # permit survives -- the whole policy refuses.
    ir = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource);'
        "forbid(principal, action, resource) when { nonsense() };",
        profile="robot")
    assert_robot_refuses(ir)


def test_cedar_agent_profile_reports_errors_and_keeps_parsed_rules():
    ir = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource);'
        "forbid(principal, action, resource) when { nonsense() };",
        profile="agent")
    assert ir["fail_closed"] is False
    assert ir["errors"]
    assert [r["verdict"] for r in ir["rules"]] == ["ALLOW"]


def test_cedar_non_string_source_robot_refuses():
    assert_robot_refuses(parse_cedar_to_ir(None, profile="robot"))  # type: ignore[arg-type]
    assert_robot_refuses(parse_cedar_to_ir(42, profile="robot"))  # type: ignore[arg-type]


# ----------------------------------------------------------------------
# Rego: valid compilation
# ----------------------------------------------------------------------

def test_rego_valid_compilation():
    ir = parse_rego_to_ir(VALID_REGO)
    assert ir["source_format"] == "rego"
    assert ir["errors"] == []
    assert ir["summary"] == {"ALLOW": 1, "REFUSE": 1, "errors": 0}

    deny, allow = ir["rules"]  # deny first: deny takes precedence
    assert deny["kind"] == "deny" and deny["verdict"] == "REFUSE"
    assert deny["action"] == {"operator": "==", "value": "cutoff_water_valve"}

    assert allow["kind"] == "allow" and allow["verdict"] == "ALLOW"
    assert allow["principal"] == {"operator": "==", "value": "User::alice"}
    assert allow["action"] == {"operator": "==", "value": "read_meter"}
    assert allow["resource"] == {"operator": "==", "value": "Meter::M-104"}
    assert allow["detail"] == {"package": "lokahi.policy"}


def test_rego_allow_and_deny_evaluation():
    ir = parse_rego_to_ir(VALID_REGO)
    allowed = evaluate_ir(ir, principal="User::alice", action="read_meter",
                          resource="Meter::M-104")
    denied = evaluate_ir(ir, principal="User::alice", action="cutoff_water_valve",
                         resource="Meter::M-104")
    wrong_principal = evaluate_ir(ir, principal="User::mallory", action="read_meter",
                                  resource="Meter::M-104")
    default_refused = evaluate_ir(ir, principal="User::alice", action="drop_all_records",
                                  resource="Meter::M-104")
    assert allowed == "ALLOW"
    assert denied == "REFUSE"
    assert wrong_principal == "REFUSE"
    assert default_refused == "REFUSE"


def test_rego_deny_with_message_capture():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow = false\n"
        'deny[msg] if {\n'
        '    input.action == "cutoff_water_valve"\n'
        '    msg := "valve cutoff requires a quorum"\n'
        "}\n")
    assert ir["errors"] == []
    assert [r["verdict"] for r in ir["rules"]] == ["REFUSE"]


def test_rego_default_assign_operator_spelling():
    # Rego v1 writes `default allow := false`; it is the same statement.
    source = VALID_REGO.replace("default allow = false", "default allow := false")
    ir = parse_rego_to_ir(source)
    assert ir["errors"] == [], ir
    assert ir["summary"] == {"ALLOW": 1, "REFUSE": 1, "errors": 0}
    assert evaluate_ir(ir, principal="User::alice", action="read_meter",
                       resource="Meter::M-104") == "ALLOW"


def test_rego_default_deny_assign_still_refused():
    # Only the fail-closed default is supported, in either spelling.
    ir = parse_rego_to_ir(
        "package lokahi\ndefault deny := false\n"
        'allow if { input.action == "read" }')
    assert_robot_refuses(ir, action="read")


def test_rego_package_bracket_segments():
    ir = parse_rego_to_ir(
        'package policy["pr-check"]\n'
        "default allow = false\n"
        'allow if { input.action == "read" }\n')
    assert ir["errors"] == [], ir
    assert ir["rules"][0]["detail"] == {"package": "policy.pr-check"}
    assert evaluate_ir(ir, action="read") == "ALLOW"


def test_rego_import_alias_accepted():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "import data.lib.defaults as defaults\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read") == "ALLOW"


def test_rego_bracket_ref_operands():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input["action"] == "read_meter"\n'
        '           input["user"].role == "crew" }\n')
    assert ir["errors"] == [], ir
    allow = ir["rules"][0]
    assert allow["action"] == {"operator": "==", "value": "read_meter"}
    assert {c["operand"] for c in allow["conditions"]} == {
        "input.action", "input.user.role"}
    assert evaluate_ir(ir, action="read_meter",
                       context={"input": {"user": {"role": "crew"}}}) == "ALLOW"
    assert evaluate_ir(ir, action="read_meter",
                       context={"input": {"user": {"role": "guest"}}}) == "REFUSE"


def test_rego_bracket_ref_non_identifier_segment_refused():
    # A quoted segment that is not a plain identifier cannot be a dotted
    # operand; the condition must refuse, never guess.
    ir = parse_rego_to_ir(
        "package lokahi\n"
        'allow if { input["x-y"] == "a" }\n')
    assert_robot_refuses(ir, action="read")


def test_rego_deny_contains_message_capture():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read_meter" }\n'
        "deny contains msg if {\n"
        '    input.action == "cutoff_water_valve"\n'
        '    msg := "valve cutoff requires a quorum"\n'
        "}\n")
    assert ir["errors"] == [], ir
    assert [r["kind"] for r in ir["rules"]] == ["deny", "allow"]
    assert evaluate_ir(ir, action="cutoff_water_valve") == "REFUSE"


def test_rego_deny_contains_literal_one_liner_eval_and_missing_operand():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow := false\n"
        'allow if { input.action == "read" }\n'
        'deny contains "under 18" if input.age < 18\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read",
                       context={"input": {"age": 30}}) == "ALLOW"
    assert evaluate_ir(ir, action="read",
                       context={"input": {"age": 10}}) == "REFUSE"
    # Missing operand on the deny condition is indeterminate, never a
    # silent fall-through to the allow rule (fail closed).
    assert evaluate_ir(ir, action="read", context={"input": {}}) == "INDETERMINATE"


def test_rego_one_liner_allow_rule():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow := false\n"
        'allow if input.role == "admin"\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, context={"input": {"role": "admin"}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {"role": "guest"}}) == "REFUSE"


def test_rego_deny_contains_template_element_supported():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.tool == "read" }\n'
        'deny contains $"tool {input.tool} denied" if { input.tool == "x" }\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, context={"input": {"tool": "read"}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {"tool": "x"}}) == "REFUSE"


def test_rego_allow_contains_head_refused():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        'allow contains msg if { input.action == "read"\n'
        '                      msg := "ok" }\n')
    assert_robot_refuses(ir, action="read")


def test_rego_raw_string_with_quote_is_refused_cleanly_not_internal_error():
    # A backtick raw string containing a double quote must not wedge the
    # lexer into one whole-file internal error: the offending statement
    # refuses like any other unsupported construct, fail-closed.
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n'
        'helper if { input.action == sprintf(`%s[^"]`, [input.x]) }\n')
    assert_robot_refuses(ir, action="read")
    assert all("unparseable Rego policy" not in e["message"] for e in ir["errors"])


def test_rego_is_deterministic():
    assert parse_rego_to_ir(VALID_REGO) == parse_rego_to_ir(VALID_REGO)


# ----------------------------------------------------------------------
# Rego: malformed / erroring policies fail closed in the robot profile
# ----------------------------------------------------------------------

MALFORMED_REGO = [
    "",
    'allow if { input.action == "read_meter" }',  # missing package
    "package lokahi\ndefault allow = true\nallow if { input.action == \"read\" }",
    'package lokahi\nallow if { count(input.roles) == input.min_roles }',
    'package lokahi\nallow if { input.action == data.actions.read }',
    'package lokahi\nallow if {}',
    'package lokahi\nallow if { input.velocity + 1 > 2 }',
    "package lokahi\ngarbage statement here",
    'package lokahi\nallow = false if { input.action == "read" }',
]


@pytest.mark.parametrize("source", MALFORMED_REGO)
def test_rego_malformed_robot_fails_closed(source):
    assert_robot_refuses(parse_rego_to_ir(source, profile="robot"),
                         action="read_meter")


def test_rego_valid_then_malformed_robot_discards_the_valid_rule():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read_meter" }\n'
        'deny if { input.velocity + 1 > 2 }\n',
        profile="robot")
    assert_robot_refuses(ir, action="read_meter")


def test_rego_agent_profile_reports_errors_and_keeps_parsed_rules():
    ir = parse_rego_to_ir(
        "package lokahi\n"
        'allow if { input.action == "read_meter" }\n'
        'deny if { input.velocity + 1 > 2 }\n',
        profile="agent")
    assert ir["fail_closed"] is False
    assert ir["errors"]
    assert [r["verdict"] for r in ir["rules"]] == ["ALLOW"]


def test_rego_non_string_source_robot_refuses():
    assert_robot_refuses(parse_rego_to_ir(None, profile="robot"),  # type: ignore[arg-type]
                         action="read_meter")


def test_invalid_profile_is_a_programmer_error():
    with pytest.raises(ValueError):
        parse_cedar_to_ir(VALID_CEDAR, profile="drone")
    with pytest.raises(ValueError):
        parse_rego_to_ir(VALID_REGO, profile="")


# ----------------------------------------------------------------------
# Proxy banner version (L2) and console encoding (F6)
# ----------------------------------------------------------------------

def test_proxy_version_matches_pyproject():
    version = declared_version()
    assert proxy.LOKAHI_VERSION == version
    assert proxy.__version__ == version


def test_proxy_source_has_no_hardcoded_banner_version():
    with open(os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"), encoding="utf-8") as handle:
        source = handle.read()
    assert "Lokahi v1.0.0" not in source
    assert 'importlib.metadata.version("lokahi")' in source
    assert 'reconfigure(encoding="utf-8", errors="replace")' in source


def run_proxy(*args):
    return subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"), *args],
        capture_output=True, text=True, encoding="utf-8", cwd=ROOT, timeout=120)


def test_proxy_version_flag_prints_the_declared_version():
    result = run_proxy("--version")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"Lokahi v{declared_version()}"


def test_proxy_self_test_banner_prints_the_declared_version():
    result = run_proxy("--self-test")
    assert result.returncode == 0, result.stderr
    assert f"Lokahi v{declared_version()} -" in result.stdout
    assert "10/10 passed" in result.stdout


# ----------------------------------------------------------------------
# Onboarding docs (L1/L3, agent-docs layout)
# ----------------------------------------------------------------------

def test_quickstart_puts_stdlib_self_test_first_and_extras_second():
    with open(os.path.join(ROOT, "docs", "QUICKSTART.md"), encoding="utf-8") as handle:
        text = handle.read()
    self_test_at = text.index("tools/mcp_stdio_proxy.py --self-test")
    version_at = text.index("lokahi --version")
    extras_at = text.index('pip install "cryptography>=42.0" "wasmtime>=15.0"')
    assert self_test_at < extras_at
    assert version_at < extras_at
    assert "for signing and WASM preflight" in text
    assert "evaluate_ir" in text  # the allow/refuse demo


def test_quickstart_demo_is_six_lines_and_runs():
    import contextlib
    import io

    with open(os.path.join(ROOT, "docs", "QUICKSTART.md"), encoding="utf-8") as handle:
        lines = handle.read().splitlines()
    start = next(i for i, line in enumerate(lines) if line.startswith("PYTHONPATH=tools"))
    block = []
    for line in lines[start:]:
        block.append(line)
        if line == "PY":
            break
    assert len(block) == 6  # the documented allow/refuse demo is six lines
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        exec(compile("\n".join(block[1:-1]), "<quickstart-demo>", "exec"), {})  # noqa: S102
    assert buffer.getvalue().splitlines() == ["ALLOW", "REFUSE"]


def test_agent_docs_exist_without_volatile_counts():
    with open(os.path.join(ROOT, "llms.txt"), encoding="utf-8") as handle:
        llms = handle.read()
    assert "What is not built" in llms
    assert not re.search(r"\b\d+/\d+ (tests|passed)\b", llms)

    with open(os.path.join(ROOT, "AGENTS.md"), encoding="utf-8") as handle:
        agents = handle.read().splitlines()
    assert 0 < len(agents) <= 150
