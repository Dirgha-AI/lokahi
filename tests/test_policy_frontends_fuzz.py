# -*- coding: utf-8 -*-
"""Property-based fuzz tests for the Cedar/Rego frontends and rule evaluation.

Pins the contracts the conformance fuzz campaign asserts (targets
``policy_cedar``, ``policy_rego``, ``policy_eval``): parsing arbitrary text
never raises and is deterministic, the robot profile returns only the
fail-closed REFUSE IR when there is any error, evaluation never raises on a
malformed IR or request, and an ALLOW is never returned past a matching
REFUSE rule, a malformed rule or a non-mapping context.

Run: python -m pytest tests/test_policy_frontends_fuzz.py -q
"""
import copy
import os
import sys
from collections.abc import Mapping

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_policy_frontends as pf  # noqa: E402
from lokahi_policy_frontends import (  # noqa: E402
    ALLOW,
    INDETERMINATE,
    REFUSE,
    evaluate_ir,
    evaluate_ir_explain,
    lint_rego,
    parse_cedar_to_ir,
    parse_rego_to_ir,
)

CEDAR_SEED = """
permit(
  principal in [User::"alice", User::"bob"],
  action in [Action::"read_meter", Action::"acknowledge_alert"],
  resource
)
when { context.region == "eu" && context.level >= 2 };

forbid(
  principal,
  action == Action::"cutoff_water_valve",
  resource
);
"""

REGO_SEED = """
package lokahi.policy

default allow = false

allow if {
    input.action == "read_meter"
    input.principal.role in {"chair", "member"}
}

deny if {
    input.action == "cutoff_water_valve"
}
"""

SETTINGS = settings(max_examples=150, deadline=None,
                    suppress_health_check=[HealthCheck.too_slow])

FRAGMENTS = [
    "permit(", "forbid(", "principal", "action", "resource", "when", "unless",
    "context.region", "==", "!=", "in", "[", "]", "{", "}", "(", ")", ";", ",",
    "@id(", '"', "User::", "Action::", "alice", "true", "false", "&&", "||", "!",
    "package", "default allow = false", "allow if", "deny if", "allow := ",
    "input.", "not ", "some ", "every ", "count(", "startswith(", "regex.match(",
    "#", "//", "/*", "*/", "\n", "\x00", "\ud800", "1e999", "10", "-1", "null",
]
TEXT = st.one_of(
    st.text(max_size=120),
    st.lists(st.sampled_from(FRAGMENTS), max_size=40).map(" ".join),
)


def assert_ir_contract(ir, source_format, profile):
    assert isinstance(ir, dict)
    assert ir["source_format"] == source_format
    assert ir["profile"] == profile
    assert ir["default"] == REFUSE
    assert isinstance(ir["rules"], list) and isinstance(ir["errors"], list)
    assert isinstance(ir["summary"], dict)
    if ir["errors"] and profile == "robot":
        assert ir["fail_closed"] is True
        assert len(ir["rules"]) == 1
        rule = ir["rules"][0]
        assert rule["verdict"] == REFUSE and rule["kind"] == "fail_closed"
    for rule in ir["rules"]:
        assert rule["verdict"] in (ALLOW, REFUSE)
        assert isinstance(rule["conditions"], list)
        assert all(isinstance(condition, dict) for condition in rule["conditions"])


@pytest.mark.parametrize("source", [None, 42, 1.5, True, [], {}, b"permit(", ("a",)])
def test_non_string_source_fails_closed(source):
    for parse, source_format in ((parse_cedar_to_ir, "cedar"), (parse_rego_to_ir, "rego")):
        for profile in ("robot", "agent"):
            ir = parse(source, profile=profile)
            assert_ir_contract(ir, source_format, profile)
            assert ir["errors"]


@given(source=TEXT)
@SETTINGS
def test_parse_cedar_never_raises_and_fails_closed(source):
    for profile in ("robot", "agent"):
        ir = parse_cedar_to_ir(source, profile=profile)
        assert_ir_contract(ir, "cedar", profile)
        assert parse_cedar_to_ir(source, profile=profile) == ir


@given(source=TEXT)
@SETTINGS
def test_parse_rego_never_raises_and_fails_closed(source):
    for profile in ("robot", "agent"):
        ir = parse_rego_to_ir(source, profile=profile)
        assert_ir_contract(ir, "rego", profile)
        assert parse_rego_to_ir(source, profile=profile) == ir
    findings = lint_rego(source)
    assert isinstance(findings, list)
    for finding in findings:
        assert finding.rule_id in ("LOK001", "LOK002", "LOK003", "LOK004")
        assert isinstance(finding.to_dict(), dict)


SCALARS = (st.none() | st.booleans() | st.integers(-5, 5)
           | st.floats(allow_nan=True, allow_infinity=True) | st.text(max_size=8))
JSON_VALUES = st.recursive(
    SCALARS,
    lambda children: (st.lists(children, max_size=3)
                      | st.dictionaries(st.sampled_from(["a", "b", "region", "level", "x"]),
                                        children, max_size=3)),
    max_leaves=10,
)
CONDITION = st.fixed_dictionaries(
    {
        "operand": st.sampled_from(["context.region", "input.action", "principal",
                                    "context.level", "x", "", "context.a.b"]),
        "operator": st.sampled_from(["==", "!=", "in", "contains", "startswith",
                                     "matches", "count_ge", "<", ">=", None, 1]),
        "value": JSON_VALUES,
    },
    optional={"negated": st.booleans()},
)
RULE = st.fixed_dictionaries(
    {
        "id": st.text(max_size=6),
        "verdict": st.sampled_from(["ALLOW", "REFUSE", "MAYBE", None]),
        "principal": JSON_VALUES,
        "action": JSON_VALUES,
        "resource": JSON_VALUES,
        "conditions": st.one_of(st.lists(CONDITION, max_size=3),
                                st.sampled_from([None, 0, False, "", {}])),
    },
    optional={"effect": st.sampled_from(["ALLOW", "REFUSE"])},
)
IR_DOC = st.one_of(
    JSON_VALUES,
    st.fixed_dictionaries({
        "format": st.just("lokahi-rule-ir/1"),
        "default": st.just("REFUSE"),
        "rules": st.lists(RULE, max_size=4),
    }),
)
REQUEST = st.fixed_dictionaries({
    "principal": JSON_VALUES,
    "action": JSON_VALUES,
    "resource": JSON_VALUES,
    "context": st.one_of(
        JSON_VALUES,
        st.dictionaries(st.sampled_from(["region", "level", "action", "principal",
                                         "resource", "input"]), JSON_VALUES, max_size=4),
    ),
})


@given(ir=IR_DOC, request=REQUEST)
@SETTINGS
def test_evaluate_ir_never_raises_and_fails_closed(ir, request):
    kwargs = {key: request[key] for key in ("principal", "action", "resource", "context")}
    explain = evaluate_ir_explain(ir, **kwargs)
    verdict = explain["verdict"]
    assert verdict in (ALLOW, REFUSE, INDETERMINATE)
    assert isinstance(explain["malformed"], bool)
    assert isinstance(explain["matched_allow"], list)
    assert isinstance(explain["matched_refuse"], list)
    assert isinstance(explain["indeterminate"], list)
    assert evaluate_ir(ir, **kwargs) == verdict
    if explain["matched_refuse"]:
        assert verdict == REFUSE
    if explain["malformed"]:
        assert verdict == INDETERMINATE
    if verdict == ALLOW:
        assert explain["matched_allow"]
        assert not explain["indeterminate"] and not explain["malformed"]
        assert not explain["matched_refuse"]
    context = request["context"]
    if context is not None and not isinstance(context, Mapping):
        assert verdict == INDETERMINATE and explain["malformed"] is True


def test_non_mapping_context_is_indeterminate_not_a_crash():
    ir = parse_cedar_to_ir(CEDAR_SEED)
    kwargs = {"principal": 'User::"alice"', "action": 'Action::"read_meter"',
              "resource": 'Meter::"M-1"'}
    assert evaluate_ir(ir, context={"region": "eu", "level": 2}, **kwargs) == ALLOW
    for context in ([1], 5, "ctx", 1.5, True, ("a", 1)):
        explain = evaluate_ir_explain(ir, context=context, **kwargs)
        assert explain["verdict"] == INDETERMINATE
        assert explain["malformed"] is True
        assert evaluate_ir(ir, context=context, **kwargs) == INDETERMINATE


def test_unhashable_condition_operator_is_indeterminate_not_a_crash():
    ir = parse_cedar_to_ir(CEDAR_SEED)
    kwargs = {"principal": 'User::"alice"', "action": 'Action::"read_meter"',
              "resource": 'Meter::"M-1"', "context": {"region": "eu", "level": 2}}
    for operator in ([1, 2], {"op": "=="}, ["=="], {"x": 1}):
        mutated = copy.deepcopy(ir)
        for rule in mutated["rules"]:
            for condition in rule["conditions"]:
                condition["operator"] = operator
        explain = evaluate_ir_explain(mutated, **kwargs)
        assert explain["verdict"] == INDETERMINATE
        assert explain["malformed"] is True
        assert evaluate_ir(mutated, **kwargs) == INDETERMINATE
    values = {"principal": None, "action": None, "resource": None,
              "input": {}, "context": {"region": "eu"}}
    for operator in ([1, 2], {"op": "=="}):
        condition = {"operand": "context.region", "operator": operator, "value": "eu"}
        assert pf._condition_matches(condition, values) is None


def test_falsey_non_sequence_conditions_are_malformed_not_unconditional():
    def doc(conditions):
        return {"format": "lokahi-rule-ir/1", "default": REFUSE, "rules": [{
            "id": "allow-all", "verdict": ALLOW, "principal": {"operator": "any"},
            "action": {"operator": "any"}, "resource": {"operator": "any"},
            "conditions": conditions}]}

    for conditions in (0, False, "", {}, 1):
        explain = evaluate_ir_explain(doc(conditions), context={})
        assert explain["verdict"] == INDETERMINATE and explain["malformed"] is True
        assert evaluate_ir(doc(conditions), context={}) == INDETERMINATE
    for conditions in (None, []):
        assert evaluate_ir(doc(conditions), context={}) == ALLOW


def test_robot_profile_discards_allow_rules_on_any_parse_error():
    broken = CEDAR_SEED + "\npermit(principal, action, resource) when { context.x == };\n"
    ir = parse_cedar_to_ir(broken, profile="robot")
    assert ir["errors"] and ir["fail_closed"] is True
    assert [rule["verdict"] for rule in ir["rules"]] == [REFUSE]
    assert evaluate_ir(ir, principal='User::"alice"', action='Action::"read_meter"',
                       resource='Meter::"M-1"', context={"region": "eu", "level": 2}) == REFUSE
    agent_ir = parse_cedar_to_ir(broken, profile="agent")
    assert agent_ir["errors"] and agent_ir["fail_closed"] is False
    assert any(rule["verdict"] == ALLOW for rule in agent_ir["rules"])
