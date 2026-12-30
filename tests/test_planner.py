# -*- coding: utf-8 -*-
"""Query planner tests (Cerbos PlanResources gap 1).

Covers the equivalence contract from lokahi_planner's docstring:
exact plans match exactly the resources ``evaluate_ir`` ALLOWs
(soundness *and* completeness) over a generated corpus -- including
missing attributes, which evaluate turns INDETERMINATE -- and everything
outside the exactly-representable subset residuals to a
``requires_evaluation`` marker that matches nothing and cannot render
to SQL. SQL rendering is exercised against a real sqlite3 database and
must stay parameterised (injection-safe).

Run: python -m pytest tests/test_planner.py -q
"""
import itertools
import json
import os
import socket
import sqlite3
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_planner import (  # noqa: E402
    PLAN_PATH,
    PlannerError,
    KIND_ALLOW_ALL,
    KIND_DENY_ALL,
    KIND_FILTER,
    KIND_REQUIRES_EVALUATION,
    parse_plan_request,
    plan_resources,
)
from lokahi_policy_frontends import (  # noqa: E402
    evaluate_ir,
    parse_cedar_to_ir,
    parse_rego_to_ir,
)
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

ANY = {"operator": "any", "value": None}
READ = {"operator": "==", "value": "Action::read_meter"}
ALICE = "User::alice"
_MISSING = object()


def cond(operand, operator, value, negated=False):
    return {"operand": operand, "operator": operator,
            "value": value, "negated": negated}


def rule(rule_id, verdict, conditions=(), principal=ANY, action=ANY, resource=ANY):
    return {
        "id": rule_id, "kind": "permit" if verdict == "ALLOW" else "forbid",
        "effect": verdict, "verdict": verdict,
        "principal": principal, "action": action, "resource": resource,
        "conditions": list(conditions), "source_format": "test", "index": 0,
    }


def ir_of(*rules):
    return {"format": "lokahi-rule-ir/1", "rules": list(rules)}


def bridge_evaluate(ir, candidate, principal, action, *, resource_mode="id",
                    extra_context=None):
    """Evaluate one candidate the documented planner way: attributes are
    visible as context./input./input.resource. attributes, and (in
    "mapping" mode, for any-resource-scope policies) as resource.
    attributes too."""
    attrs = {k: v for k, v in candidate.items() if k != "id"}
    resource_map = dict(attrs)
    resource_map["id"] = candidate.get("id")
    context = dict(extra_context or {})
    context.update(attrs)
    context["input"] = {**attrs, "resource": dict(resource_map)}
    context["resource"] = dict(resource_map)
    supplied = candidate.get("id") if resource_mode == "id" else resource_map
    return evaluate_ir(ir, principal=principal, action=action,
                       resource=supplied, context=context)


# ----------------------------------------------------------------------
# Generated candidate corpus
# ----------------------------------------------------------------------

def candidate_corpus():
    regions = ["eu", "us", "apac", _MISSING]
    # Typed domain (see planner docstring): a present level is an int;
    # wrong-typed present values are outside the planning domain, as
    # typed DB columns guarantee. Missing is included per field.
    levels = [1, 5, 10, _MISSING]
    blockeds = [True, False, 1, _MISSING]
    emergencies = [True, False]
    tag_sets = [[], ["cards"], ["cards", "pin"]]
    ids = ["Meter::M-104", "Meter::M-999"]
    for region, level, blocked, emergency, tags, rid in itertools.product(
            regions, levels, blockeds, emergencies, tag_sets, ids):
        candidate = {"id": rid, "type": "Meter", "tags": list(tags)}
        if region is not _MISSING:
            candidate["region"] = region
        if level is not _MISSING:
            candidate["level"] = level
        if blocked is not _MISSING:
            candidate["blocked"] = blocked
        candidate["emergency"] = emergency
        yield candidate


CORPUS_POLICIES = [
    ("eq", ir_of(rule("a1", "ALLOW", [cond("context.region", "==", "eu")], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("numeric-and", ir_of(rule("a1", "ALLOW", [
        cond("context.level", ">=", 5), cond("input.level", "<", 10)], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("in", ir_of(rule("a1", "ALLOW", [cond("context.region", "in", ["eu", "us"])], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("contains", ir_of(rule("a1", "ALLOW", [cond("input.tags", "contains", "cards")], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("refuse-veto", ir_of(
        rule("d1", "REFUSE", [cond("context.blocked", "==", True)], action=READ),
        rule("a1", "ALLOW", [cond("context.region", "==", "eu")], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("or-allows", ir_of(
        rule("a1", "ALLOW", [cond("context.region", "==", "eu")], action=READ),
        rule("a2", "ALLOW", [cond("context.level", ">=", 10)], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("unless-and-ne", ir_of(rule("a1", "ALLOW", [
        cond("context.emergency", "==", True, negated=True),
        cond("context.region", "!=", "us")], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("resource-scope", ir_of(rule("a1", "ALLOW", [cond("context.region", "==", "eu")],
                                  action=READ,
                                  resource={"operator": "==", "value": "Meter::M-104"})),
     ALICE, "Action::read_meter", "Meter", "id", None),
    ("resource-dot", ir_of(rule("a1", "ALLOW", [
        cond("resource.region", "==", "eu"), cond("resource.level", ">=", 5)], action=READ)),
     ALICE, "Action::read_meter", "Meter", "mapping", None),
    ("folded-principal", ir_of(rule("a1", "ALLOW", [
        cond("principal.dept", "==", "eng"), cond("context.region", "==", "eu")], action=READ)),
     {"id": "User::alice", "dept": "eng"}, "Action::read_meter", "Meter", "id", None),
    ("folded-context", ir_of(rule("a1", "ALLOW", [
        cond("context.maintenance", "==", True, negated=True),
        cond("context.region", "==", "eu")], action=READ)),
     ALICE, "Action::read_meter", "Meter", "id", {"maintenance": False}),
    ("other-action-denies", ir_of(rule("a1", "ALLOW", [cond("context.region", "==", "eu")],
                                       action={"operator": "==", "value": "Action::delete"})),
     ALICE, "Action::read_meter", "Meter", "id", None),
]


# ----------------------------------------------------------------------
# Exact plans: equivalence with evaluate_ir
# ----------------------------------------------------------------------

def test_simple_attribute_condition_exact_filter():
    ir = ir_of(rule("a1", "ALLOW", [cond("context.region", "==", "eu")], action=READ))
    plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_FILTER
    assert plan.filter == {
        "op": "and",
        "args": [
            {"op": "eq", "field": "region", "value": "eu"},
            {"op": "exists", "field": "region"},
        ],
    }
    assert plan.matches({"id": "Meter::M-1", "region": "eu"})
    assert not plan.matches({"id": "Meter::M-1", "region": "us"})
    assert not plan.matches({"id": "Meter::M-1"})  # missing -> indeterminate there
    json.dumps(plan.to_json())


def test_unconditional_allow_and_deny():
    allow_ir = ir_of(rule("a1", "ALLOW", [], action=READ))
    plan = plan_resources(allow_ir, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_ALLOW_ALL
    assert plan.is_unconditional_allow
    assert plan.filter == {"op": "true"}
    assert plan.matches({})
    assert plan.matches({"id": "Meter::M-1", "anything": 1})
    assert plan.to_sql_where() == ("1 = 1", [])

    deny_ir = ir_of(rule("d1", "REFUSE", [], action=READ),
                    rule("a1", "ALLOW", [], action=READ))
    plan = plan_resources(deny_ir, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_DENY_ALL
    assert not plan.matches({"id": "Meter::M-1"})
    assert plan.to_sql_where() == ("1 = 0", [])

    empty = plan_resources(ir_of(), ALICE, "Meter", "Action::read_meter")
    assert empty.kind == KIND_DENY_ALL
    json.dumps(empty.to_json())


def test_plan_matches_evaluate_over_generated_corpus():
    corpus = list(candidate_corpus())
    assert len(corpus) > 500
    for name, ir, principal, action, rtype, mode, extra in CORPUS_POLICIES:
        plan = plan_resources(ir, principal, rtype, action, context=extra)
        assert plan.kind in (KIND_ALLOW_ALL, KIND_DENY_ALL, KIND_FILTER), (name, plan.to_json())
        for candidate in corpus:
            verdict = bridge_evaluate(ir, candidate, principal, action,
                                      resource_mode=mode, extra_context=extra)
            matched = plan.matches(candidate)
            # Completeness: never exclude what evaluate ALLOWs.
            # Soundness: never match what evaluate does not ALLOW
            # (REFUSE-by-rule, default REFUSE, or INDETERMINATE alike).
            assert matched == (verdict == "ALLOW"), (
                f"policy={name} candidate={candidate} verdict={verdict} "
                f"plan={plan.to_json()}"
            )


def test_resource_scope_matches_bare_id_candidate():
    ir = ir_of(rule("a1", "ALLOW", [],
                    resource={"operator": "in", "value": ["Meter::M-104", "Other::X-1"]}))
    plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_FILTER
    assert plan.matches("Meter::M-104")
    assert not plan.matches("Meter::M-999")
    assert not plan.matches({"region": "eu"})  # no id -> scope cannot match


def test_folded_false_condition_drops_rule():
    ir = ir_of(rule("a1", "ALLOW", [
        cond("principal.dept", "==", "ops"), cond("context.region", "==", "eu")]))
    plan = plan_resources(ir, {"id": "User::alice", "dept": "eng"}, "Meter", "Action::read")
    assert plan.kind == KIND_DENY_ALL


def test_frontend_ir_plans_and_matches():
    cedar = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource) '
        'when { context.meter_id == "M-104" && context.level >= 2 };')
    assert cedar["errors"] == []
    plan = plan_resources(cedar, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_FILTER
    for candidate in ({"id": "Meter::M-1", "meter_id": "M-104", "level": 3},
                      {"id": "Meter::M-1", "meter_id": "M-104", "level": 1},
                      {"id": "Meter::M-1", "meter_id": "M-9", "level": 3},
                      {"id": "Meter::M-1", "level": 3}):
        verdict = bridge_evaluate(cedar, candidate, ALICE, "Action::read_meter")
        assert plan.matches(candidate) == (verdict == "ALLOW"), candidate

    rego = parse_rego_to_ir("""
package lokahi.policy
default allow = false
allow if {
    input.action == "Action::read_meter"
    input.region == "eu"
}
""")
    assert rego["errors"] == []
    plan = plan_resources(rego, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_FILTER
    assert {"op": "eq", "field": "region", "value": "eu"} in plan.filter["args"]
    for candidate in ({"id": "Meter::M-1", "region": "eu"},
                      {"id": "Meter::M-1", "region": "us"},
                      {"id": "Meter::M-1"}):
        verdict = bridge_evaluate(rego, candidate, ALICE, "Action::read_meter")
        assert plan.matches(candidate) == (verdict == "ALLOW"), candidate


# ----------------------------------------------------------------------
# Residuals: unsupported shapes error closed, never over-match
# ----------------------------------------------------------------------

RESIDUAL_POLICIES = [
    ("principal-attr-unknown", ir_of(rule("a1", "ALLOW", [
        cond("principal.role", "==", "eng")])), ALICE),
    ("data-reference", ir_of(rule("a1", "ALLOW", [
        cond("data.secrets.region", "==", "eu")])), ALICE),
    ("unknown-operator", ir_of(rule("a1", "ALLOW", [
        cond("context.region", "matches", "eu")])), ALICE),
    ("dict-literal", ir_of(rule("a1", "ALLOW", [
        cond("context.region", "==", {"x": 1})])), ALICE),
    ("bad-path", ir_of(rule("a1", "ALLOW", [
        cond("context.bad-name", "==", "eu")])), ALICE),
    ("unknown-scope-op", ir_of(rule("a1", "ALLOW", [], principal={
        "operator": "matches", "value": "User::alice"})), ALICE),
    ("malformed-rule", {"rules": [{"id": "x", "verdict": "MAYBE"}]}, ALICE),
    ("not-an-object", ["nonsense"], ALICE),
]


@pytest.mark.parametrize("name,ir,principal", RESIDUAL_POLICIES,
                         ids=[p[0] for p in RESIDUAL_POLICIES])
def test_unsupported_conditions_residual_requires_evaluation(name, ir, principal):
    plan = plan_resources(ir, principal, "Meter", "Action::read_meter")
    assert plan.kind == KIND_REQUIRES_EVALUATION, (name, plan.to_json())
    assert plan.requires_evaluation
    assert plan.residual["op"] == "requires_evaluation"
    assert plan.filter["op"] == "requires_evaluation"
    assert plan.reason and plan.detail
    # Errors closed: a residual matches nothing, over no candidate.
    for candidate in itertools.islice(candidate_corpus(), 25):
        assert not plan.matches(candidate)
    with pytest.raises(PlannerError):
        plan.to_sql_where()
    document = plan.to_json()
    assert document["requires_evaluation"] is True
    json.dumps(document)


def test_residual_refuse_rule_also_errors_closed():
    # An unplannable REFUSE condition must not be silently dropped
    # (dropping it would over-match everything the refuse covers).
    ir = ir_of(
        rule("d1", "REFUSE", [cond("context.clock", ">", "2026-01-01")]),
        rule("a1", "ALLOW", []),
    )
    # context.clock is a per-resource path in this bridge, so use a
    # genuinely unplannable operand for the refuse side:
    ir["rules"][0]["conditions"] = [cond("principal.clearance", ">=", 3)]
    plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_REQUIRES_EVALUATION
    assert not plan.matches({"id": "Meter::M-1"})


EXTENDED_CONDITION_CASES = [
    ("startswith", "context.path", "/api/"),
    ("endswith", "context.path", ".json"),
    ("str_contains", "context.path", "public"),
    ("matches", "context.path", "^/api/"),
    ("count_eq", "input.tags", 1),
    ("count_ne", "input.tags", 1),
    ("count_lt", "input.tags", 1),
    ("count_le", "input.tags", 1),
    ("count_gt", "input.tags", 1),
    ("count_ge", "input.tags", 1),
]


@pytest.mark.parametrize("operator,operand,value", EXTENDED_CONDITION_CASES,
                         ids=[c[0] for c in EXTENDED_CONDITION_CASES])
@pytest.mark.parametrize("negated", [False, True], ids=["positive", "negated"])
def test_extended_operators_on_resource_residual_requires_evaluation(
        operator, operand, value, negated):
    ir = ir_of(rule("a1", "ALLOW", [
        cond(operand, operator, value, negated=negated)], action=READ))
    plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
    assert plan.kind == KIND_REQUIRES_EVALUATION, plan.to_json()
    assert plan.reason == "unsupported_operator"
    assert operator in plan.detail
    assert plan.residual["op"] == "requires_evaluation"
    for candidate in itertools.islice(candidate_corpus(), 25):
        assert not plan.matches(candidate)
    with pytest.raises(PlannerError):
        plan.to_sql_where()


STRING_EXTENDED_OPS = ("startswith", "endswith", "str_contains", "matches")
COUNT_EXTENDED_OPS = (
    "count_eq", "count_ne", "count_lt", "count_le", "count_gt", "count_ge",
)
REGEX_LITERALS = ("^/api/", r"\.json$", "public", "[ab]+", "/(?:a|b)/", "")


def test_string_extended_operator_folded_plan_equivalent_property():
    actuals = ("", "a", "/api/x.json", "/api/public.json",
               "/admin/secret.txt", "b", "/api/", "xabba")
    literals = ("", "/api/", "a", ".json", "public", "b", "x")
    for operator in STRING_EXTENDED_OPS:
        expected_values = REGEX_LITERALS if operator == "matches" else literals
        for actual, expected, negated in itertools.product(
                actuals, expected_values, (False, True)):
            ir = ir_of(rule("a1", "ALLOW", [
                cond("context.path", operator, expected,
                     negated=negated)], action=READ))
            candidate = {"id": "Meter::M-1", "type": "Meter", "path": actual}
            plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter",
                                  context={"path": actual})
            verdict = bridge_evaluate(ir, candidate, ALICE, "Action::read_meter")
            assert plan.kind in (KIND_ALLOW_ALL, KIND_DENY_ALL), plan.to_json()
            assert plan.matches(candidate) == (verdict == "ALLOW"), (
                operator, actual, expected, negated, verdict, plan.to_json())


def test_count_extended_operator_folded_plan_equivalent_property():
    items_values = (
        [], ["a"], ["a", "b"], ["a", "b", "c", "d"],
        "", "abc", "abcde", {"a": 1}, {"a": 1, "b": 2},
    )
    for operator, items, expected, negated in itertools.product(
            COUNT_EXTENDED_OPS, items_values, range(6), (False, True)):
        ir = ir_of(rule("a1", "ALLOW", [
            cond("context.items", operator, expected,
                 negated=negated)], action=READ))
        candidate = {"id": "Meter::M-1", "type": "Meter", "items": items}
        plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter",
                              context={"items": items})
        verdict = bridge_evaluate(ir, candidate, ALICE, "Action::read_meter")
        assert plan.kind in (KIND_ALLOW_ALL, KIND_DENY_ALL), plan.to_json()
        assert plan.matches(candidate) == (verdict == "ALLOW"), (
            operator, items, expected, negated, verdict, plan.to_json())


def test_extended_operators_resource_residual_never_overmatches_property():
    actuals = ("", "a", "/api/x.json", "/api/public.json", "/admin/secret.txt")
    literals = ("", "/api/", "a", ".json", "public", "b")
    for operator, literal, negated in itertools.product(
            STRING_EXTENDED_OPS[:-1], literals, (False, True)):
        ir = ir_of(rule("a1", "ALLOW", [
            cond("context.path", operator, literal, negated=negated)],
            action=READ))
        plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
        for actual in actuals:
            assert plan.kind == KIND_REQUIRES_EVALUATION, plan.to_json()
            assert not plan.matches(
                {"id": "Meter::M-1", "type": "Meter", "path": actual})
    for operator, literal, negated in itertools.product(
            ("matches",), REGEX_LITERALS, (False, True)):
        ir = ir_of(rule("a1", "ALLOW", [
            cond("context.path", operator, literal, negated=negated)],
            action=READ))
        plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
        for actual in actuals:
            assert plan.kind == KIND_REQUIRES_EVALUATION, plan.to_json()
            assert not plan.matches(
                {"id": "Meter::M-1", "type": "Meter", "path": actual})
    items_values = ([], ["a"], ["a", "b"], "", "abc", {"a": 1})
    for operator, items, expected, negated in itertools.product(
            COUNT_EXTENDED_OPS, items_values, range(4), (False, True)):
        ir = ir_of(rule("a1", "ALLOW", [
            cond("input.items", operator, expected, negated=negated)],
            action=READ))
        plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
        assert plan.kind == KIND_REQUIRES_EVALUATION, plan.to_json()
        assert not plan.matches(
            {"id": "Meter::M-1", "type": "Meter", "items": items})


# ----------------------------------------------------------------------
# SQL rendering: parameterised, injection-safe, executable
# ----------------------------------------------------------------------

EVIL = "x'; DROP TABLE resources; --"


def _db():
    conn = sqlite3.connect(":memory:")
    conn.execute(
        'CREATE TABLE resources (id TEXT, region TEXT, level INTEGER, '
        'blocked INTEGER, tags TEXT)')
    conn.executemany(
        "INSERT INTO resources VALUES (?, ?, ?, ?, ?)",
        [
            ("r1", "eu", 9, 0, '["cards", "pin"]'),
            ("r2", EVIL, 9, 0, '["cards"]'),
            ("r3", "eu", 1, 0, '["pin"]'),
            ("r4", "eu", 9, 1, '[]'),
            ("r5", None, 9, 0, '["cards"]'),
            ("r6", "us", 9, 0, '["cards"]'),
        ],
    )
    return conn


def _run_where(plan, conn):
    clause, params = plan.to_sql_where()
    rows = conn.execute(
        f"SELECT id FROM resources WHERE {clause} ORDER BY id", params
    ).fetchall()
    return [row[0] for row in rows]


def test_sql_rendering_is_parameterised_and_injection_safe():
    ir = ir_of(rule("a1", "ALLOW", [cond("context.region", "==", EVIL)]))
    plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
    clause, params = plan.to_sql_where()
    assert EVIL not in clause
    assert "DROP" not in clause
    assert params == [EVIL]
    assert clause.count("?") == len(params)
    conn = _db()
    assert _run_where(plan, conn) == ["r2"]
    # The table survived: the value was bound, never executed.
    assert conn.execute("SELECT COUNT(*) FROM resources").fetchone()[0] == 6


def test_sql_execution_matches_planner_semantics():
    ir = ir_of(
        rule("d1", "REFUSE", [cond("context.blocked", "==", True)]),
        rule("a1", "ALLOW", [cond("context.region", "==", "eu"),
                             cond("context.level", ">=", 5)]),
    )
    plan = plan_resources(ir, ALICE, "Meter", "Action::read_meter")
    clause, params = plan.to_sql_where()
    assert clause.count("?") == len(params) == 3
    assert _run_where(plan, _db()) == ["r1"]


def test_sql_in_and_contains_execute():
    in_ir = ir_of(rule("a1", "ALLOW", [cond("context.region", "in", ["eu", "us"])]))
    in_plan = plan_resources(in_ir, ALICE, "Meter", "Action::read")
    clause, params = in_plan.to_sql_where()
    assert "IN (?, ?)" in clause
    assert params == ["eu", "us"]
    assert _run_where(in_plan, _db()) == ["r1", "r3", "r4", "r6"]

    contains_ir = ir_of(rule("a1", "ALLOW", [cond("input.tags", "contains", "cards")]))
    contains_plan = plan_resources(contains_ir, ALICE, "Meter", "Action::read")
    clause, params = contains_plan.to_sql_where()
    assert "json_each" in clause
    assert params == ["cards"]
    assert _run_where(contains_plan, _db()) == ["r1", "r2", "r5", "r6"]


def test_sql_field_injection_residuals_instead_of_rendering():
    ir = ir_of(rule("a1", "ALLOW", [
        cond('context.region"; DROP TABLE resources; --', "==", "eu")]))
    plan = plan_resources(ir, ALICE, "Meter", "Action::read")
    assert plan.kind == KIND_REQUIRES_EVALUATION
    with pytest.raises(PlannerError):
        plan.to_sql_where()


def test_sql_unknown_dialect_raises():
    ir = ir_of(rule("a1", "ALLOW", [cond("context.region", "==", "eu")]))
    plan = plan_resources(ir, ALICE, "Meter", "Action::read")
    with pytest.raises(PlannerError):
        plan.to_sql_where(dialect="mysql")


# ----------------------------------------------------------------------
# Plan request parsing
# ----------------------------------------------------------------------

def test_parse_plan_request_shapes():
    req = parse_plan_request({
        "subject": {"type": "user", "id": "User::alice"},
        "action": {"name": "Action::read_meter", "properties": {"level": 3}},
        "resource": {"type": "Meter"},
        "context": {"maintenance": False},
    })
    assert req.principal == "User::alice"
    assert req.action == "Action::read_meter"
    assert req.resource_type == "Meter"
    assert req.context == {"maintenance": False}

    req = parse_plan_request({
        "principal": {"id": "User::alice", "dept": "eng"},
        "action": "Action::read_meter",
        "resource_type": "Meter",
    })
    assert req.principal == {"id": "User::alice", "dept": "eng"}
    assert req.subject_id is None

    with pytest.raises(PlannerError):
        parse_plan_request({"subject": {"type": "user"}, "action": {"name": "x"},
                            "resource": {"type": "Meter"}})
    with pytest.raises(PlannerError):
        parse_plan_request({"principal": "User::alice", "action": "read",
                            "resource_type": "Meter", "surprise": 1})


# ----------------------------------------------------------------------
# HTTP route
# ----------------------------------------------------------------------

KEY = b"planner-test-manifest-key-0000000"
TOKEN = "planner-test-bearer"
PLANNER_IR = ir_of(rule(
    "a1", "ALLOW", [cond("context.region", "==", "eu")],
    action={"operator": "==", "value": "Action::read_meter"}))


def _gateway():
    manifest = Manifest(
        node="planner-node", informational=["region"],
        forbidden_targets=["unlisted"], jurisdiction="IN-DL",
        residency=["IN-DL"], exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z", steward="planner-steward",
        tools={"read_meter": {"class": "read", "stores_in": ["IN-DL"],
                              "args": {"region": "region"}}},
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return LokahiMCPGateway(manifest, Signer(KEY), approvers={},
                            approval_store=ApprovalStore())


class TestPlannerHTTP(unittest.TestCase):
    def setUp(self):
        self.gateway = _gateway()
        self._servers = []
        self.port = self._start(planner_ir=PLANNER_IR)

    def tearDown(self):
        for server, thread in self._servers:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    @staticmethod
    def _free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _start(self, **handler_kwargs):
        handler_kwargs.setdefault("principal_binding", "pep")
        handler = make_handler(self.gateway, bearer_tokens=[TOKEN], **handler_kwargs)
        port = self._free_port()
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        self._servers.append((server, thread))
        return port

    def _post(self, payload, *, path=PLAN_PATH, token=TOKEN, port=None):
        url = f"http://127.0.0.1:{port or self.port}{path}"
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        request = urllib.request.Request(
            url, data=data, method="POST",
            headers={"Content-Type": "application/json",
                     "Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    def _authzen_payload(self):
        return {
            "subject": {"type": "user", "id": "User::alice"},
            "action": {"name": "Action::read_meter"},
            "resource": {"type": "Meter"},
        }

    def test_plan_route_authzen_shape(self):
        status, body = self._post(self._authzen_payload())
        self.assertEqual(status, 200)
        self.assertEqual(body["kind"], "filter")
        self.assertEqual(body["resource_type"], "Meter")
        self.assertEqual(body["context"]["consumer"], "User::alice")
        self.assertIn({"op": "eq", "field": "region", "value": "eu"},
                      body["filter"]["args"])

    def test_plan_route_shortcut_shape(self):
        status, body = self._post({
            "principal": "User::alice", "action": "Action::read_meter",
            "resource_type": "Meter"})
        self.assertEqual(status, 200)
        self.assertEqual(body["kind"], "filter")

    def test_plan_route_requires_auth(self):
        status, body = self._post(self._authzen_payload(), token="wrong")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_plan_route_malformed_is_400(self):
        status, body = self._post({"subject": {"type": "user"}})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_request")

    def test_plan_route_404_when_not_configured(self):
        port = self._start()
        status, body = self._post(self._authzen_payload(), port=port)
        self.assertEqual(status, 404)
        self.assertEqual(body["error"], "not_found")
