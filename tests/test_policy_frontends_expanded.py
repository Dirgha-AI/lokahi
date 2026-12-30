# -*- coding: utf-8 -*-
"""Expanded Rego subset: helpers, negation, constants, aliases, builtins.

Covers the OPA-parity expansion of ``tools/lokahi_policy_frontends.py``:
helper rules (multiple bodies, ``:= true if``, ``not helper`` De Morgan
expansion, ``not allow``/``not deny``), top-level and body-local
constants/aliases, sets/objects/raw strings/null literals, the builtin
operators (``startswith``/``endswith``/``contains``/``regex.match`` and
``count(...)`` comparisons), ``allow := <operand>`` head variants, and
the cross-module operator tables in lint, schema, verify and planner.

Run: python -m pytest tests/test_policy_frontends_expanded.py -q
"""
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_policy_lint as lint  # noqa: E402
import lokahi_schema  # noqa: E402
import lokahi_verify  # noqa: E402
from lokahi_planner import (  # noqa: E402
    KIND_REQUIRES_EVALUATION,
    plan_resources,
)
from lokahi_policy_frontends import (  # noqa: E402
    evaluate_ir,
    parse_rego_to_ir,
)


def parse(source, profile="agent"):
    return parse_rego_to_ir(source, profile=profile)


def assert_robot_refuses(ir):
    assert ir["default"] == "REFUSE"
    assert ir["fail_closed"] is True
    assert ir["errors"], ir
    assert len(ir["rules"]) == 1
    assert ir["rules"][0]["kind"] == "fail_closed"
    json.dumps(ir)


# ----------------------------------------------------------------------
# Helper rules and negation
# ----------------------------------------------------------------------

def test_helper_rule_multiple_bodies_expand_to_or_alternatives():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    input.action == "read"\n'
        "    _is_crew\n"
        "}\n"
        '_is_crew if { input.role == "crew" }\n'
        '_is_crew if { input.role == "admin" }\n')
    assert ir["errors"] == [], ir
    assert [r["id"] for r in ir["rules"]] == ["rego:0.0", "rego:0.1"]
    assert evaluate_ir(ir, action="read", context={"input": {"role": "crew"}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"role": "admin"}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"role": "guest"}}) == "REFUSE"
    assert evaluate_ir(ir, action="write", context={"input": {"role": "crew"}}) == "REFUSE"


def test_helper_rule_assign_true_if_and_false_if():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    input.action == "read"\n'
        "    _ok\n"
        "}\n"
        '_ok := true if { input.role == "crew" }\n'
        "_never := false if { input.role == \"crew\" }\n")
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read", context={"input": {"role": "crew"}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"role": "guest"}}) == "REFUSE"


def test_negated_helper_flips_condition():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    input.action == "read"\n'
        "    not _blocked\n"
        "}\n"
        '_blocked if { input.blocked == true }\n')
    assert ir["errors"] == [], ir
    allow = ir["rules"][0]
    assert allow["conditions"][1] == {
        "operand": "input.blocked", "operator": "==", "value": True,
        "negated": True}
    assert evaluate_ir(ir, action="read", context={"input": {"blocked": False}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"blocked": True}}) == "REFUSE"


def test_negated_multi_body_helper_is_de_morgan_and():
    # not (a or b) == (not a) and (not b)
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    input.action == "read"\n'
        "    not _flagged\n"
        "}\n"
        '_flagged if { input.role == "guest" }\n'
        '_flagged if { input.role == "bot" }\n')
    assert ir["errors"] == [], ir
    assert len(ir["rules"]) == 1
    conditions = ir["rules"][0]["conditions"]
    assert [(c["operand"], c["value"], c["negated"]) for c in conditions[1:]] == [
        ("input.role", "guest", True), ("input.role", "bot", True)]
    assert evaluate_ir(ir, action="read", context={"input": {"role": "crew"}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"role": "guest"}}) == "REFUSE"
    assert evaluate_ir(ir, action="read", context={"input": {"role": "bot"}}) == "REFUSE"


def test_not_allow_deny_rule_negates_allow_conditions():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n'
        "deny if { not allow }\n")
    assert ir["errors"] == [], ir
    assert [r["verdict"] for r in ir["rules"]] == ["REFUSE", "ALLOW"]
    deny = ir["rules"][0]
    assert deny["conditions"] == [{
        "operand": "input.action", "operator": "==", "value": "read",
        "negated": True}]
    assert evaluate_ir(ir, action="read") == "ALLOW"
    assert evaluate_ir(ir, action="write") == "REFUSE"


def test_not_deny_in_allow_body():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'deny if { input.action == "cutoff" }\n'
        'allow if { input.action == "read"\n'
        "           not deny }\n")
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read") == "ALLOW"
    assert evaluate_ir(ir, action="cutoff") == "REFUSE"


def test_recursive_helper_is_refused():
    ir = parse(
        "package lokahi\n"
        "allow if { _a }\n"
        "_a if { _b }\n"
        "_b if { _a }\n")
    assert ir["errors"]
    assert any("recursive helper rule" in e["message"] for e in ir["errors"])
    assert_robot_refuses(parse_rego_to_ir(
        "package lokahi\nallow if { _a }\n_a if { _b }\n_b if { _a }\n",
        profile="robot"))


def test_helper_expansion_depth_limit_is_refused():
    lines = ["package lokahi", "allow if { _h0 }"]
    for i in range(12):
        lines.append(f"_h{i} if {{ _h{i + 1} }}")
    lines.append("_h12 if { input.x == 1 }")
    ir = parse("\n".join(lines) + "\n")
    assert any("depth exceeded" in e["message"] for e in ir["errors"])


def test_helper_alternative_explosion_is_refused():
    lines = ["package lokahi", "allow if { _a0\n _b0 }"]
    for prefix in ("a", "b"):
        for i in range(5):
            lines.append(f"_{prefix}{i} if {{ _{prefix}{i + 1} }}")
            lines.append(f"_{prefix}{i} if {{ input.{prefix}{i} == 1 }}")
        lines.append(f"_{prefix}5 if {{ input.{prefix}5 == 1 }}")
    ir = parse("\n".join(lines) + "\n")
    assert any("exceeds the supported rule count" in e["message"]
               for e in ir["errors"])


# ----------------------------------------------------------------------
# Functions (bounded inlining)
# ----------------------------------------------------------------------

def test_function_body_inlined_with_arguments_and_helpers():
    source = (
        "package lokahi\n"
        "default allow = false\n"
        '_good if { input.ok == true }\n'
        "is_admin(user) if {\n"
        '    role := user.role\n'
        '    role == "admin"\n'
        "    _good\n"
        "}\n"
        "allow if {\n"
        '    input.action == "read"\n'
        "    is_admin(input.user)\n"
        "}\n")
    ir = parse(source)
    assert ir["errors"] == [], ir
    allow = ir["rules"][0]
    assert allow["conditions"] == [
        {"operand": "input.action", "operator": "==", "value": "read",
         "negated": False},
        {"operand": "input.user.role", "operator": "==", "value": "admin",
         "negated": False},
        {"operand": "input.ok", "operator": "==", "value": True,
         "negated": False},
    ]
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "admin"}, "ok": True}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "guest"}, "ok": True}}) == "REFUSE"
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "admin"}, "ok": False}}) == "REFUSE"


def test_value_function_calls_inline_in_comparisons_and_nest():
    source = (
        "package lokahi\n"
        "default allow = false\n"
        "role_of(user) := user.role\n"
        "is_admin(user) := role_of(user) == \"admin\"\n"
        "allow if {\n"
        '    input.action == "read"\n'
        "    is_admin(input.user)\n"
        "    role_of(input.user) == \"admin\"\n"
        "}\n")
    ir = parse(source)
    assert ir["errors"] == [], ir
    assert len(ir["rules"]) == 1
    assert [c["operand"] for c in ir["rules"][0]["conditions"]] == [
        "input.action", "input.user.role", "input.user.role"]
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "admin"}}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "guest"}}}) == "REFUSE"


def test_negated_function_call_expands_alternatives():
    source = (
        "package lokahi\n"
        "default allow = false\n"
        'is_admin(user) if { user.role == "admin" }\n'
        "allow if {\n"
        '    input.action == "read"\n'
        "    not is_admin(input.user)\n"
        "}\n")
    ir = parse(source)
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "guest"}}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={
        "input": {"user": {"role": "admin"}}}) == "REFUSE"


def test_function_recursion_arity_and_limits_fail_closed():
    recursive = (
        "package lokahi\n"
        "default allow = false\n"
        "f(x) if { f(x) }\n"
        "allow if { f(input.x) }\n")
    ir = parse(recursive)
    assert any("recursive function" in e["message"] for e in ir["errors"])
    assert_robot_refuses(parse_rego_to_ir(recursive, profile="robot"))

    wrong_arity = (
        "package lokahi\n"
        "default allow = false\n"
        "f(x) if { x.a == 1 }\n"
        "allow if { f(input.a, input.b) }\n")
    ir = parse(wrong_arity)
    assert any("expects 1 argument" in e["message"] for e in ir["errors"])
    assert_robot_refuses(parse_rego_to_ir(wrong_arity, profile="robot"))

    lines = ["package lokahi", "default allow = false",
             "allow if { f0(input) }"]
    for i in range(12):
        lines.append(f"f{i}(x) if {{ f{i + 1}(x) }}")
    lines.append("f12(x) if { x.a == 1 }")
    ir = parse("\n".join(lines) + "\n")
    assert any("depth exceeded" in e["message"] for e in ir["errors"])


# ----------------------------------------------------------------------
# Constants, aliases, literals
# ----------------------------------------------------------------------

def test_top_level_constants_and_count_folding():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "max_items := 3\n"
        'allowed := {"read", "write", "read"}\n'
        "allowed_count := count(allowed)\n"
        "allow if {\n"
        "    input.action in allowed\n"
        "    count(input.items) <= max_items\n"
        "    count(input.items) < allowed_count\n"
        "}\n")
    assert ir["errors"] == [], ir
    conditions = ir["rules"][0]["conditions"]
    assert conditions[0] == {"operand": "input.action", "operator": "in",
                             "value": ["read", "write"], "negated": False}
    assert conditions[1]["operator"] == "count_le" and conditions[1]["value"] == 3
    assert conditions[2]["operator"] == "count_lt" and conditions[2]["value"] == 2
    assert evaluate_ir(ir, context={"input": {"action": "read", "items": [1]}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {"action": "read", "items": [1, 2]}}) == "REFUSE"
    assert evaluate_ir(ir, context={"input": {"action": "delete", "items": []}}) == "REFUSE"


def test_top_level_alias_chain_and_bracket_segment():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "headers := input.attributes.request.http.headers\n"
        'username := headers["x_username"]\n'
        "allow if {\n"
        '    input.action == "read"\n'
        '    username == "alice"\n'
        "}\n")
    assert ir["errors"] == [], ir
    assert ir["rules"][0]["conditions"][1]["operand"] == (
        "input.attributes.request.http.headers.x_username")
    assert evaluate_ir(ir, action="read", context={"input": {
        "attributes": {"request": {"http": {"headers": {"x_username": "alice"}}}}}}) == "ALLOW"
    # Non-identifier bracket segment is refused, never guessed.
    refused = parse(
        "package lokahi\n"
        "headers := input.headers\n"
        'username := headers["x-username"]\n'
        'allow if { username == "alice" }\n')
    assert refused["errors"]


def test_body_local_constants_and_aliases():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    role := input.role\n'
        '    expected := "admin"\n'
        "    role == expected\n"
        "    count(input.tags) >= 1\n"
        "}\n")
    assert ir["errors"] == [], ir
    conditions = ir["rules"][0]["conditions"]
    assert conditions[0] == {"operand": "input.role", "operator": "==",
                             "value": "admin", "negated": False}
    assert evaluate_ir(ir, context={"input": {"role": "admin", "tags": ["a"]}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {"role": "guest", "tags": ["a"]}}) == "REFUSE"


def test_raw_string_null_list_set_object_literals():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "pattern := `^/api/[0-9]+$`\n"
        "allow if {\n"
        '    input.path == `/health`\n'
        "    input.optional == null\n"
        "    input.tags in [\"a\", \"b\"]\n"
        "    input.meta == {\"tier\": 1, \"region\": \"eu\"}\n"
        "    \"tier\" in input.meta\n"
        "}\n")
    assert ir["errors"] == [], ir
    conditions = ir["rules"][0]["conditions"]
    assert conditions[0]["value"] == "/health"
    assert conditions[1]["value"] is None
    assert conditions[2]["value"] == ["a", "b"]
    assert conditions[3]["value"] == {"tier": 1, "region": "eu"}
    assert conditions[4] == {"operand": "input.meta", "operator": "contains",
                             "value": "tier", "negated": False}
    assert evaluate_ir(ir, context={"input": {
        "path": "/health", "optional": None, "tags": "a",
        "meta": {"tier": 1, "region": "eu"}}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {
        "path": "/health", "optional": None, "tags": "c",
        "meta": {"tier": 1, "region": "eu"}}}) == "REFUSE"


def test_unresolved_top_level_assignment_is_refused():
    ir = parse(
        "package lokahi\n"
        "role := lower(input.role)\n"
        'allow if { role == "admin" }\n')
    assert ir["errors"]
    assert any("unexpected top-level text" in e["message"] for e in ir["errors"])


# ----------------------------------------------------------------------
# Builtin operators
# ----------------------------------------------------------------------

def test_string_builtins_and_regex_match():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    startswith(input.path, "/api/v1/")\n'
        '    endswith(input.path, ".json")\n'
        '    contains(input.path, "public")\n'
        '    regex.match("^/api/v[0-9]+/", input.path)\n'
        "}\n")
    assert ir["errors"] == [], ir
    ops = [c["operator"] for c in ir["rules"][0]["conditions"]]
    assert ops == ["startswith", "endswith", "str_contains", "matches"]
    good = {"input": {"path": "/api/v1/public.json"}}
    assert evaluate_ir(ir, context=good) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {"path": "/api/v1/private.json"}}) == "REFUSE"
    assert evaluate_ir(ir, context={"input": {"path": "/api/v1/public.txt"}}) == "REFUSE"
    assert evaluate_ir(ir, context={"input": {"path": "/api/v2/public.json"}}) == "REFUSE"


def test_negated_builtins_and_missing_operand_fail_closed():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    input.action == "read"\n'
        '    not startswith(input.path, "/admin/")\n'
        "}\n")
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read", context={"input": {"path": "/public"}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"path": "/admin/x"}}) == "REFUSE"
    assert evaluate_ir(ir, action="read", context={"input": {}}) == "INDETERMINATE"


def test_count_comparisons_all_operators():
    source = (
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        "    count(input.items) {op} {n}\n"
        "}\n")
    cases = [
        ("==", 2, [1, 2], [1]),
        ("!=", 2, [1], [1, 2]),
        ("<", 2, [1], [1, 2]),
        ("<=", 2, [1, 2], [1, 2, 3]),
        (">", 2, [1, 2, 3], [1, 2]),
        (">=", 2, [1, 2], [1]),
    ]
    for op, n, allowed, refused in cases:
        ir = parse(source.replace("{op}", op).replace("{n}", str(n)))
        assert ir["errors"] == [], (op, ir)
        assert evaluate_ir(ir, context={"input": {"items": allowed}}) == "ALLOW", op
        assert evaluate_ir(ir, context={"input": {"items": refused}}) == "REFUSE", op
    # count() on a non-collection is indeterminate, never a quiet allow.
    ir = parse(source.replace("{op}", "==").replace("{n}", "1"))
    assert evaluate_ir(ir, context={"input": {"items": 5}}) == "INDETERMINATE"


def test_in_operator_on_list_set_and_object_keys():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if {\n"
        '    input.action in ["read", "write"]\n'
        "    input.role in {\"crew\", \"admin\"}\n"
        '    "tier" in input.meta\n'
        "}\n")
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, context={"input": {
        "action": "read", "role": "crew", "meta": {"tier": 1}}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {
        "action": "read", "role": "crew", "meta": {"other": 1}}}) == "REFUSE"


def test_regex_match_invalid_pattern_is_indeterminate():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { regex.match("(", input.path) }\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, context={"input": {"path": "x"}}) == "INDETERMINATE"


def test_allow_head_variant_operand_and_true():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow := input.foo\n")
    assert ir["errors"] == [], ir
    assert ir["rules"][0]["conditions"] == [{
        "operand": "input.foo", "operator": "==", "value": True, "negated": False}]
    assert evaluate_ir(ir, context={"input": {"foo": True}}) == "ALLOW"
    assert evaluate_ir(ir, context={"input": {"foo": False}}) == "REFUSE"
    always = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow := true\n")
    assert always["errors"] == [], always
    assert evaluate_ir(always) == "ALLOW"


def test_allow_head_variant_with_if_body():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow := true if { input.action == "read" }\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read") == "ALLOW"
    assert evaluate_ir(ir, action="write") == "REFUSE"
    v0 = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow := true { input.action == "read" }\n')
    assert v0["errors"] == [], v0
    assert evaluate_ir(v0, action="read") == "ALLOW"
    assert evaluate_ir(v0, action="write") == "REFUSE"
    operand = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow := input.foo if { input.action == "read" }\n')
    assert operand["errors"] == [], operand
    assert evaluate_ir(operand, action="read",
                       context={"input": {"foo": True}}) == "ALLOW"
    assert evaluate_ir(operand, action="read",
                       context={"input": {"foo": False}}) == "REFUSE"
    assert evaluate_ir(operand, action="write",
                       context={"input": {"foo": True}}) == "REFUSE"
    bracket = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow := input["foo"] if { input.action == "read" }\n')
    assert bracket["errors"] == [], bracket
    assert evaluate_ir(bracket, action="read",
                       context={"input": {"foo": True}}) == "ALLOW"
    assert evaluate_ir(bracket, action="read",
                       context={"input": {"foo": False}}) == "REFUSE"


def test_string_operators_non_string_operand_is_indeterminate():
    for call in ('startswith(input.x, "a")', 'endswith(input.x, "a")',
                 'contains(input.x, "a")'):
        ir = parse(
            "package lokahi\n"
            "default allow = false\n"
            f"allow if {{ {call} }}\n")
        assert ir["errors"] == [], (call, ir)
        assert evaluate_ir(ir, context={"input": {"x": 5}}) == "INDETERMINATE", call
    deny = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n'
        'deny if { startswith(input.x, "a") }\n')
    assert deny["errors"] == [], deny
    # A malformed deny condition poisons the decision instead of silently
    # skipping the denial.
    assert evaluate_ir(deny, action="read", context={"input": {"x": 5}}) == "INDETERMINATE"


def test_unconditional_allow_and_false_body():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if { true }\n")
    assert ir["errors"] == [], ir
    assert ir["rules"][0]["conditions"] == []
    assert evaluate_ir(ir) == "ALLOW"
    never = parse(
        "package lokahi\n"
        "default allow = false\n"
        "allow if { false }\n"
        "deny if { input.action == \"x\" }\n")
    assert never["errors"] == [], never
    assert [r["verdict"] for r in never["rules"]] == ["REFUSE"]
    assert evaluate_ir(never, action="x") == "REFUSE"


def test_deny_contains_sprintf_call_and_message_only_body():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n'
        "deny contains msg if {\n"
        '    input.action == "cutoff"\n'
        '    msg := sprintf("action %s denied", [input.action])\n'
        "}\n"
        'deny contains sprintf("blocked %s", [input.tool]) if { input.tool == "rm" }\n'
        'deny contains "always denied" if { input.flag == true }\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read", context={
        "input": {"tool": "ls", "flag": False}}) == "ALLOW"
    assert evaluate_ir(ir, action="cutoff", context={
        "input": {"tool": "ls", "flag": False}}) == "REFUSE"
    assert evaluate_ir(ir, action="read", context={
        "input": {"tool": "rm", "flag": False}}) == "REFUSE"
    assert evaluate_ir(ir, action="read", context={
        "input": {"tool": "ls", "flag": True}}) == "REFUSE"


def test_deny_message_only_body_is_unconditional_deny():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n'
        'deny contains msg if { msg := "maintenance window" }\n')
    assert ir["errors"] == [], ir
    assert evaluate_ir(ir, action="read") == "REFUSE"


def test_multiple_allow_and_deny_rules_keep_order_and_precedence():
    ir = parse(
        "package lokahi\n"
        "default allow = false\n"
        'allow if { input.action == "read" }\n'
        'allow if { input.action == "write" }\n'
        'deny if { input.blocked == true }\n')
    assert ir["errors"] == [], ir
    assert [r["verdict"] for r in ir["rules"]] == ["REFUSE", "ALLOW", "ALLOW"]
    assert evaluate_ir(ir, action="read", context={"input": {"blocked": False}}) == "ALLOW"
    assert evaluate_ir(ir, action="write", context={"input": {"blocked": False}}) == "ALLOW"
    assert evaluate_ir(ir, action="read", context={"input": {"blocked": True}}) == "REFUSE"
    assert evaluate_ir(ir, action="delete", context={"input": {"blocked": False}}) == "REFUSE"


# ----------------------------------------------------------------------
# Still-refused constructs stay refused (fail closed)
# ----------------------------------------------------------------------

STILL_REFUSED = [
    'package lokahi\nallow if { input.action == data.actions.read }',
    'package lokahi\nallow if { input.velocity + 1 > 2 }',
    'package lokahi\nallow if { some x in input.xs }',
    'package lokahi\nallow if { every x in input.xs { x > 1 } }',
    'package lokahi\nallow if { input.xs[_] == "a" }',
    'package lokahi\nallow if { input.path[0] == "users" }',
    'package lokahi\nallow if { count(input.roles) == input.min_roles }',
    'package lokahi\nallow if { input.action == sprintf("%s", [input.x]) }',
    'package lokahi\ndefault deny := false\nallow if { input.action == "read" }',
    'package lokahi\nallow contains msg if { input.action == "read"\n msg := "ok" }',
    'package lokahi\nallow[msg] if { input.action == "read" }',
    'package lokahi\nallow = false if { input.action == "read" }',
    'package lokahi\ndeny = true if { input.action == "read" }',
    'package lokahi\nallow if { input.action == "read" }\nallow if { input.action == "write" } with input as {}',
    'package lokahi\np contains "x" if { input.action == "read" }',
    'package lokahi\nf(x) := x if { input.action == "read" }',
]


@pytest.mark.parametrize("source", STILL_REFUSED)
def test_still_refused_constructs_fail_closed(source):
    assert_robot_refuses(parse_rego_to_ir(source, profile="robot"))
    agent = parse(source)
    assert agent["errors"], source


def test_conflicting_scope_conditions_still_refused():
    ir = parse(
        "package lokahi\n"
        'allow if { input.action == "read"\n'
        '           input.action == "write" }\n')
    assert ir["errors"]
    assert any("cannot be mapped to one scope" in e["message"] for e in ir["errors"])


# ----------------------------------------------------------------------
# Cross-module operator tables: lint, schema, verify, planner
# ----------------------------------------------------------------------

def _ir(*conditions):
    return {
        "format": "lokahi-rule-ir/1",
        "rules": [{
            "id": "r1", "kind": "allow", "effect": "ALLOW", "verdict": "ALLOW",
            "principal": {"operator": "any", "value": None},
            "action": {"operator": "any", "value": None},
            "resource": {"operator": "any", "value": None},
            "conditions": list(conditions),
        }],
    }


def test_lint_accepts_extended_operators_and_flags_bad_literals():
    good = _ir(
        {"operand": "context.path", "operator": "startswith", "value": "/api/"},
        {"operand": "context.path", "operator": "endswith", "value": ".json"},
        {"operand": "context.path", "operator": "str_contains", "value": "public"},
        {"operand": "context.path", "operator": "matches", "value": "^/api/"},
        {"operand": "context.tags", "operator": "count_ge", "value": 1},
        {"operand": "context.path", "operator": "startswith", "value": "/x",
         "negated": True},
    )
    report = lint.lint_policy(good)
    assert not report.findings, [f.message for f in report.findings]
    bad = _ir(
        {"operand": "context.path", "operator": "startswith", "value": 5},
        {"operand": "context.tags", "operator": "count_ge", "value": "two"},
    )
    report = lint.lint_policy(bad)
    assert len(report.findings) == 2
    assert all(f.code == lint.CODE_MISTYPED_FIELD for f in report.findings)


def test_schema_accepts_extended_operators_and_flags_type_mismatch():
    schema = {
        "format": "lokahi-policy-schema/1",
        "namespaces": {"context": {"attributes": {
            "path": {"type": "string", "required": True},
            "tags": {"type": "list", "item_type": "string"},
        }}},
    }
    good = _ir(
        {"operand": "context.path", "operator": "startswith", "value": "/api/"},
        {"operand": "context.path", "operator": "matches", "value": "^/api/"},
        {"operand": "context.tags", "operator": "count_ge", "value": 1},
    )
    assert lokahi_schema.validate_policy(good, schema) == []
    bad = _ir(
        {"operand": "context.tags", "operator": "startswith", "value": "/api/"},
        {"operand": "context.path", "operator": "count_ge", "value": 1},
        {"operand": "context.path", "operator": "startswith", "value": 5},
    )
    findings = lokahi_schema.validate_policy(bad, schema)
    assert findings
    assert all(f.code == lokahi_schema.CODE_TYPE_MISMATCH for f in findings)


def test_verify_evaluates_extended_operators():
    policy = _ir(
        {"operand": "context.path", "operator": "startswith", "value": "/api/"},
        {"operand": "context.tags", "operator": "count_ge", "value": 1},
    )
    domain = {"format": "lokahi-verify-domain/1", "attributes": {
        "context.path": ["/api/x", "/admin/x"],
        "context.tags": [[], ["a"]],
    }}
    report = lokahi_verify.verify_policy(policy, domain)
    assert report["valid"] is True
    assert report["decisions"] == {"ALLOW": 1, "REFUSE": 3}


def test_planner_residuals_extended_operator_on_resource_attribute():
    policy = _ir(
        {"operand": "context.path", "operator": "startswith", "value": "/api/"},
    )
    plan = plan_resources(policy, "User::alice", "Meter", "Action::read_meter")
    assert plan.kind == KIND_REQUIRES_EVALUATION
    assert plan.requires_evaluation
    # A condition on known request context folds exactly instead.
    policy_ctx = _ir(
        {"operand": "context.path", "operator": "startswith", "value": "/api/"},
    )
    folded = plan_resources(policy_ctx, "User::alice", "Meter",
                            "Action::read_meter",
                            context={"path": "/api/x"})
    assert folded.kind != KIND_REQUIRES_EVALUATION
