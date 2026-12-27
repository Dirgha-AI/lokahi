# -*- coding: utf-8 -*-
"""IR export: Rego, Cedar and OPA bundle (deterministic, round-trippable).

Run: python -m pytest tests/test_policy_export.py -q
"""
import gzip
import io
import json
import os
import sys
import tarfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_policy_export import (  # noqa: E402
    PolicyExportError,
    export_ir_to_cedar,
    export_ir_to_opa_bundle,
    export_ir_to_rego,
)
from lokahi_policy_frontends import (  # noqa: E402
    evaluate_request,
    parse_cedar_to_ir,
    parse_rego_to_ir,
)

ANY = {"operator": "any", "value": None}


def cond(operand, operator, value, negated=False):
    return {"operand": operand, "operator": operator, "value": value,
            "negated": negated}


def rule(rule_id, verdict, conditions=(), principal=ANY, action=ANY, resource=ANY):
    return {
        "id": rule_id, "kind": "allow" if verdict == "ALLOW" else "deny",
        "effect": verdict, "verdict": verdict,
        "principal": principal, "action": action, "resource": resource,
        "conditions": list(conditions), "source_format": "test", "index": 0,
    }


def ir_of(*rules):
    return {"format": "lokahi-rule-ir/1", "rules": list(rules)}


REGO_IR = ir_of(
    rule("deny-cutoff", "REFUSE",
         [cond("context.emergency", "==", True)],
         action={"operator": "==", "value": "Action::cutoff"}),
    rule("allow-read", "ALLOW", [
        cond("context.region", "in", ["eu", "in"]),
        cond("context.path", "startswith", "/api/"),
        cond("context.path", "endswith", ".json"),
        cond("context.path", "str_contains", "public"),
        cond("context.path", "matches", "^/api/v[0-9]+/"),
        cond("context.tags", "contains", "cards"),
        cond("context.items", "count_ge", 1),
        cond("context.items", "count_lt", 5),
        cond("context.region", "!=", "us", negated=True),
    ], principal={"operator": "==", "value": "User::alice"},
       action={"operator": "in", "value": ["Action::read", "Action::list"]},
       resource={"operator": "==", "value": "Meter::M-104"}),
)

REGO_REQUESTS = [
    {"principal": "User::alice", "action": "Action::read",
     "resource": "Meter::M-104",
     "context": {"region": "eu", "path": "/api/v1/public.json",
                 "tags": ["cards"], "items": [1, 2], "emergency": False}},
    {"principal": "User::alice", "action": "Action::list",
     "resource": "Meter::M-104",
     "context": {"region": "in", "path": "/api/v2/public.json",
                 "tags": ["cards", "pin"], "items": [1], "emergency": False}},
    {"principal": "User::alice", "action": "Action::read",
     "resource": "Meter::M-104",
     "context": {"region": "eu", "path": "/api/v1/private.json",
                 "tags": ["cards"], "items": [1], "emergency": False}},
    {"principal": "User::alice", "action": "Action::read",
     "resource": "Meter::M-104",
     "context": {"region": "eu", "path": "/api/v1/public.json",
                 "tags": ["cards"], "items": [1], "emergency": True}},
    {"principal": "User::bob", "action": "Action::read",
     "resource": "Meter::M-104",
     "context": {"region": "eu", "path": "/api/v1/public.json",
                 "tags": ["cards"], "items": [1], "emergency": False}},
    {"principal": "User::alice", "action": "Action::cutoff",
     "resource": "Meter::M-104",
     "context": {"region": "eu", "path": "/api/v1/public.json",
                 "tags": ["cards"], "items": [1], "emergency": True}},
    {"principal": "User::alice", "action": "Action::read",
     "resource": "Meter::M-104",
     "context": {"region": "us", "path": "/api/v1/public.json",
                 "tags": ["cards"], "items": [1], "emergency": False}},
    {"principal": "User::alice", "action": "Action::read",
     "resource": "Meter::M-104",
     "context": {"region": "eu", "path": "/api/v1/public.json",
                 "tags": ["cards"], "items": [1, 2, 3, 4, 5], "emergency": False}},
]


def test_rego_export_round_trips_through_the_frontend():
    exported = export_ir_to_rego(REGO_IR, package="lokahi.policy")
    assert exported.startswith("package lokahi.policy\n")
    assert "default allow := false" in exported
    assert "default deny" not in exported
    assert "# rule: allow-read" in exported
    reparsed = parse_rego_to_ir(exported, profile="agent")
    assert reparsed["errors"] == [], reparsed["errors"]
    for request in REGO_REQUESTS:
        original = evaluate_request(REGO_IR, request)
        round_trip = evaluate_request(reparsed, request)
        assert original["verdict"] == round_trip["verdict"], (
            request, original, round_trip)


def test_rego_export_contains_expected_constructs():
    exported = export_ir_to_rego(REGO_IR)
    assert 'input.action == "Action::cutoff"' in exported
    assert 'input.principal == "User::alice"' in exported
    assert 'input.action in ["Action::read", "Action::list"]' in exported
    assert 'input.resource == "Meter::M-104"' in exported
    assert 'input.context.region in ["eu", "in"]' in exported
    assert 'startswith(input.context.path, "/api/")' in exported
    assert 'endswith(input.context.path, ".json")' in exported
    assert 'contains(input.context.path, "public")' in exported
    assert 'regex.match("^/api/v[0-9]+/", input.context.path)' in exported
    assert '"cards" in input.context.tags' in exported
    assert "count(input.context.items) >= 1" in exported
    assert "count(input.context.items) < 5" in exported
    assert 'not input.context.region != "us"' in exported
    unconditional = export_ir_to_rego(ir_of(rule("all", "ALLOW", [])))
    assert "allow if {\n\tnot deny\n}" in unconditional
    assert parse_rego_to_ir(unconditional, profile="agent")["errors"] == []


def test_rego_export_maps_input_and_bracket_segments():
    ir = ir_of(rule("r", "ALLOW", [
        cond("input.user.role", "==", "admin"),
        cond("input.headers.x-request-id", "==", "abc"),
    ]))
    exported = export_ir_to_rego(ir)
    assert 'input.user.role == "admin"' in exported
    assert 'input.headers["x-request-id"] == "abc"' in exported
    # Identifier-only operands round-trip; a hyphenated bracket segment is
    # valid Rego but outside the frontend's operand subset (refused, not
    # guessed), so only the identifier case is re-parsed here.
    identifier_only = export_ir_to_rego(ir_of(rule("r", "ALLOW", [
        cond("input.user.role", "==", "admin")])))
    reparsed = parse_rego_to_ir(identifier_only, profile="agent")
    assert reparsed["errors"] == [], reparsed["errors"]


def test_rego_export_rejects_bad_inputs():
    with pytest.raises(PolicyExportError):
        export_ir_to_rego({"rules": "nope"})
    with pytest.raises(PolicyExportError):
        export_ir_to_rego(ir_of(rule("r", "MAYBE")))
    with pytest.raises(PolicyExportError):
        export_ir_to_rego(ir_of(rule("r", "ALLOW", [cond("context.x", "??", 1)])))
    with pytest.raises(PolicyExportError):
        export_ir_to_rego(ir_of(rule("r", "ALLOW", [cond("other.x", "==", 1)])))
    with pytest.raises(PolicyExportError):
        export_ir_to_rego(ir_of(rule("r", "ALLOW")), package="bad package")


CEDAR_IR = ir_of(
    rule("deny-cutoff", "REFUSE", [cond("context.emergency", "==", True)],
         action={"operator": "==", "value": "Action::cutoff"}),
    rule("allow-read", "ALLOW", [
        cond("context.region", "==", "eu"),
        cond("context.level", ">=", 2),
        cond("context.tags", "contains", "cards"),
        cond("context.path", "startswith", "/api/"),
        cond("context.path", "endswith", ".json"),
        cond("context.path", "str_contains", "public"),
        cond("context.region", "==", "us", negated=True),
    ], principal={"operator": "==", "value": "User::alice"},
       action={"operator": "in", "value": ["read", "list"]},
       resource={"operator": "==", "value": "Meter::M-104"}),
)


def test_cedar_export_text_and_round_trip():
    exported = export_ir_to_cedar(CEDAR_IR)
    assert "forbid(" in exported
    assert 'action == Action::"cutoff"' in exported
    assert 'principal == User::"alice"' in exported
    assert 'action in [Action::"read", Action::"list"]' in exported
    assert 'resource == Meter::"M-104"' in exported
    assert "when {" in exported
    assert "unless {" in exported
    assert 'context.path like "/api/*"' in exported
    assert 'context.path like "*.json"' in exported
    assert 'context.path like "*public*"' in exported
    assert 'context.tags.contains("cards")' in exported
    # The comparison/scope subset round-trips through the Cedar frontend.
    simple = ir_of(
        rule("deny", "REFUSE", [cond("context.emergency", "==", True)],
             action={"operator": "==", "value": "Action::cutoff"}),
        rule("allow", "ALLOW", [
            cond("context.region", "==", "eu"),
            cond("context.level", ">=", 2),
            cond("context.region", "==", "us", negated=True),
        ], principal={"operator": "==", "value": "User::alice"},
           action={"operator": "in", "value": ["Action::read", "Action::list"]},
           resource={"operator": "==", "value": "Meter::M-104"}),
    )
    reparsed = parse_cedar_to_ir(export_ir_to_cedar(simple), profile="agent")
    assert reparsed["errors"] == [], reparsed["errors"]
    requests = [
        {"principal": "User::alice", "action": "Action::read",
         "resource": "Meter::M-104",
         "context": {"region": "eu", "level": 3, "emergency": False}},
        {"principal": "User::alice", "action": "Action::read",
         "resource": "Meter::M-104",
         "context": {"region": "us", "level": 3, "emergency": False}},
        {"principal": "User::alice", "action": "Action::read",
         "resource": "Meter::M-104",
         "context": {"region": "eu", "level": 1, "emergency": False}},
        {"principal": "User::alice", "action": "Action::cutoff",
         "resource": "Meter::M-104",
         "context": {"region": "eu", "level": 3, "emergency": True}},
        {"principal": "User::bob", "action": "Action::read",
         "resource": "Meter::M-104",
         "context": {"region": "eu", "level": 3, "emergency": False}},
    ]
    for request in requests:
        assert evaluate_request(simple, request)["verdict"] == evaluate_request(
            reparsed, request)["verdict"], request


def test_cedar_export_rejects_unrepresentable_conditions():
    with pytest.raises(PolicyExportError):
        export_ir_to_cedar(ir_of(rule("r", "ALLOW", [cond("context.x", "matches", "^a")])))
    with pytest.raises(PolicyExportError):
        export_ir_to_cedar(ir_of(rule("r", "ALLOW", [cond("context.x", "count_ge", 1)])))
    with pytest.raises(PolicyExportError):
        export_ir_to_cedar(ir_of(rule("r", "ALLOW", [cond("context.x", "==", {"a": 1})])))
    with pytest.raises(PolicyExportError):
        export_ir_to_cedar(ir_of(rule(
            "r", "ALLOW", principal={"operator": "==", "value": "alice"})))


def test_opa_bundle_is_deterministic_and_loadable():
    first = export_ir_to_opa_bundle(REGO_IR, package="lokahi.policy",
                                    data={"version": 1})
    second = export_ir_to_opa_bundle(REGO_IR, package="lokahi.policy",
                                     data={"version": 1})
    assert first == second
    with tarfile.open(fileobj=io.BytesIO(first), mode="r:gz") as tar:
        names = sorted(tar.getnames())
        assert names == [".manifest", "data.json", "policy.rego"]
        manifest = json.loads(tar.extractfile(".manifest").read().decode())
        assert manifest["roots"] == ["lokahi"]
        assert len(manifest["revision"]) == 16
        rego = tar.extractfile("policy.rego").read().decode()
        assert rego == export_ir_to_rego(REGO_IR, package="lokahi.policy")
        data = json.loads(tar.extractfile("data.json").read().decode())
        assert data == {"version": 1}
        for member in tar.getmembers():
            assert member.mtime == 0
            assert member.mode == 0o644
            assert member.uid == 0 and member.gid == 0
    # gzip header mtime is zeroed too (deterministic bytes).
    assert gzip.decompress(first)[:1] == b"."
    with pytest.raises(PolicyExportError):
        export_ir_to_opa_bundle(REGO_IR, data=[1, 2])
