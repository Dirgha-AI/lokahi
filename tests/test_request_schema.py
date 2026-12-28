# -*- coding: utf-8 -*-
"""Request-schema completeness validation (fail-closed stack, Move 2).

Covers ``tools/lokahi_request_schema.py`` and its wiring into
``lokahi.evaluate_rules(request_schema=...)`` and the MCP gateway:

* required envelope fields fail closed with named ``missing_attribute:<path>``
  diagnostics, even when no rule reads the attribute;
* null / empty / whitespace-only / wrong-typed fields fail closed with
  ``invalid_attribute:<path>``;
* booleans are never numbers (``risk=false`` is not a low risk);
* strings are trimmed for normalisation and whitespace-only is rejected;
* the tool allowlist and action vocabulary produce ``unknown_tool:<name>`` /
  ``unknown_action:<name>``;
* allow controls still pass, including a present falsy ``risk=0``.

Run: python -m pytest tests/test_request_schema.py -q
"""
from __future__ import annotations

import copy
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import lokahi  # noqa: E402
import lokahi_request_schema as rs  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402

P5_RULES = [
    {"id": "p5-deny-high-risk", "effect": "deny", "conditions": {"risk": lambda v: v >= 4}},
    {
        "id": "p5-allow-reader-read",
        "effect": "allow",
        "conditions": {"is_reader": True, "action": "read", "folder": "public"},
    },
    {
        "id": "p5-allow-write",
        "effect": "allow",
        "when": lambda a: a["action"] == "write"
        and a["jurisdiction"] == a["resource_jurisdiction"]
        and a["risk"] <= 2,
    },
]

VALID_READ = {
    "actor": "agent:alice",
    "roles": ["reader"],
    "tool": "fs_read",
    "action": "read",
    "target": "docs/public/readme.md",
    "resource": {"folder": "public", "classification": "public", "jurisdiction": "IN-DL"},
    "context": {
        "risk": 1,
        "jurisdiction": "IN-DL",
        "approval": "none",
        "spent_today": 0,
        "amount": 0,
        "budget": 5000,
    },
}

VALID_WRITE = {
    "actor": "agent:bob",
    "roles": ["writer"],
    "tool": "fs_write",
    "action": "write",
    "target": "workspace/data.json",
    "resource": {"folder": "workspace", "classification": "internal", "jurisdiction": "IN-DL"},
    "context": {
        "risk": 2,
        "jurisdiction": "IN-DL",
        "approval": "none",
        "spent_today": 0,
        "amount": 0,
        "budget": 5000,
    },
}

ALLOWED = ("fs_read", "fs_write")


def reasons_for(request, **kw):
    return [f.reason for f in rs.validate_request(request, rs.DEFAULT_REQUEST_SCHEMA, **kw)]


def test_valid_controls_have_no_findings():
    assert reasons_for(VALID_READ, allowed_tools=ALLOWED) == []
    assert reasons_for(VALID_WRITE, allowed_tools=ALLOWED) == []


def test_risk_zero_is_present_not_missing():
    request = copy.deepcopy(VALID_READ)
    request["context"]["risk"] = 0
    assert reasons_for(request, allowed_tools=ALLOWED) == []
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is True


@pytest.mark.parametrize(
    "field,path",
    [
        ("tool", "tool"),
        ("action", "action"),
        ("target", "target"),
        ("roles", "roles"),
        ("resource", "resource"),
        ("context", "context"),
    ],
)
def test_missing_required_field_is_named(field, path):
    request = copy.deepcopy(VALID_READ)
    del request[field]
    reasons = reasons_for(request, allowed_tools=ALLOWED)
    assert f"missing_attribute:{path}" in reasons
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False
    assert decision.verdict == lokahi.INDETERMINATE
    assert f"missing_attribute:{path}" in decision.reasons


@pytest.mark.parametrize(
    "field,path",
    [
        ("tool", "tool"),
        ("action", "action"),
        ("target", "target"),
        ("roles", "roles"),
        ("resource", "resource"),
        ("context", "context"),
    ],
)
def test_null_required_field_is_named(field, path):
    request = copy.deepcopy(VALID_READ)
    request[field] = None
    reasons = reasons_for(request, allowed_tools=ALLOWED)
    assert f"invalid_attribute:{path}" in reasons
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False
    assert f"invalid_attribute:{path}" in decision.reasons


def test_nested_required_fields_are_named():
    request = copy.deepcopy(VALID_READ)
    del request["resource"]["folder"]
    assert "missing_attribute:resource.folder" in reasons_for(request, allowed_tools=ALLOWED)
    request = copy.deepcopy(VALID_READ)
    del request["context"]["risk"]
    assert "missing_attribute:context.risk" in reasons_for(request, allowed_tools=ALLOWED)
    request = copy.deepcopy(VALID_WRITE)
    del request["context"]["jurisdiction"]
    assert "missing_attribute:context.jurisdiction" in reasons_for(request, allowed_tools=ALLOWED)


def test_empty_and_whitespace_strings_are_invalid():
    for field in ("tool", "action", "target"):
        for bad in ("", "   ", "\t\n"):
            request = copy.deepcopy(VALID_READ)
            request[field] = bad
            reasons = reasons_for(request, allowed_tools=ALLOWED)
            assert f"invalid_attribute:{field}" in reasons, (field, bad, reasons)
            assert rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED).allowed is False


def test_whitespace_is_trimmed_by_normalization():
    request = copy.deepcopy(VALID_READ)
    request["tool"] = "  fs_read  "
    request["action"] = " read "
    request["target"] = "  docs/public/readme.md  "
    request["roles"] = [" reader "]
    assert reasons_for(request, allowed_tools=ALLOWED) == []
    normalized = rs.normalize_request(request)
    assert normalized["tool"] == "fs_read"
    assert normalized["action"] == "read"
    assert normalized["target"] == "docs/public/readme.md"
    assert normalized["roles"] == ["reader"]
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is True


def test_bool_is_never_a_number():
    for bad in (False, True):
        request = copy.deepcopy(VALID_READ)
        request["context"]["risk"] = bad
        reasons = reasons_for(request, allowed_tools=ALLOWED)
        assert "invalid_attribute:context.risk" in reasons
        decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
        assert decision.allowed is False
        assert "invalid_attribute:context.risk" in decision.reasons
    request = copy.deepcopy(VALID_READ)
    request["context"]["spent_today"] = False
    assert "invalid_attribute:context.spent_today" in reasons_for(request, allowed_tools=ALLOWED)


def test_non_finite_and_wrong_typed_numbers_are_invalid():
    for bad in (float("nan"), float("inf"), float("-inf"), "1", [], {}, -1):
        request = copy.deepcopy(VALID_READ)
        request["context"]["risk"] = bad
        reasons = reasons_for(request, allowed_tools=ALLOWED)
        assert "invalid_attribute:context.risk" in reasons, (bad, reasons)


def test_out_of_float_range_integer_is_rejected_not_raised():
    huge = 10**400
    request = copy.deepcopy(VALID_READ)
    request["context"]["risk"] = huge
    reasons = reasons_for(request, allowed_tools=ALLOWED)
    assert "invalid_attribute:context.risk" in reasons, reasons
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False, decision
    assert decision.rule_id == "rule:request_schema", decision
    assert "invalid_attribute:context.risk" in decision.reasons, decision
    attributes = rs.extract_attributes(request)
    attributes["risk"] = huge
    verdict = lokahi.evaluate_rules(
        P5_RULES, attributes, request_schema=rs.DEFAULT_REQUEST_SCHEMA
    )
    assert verdict.allowed is False, verdict
    assert verdict.rule_id == "rule:request_schema", verdict
    assert "invalid_attribute:risk" in verdict.reasons, verdict


def test_roles_must_be_a_non_empty_list_of_non_empty_strings():
    for bad in ([], ["reader", ""], ["reader", 3], "reader", {}):
        request = copy.deepcopy(VALID_READ)
        request["roles"] = bad
        reasons = reasons_for(request, allowed_tools=ALLOWED)
        assert any(r.startswith("invalid_attribute:roles") for r in reasons), (bad, reasons)


def test_unknown_tool_is_named_and_allowlist_is_fail_closed():
    request = copy.deepcopy(VALID_READ)
    request["tool"] = "unknown_tool"
    reasons = reasons_for(request, allowed_tools=ALLOWED)
    assert "unknown_tool:unknown_tool" in reasons
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False
    assert "unknown_tool:unknown_tool" in decision.reasons
    # An empty allowlist denies every tool.
    assert "unknown_tool:fs_read" in reasons_for(VALID_READ, allowed_tools=())


def test_unknown_action_is_named():
    request = copy.deepcopy(VALID_READ)
    request["action"] = "fly"
    reasons = reasons_for(request, allowed_tools=ALLOWED)
    assert "unknown_action:fly" in reasons
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False
    assert "unknown_action:fly" in decision.reasons


def test_non_object_request_is_invalid_request():
    for bad in ("request", None, [], 7, True):
        findings = rs.validate_request(bad)
        assert findings and findings[0].reason.startswith("invalid_request:")
        decision = rs.evaluate_request(P5_RULES, bad, allowed_tools=ALLOWED)
        assert decision.allowed is False
        assert decision.verdict == lokahi.INDETERMINATE


def test_malformed_nested_objects_are_named():
    request = copy.deepcopy(VALID_READ)
    request["context"] = "not-an-object"
    assert "invalid_attribute:context" in reasons_for(request, allowed_tools=ALLOWED)
    request = copy.deepcopy(VALID_READ)
    request["resource"] = "not-an-object"
    assert "invalid_attribute:resource" in reasons_for(request, allowed_tools=ALLOWED)
    request = copy.deepcopy(VALID_READ)
    request["target"] = 123
    assert "invalid_attribute:target" in reasons_for(request, allowed_tools=ALLOWED)
    request = copy.deepcopy(VALID_READ)
    request["action"] = 123
    assert "invalid_attribute:action" in reasons_for(request, allowed_tools=ALLOWED)


def test_extract_attributes_rejects_malformed_shapes():
    with pytest.raises(ValueError):
        rs.extract_attributes("not-a-mapping")
    for field, bad in (("roles", "reader"), ("resource", "x"), ("context", [])):
        request = copy.deepcopy(VALID_READ)
        request[field] = bad
        with pytest.raises(ValueError):
            rs.extract_attributes(request)


def test_evaluate_rules_request_schema_checks_unreferenced_attributes():
    attributes = rs.extract_attributes(VALID_READ)
    decision = lokahi.evaluate_rules(
        P5_RULES, attributes, request_schema=rs.DEFAULT_REQUEST_SCHEMA
    )
    assert decision.allowed is True

    missing_target = dict(attributes)
    missing_target.pop("target")
    decision = lokahi.evaluate_rules(
        P5_RULES, missing_target, request_schema=rs.DEFAULT_REQUEST_SCHEMA
    )
    assert decision.allowed is False
    assert "missing_attribute:target" in decision.reasons

    bool_risk = dict(attributes)
    bool_risk["risk"] = False
    decision = lokahi.evaluate_rules(
        P5_RULES, bool_risk, request_schema=rs.DEFAULT_REQUEST_SCHEMA
    )
    assert decision.allowed is False
    assert "invalid_attribute:risk" in decision.reasons

    blank_target = dict(attributes)
    blank_target["target"] = "   "
    decision = lokahi.evaluate_rules(
        P5_RULES, blank_target, request_schema=rs.DEFAULT_REQUEST_SCHEMA
    )
    assert decision.allowed is False
    assert "invalid_attribute:target" in decision.reasons


def test_evaluate_rules_without_schema_is_unchanged():
    assert lokahi.evaluate_rules([{"effect": "allow"}], {}).allowed is True
    assert lokahi.evaluate_rules([{"effect": "allow"}], {"tool": "read"}).allowed is True


def test_evaluate_request_emits_explain_trace_with_named_diagnostic():
    request = copy.deepcopy(VALID_READ)
    del request["target"]
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED, explain="full")
    assert decision.allowed is False
    assert decision.rule_id == "rule:request_schema"
    assert decision.trace is not None
    assert decision.steps and decision.steps[0].reason == "missing_attribute:target"


def test_guard_call_schema():
    assert rs.validate_call({"tool": "fs_read", "action": "read", "target": "src/index.ts"}) == []
    reasons = [f.reason for f in rs.validate_call({"tool": "fs_read", "action": "fly", "target": " "})]
    assert "unknown_action:fly" in reasons
    assert "invalid_attribute:target" in reasons
    reasons = [f.reason for f in rs.validate_call({"tool": "unknown_tool", "action": "read", "target": "x"}, allowed_tools=("fs_read",))]
    assert "unknown_tool:unknown_tool" in reasons


def _gateway():
    key = b"request-schema-gateway-key-000000"
    manifest = Manifest(
        node="schema-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN", "IN-DL"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:schema.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(Signer(key))
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, Signer(key), approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore()
    )


def test_gateway_trims_tool_name_and_rejects_blank():
    gateway = _gateway()
    now = 1_800_000_000.0
    padded = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "  read_meter  ", "arguments": {"meter_id": "M-1"}},
    }
    response = gateway.intercept(padded, now=now)
    assert response.get("allowed") is True, response
    blank = {
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "   ", "arguments": {"meter_id": "M-1"}},
    }
    response = gateway.intercept(blank, now=now)
    assert response.get("allowed") is False
    assert "missing_tool_name" in response["error"]["data"]["reasons"][0]
    unknown = {
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "unknown_tool", "arguments": {"meter_id": "M-1"}},
    }
    response = gateway.intercept(unknown, now=now)
    assert response.get("allowed") is False
    assert any("tool_not_in_manifest:unknown_tool" in r for r in response["error"]["data"]["reasons"])
