# -*- coding: utf-8 -*-
"""Property/fuzz tests for the fail-closed request-schema stack (Move 2).

Hypothesis-driven invariants over the Python gate engines:

* arbitrary malformed / missing / typed-wrong requests never allow and never
  raise out of ``evaluate_request``;
* every schema finding is a named diagnostic and forces an ``indeterminate``
  (REFUSED) decision;
* booleans are never accepted as numbers; NaN/Inf are rejected;
* whitespace-only strings are rejected and padded strings are trimmed;
* ``evaluate_rules(request_schema=...)`` fails closed on missing/typed-wrong
  attributes even when no rule reads them;
* the MCP gateway never allows a malformed ``tools/call`` or an unknown tool.

Run: python -m pytest tests/test_fail_closed_fuzz.py -q
"""
from __future__ import annotations

import copy
import math
import os
import sys

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

import lokahi  # noqa: E402
import lokahi_request_schema as rs  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402

FAST = settings(
    max_examples=120,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)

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
ALLOWED = ("fs_read", "fs_write")

_json_scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2 ** 31), max_value=2 ** 31),
    st.floats(allow_nan=True, allow_infinity=True),
    st.text(max_size=24),
)
_json_value = st.recursive(
    _json_scalar,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=12), children, max_size=4),
    ),
    max_leaves=12,
)


@given(_json_value)
@FAST
def test_arbitrary_request_never_allows_when_schema_fails(value):
    findings = rs.validate_request(value, rs.DEFAULT_REQUEST_SCHEMA, allowed_tools=ALLOWED)
    decision = rs.evaluate_request(P5_RULES, value, allowed_tools=ALLOWED)
    if findings:
        assert decision.allowed is False
        assert decision.verdict == lokahi.INDETERMINATE
        assert decision.reasons == [f.reason for f in findings]
        for finding in findings:
            assert finding.reason.split(":", 1)[0] in (
                "missing_attribute",
                "invalid_attribute",
                "unknown_tool",
                "unknown_action",
                "invalid_request",
            )
    else:
        # A schema-complete request can only be allowed by the rules themselves.
        assert decision.verdict in (
            lokahi.COMPLIANT,
            lokahi.FORBIDDEN,
            lokahi.ESCALATE,
            lokahi.NOT_APPLICABLE,
        )


@given(st.sampled_from(["tool", "action", "target", "roles", "resource", "context"]))
@FAST
def test_deleting_any_required_field_fails_closed(key):
    request = copy.deepcopy(VALID_READ)
    del request[key]
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False
    assert any(r.startswith("missing_attribute:") for r in decision.reasons)


@given(
    st.sampled_from(["tool", "action", "target"]),
    st.one_of(st.none(), st.booleans(), st.integers(), st.floats(), st.lists(st.text(), max_size=2), st.text(max_size=8)),
)
@FAST
def test_typed_wrong_envelope_fields_fail_closed(field, value):
    request = copy.deepcopy(VALID_READ)
    request[field] = value
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    schema_valid = False
    if isinstance(value, str) and value.strip():
        if field == "tool":
            schema_valid = value.strip() in ALLOWED
        elif field == "action":
            schema_valid = value.strip() in rs.DEFAULT_ACTIONS
        else:
            schema_valid = True
    if schema_valid:
        assert decision.verdict != lokahi.INDETERMINATE
    else:
        assert decision.allowed is False
        assert any(
            r.startswith("invalid_attribute:")
            or r.startswith("unknown_action:")
            or r.startswith("unknown_tool:")
            for r in decision.reasons
        ), (field, value, decision.reasons)


@given(st.one_of(st.booleans(), st.integers(), st.floats(allow_nan=True, allow_infinity=True), st.text(max_size=4)))
@FAST
def test_risk_accepts_only_finite_non_bool_numbers(value):
    request = copy.deepcopy(VALID_READ)
    request["context"]["risk"] = value
    findings = rs.validate_request(request, rs.DEFAULT_REQUEST_SCHEMA, allowed_tools=ALLOWED)
    valid_number = (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and math.isfinite(value)
        and value >= 0
    )
    if valid_number:
        assert findings == []
    else:
        assert any(f.reason == "invalid_attribute:context.risk" for f in findings)
        assert rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED).allowed is False


@given(st.text(max_size=16), st.text(max_size=16))
@FAST
def test_whitespace_padding_is_trimmed_and_blank_is_rejected(left, right):
    request = copy.deepcopy(VALID_READ)
    request["target"] = left + "docs/public/readme.md" + right
    if request["target"].strip() == "docs/public/readme.md":
        assert rs.validate_request(request, allowed_tools=ALLOWED) == []
        assert rs.normalize_request(request)["target"] == "docs/public/readme.md"
    blank = copy.deepcopy(VALID_READ)
    blank["target"] = left + right
    if not blank["target"].strip():
        assert any(
            f.reason == "invalid_attribute:target"
            for f in rs.validate_request(blank, allowed_tools=ALLOWED)
        )


@given(st.text(min_size=1, max_size=24))
@FAST
def test_unknown_tool_never_allows(tool):
    if tool.strip() in ALLOWED:
        return
    request = copy.deepcopy(VALID_READ)
    request["tool"] = tool
    decision = rs.evaluate_request(P5_RULES, request, allowed_tools=ALLOWED)
    assert decision.allowed is False
    if tool.strip():
        assert any(r.startswith("unknown_tool:") for r in decision.reasons)


@given(st.dictionaries(st.text(max_size=12), _json_value, max_size=6))
@FAST
def test_arbitrary_attributes_never_allow_when_schema_fails(attributes):
    findings = rs.validate_attributes(attributes, rs.DEFAULT_REQUEST_SCHEMA)
    decision = lokahi.evaluate_rules(
        P5_RULES, attributes, request_schema=rs.DEFAULT_REQUEST_SCHEMA
    )
    if findings:
        assert decision.allowed is False
        assert decision.verdict == lokahi.INDETERMINATE
        assert decision.reasons == [f.reason for f in findings]


@given(st.dictionaries(st.text(max_size=12), _json_value, max_size=6))
@FAST
def test_arbitrary_guard_calls_never_raise(call):
    findings = rs.validate_call(call, allowed_tools=ALLOWED)
    if findings:
        decision = rs.evaluate_request(
            P5_RULES, call, schema=rs.GUARD_CALL_SCHEMA, allowed_tools=ALLOWED
        )
        assert decision.allowed is False


def _gateway():
    key = b"fuzz-request-schema-gateway-key-000"
    manifest = Manifest(
        node="fuzz-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN", "IN-DL"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:fuzz.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(Signer(key))
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, Signer(key), approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore()
    )


_GATEWAY = None


def gateway():
    global _GATEWAY
    if _GATEWAY is None:
        _GATEWAY = _gateway()
    return _GATEWAY


@given(
    st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=24), st.lists(_json_scalar, max_size=3)),
    st.one_of(st.none(), st.booleans(), st.integers(), st.text(max_size=24), st.lists(_json_scalar, max_size=3)),
)
@FAST
def test_gateway_never_allows_malformed_tools_call(name, arguments):
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }
    response = gateway().intercept(message, now=1_800_000_000.0)
    if not (isinstance(name, str) and name.strip() == "read_meter" and isinstance(arguments, dict)):
        assert response.get("allowed") is False, (name, arguments, response)
    else:
        assert response.get("allowed") is True, (name, arguments, response)


@given(st.text(min_size=1, max_size=24))
@FAST
def test_gateway_never_allows_unknown_tool(tool):
    if tool.strip() == "read_meter":
        return
    message = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {"meter_id": "M-1"}},
    }
    response = gateway().intercept(message, now=1_800_000_000.0)
    assert response.get("allowed") is False, (tool, response)
