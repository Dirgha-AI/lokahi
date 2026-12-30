# -*- coding: utf-8 -*-
"""L2 deterministic explain trace tests."""
from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

import lokahi  # noqa: E402
from lokahi import (  # noqa: E402
    COMPLIANT, ESCALATE, FORBIDDEN, INDETERMINATE, NOT_APPLICABLE,
    Action, Consent, Decision, Ledger, Manifest, Signer, bind_consents,
    compute_action_digest, evaluate, evaluate_rules,
)
from lokahi_explain import (  # noqa: E402
    ExplainLevel, build_inputs, build_trace, normalize_level, trace_id_for,
    validate_trace,
)
import lokahi_ops  # noqa: E402
from lokahi_authzen import AuthZENRequest, decision_response  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"explain-test-key-00000000000000"
NOW = 1_800_000_000.0


def _manifest(**overrides):
    values = dict(
        node="explain-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"safety_critical": 10, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="steward-1",
    )
    values.update(overrides)
    m = Manifest(**values)
    m.sign(Signer(KEY))
    return m


def _action(**overrides):
    values = dict(
        requester="svc-req", tool="read_meter", features=["meter_id"],
        jurisdiction="IN-DL", requester_operator="org-req",
    )
    values.update(overrides)
    return Action(**values)


def _consent(operator, node, decision="yes", manifest=None, action=None, nonce=""):
    c = Consent(operator=operator, node=node, decision=decision)
    if manifest is not None and action is not None:
        c = Consent(
            operator=operator, node=node, decision=decision,
            bound_action_digest=compute_action_digest(manifest, action, nonce),
        )
    return c


def _deny_cases():
    cases = []

    m = Manifest(
        node="n", informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN-DL"], exceptions={},
        expires="2030-01-01T00:00:00Z", steward="s",
    )
    cases.append(("R1.manifest.unsigned", m, _action(), [], Signer(KEY), False, ""))

    m2 = _manifest()
    cases.append(("R2.manifest.unverifiable", m2, _action(), [], Signer(b"wrong-key-000000000000000000"), False, ""))

    cases.append(("R3.manifest.expired", _manifest(expires="2000-01-01T00:00:00Z"), _action(), [], Signer(KEY), False, ""))

    cases.append(("R4.forbidden_target", _manifest(informational=["meter_id", "protest_history"]),
                  _action(features=["protest_history"]), [], Signer(KEY), False, ""))

    cases.append(("R5.feature_out_of_manifest", _manifest(), _action(features=["unknown_feature"]),
                  [], Signer(KEY), False, ""))

    cases.append(("R5.physical_envelope",
                  _manifest(physical_envelope={"max_contact_force_n": 5.0}),
                  _action(physical_params={"contact_force_n": 99.0}), [], Signer(KEY), False, ""))

    cases.append(("R6.jurisdiction_mismatch", _manifest(), _action(jurisdiction="IN-MH"),
                  [], Signer(KEY), False, ""))

    cases.append(("R7.residency_violation", _manifest(), _action(stores_in=["US"]),
                  [], Signer(KEY), False, ""))

    cases.append(("R8.exception_rate_exceeded", _manifest(), _action(declared_by="op-decl", exceptions_used=10),
                  [], Signer(KEY), False, ""))

    # R10-R15 need a bound ring.
    m_ring = _manifest()
    a_rev = _action(reversible=False)
    digest = compute_action_digest(m_ring, a_rev, "")

    def c(op, node, decision="yes"):
        return Consent(op, node, decision=decision, bound_action_digest=digest)

    cases.append(("R10.requester_in_ring", m_ring, a_rev, [c("op-x", "svc-req")], Signer(KEY), False, ""))
    a_op = _action(reversible=False, requester_operator="op-req")
    cases.append(("R11.requester_operator_in_ring", m_ring, a_op,
                  [Consent("op-req", "other-node", decision="yes",
                           bound_action_digest=compute_action_digest(m_ring, a_op, ""))], Signer(KEY), False, ""))
    a_dec = _action(reversible=False, declared_by="op-decl")
    cases.append(("R12.declaring_party_in_ring", m_ring, a_dec,
                  [Consent("op-decl", "other-node", decision="yes",
                           bound_action_digest=compute_action_digest(m_ring, a_dec, ""))], Signer(KEY), False, ""))
    cases.append(("R13.suspended_by_ring", m_ring, a_rev,
                  [c("op-1", "node-1", "no"), c("op-2", "node-2", "no")], Signer(KEY), False, ""))
    cases.append(("R14.non_response", m_ring, a_rev, [], Signer(KEY), True, ""))
    cases.append(("R15.quorum", m_ring, a_rev, [c("op-1", "node-1")], Signer(KEY), False, ""))
    return cases


def test_every_deny_rule_has_rule_id_inputs_and_valid_trace():
    for rule_id, manifest, action, consents, signer, timed_out, _nonce in _deny_cases():
        decision = evaluate(
            manifest, action, consents, signer=signer, now=NOW, timed_out=timed_out,
        )
        assert decision.verdict in (FORBIDDEN, ESCALATE, INDETERMINATE), rule_id
        assert decision.rule_id == rule_id, (rule_id, decision.rule_id, decision.reasons)
        assert isinstance(decision.inputs, dict) and decision.inputs
        assert isinstance(decision.trace, dict), rule_id
        assert decision.trace["rule_id"] == rule_id
        assert decision.trace["level"] == "fails"
        assert validate_trace(decision.trace) == [], (rule_id, validate_trace(decision.trace))
        # Every deny carries at least one failing step.
        assert decision.trace["steps"], rule_id
        assert decision.trace["steps"][0]["rule_id"] == rule_id


def test_allow_paths_and_quorum_met():
    m = _manifest()
    allow = evaluate(m, _action(), signer=Signer(KEY), now=NOW)
    assert allow.verdict == COMPLIANT
    assert allow.rule_id == "R9.within_manifest"
    assert allow.trace is None  # default none for allows

    a_rev = _action(reversible=False)
    digest = compute_action_digest(m, a_rev, "")
    consents = [
        Consent(f"op-{i}", f"node-{i}", decision="yes", bound_action_digest=digest)
        for i in range(3)
    ]
    allowed = evaluate(m, a_rev, consents, signer=Signer(KEY), now=NOW)
    assert allowed.verdict == COMPLIANT
    assert allowed.rule_id == "R15.quorum"
    assert allowed.trace is None
    full = evaluate(m, a_rev, consents, signer=Signer(KEY), now=NOW, explain="full")
    assert full.trace["level"] == "full"
    assert validate_trace(full.trace) == []
    assert any(step["status"] == "pass" and step["rule_id"] == "R15.quorum"
               for step in full.trace["steps"])


def test_level_semantics_notes_fails_full():
    m = _manifest(informational=["meter_id", "protest_history"])
    a = _action(features=["protest_history"])
    notes = evaluate(m, a, signer=Signer(KEY), now=NOW, explain="notes").trace
    fails = evaluate(m, a, signer=Signer(KEY), now=NOW, explain="fails").trace
    full = evaluate(m, a, signer=Signer(KEY), now=NOW, explain="full").trace
    for trace in (notes, fails, full):
        assert validate_trace(trace) == []
    assert [s["rule_id"] for s in fails["steps"]] == ["R4.forbidden_target"]
    assert len(notes["steps"]) >= len(fails["steps"])
    assert len(full["steps"]) >= len(notes["steps"])
    assert all("inputs" not in s and "observed" not in s for s in notes["steps"])
    assert all("inputs" not in s and "observed" not in s for s in fails["steps"])
    assert any("observed" in s for s in full["steps"])
    assert any(s["status"] == "skipped" for s in full["steps"])
    assert normalize_level(ExplainLevel.FULL) == "full"


def test_trace_is_deterministic_key_order_invariant_and_recomputable():
    m = _manifest()
    a1 = _action(features=["meter_id"])
    a2 = _action(features=["meter_id"])
    t1 = evaluate(m, a1, signer=Signer(KEY), now=NOW, explain="full").trace
    t2 = evaluate(m, a2, signer=Signer(KEY), now=NOW, explain="full").trace
    assert json.dumps(t1, sort_keys=True) == json.dumps(t2, sort_keys=True)
    assert t1["trace_id"] == t2["trace_id"]
    assert t1["trace_id"] == trace_id_for({k: v for k, v in t1.items() if k != "trace_id"})
    # Forged/mismatched trace is rejected.
    forged = dict(t1)
    forged["rule_id"] = "R99.forged"
    assert validate_trace(forged)
    forged2 = dict(t1)
    forged2["trace_id"] = "sha256:" + "0" * 64
    assert validate_trace(forged2)


def test_inputs_are_masked_and_secret_never_leaks():
    m = _manifest()
    a = _action(
        requester="alice@example.com",
        purpose="password=hunter2",
        physical_params={"contact_force_n": 1.0, "api_key": "sk-secret-xyz"},
    )
    decision = evaluate(
        m, a, signer=Signer(KEY), now=NOW, explain="full",
    )
    assert decision.verdict in (FORBIDDEN, COMPLIANT)
    trace = decision.trace
    raw = json.dumps(trace)
    assert "alice@example.com" not in raw
    assert "hunter2" not in raw
    assert "sk-secret-xyz" not in raw
    assert trace["inputs"]["action"]["requester"] == "[EMAIL]"
    assert trace["inputs_masked"] is True
    assert validate_trace(trace) == []


def test_inputs_cap_depth_and_size():
    deep = {"x": None}
    cur = deep
    for _ in range(60):
        cur["x"] = {"x": None}
        cur = cur["x"]
    decision = evaluate_rules(
        [{"id": "deep", "effect": "allow"}],
        {"blob": "a" * 20000, "deep": deep},
        explain="fails",
    )
    trace = decision.trace
    assert validate_trace(trace) == []
    assert len(json.dumps(trace["inputs"])) < 20000


def test_evaluate_rules_ids_errors_and_missing_attribute():
    denied = evaluate_rules([{"id": "deny-wipe", "effect": "deny"}], {"tool": "wipe"})
    assert denied.verdict == FORBIDDEN
    assert denied.rule_id == "rule:deny-wipe"
    assert denied.trace["steps"][0]["rule_id"] == "rule:deny-wipe"
    assert validate_trace(denied.trace) == []

    missing = evaluate_rules(
        [{"id": "needs", "effect": "allow", "when": lambda a: a["amount"] > 1}], {}
    )
    assert missing.verdict == INDETERMINATE
    assert missing.rule_id == "rule:needs"
    assert missing.trace["steps"][0]["status"] == "error"
    assert validate_trace(missing.trace) == []

    def boom(attrs):
        raise RuntimeError("boom")

    errored = evaluate_rules([{"id": "boom", "effect": "allow", "when": boom}], {})
    assert errored.verdict == INDETERMINATE
    assert errored.rule_id == "rule:boom"

    unknown = evaluate_rules([{"id": "u", "effect": "shrug"}], {})
    assert unknown.verdict == INDETERMINATE
    assert unknown.rule_id == "rule:u"

    none = evaluate_rules([], {})
    assert none.verdict == NOT_APPLICABLE
    assert none.trace is None


def _gateway(**kwargs):
    m = _manifest(tools={
        "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
        "cut_valve": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
    })
    return LokahiMCPGateway(
        m, Signer(KEY), approvers={}, approval_store=ApprovalStore(), **kwargs,
    )


def _rpc(tool="read_meter", arguments=None, extra_params=None, i=1):
    params = {"name": tool, "arguments": arguments if arguments is not None else {"meter_id": "M-1"}}
    if extra_params:
        params.update(extra_params)
    return {"jsonrpc": "2.0", "id": i, "method": "tools/call", "params": params}


def test_gateway_denies_carry_rule_id_inputs_and_valid_trace():
    cases = []

    gw = _gateway()
    cases.append((gw.intercept(_rpc(tool="unknown_tool"), now=NOW), "G.tool_not_in_manifest"))
    cases.append((gw.intercept(_rpc(arguments=["not-an-object"]), now=NOW), "G.malformed_arguments"))
    cases.append((gw.intercept(_rpc(extra_params={"_lokahi": {"x": 1}}), now=NOW), "G.control_metadata"))
    cases.append((gw.intercept(_rpc(arguments={"meter_id": "M-1", "extra": "x"}), now=NOW), "G.argument_policy"))
    cases.append((gw.intercept(_rpc(arguments={"meter_id": "M-1", "api_key": "sk-1234567890"}), now=NOW), "G.argument_policy"))

    # Kill switch.
    gw_ks = _gateway()
    gw_ks.pause_agent("consumer:blocked", operator="op", now=NOW)
    cases.append((gw_ks.intercept(_rpc(), now=NOW, consumer="blocked"), "G.killswitch"))

    # Tool ACL.
    class DenyAll:
        def may_invoke(self, consumer, tool):
            return False, "tool_acl_denied:test"

    cases.append((_gateway(tool_acl=DenyAll()).intercept(_rpc(), now=NOW), "G.tool_acl"))

    # Tool pinning.
    cases.append((_gateway(tool_pins={"tools": {}}).intercept(_rpc(), now=NOW), "G.tool_pinning"))

    # Fail-secure.
    gw_fs = _gateway()
    gw_fs.failsecure.enter_secure_state("test", now=NOW)
    cases.append((gw_fs.intercept(_rpc(), now=NOW), "G.failsecure"))

    # Layer 1 preflight.
    class RefusingPreflight:
        def check(self, payload, manifest, **_kwargs):
            class V:
                refused = True
                reasons = ["blocked"]
                budget_us = 10
            return V()

    cases.append((_gateway(preflight=RefusingPreflight()).intercept(_rpc(), now=NOW), "G.layer1_preflight"))

    # Content classifier enforce high-confidence secret.
    gw_cc = _gateway(content_classifier_mode="enforce")
    cases.append((
        gw_cc.intercept(_rpc(arguments={"meter_id": "AKIAABCDEFGHIJKLMNOP"}), now=NOW),
        "G.content_classifier",
    ))

    for response, expected_rule in cases:
        assert response["allowed"] is False, expected_rule
        data = response["error"]["data"]
        assert data["rule_id"] == expected_rule, (expected_rule, data.get("rule_id"), data.get("reasons"))
        assert isinstance(data["inputs"], dict)
        assert isinstance(data["trace"], dict)
        assert data["trace"]["rule_id"] == expected_rule
        assert validate_trace(data["trace"]) == [], (expected_rule, validate_trace(data["trace"]))
        assert data["_meta"]["trace_digest"] == data["trace"]["trace_id"]


def test_ops_and_authzen_expose_same_trace_fields():
    gw = _gateway()
    result = lokahi_ops.decide(
        gw, lokahi_ops.DecideRequest(tool="unknown_tool", arguments={}, now=NOW),
    )
    assert result.rule_id == "G.tool_not_in_manifest"
    assert result.trace_digest == result.trace["trace_id"]
    assert validate_trace(result.trace) == []
    as_dict = result.to_dict()
    assert as_dict["rule_id"] == "G.tool_not_in_manifest"
    assert as_dict["trace"]["rule_id"] == "G.tool_not_in_manifest"
    wire = lokahi_ops.tool_result(result)
    assert wire["_meta"]["lokahi"]["rule_id"] == "G.tool_not_in_manifest"

    # Passthrough is NOT_APPLICABLE, never reported as a deny.
    passthrough = lokahi_ops.decide(
        gw, lokahi_ops.DecideRequest(message={"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
    )
    assert passthrough.outcome == "NOT_APPLICABLE"
    assert passthrough.trace is None

    request = AuthZENRequest(
        subject_type="workload", subject_id="agent:test", subject_properties={},
        action_name="unknown_tool", action_properties={},
        resource_type="tool", resource_id="unknown_tool", resource_properties={},
        context={},
    )
    az_result = lokahi_ops.decide(gw, request.decide_request())
    response = decision_response(az_result, request)
    assert response["decision"] is False
    assert response["context"]["rule_id"] == "G.tool_not_in_manifest"
    assert response["context"]["trace_digest"] == az_result.trace_digest
    assert response["context"]["trace"]["rule_id"] == "G.tool_not_in_manifest"


def test_now_injection_changes_trace_id_only_when_now_changes():
    m = _manifest(expires="2030-01-01T00:00:00Z")
    a = _action()
    t1 = evaluate(m, a, signer=Signer(KEY), now=NOW, explain="full").trace
    t2 = evaluate(m, a, signer=Signer(KEY), now=NOW, explain="full").trace
    t3 = evaluate(m, a, signer=Signer(KEY), now=NOW + 1, explain="full").trace
    assert t1["trace_id"] == t2["trace_id"]
    assert t1["trace_id"] != t3["trace_id"]
    assert t1["inputs"]["now"] == NOW


if __name__ == "__main__":
    import unittest

    unittest.main()
