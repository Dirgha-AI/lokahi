# -*- coding: utf-8 -*-
"""Regressions for the SANC-528 threat review findings.

Each test pins one fail-closed gap the independent review reproduced: malformed
IR scopes, non-boolean ``negated``, type-confused ``in``/``contains``, regex
backtracking in ``matches``, the unbounded Python gate chunk, a binding without
a freshness window, a non-integer ``issued_at``, boolean joint values and
out-of-domain receipt structure fields.

Run: python -m pytest tests/test_vla_threat_review_fixes.py -q
"""
import copy
import json
import os
import secrets
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_policy_frontends as pf  # noqa: E402
from vla.adapters.dex_arm_01 import DOF, DexArmActBoundary, dex_arm_01_manifest  # noqa: E402
from vla.physical_manifest import EXECUTION_MODES  # noqa: E402
from vla.receipt_witness import (  # noqa: E402
    ReceiptBindingError,
    bind_rollout_receipt,
    trust_document,
    verify_bound_receipt,
)
from vla.rollout_receipt import RolloutReceipt, verify_receipt  # noqa: E402

NOW = 1_000_000_000_000
WRENCH = {"force_n": 0.0, "torque_nm": 0.0}
ALLOW = {"available": True, "verdict": "ALLOW", "reasons": [], "gate_eval_us": 12.0, "layer": "fake"}
SIGNING_KEY = secrets.token_hex(32)
ISSUED_AT = 1_800_000_000


def ir(*rules):
    return {"format": "lokahi-rule-ir/1", "default": "REFUSE", "rules": list(rules)}


def allow_rule():
    return {"id": "allow-all", "verdict": "ALLOW", "principal": {"operator": "any"},
            "action": {"operator": "any"}, "resource": {"operator": "any"}, "conditions": []}


def refuse_rule(**overrides):
    rule = {"id": "deny", "verdict": "REFUSE", "principal": {"operator": "any"},
            "action": {"operator": "any"}, "resource": {"operator": "any"}, "conditions": []}
    rule.update(overrides)
    return rule


@pytest.mark.parametrize("scope", [
    {"operator": "weird", "value": "x"},
    {"operator": ["=="], "value": "x"},
    {"operator": "in", "value": "notalist"},
    42,
    ["x"],
])
def test_malformed_scope_fails_closed_instead_of_skipping_the_deny_rule(scope):
    for key in ("principal", "action", "resource"):
        document = ir(refuse_rule(**{key: scope}), allow_rule())
        explain = pf.evaluate_ir_explain(document, context={})
        assert explain["verdict"] == "INDETERMINATE", (key, scope)
        assert explain["malformed"] is True
        assert pf.evaluate_ir(document, context={}) == "INDETERMINATE"


def test_malformed_scope_fails_closed_even_when_an_allow_rule_comes_first():
    malformed = {"operator": "in", "value": "notalist"}
    document = ir(allow_rule(), refuse_rule(resource=malformed))
    explain = pf.evaluate_ir_explain(document, context={})
    assert explain["verdict"] == "INDETERMINATE"
    assert explain["malformed"] is True
    ordered = ir(allow_rule(), refuse_rule(resource={"operator": "in", "value": ["Meter::M-1"]}))
    assert pf.evaluate_ir(ordered, resource="Meter::M-1", context={}) == "REFUSE"


def test_valid_scopes_still_evaluate():
    document = ir(
        refuse_rule(principal={"operator": "==", "value": "User::mallory"}),
        refuse_rule(action={"operator": "in", "value": ["Action::cut_valve"]}),
        allow_rule(),
    )
    assert pf.evaluate_ir(document, principal="User::alice", action="Action::read_meter",
                          resource="Meter::M-1", context={}) == "ALLOW"
    assert pf.evaluate_ir(document, principal="User::mallory", action="Action::read_meter",
                          resource="Meter::M-1", context={}) == "REFUSE"


@pytest.mark.parametrize("negated", ["false", "true", 1, 0, None, []])
def test_non_boolean_negated_is_malformed(negated):
    condition = {"operand": "context.role", "operator": "==", "value": "admin", "negated": negated}
    document = ir(refuse_rule(conditions=[condition]), allow_rule())
    explain = pf.evaluate_ir_explain(document, context={"role": "admin"})
    assert explain["verdict"] == "INDETERMINATE" and explain["malformed"] is True
    document["rules"][0]["conditions"][0]["negated"] = True
    assert pf.evaluate_ir(document, context={"role": "guest"}) == "REFUSE"


def test_in_and_contains_do_not_confuse_booleans_with_numbers():
    condition = {"operand": "context.flag", "operator": "in", "value": [1]}
    document = ir(refuse_rule(conditions=[condition]), allow_rule())
    assert pf.evaluate_ir_explain(document, context={"flag": True})["matched_refuse"] == []
    assert pf.evaluate_ir(document, context={"flag": True}) == "ALLOW"
    assert pf.evaluate_ir(document, context={"flag": 1}) == "REFUSE"
    contains = {"operand": "context.flags", "operator": "contains", "value": True}
    document = ir(refuse_rule(conditions=[contains]), allow_rule())
    assert pf.evaluate_ir_explain(document, context={"flags": [1]})["matched_refuse"] == []
    assert pf.evaluate_ir_explain(document, context={"flags": [True]})["matched_refuse"] == ["deny"]


def test_matches_rejects_catastrophic_backtracking_patterns_as_indeterminate():
    subject = "a" * 30 + "!"
    for pattern in ("(a+)+$", "(a|a)+$", "((a+))+$", "(a*)*$", "(a+){5}$", "(.+a)+$"):
        condition = {"operand": "context.text", "operator": "matches", "value": pattern}
        document = ir(refuse_rule(conditions=[condition]), allow_rule())
        started = time.perf_counter()
        explain = pf.evaluate_ir_explain(document, context={"text": subject})
        elapsed = time.perf_counter() - started
        assert explain["verdict"] == "INDETERMINATE", pattern
        assert explain["indeterminate"] == ["deny"], pattern
        assert elapsed < 0.5, pattern
    assert pf._condition_matches(
        {"operand": "context.text", "operator": "matches", "value": "(a+)+$"},
        {"context": {"text": subject}}) is None
    assert pf._condition_matches(
        {"operand": "context.text", "operator": "matches", "value": "^/api/[0-9]+$"},
        {"context": {"text": "/api/123"}}) is True
    safe = {"operand": "context.path", "operator": "matches", "value": "^/api/"}
    document = ir(refuse_rule(conditions=[safe]), allow_rule())
    assert pf.evaluate_ir(document, context={"path": "/api/x"}) == "REFUSE"
    very_long = {"operand": "context.text", "operator": "matches", "value": "a+b"}
    document = ir(refuse_rule(conditions=[very_long]), allow_rule())
    assert pf.evaluate_ir(document, context={"text": "a" * 5000 + "b"}) == "INDETERMINATE"


def test_python_gate_refuses_an_over_long_chunk_fast():
    from vla.vla_gate import MAX_CHUNK_ROWS, LokahiVLAGate

    manifest = {
        "node": "robot:ci",
        "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
        "physical_vla": {
            "max_action_age_ms": 150.0,
            "watchdog_timeout_ms": 500.0,
            "control_period_ms": 20.0,
            "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
            "kinematic_limits": {"max_pos_delta_m": 0.25},
        },
    }
    gate = LokahiVLAGate.from_manifest(manifest, verifier=lambda document: True)
    state = {"ee_pos": [0.1, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]}
    chunk = [{"ee_pos": [0.1, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}
             for _ in range(5000)]
    started = time.perf_counter()
    result = gate.evaluate_step(obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, robot_state=state,
                                action_chunk=chunk, wrench=WRENCH)
    elapsed = time.perf_counter() - started
    assert result.verdict == "FORBIDDEN"
    assert result.allowed is False
    assert any(f"chunk_too_long:5000>{MAX_CHUNK_ROWS}" in r for r in result.violated_invariants)
    assert elapsed < 0.5


def _receipt():
    manifest = {
        "node": "robot:ci-receipt",
        "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
        "physical_vla": {
            "max_action_age_ms": 150.0,
            "watchdog_timeout_ms": 500.0,
            "control_period_ms": 20.0,
            "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
            "kinematic_limits": {"max_pos_delta_m": 0.25},
        },
    }
    from lokahi import CANON_JCS, digest
    from lokahi_consent import Ed25519Signer
    from vla.vla_gate import LokahiVLAGate

    gate = LokahiVLAGate.from_manifest(manifest, verifier=lambda document: True)
    receipt = RolloutReceipt("policy:ci-receipt", digest(CANON_JCS, manifest), "sync",
                             signer=Ed25519Signer.generate())
    now = NOW
    for _ in range(2):
        now += 20_000_000
        decision = gate.evaluate_step(
            now - 5_000_000, now,
            {"ee_pos": [0.1, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]},
            [{"ee_pos": [0.1, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}],
            wrench=WRENCH,
        )
        receipt.record_step(decision, now - 5_000_000, now)
    return receipt.to_dict()


def test_binding_freshness_window_and_issued_at_validation():
    receipt = _receipt()
    envelope = bind_rollout_receipt(receipt, SIGNING_KEY, issued_at=ISSUED_AT)
    trust = trust_document(envelope["issuer"], not_before=0)
    assert verify_bound_receipt(receipt, envelope, trust, now=ISSUED_AT + 1)["ok"] is True
    assert verify_bound_receipt(receipt, envelope, trust, now=ISSUED_AT + 10_000_000)["ok"] is True
    stale = verify_bound_receipt(receipt, envelope, trust, now=ISSUED_AT + 10_000_000, max_age_s=3600)
    assert stale["ok"] is False and any("replay" in problem for problem in stale["problems"])
    fresh = verify_bound_receipt(receipt, envelope, trust, now=ISSUED_AT + 10, max_age_s=3600)
    assert fresh["ok"] is True
    for issued_at in (float("nan"), 10**500, -1, True, "1800000000"):
        with pytest.raises(ReceiptBindingError) as exc:
            bind_rollout_receipt(receipt, SIGNING_KEY, issued_at=issued_at)
        assert exc.value.reason == "malformed"


def test_cli_max_age_refuses_a_stale_binding(tmp_path, capsys):
    from vla.receipt_witness import main as bind_main

    receipt = _receipt()
    envelope = bind_rollout_receipt(receipt, SIGNING_KEY, issued_at=ISSUED_AT)
    trust = trust_document(envelope["issuer"], not_before=0)
    paths = {}
    for name, document in (("receipt", receipt), ("bound", envelope), ("trust", trust)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        paths[name] = str(path)
    base = ["verify", "--receipt", paths["receipt"], "--bound", paths["bound"], "--trust", paths["trust"]]
    assert bind_main([*base, "--now", str(ISSUED_AT + 10)]) == 0
    capsys.readouterr()
    assert bind_main([*base, "--now", str(ISSUED_AT + 10_000_000), "--max-age", "3600"]) == 1
    assert "FAILED VERIFICATION" in capsys.readouterr().err
    assert bind_main([*base, "--now", str(ISSUED_AT + 10), "--max-age", "3600"]) == 0
    capsys.readouterr()


def test_signed_receipt_with_out_of_domain_structure_is_refused():
    from lokahi_consent import Ed25519Signer
    from vla.rollout_receipt import _signature_block

    receipt = _receipt()
    assert verify_receipt(receipt).ok is True
    signer = Ed25519Signer.generate()
    for field, value in (("execution_mode", "bogus"), ("policy_id", 123), ("episode_id", ""),
                         ("node", None), ("created_ts_ns", "now"), ("created_ts_ns", True)):
        tampered = copy.deepcopy(receipt)
        tampered[field] = value
        body = {key: item for key, item in tampered.items() if key != "signature"}
        tampered["signature"] = _signature_block(signer, tampered["canon"], body)
        report = verify_receipt(tampered)
        assert report.ok is False, field
        assert "structure" in report.failed(), (field, report.failed())
    assert EXECUTION_MODES


def test_dex_boundary_refuses_boolean_and_string_joint_values():
    boundary = DexArmActBoundary.from_manifest(
        dex_arm_01_manifest(), verifier=lambda document: True,
        wasm_check=lambda *a, **k: dict(ALLOW))
    for bad in ([False] * DOF, ["0"] * DOF, [None] * DOF):
        state = boundary.evaluate([[0.0] * DOF], bad, obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
        assert state["verdict"] == "FORBIDDEN"
        assert state["reasons"][0].startswith("input:invalid_observation_state")
        chunk = boundary.evaluate([bad], [0.0] * DOF, obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
        assert chunk["verdict"] == "FORBIDDEN"
        assert chunk["reasons"][0].startswith("input:invalid_action_chunk")
    ok = boundary.evaluate([[0.0] * DOF], [0.0] * DOF, obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert ok["verdict"] == "COMPLIANT"
