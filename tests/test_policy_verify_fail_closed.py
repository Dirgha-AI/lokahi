# -*- coding: utf-8 -*-
"""lokahi_verify independent derivation fails closed on malformed rules.

SANC-609 F090/F091: malformed ``conditions`` and malformed rule scopes must
poison the verifier's independent rule derivation (like ``evaluate_ir`` after
PR #64), so a custom evaluator that returns ALLOW for a malformed policy is
caught as a fail-closed violation instead of passing as an unconditional allow.
"""
from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))

import lokahi_verify  # noqa: E402
from lokahi_policy_frontends import evaluate_ir  # noqa: E402

DOMAIN = {
    "format": "lokahi-verify-domain/1",
    "attributes": {
        "principal": ["User::alice"],
        "action": ["Action::read_meter"],
        "resource": ["Meter::m1"],
    },
}


def _allow_rule(**overrides):
    rule = {
        "id": "allow",
        "verdict": "ALLOW",
        "principal": "any",
        "action": "any",
        "resource": "any",
        "conditions": [],
    }
    rule.update(overrides)
    return rule


def _forbid_scope_rule(scope):
    return {
        "id": "deny",
        "verdict": "REFUSE",
        "principal": scope,
        "action": "any",
        "resource": "any",
        "conditions": [],
    }


def _always_allow(*args, **kwargs):
    return "ALLOW"


def test_falsy_malformed_conditions_poison_verification():
    for bad in ("", {}, 0, False):
        ir = {"rules": [_allow_rule(conditions=bad)]}
        report = lokahi_verify.verify_policy(ir, DOMAIN, evaluator=_always_allow)
        assert report["valid"] is False, bad
        assert report["properties"]["fail-closed"]["violation_count"] > 0, bad


def test_malformed_scope_poisons_verification():
    for scope in ({"operator": "bogus"}, {"operator": "in", "value": "x"}, 5):
        ir = {"rules": [_allow_rule(), _forbid_scope_rule(scope)]}
        report = lokahi_verify.verify_policy(ir, DOMAIN, evaluator=_always_allow)
        assert report["valid"] is False, scope
        assert report["properties"]["fail-closed"]["violation_count"] > 0, scope


def test_real_evaluator_fails_closed_on_malformed_rule():
    for bad in ("", {}, 0):
        ir = {"rules": [_allow_rule(conditions=bad)]}
        assert evaluate_ir(ir, principal="User::alice", action="Action::read_meter",
                           resource="Meter::m1") == "INDETERMINATE"
        report = lokahi_verify.verify_policy(ir, DOMAIN)
        assert report["valid"] is True, bad


def test_valid_rule_still_verifies():
    ir = {"rules": [_allow_rule()]}
    report = lokahi_verify.verify_policy(ir, DOMAIN)
    assert report["valid"] is True
