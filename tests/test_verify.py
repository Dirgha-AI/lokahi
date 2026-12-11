# -*- coding: utf-8 -*-
"""Bounded offline policy verification (Cedar validation-triad item 3).

Covers ``tools/lokahi_verify.py``: exhaustive enumeration of a finite
domain under a combination bound (refused, never approximated, when
the bound is exceeded); P1 forbid-precedence, P2
no-allow-without-match, P3 fail-closed (INDETERMINATE is never ALLOW)
and P4 user invariants, each with the exact counterexample
assignment; the primary, flat and lokahi_schema-style domain shapes;
and the CLI exit codes (0 pass / 1 violation / 2 bounded-inconclusive
/ 3 usage-infra refusal).

Run: python -m pytest tests/test_verify.py -q
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import lokahi_verify as verify_mod  # noqa: E402
from lokahi_policy_frontends import evaluate_ir  # noqa: E402

PY = sys.executable
CLI = ROOT / "tools" / "lokahi_verify.py"


def cond(operand, operator="==", value=None, negated=False):
    return {"operand": operand, "operator": operator,
            "value": value, "negated": negated}


def rule(rule_id, kind, verdict, conditions=(), **scopes):
    doc = {
        "id": rule_id, "kind": kind, "effect": verdict, "verdict": verdict,
        "principal": {"operator": "any", "value": None},
        "action": {"operator": "any", "value": None},
        "resource": {"operator": "any", "value": None},
        "conditions": list(conditions),
    }
    doc.update(scopes)
    return doc


def ir(*rules):
    return {"format": "lokahi-rule-ir/1", "rules": list(rules)}


def always_allow(ir_doc, principal=None, action=None, resource=None, context=None):
    """A combiner that ignores forbid rules entirely (the bug P1 exists to catch)."""
    return "ALLOW"


def run_cli(*args):
    return subprocess.run(
        [PY, str(CLI), *args], capture_output=True, text=True,
        encoding="utf-8", errors="replace", cwd=str(ROOT), timeout=120)


def write_json(tmp_path, name, doc):
    path = tmp_path / name
    path.write_text(json.dumps(doc), encoding="utf-8")
    return str(path)


# ----------------------------------------------------------------------
# Clean policy passes (P1-P3 with the real evaluator)
# ----------------------------------------------------------------------

def test_clean_policy_passes_and_checks_every_assignment():
    policy = ir(
        rule("forbid-big", "forbid", "REFUSE",
             [cond("context.amount", ">", 1000)]),
        rule("permit-small", "permit", "ALLOW",
             [cond("context.amount", "<=", 1000)]),
    )
    domain = {"format": "lokahi-verify-domain/1",
              "attributes": {"context.amount": [0, 500, 2000]}}
    report = verify_mod.verify_policy(policy, domain)
    assert report["format"] == "lokahi-verify-report/1"
    assert report["valid"] is True
    assert report["checked"] == 3
    assert report["bound"] == {"max_combinations": 100_000,
                                "combinations": 3, "checked": 3}
    assert report["decisions"] == {"ALLOW": 2, "REFUSE": 1}
    for name in ("forbid-precedence", "no-allow-without-match", "fail-closed"):
        prop = report["properties"][name]
        assert prop["passed"] is True, name
        assert prop["checked"] == 3
        assert prop["violation_count"] == 0
        assert prop["counterexamples"] == []
    assert report["properties"]["invariant"]["checked"] == 0
    assert report["counterexamples"] == []


def test_empty_domain_checks_the_single_empty_assignment():
    report = verify_mod.verify_policy(
        ir(rule("permit-all", "permit", "ALLOW")), {"attributes": {}})
    assert report["valid"] is True
    assert report["checked"] == 1
    assert report["decisions"] == {"ALLOW": 1}


def test_principal_identity_and_attributes_resolve_together():
    # principal == User::alice scope AND principal.department condition
    # must both be satisfiable in one request.
    policy = ir(rule(
        "permit-eng-alice", "permit", "ALLOW",
        [cond("principal.department", "==", "eng")],
        principal={"operator": "==", "value": "User::alice"}))
    domain = {"attributes": {
        "principal": ["User::alice", "User::bob"],
        "principal.department": ["eng", "sales"],
    }}
    report = verify_mod.verify_policy(policy, domain)
    assert report["valid"] is True, report["counterexamples"]
    assert report["checked"] == 4
    assert report["decisions"] == {"ALLOW": 1, "REFUSE": 3}


# ----------------------------------------------------------------------
# P1: forbid-precedence
# ----------------------------------------------------------------------

def test_forbid_overridden_allow_is_caught_under_a_broken_combiner():
    # evaluate_ir itself reorders REFUSE first, so the real evaluator
    # cannot produce this; the verifier's independent re-derivation
    # exists to catch combiners that let the ALLOW out anyway.
    policy = ir(
        rule("permit-all", "permit", "ALLOW"),
        rule("forbid-emergency", "forbid", "REFUSE",
             [cond("context.emergency", "==", True)]),
    )
    domain = {"attributes": {"context.emergency": [True, False]}}
    report = verify_mod.verify_policy(policy, domain, evaluator=always_allow)
    assert report["valid"] is False
    # The real evaluator on the same policy refuses the emergency case:
    assert evaluate_ir(policy, context={"emergency": True}) == "REFUSE"
    prop = report["properties"]["forbid-precedence"]
    assert prop["passed"] is False
    assert prop["checked"] == 2
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["assignment"] == {"context.emergency": True}
    assert counterexample["decision"] == "ALLOW"
    assert counterexample["matching_forbid_rules"] == ["forbid-emergency"]


def test_forbid_kind_overridden_allow_is_caught_with_the_real_evaluator():
    # kind says "forbid" but verdict says ALLOW: the evaluator obeys
    # the verdict, the verifier checks both readings and catches it.
    contradictory = rule(
        "forbid-emergency", "forbid", "ALLOW",
        [cond("context.emergency", "==", True)])
    policy = ir(contradictory)
    domain = {"attributes": {"context.emergency": [True, False]}}
    assert evaluate_ir(policy, context={"emergency": True}) == "ALLOW"
    report = verify_mod.verify_policy(policy, domain)
    assert report["valid"] is False
    prop = report["properties"]["forbid-precedence"]
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["assignment"] == {"context.emergency": True}
    assert counterexample["matching_forbid_rules"] == ["forbid-emergency"]


def test_allow_without_any_matching_permit_is_caught():
    policy = ir(rule("permit-small", "permit", "ALLOW",
                     [cond("context.amount", "<=", 1000)]))
    domain = {"attributes": {"context.amount": [500, 2000]}}
    report = verify_mod.verify_policy(policy, domain, evaluator=always_allow)
    assert report["valid"] is False
    prop = report["properties"]["no-allow-without-match"]
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["assignment"] == {"context.amount": 2000}
    assert counterexample["matching_permit_rules"] == []


# ----------------------------------------------------------------------
# P3: fail-closed -- INDETERMINATE is never ALLOW
# ----------------------------------------------------------------------

def _missing_clearance_policy():
    return ir(
        rule("permit-cleared", "permit", "ALLOW",
             [cond("context.clearance", "==", "approved")]),
        rule("permit-all", "permit", "ALLOW"),
    )


MISSING_MARKER_DOMAIN = {"attributes": {"context.clearance": [
    {"__missing__": True}, "approved", "guest"]}}


def test_indeterminate_is_never_reported_as_allow():
    report = verify_mod.verify_policy(
        _missing_clearance_policy(), MISSING_MARKER_DOMAIN)
    # Missing clearance -> INDETERMINATE (never skipped for the
    # unconditional permit); the other two assignments ALLOW.
    assert report["decisions"] == {"ALLOW": 2, "INDETERMINATE": 1}
    prop = report["properties"]["fail-closed"]
    assert prop["checked"] == 3
    assert prop["passed"] is True
    assert prop["counterexamples"] == []
    assert report["valid"] is True


def test_allow_despite_missing_operand_is_caught_with_exact_assignment():
    report = verify_mod.verify_policy(
        _missing_clearance_policy(), MISSING_MARKER_DOMAIN,
        evaluator=always_allow)
    prop = report["properties"]["fail-closed"]
    assert prop["passed"] is False
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["assignment"] == {
        "context.clearance": {"__missing__": True}}
    assert counterexample["decision"] == "ALLOW"
    assert counterexample["indeterminate_rules"] == ["permit-cleared"]


def test_malformed_rule_poisons_allow_to_fail_closed_violation():
    policy = ir(
        {"id": "broken", "kind": "permit", "verdict": "ALLOW",
         "conditions": [{"operand": "context.x", "operator": "~=",
                         "value": 1}]},
        rule("permit-all", "permit", "ALLOW"),
    )
    report = verify_mod.verify_policy(
        policy, {"attributes": {"context.x": [1]}}, evaluator=always_allow)
    prop = report["properties"]["fail-closed"]
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["malformed_rule"] is True
    assert counterexample["assignment"] == {"context.x": 1}
    # ...and the real evaluator fails closed on the same policy:
    assert evaluate_ir(policy, context={"x": 1}) == "INDETERMINATE"


# ----------------------------------------------------------------------
# Bound: refused, never approximated
# ----------------------------------------------------------------------

def test_domain_exceeding_the_bound_is_refused():
    policy = ir(rule("permit-all", "permit", "ALLOW"))
    domain = {"attributes": {
        f"context.a{i}": [0, 1, 2] for i in range(5)}}  # 3**5 = 243
    with pytest.raises(verify_mod.BoundExceededError) as excinfo:
        verify_mod.verify_policy(policy, domain, max_combinations=10)
    assert excinfo.value.max_combinations == 10
    assert excinfo.value.combinations > 10
    assert excinfo.value.code == "bound_exceeded"


def test_bound_counts_missing_as_a_candidate_value():
    normalized = verify_mod.normalize_domain(MISSING_MARKER_DOMAIN)
    assert verify_mod.domain_combinations(normalized) == 3
    (assignment,) = [
        a for a in verify_mod.enumerate_assignments(normalized)
        if a["context.clearance"] is verify_mod.MISSING]
    assert assignment == {"context.clearance": verify_mod.MISSING}


# ----------------------------------------------------------------------
# P4: user invariants
# ----------------------------------------------------------------------

def test_invariant_violation_yields_the_exact_counterexample():
    policy = ir(rule("permit-any-amount", "permit", "ALLOW",
                     [cond("context.amount", ">=", 0)]))
    domain = {"attributes": {"context.amount": [500, 2000]}}
    report = verify_mod.verify_policy(
        policy, domain, invariant="never allow when context.amount > 1000")
    assert report["valid"] is False
    prop = report["properties"]["invariant"]
    assert prop["applicable"] is True
    assert prop["checked"] == 2
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["assignment"] == {"context.amount": 2000}
    assert counterexample["decision"] == "ALLOW"
    assert counterexample["expression"] == \
        "never allow when context.amount > 1000"
    # P1-P3 themselves hold: this is purely the user's invariant.
    assert report["properties"]["forbid-precedence"]["passed"] is True


def test_invariant_predicate_form_and_allow_only_form():
    policy = ir(rule("permit-any-amount", "permit", "ALLOW"))
    domain = {"attributes": {"input.amount": [500, 2000]}}
    report = verify_mod.verify_policy(
        policy, domain,
        invariant="decision != 'ALLOW' or input.amount <= 1000")
    assert report["properties"]["invariant"]["violation_count"] == 1
    assert report["counterexamples"][0]["assignment"] == {"input.amount": 2000}

    clean = verify_mod.verify_policy(
        ir(rule("permit-small", "permit", "ALLOW",
                [cond("context.amount", "<=", 1000)])),
        {"attributes": {"context.amount": [500, 2000]}},
        invariant="allow only when context.amount <= 1000")
    assert clean["valid"] is True


def test_invariant_over_missing_operand_fails_closed():
    policy = ir(rule("permit-all", "permit", "ALLOW"))
    domain = {"attributes": {"context.amount": [{"__missing__": True}, 5]}}
    report = verify_mod.verify_policy(
        policy, domain, invariant="never allow when context.amount > 1000")
    prop = report["properties"]["invariant"]
    assert prop["violation_count"] == 1
    (counterexample,) = prop["counterexamples"]
    assert counterexample["assignment"] == {
        "context.amount": {"__missing__": True}}
    assert "indeterminate" in counterexample["reason"]


def test_invalid_invariants_are_refused_before_enumeration():
    policy = ir(rule("permit-all", "permit", "ALLOW"))
    domain = {"attributes": {"context.amount": [1]}}
    for bad in ("context.amount >",
                "__import__('os').system('echo hi')",
                "context.bogus > 1",
                "1 if True else 2"):
        with pytest.raises(verify_mod.InvariantError):
            verify_mod.verify_policy(policy, domain, invariant=bad)


# ----------------------------------------------------------------------
# Domain shapes
# ----------------------------------------------------------------------

def test_schema_style_domain_with_values():
    domain = {
        "format": "lokahi-policy-schema/1",
        "namespaces": {"context": {"attributes": {
            "amount": {"type": "number", "values": [0, 2000]},
            "emergency": {"type": "bool", "values": [True, False]},
        }}},
    }
    policy = ir(rule("permit-small", "permit", "ALLOW",
                     [cond("context.amount", "<=", 1000)]))
    report = verify_mod.verify_policy(policy, domain)
    assert report["checked"] == 4
    assert report["valid"] is True
    assert report["domain_sizes"] == {"context.amount": 2, "context.emergency": 2}


def test_flat_domain_and_bare_attribute_names():
    policy = ir(rule("permit-small", "permit", "ALLOW",
                     [cond("input.amount", "<=", 1000)]))
    report = verify_mod.verify_policy(policy, {"input.amount": [0, 2000]})
    assert report["valid"] is True
    assert report["decisions"] == {"ALLOW": 1, "REFUSE": 1}
    # A bare domain name feeds the context view policies read.
    report = verify_mod.verify_policy(
        ir(rule("permit-small", "permit", "ALLOW",
                [cond("context.amount", "<=", 1000)])),
        {"amount": [0, 2000]})
    assert report["decisions"] == {"ALLOW": 1, "REFUSE": 1}


def test_domain_without_candidate_values_is_refused():
    with pytest.raises(verify_mod.DomainError):
        verify_mod.normalize_domain(
            {"namespaces": {"context": {"attributes": {
                "amount": {"type": "number"}}}}})
    with pytest.raises(verify_mod.DomainError):
        verify_mod.normalize_domain({"attributes": {"context.amount": []}})
    with pytest.raises(verify_mod.DomainError):
        verify_mod.normalize_domain({"attributes": {"context.amount": [float("inf")]}})


def test_entity_types_candidates_are_refused_not_guessed():
    with pytest.raises(verify_mod.DomainError):
        verify_mod.normalize_domain({"entity_types": {"User": {"attributes": {
            "department": {"type": "string", "values": ["eng"]}}}}})


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def test_cli_clean_policy_passes(tmp_path):
    policy_path = write_json(tmp_path, "policy.json", ir(
        rule("forbid-big", "forbid", "REFUSE",
             [cond("context.amount", ">", 1000)]),
        rule("permit-small", "permit", "ALLOW",
             [cond("context.amount", "<=", 1000)])))
    domain_path = write_json(tmp_path, "domain.json",
                             {"attributes": {"context.amount": [0, 2000]}})
    result = run_cli("check", policy_path, "--domain", domain_path, "--json")
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["valid"] is True
    assert report["checked"] == 2


def test_cli_violation_exits_1_with_exact_counterexample(tmp_path):
    policy_path = write_json(tmp_path, "policy.json", ir(
        rule("permit-any", "permit", "ALLOW",
             [cond("context.amount", ">=", 0)])))
    domain_path = write_json(tmp_path, "domain.json",
                             {"attributes": {"context.amount": [500, 2000]}})
    result = run_cli(
        "check", policy_path, "--domain", domain_path,
        "--invariant", "never allow when context.amount > 1000", "--json")
    assert result.returncode == 1, result.stderr
    report = json.loads(result.stdout)
    assert report["valid"] is False
    (counterexample,) = report["properties"]["invariant"]["counterexamples"]
    assert counterexample["assignment"] == {"context.amount": 2000}


def test_cli_domain_over_the_default_bound_is_refused(tmp_path):
    policy_path = write_json(
        tmp_path, "policy.json", ir(rule("permit-all", "permit", "ALLOW")))
    domain_path = write_json(tmp_path, "domain.json", {"attributes": {
        "context.a": list(range(400)), "context.b": list(range(400))}})
    result = run_cli("check", policy_path, "--domain", domain_path, "--json")
    assert result.returncode == 2, result.stderr
    report = json.loads(result.stdout)
    assert report["valid"] is False
    assert report["error_code"] == "bound_exceeded"
    assert report["bound"]["max_combinations"] == 100_000


def test_cli_human_output_and_missing_file_refusal(tmp_path):
    policy_path = write_json(
        tmp_path, "policy.json", ir(rule("permit-all", "permit", "ALLOW")))
    domain_path = write_json(tmp_path, "domain.json", {"attributes": {}})
    result = run_cli("check", policy_path, "--domain", domain_path)
    assert result.returncode == 0, result.stderr
    assert "lokahi-verify: PASS" in result.stdout
    assert "forbid-precedence: pass" in result.stdout

    result = run_cli("check", str(tmp_path / "absent.json"),
                     "--domain", domain_path, "--json")
    assert result.returncode == 3  # unreadable input: usage/infra, not bounded
    assert json.loads(result.stdout)["valid"] is False
