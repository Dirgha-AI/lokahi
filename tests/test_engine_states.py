# -*- coding: utf-8 -*-
"""Engine decision states and bounded obligations (T-252).

The T-164 outcome vocabulary (ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE)
was a classifier over legacy verdicts; T-252 makes the missing states
first-class engine results:

* INDETERMINATE -- a rule/attribute error or a missing attribute fails
  closed as a decision (``outcome`` REFUSED, XACML Indeterminate), it does
  not raise out of the engine and is never a guessed verdict;
* NOT_APPLICABLE -- no rule matched (``evaluate_rules``), outcome
  NOT_APPLICABLE, still not an ALLOW;
* a bounded clamp obligation (limit / consumed / remaining) that an
  allow rule can emit and the decision, ledger entry, ops result and
  XACML document all carry.

Legacy allow/deny/require_approval (compliant/forbidden/escalate) paths
are asserted unchanged throughout.
"""
from __future__ import annotations

import os
import sys
from decimal import Decimal

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import unittest  # noqa: E402

import lokahi  # noqa: E402
import lokahi_ops as ops  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
from lokahi import (  # noqa: E402
    Action,
    BoundedObligation,
    Decision,
    Ledger,
    Manifest,
    Signer,
    evaluate,
    evaluate_rules,
)

KEY = b"engine-states-manifest-key-0123456789"
NOW = 1_700_000_000.0


def _manifest(**overrides):
    fields = dict(
        node="states-node",
        informational=["meter_id"],
        forbidden_targets=["secret_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="states-steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    )
    fields.update(overrides)
    return Manifest(**fields).sign(Signer(KEY))


def _action(**overrides):
    fields = dict(
        requester="agent:1",
        tool="read_meter",
        features=["meter_id"],
        jurisdiction="IN-DL",
        reversible=True,
        stores_in=["IN-DL"],
    )
    fields.update(overrides)
    return Action(**fields)


class TestBoundedObligationBounds(unittest.TestCase):
    def test_remaining_is_limit_minus_consumed(self):
        bound = BoundedObligation(limit=10, consumed=4)
        self.assertEqual(bound.remaining, 6)
        self.assertEqual(bound.to_dict()["remaining"], 6)
        self.assertEqual(bound.to_dict()["id"], "clamp")

    def test_consumed_past_limit_is_rejected(self):
        with self.assertRaises(ValueError):
            BoundedObligation(limit=10, consumed=11)

    def test_negative_and_non_finite_rejected(self):
        for kwargs in (
            {"limit": -1},
            {"limit": 10, "consumed": -1},
            {"limit": float("nan")},
            {"limit": float("inf")},
            {"limit": 10, "consumed": float("-inf")},
            {"limit": Decimal("NaN")},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(ValueError):
                    BoundedObligation(**kwargs)

    def test_bool_and_text_are_not_numbers(self):
        for bad in (True, "10", None):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    BoundedObligation(limit=bad)

    def test_decimal_amounts_normalise(self):
        bound = BoundedObligation(limit=Decimal("2.5"), consumed=Decimal(1))
        self.assertEqual(bound.limit, 2.5)
        self.assertEqual(bound.remaining, 1.5)

    def test_with_consumed_accumulates_within_the_limit_only(self):
        bound = BoundedObligation(limit=10, consumed=4).with_consumed(5)
        self.assertEqual(bound.remaining, 1)
        with self.assertRaises(ValueError):
            bound.with_consumed(2)
        with self.assertRaises(ValueError):
            bound.with_consumed(-1)

    def test_clamped_amount_caps_at_remaining(self):
        bound = BoundedObligation(limit=10, consumed=4)
        self.assertEqual(bound.clamped_amount(3), 3)
        self.assertEqual(bound.clamped_amount(99), 6)
        with self.assertRaises(ValueError):
            bound.clamped_amount(-1)
        with self.assertRaises(ValueError):
            bound.clamped_amount("lots")

    def test_dict_roundtrip_and_inconsistent_remaining(self):
        bound = BoundedObligation(limit=10, consumed=4, attribute="amount_usd", unit="USD")
        self.assertEqual(BoundedObligation.from_dict(bound.to_dict()), bound)
        bad = bound.to_dict()
        bad["remaining"] = 99
        with self.assertRaises(ValueError):
            BoundedObligation.from_dict(bad)
        with self.assertRaises(ValueError):
            BoundedObligation.from_dict({"consumed": 1})  # no limit

    def test_decision_normalises_obligations(self):
        decision = Decision(lokahi.COMPLIANT, ["ok"], obligations={"limit": 5, "consumed": 2})
        self.assertEqual(len(decision.obligations), 1)
        self.assertEqual(decision.obligations[0].remaining, 3)
        with self.assertRaises(TypeError):
            Decision(lokahi.COMPLIANT, ["ok"], obligations=["clamp"])
        with self.assertRaises(ValueError):
            Decision(lokahi.COMPLIANT, ["ok"], obligations={"limit": 1, "consumed": 2})


class TestEvaluateRulesStates(unittest.TestCase):
    def test_allow_deny_require_approval_legacy_effects(self):
        allowed = evaluate_rules([{"effect": "allow"}], {})
        self.assertEqual((allowed.verdict, allowed.outcome), ("compliant", "ALLOW"))
        self.assertTrue(allowed.allowed)

        denied = evaluate_rules(
            [{"id": "bar", "effect": "deny", "conditions": {"tool": "wipe"}}],
            {"tool": "wipe"})
        self.assertEqual((denied.verdict, denied.outcome), ("forbidden", "FORBIDDEN"))
        self.assertFalse(denied.allowed)
        self.assertEqual(denied.reasons, ["rule_deny:bar"])

        held = evaluate_rules([{"effect": "require_approval"}], {})
        self.assertEqual((held.verdict, held.outcome), ("escalate", "REFUSED"))
        self.assertFalse(held.allowed)

    def test_first_match_wins_and_conditions_gate(self):
        rules = [
            {"id": "deny-wipe", "effect": "deny", "conditions": {"tool": "wipe"}},
            {"effect": "allow"},
        ]
        self.assertEqual(evaluate_rules(rules, {"tool": "read"}).verdict, "compliant")
        self.assertEqual(evaluate_rules(rules, {"tool": "wipe"}).verdict, "forbidden")
        when = [{"effect": "allow", "when": lambda a: a["amount"] < 10}]
        self.assertEqual(evaluate_rules(when, {"amount": 3}).verdict, "compliant")
        self.assertEqual(evaluate_rules(when, {"amount": 30}).verdict, "not_applicable")

    def test_no_rule_matched_is_not_applicable_not_allow(self):
        decision = evaluate_rules(
            [{"effect": "deny", "conditions": {"tool": "wipe"}}], {"tool": "read"})
        self.assertEqual(decision.verdict, lokahi.NOT_APPLICABLE)
        self.assertEqual(decision.outcome, "NOT_APPLICABLE")
        self.assertFalse(decision.allowed)
        empty = evaluate_rules([], {})
        self.assertEqual(empty.verdict, "not_applicable")
        self.assertEqual(empty.outcome, "NOT_APPLICABLE")

    def test_cerbos_effect_no_match_rule_is_not_applicable_not_allow(self):
        # T-249: an explicit EFFECT_NO_MATCH / not_applicable rule effect
        # returns NOT_APPLICABLE (no rule matched), never ALLOW.
        for effect in ("EFFECT_NO_MATCH", "no_match", "not_applicable"):
            with self.subTest(effect=effect):
                decision = evaluate_rules([{"effect": effect}], {})
                self.assertEqual(decision.verdict, lokahi.NOT_APPLICABLE)
                self.assertEqual(decision.outcome, "NOT_APPLICABLE")
                self.assertFalse(decision.allowed)
                self.assertEqual(decision.reasons, ["no_rule_matched"])

    def test_missing_attribute_is_indeterminate_fail_closed(self):
        by_condition = evaluate_rules(
            [{"effect": "allow", "conditions": {"amount": 5}}], {})
        self.assertEqual(by_condition.verdict, lokahi.INDETERMINATE)
        self.assertEqual(by_condition.outcome, "REFUSED")
        self.assertFalse(by_condition.allowed)
        self.assertEqual(by_condition.reasons, ["missing_attribute:amount"])

        def needs_amount(attrs):
            return attrs["amount"] > 0

        by_when = evaluate_rules([{"effect": "allow", "when": needs_amount}], {})
        self.assertEqual(by_when.verdict, "indeterminate")
        self.assertEqual(by_when.reasons, ["missing_attribute:amount"])
        self.assertFalse(by_when.allowed)

    def test_rule_errors_are_indeterminate_never_skipped(self):
        def boom(_attrs):
            raise RuntimeError("kaput")

        errored = evaluate_rules([{"effect": "allow", "when": boom}, {"effect": "allow"}], {})
        self.assertEqual(errored.verdict, "indeterminate")
        self.assertEqual(errored.outcome, "REFUSED")
        self.assertIn("rule_error", errored.reasons[0])

        unknown = evaluate_rules([{"effect": "shrug"}], {})
        self.assertEqual(unknown.verdict, "indeterminate")
        self.assertFalse(unknown.allowed)

        malformed = evaluate_rules([{"conditions": {}}], {})
        self.assertEqual(malformed.verdict, "indeterminate")

    def test_allow_rule_emits_bounded_obligation(self):
        rules = [{
            "id": "spend-cap",
            "effect": "allow",
            "conditions": {"tool": "pay"},
            "obligation": {"limit": 100, "consumed": 30, "attribute": "amount_usd"},
        }]
        decision = evaluate_rules(rules, {"tool": "pay"})
        self.assertEqual(decision.verdict, "compliant")
        self.assertEqual(decision.outcome, "ALLOW")
        self.assertIn("clamped_to_bound", decision.reasons)
        self.assertEqual(len(decision.obligations), 1)
        self.assertEqual(decision.obligations[0].remaining, 70)
        self.assertEqual(decision.obligations[0].to_dict()["attribute"], "amount_usd")

    def test_invalid_obligation_on_allow_rule_is_indeterminate(self):
        rules = [{"effect": "allow", "obligation": {"limit": 10, "consumed": 99}}]
        decision = evaluate_rules(rules, {})
        self.assertEqual(decision.verdict, "indeterminate")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.obligations, ())

    def test_obligation_does_not_ride_on_deny_or_approval(self):
        for effect, verdict in (("deny", "forbidden"), ("require_approval", "escalate")):
            with self.subTest(effect=effect):
                decision = evaluate_rules(
                    [{"effect": effect, "obligation": {"limit": 10}}], {})
                self.assertEqual(decision.verdict, verdict)
                self.assertEqual(decision.obligations, ())


class TestEvaluateIndeterminateAndClamp(unittest.TestCase):
    def test_evaluation_error_is_indeterminate_not_an_exception(self):
        # A non-numeric physical parameter used to raise out of evaluate().
        manifest = _manifest(physical_envelope={"max_contact_force_n": 5.0})
        action = _action(physical_params={"contact_force_n": "heavy"})
        decision = evaluate(manifest, action, signer=Signer(KEY), now=NOW)
        self.assertEqual(decision.verdict, lokahi.INDETERMINATE)
        self.assertEqual(decision.outcome, "REFUSED")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.actuator_interlock, "safe_mechanical_hold")
        self.assertIn("indeterminate:evaluation_error:ValueError", decision.reasons)

        # A missing action attribute fails closed the same way.
        missing = evaluate(
            _manifest(), _action(features=None), signer=Signer(KEY), now=NOW)
        self.assertEqual(missing.verdict, "indeterminate")
        self.assertEqual(missing.outcome, "REFUSED")
        self.assertFalse(missing.allowed)

    def test_legacy_verdicts_unchanged(self):
        signer = Signer(KEY)
        ok = evaluate(_manifest(), _action(), signer=signer, now=NOW)
        self.assertEqual((ok.verdict, ok.reasons, ok.outcome), ("compliant", ["within_manifest"], "ALLOW"))
        barred = evaluate(
            _manifest(), _action(features=["secret_field"]), signer=signer, now=NOW)
        self.assertEqual((barred.verdict, barred.outcome), ("forbidden", "FORBIDDEN"))
        held = evaluate(
            _manifest(), _action(reversible=False), signer=signer, now=NOW)
        self.assertEqual((held.verdict, held.outcome), ("escalate", "REFUSED"))
        unsigned = evaluate(_manifest(), _action(), signer=None, now=NOW)
        self.assertEqual((unsigned.verdict, unsigned.outcome), ("forbidden", "REFUSED"))

    def test_obligation_attached_only_to_a_permit(self):
        signer = Signer(KEY)
        clamped = evaluate(
            _manifest(), _action(), signer=signer, now=NOW,
            obligation=BoundedObligation(limit=10, consumed=4))
        self.assertEqual(clamped.verdict, "compliant")
        self.assertEqual(clamped.outcome, "ALLOW")
        self.assertEqual(clamped.obligations[0].remaining, 6)
        self.assertIn("clamped_to_bound", clamped.reasons)

        denied = evaluate(
            _manifest(), _action(features=["secret_field"]), signer=signer, now=NOW,
            obligation={"limit": 10})
        self.assertEqual(denied.verdict, "forbidden")
        self.assertEqual(denied.obligations, ())

        held = evaluate(
            _manifest(), _action(reversible=False), signer=signer, now=NOW,
            obligation={"limit": 10})
        self.assertEqual(held.verdict, "escalate")
        self.assertEqual(held.obligations, ())

    def test_invalid_obligation_fails_closed(self):
        decision = evaluate(
            _manifest(), _action(), signer=Signer(KEY), now=NOW,
            obligation={"limit": 10, "consumed": 11})
        self.assertEqual(decision.verdict, "indeterminate")
        self.assertEqual(decision.outcome, "REFUSED")
        self.assertFalse(decision.allowed)


class TestCarryingTheObligation(unittest.TestCase):
    def test_ledger_entry_carries_obligation_inside_the_hash(self):
        ledger = Ledger()
        manifest = _manifest()
        decision = evaluate(
            manifest, _action(), signer=Signer(KEY), now=NOW,
            obligation={"limit": 10, "consumed": 4})
        entry = ledger.append(decision, _action(), manifest, ts=int(NOW))
        self.assertEqual(entry["obligations"][0]["remaining"], 6)
        ok, _bad = ledger.verify()
        self.assertTrue(ok)

        plain = ledger.append(
            Decision("compliant", ["within_manifest"]), _action(), manifest, ts=int(NOW))
        self.assertNotIn("obligations", plain)  # legacy entries byte-identical

    def test_xacml_translates_each_state_and_the_clamp(self):
        indeterminate = xacml.decision_to_xacml(
            Decision("indeterminate", ["missing_attribute:amount_usd"]))
        self.assertEqual(indeterminate["decision"], "Indeterminate")
        self.assertEqual(indeterminate["lokahi_outcome"], "REFUSED")
        self.assertEqual(indeterminate["status"]["code"], xacml.STATUS_MISSING_ATTRIBUTE)

        not_applicable = xacml.decision_to_xacml(
            evaluate_rules([{"effect": "deny", "conditions": {"tool": "wipe"}}], {"tool": "read"}))
        self.assertEqual(not_applicable["decision"], "NotApplicable")
        self.assertEqual(not_applicable["lokahi_outcome"], "NOT_APPLICABLE")
        self.assertEqual(not_applicable["determining_policies"], [])

        clamped = xacml.decision_to_xacml(Decision(
            "compliant", ["within_manifest", "clamped_to_bound"],
            obligations=(BoundedObligation(limit=10, consumed=4),)))
        self.assertEqual(clamped["decision"], "Permit")
        self.assertEqual(len(clamped["obligations"]), 1)
        obligation = clamped["obligations"][0]
        self.assertEqual(obligation["id"], "clamp")
        self.assertEqual(obligation["fulfill_on"], "Permit")
        assignments = {a["attribute_id"]: a["value"] for a in obligation["attribute_assignments"]}
        self.assertEqual(assignments["limit"], 10)
        self.assertEqual(assignments["consumed"], 4)
        self.assertEqual(assignments["remaining"], 6)

    def test_ops_result_carries_and_validates_bounds(self):
        result = ops.DecideResult(
            allowed=True, verdict="compliant", reasons=["within_manifest"],
            action_digest="d", ledger_seq=1, ledger_hash="h",
            approval_status="not_requested",
            response={"allowed": True, "lokahi_receipt": {"verdict": "compliant"}},
            obligations=(BoundedObligation(limit=10, consumed=4),))
        self.assertEqual(result.to_dict()["obligations"][0]["remaining"], 6)
        rendered = ops.tool_result(result)
        self.assertEqual(rendered["structuredContent"]["obligations"][0]["limit"], 10)
        self.assertEqual(rendered["_meta"]["lokahi"]["obligations"][0]["remaining"], 6)
        xacml_out = result.to_xacml_response()
        self.assertEqual(xacml_out["obligations"][0]["id"], "clamp")

        with self.assertRaises(ValueError):
            ops.DecideResult(
                allowed=True, verdict="compliant", reasons=[], action_digest="",
                ledger_seq=None, ledger_hash="", approval_status="not_requested",
                response={}, obligations=({"limit": 1, "consumed": 2},))

    def test_ops_outcomes_for_new_verdicts(self):
        indeterminate = ops.DecideResult(
            allowed=False, verdict="indeterminate", reasons=["missing_attribute:x"],
            action_digest="", ledger_seq=None, ledger_hash="",
            approval_status="not_requested", response={})
        self.assertEqual(indeterminate.outcome, "REFUSED")
        not_applicable = ops.DecideResult(
            allowed=False, verdict="not_applicable", reasons=["no_rule_matched"],
            action_digest="", ledger_seq=None, ledger_hash="",
            approval_status="not_requested", response={})
        self.assertEqual(not_applicable.outcome, "NOT_APPLICABLE")
        self.assertEqual(not_applicable.obligations, ())


if __name__ == "__main__":
    unittest.main()
