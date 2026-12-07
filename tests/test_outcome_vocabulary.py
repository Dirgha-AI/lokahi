# -*- coding: utf-8 -*-
"""Outcome vocabulary tests (T-164).

XACML 3.0's four-valued response -- Permit / Deny / Indeterminate /
NotApplicable, with Indeterminate ("could not determine") as a first-class
answer distinct from Deny -- is prior art for Lokahi's own outcome words:

    ALLOW            permission established
    FORBIDDEN        a policy said no
    REFUSED          permission could not be established; fail closed
    NOT_APPLICABLE   no rule matched / no policy decision made

Covers, per T-164:

* each state is distinguishable (core helper, engine Decision);
* NOT_APPLICABLE is not treated as ALLOW (ops passthrough, AuthZEN bool,
  temporal out-of-scope, UI, XACML);
* REFUSED is not reported as FORBIDDEN (engine unsigned manifest, DAK
  step-1 REFUSE, temporal unmeasurable, AuthZEN errors) -- while a real
  policy denial (deny-list, cap exceeded) still is FORBIDDEN;
* legacy values still map correctly (engine/DAK/ops verdict words and the
  AuthZEN boolean unchanged; pre-T-164 ledger entries still verify and
  derive their outcome on read).
"""
from __future__ import annotations

import os
import sys
from decimal import Decimal

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import unittest  # noqa: E402

import lokahi  # noqa: E402
import lokahi_authzen as authzen  # noqa: E402
import lokahi_dak as dak  # noqa: E402
import lokahi_ops as ops  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
from lokahi import Action, Decision, Ledger, Manifest, Signer, digest  # noqa: E402
from lokahi_decision_log_ui import normalize_row, normalize_verdict  # noqa: E402
from lokahi_temporal import TemporalConfig, TemporalLedger  # noqa: E402

KEY = b"outcome-test-manifest-key-0123456789"
NOW = 1_700_000_000.0


def _manifest(signed=True):
    m = Manifest(
        node="outcome-node",
        informational=["meter_id"],
        forbidden_targets=["secret_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="outcome-steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    )
    return m.sign(Signer(KEY)) if signed else m


def _pack(**overrides):
    data = {
        "pack_id": "outcome-pack",
        "version": "1",
        "tool_class_map": {
            "read_file": "read",
            "delete_file": "write_irreversible",
            "charge_card": "money",
            "blocked_write": "write_reversible",
            "send_egress": "egress",
        },
        "deny_tools": ["blocked_write"],
        "allowlisted_code_exec_tools": [],
        "obligations_by_tool_class": {"read": ["log", "receipt"]},
        "flood": {"max_irreversible_in_window": 100},
        "money_cap_minor": None,
        "expires_at": "2030-01-01T00:00:00Z",
    }
    data.update(overrides)
    return dak.PolicyPack.from_dict(data)


def _facts(tool="read_file", tool_class="read", **overrides):
    fields = {
        "tool_name": tool,
        "tool_class": tool_class,
        "principal_kind": "agent",
        "approval": "verified",
        "residency": "allowed",
        "provenance": "capability_token",
        "args_schema_valid": "yes",
    }
    fields.update(overrides)
    return dak.Facts(**fields)


class TestEachStateDistinguishable(unittest.TestCase):
    def test_outcome_vocabulary_shape(self):
        self.assertEqual(
            lokahi.OUTCOMES, ("ALLOW", "FORBIDDEN", "REFUSED", "NOT_APPLICABLE"))
        self.assertEqual(len(set(lokahi.OUTCOMES)), 4)

    def test_core_helper_classifies_each_state(self):
        cases = [
            (("compliant", ()), "ALLOW"),
            (("allow", ()), "ALLOW"),
            (("clamped", ()), "ALLOW"),
            (("forbidden", ("forbidden_target:x",)), "FORBIDDEN"),
            (("forbidden", ("unsigned_manifest",)), "REFUSED"),
            (("forbidden", ("sequence_amount_unmeasurable:amount_usd",)), "REFUSED"),
            (("escalate", ("insufficient_disjoint_consent",)), "REFUSED"),
            (("pending", ()), "REFUSED"),
            (("indeterminate", ()), "REFUSED"),
            (("unknown", ()), "REFUSED"),
            (("error", ("boom",)), "REFUSED"),
            (("refuse", ()), "REFUSED"),
            (("REFUSE", ("tool_on_pack_deny_list",)), "FORBIDDEN"),
            (("REFUSE", ("unknown_fact:residency",)), "REFUSED"),
            (("passthrough", ()), "NOT_APPLICABLE"),
            (("not_applicable", ()), "NOT_APPLICABLE"),
            (("no_policy_matched", ()), "NOT_APPLICABLE"),
            # T-249 Cerbos spellings of the same no-match outcome.
            (("EFFECT_NO_MATCH", ()), "NOT_APPLICABLE"),
            (("effect_no_match", ()), "NOT_APPLICABLE"),
            (("NO_MATCH", ()), "NOT_APPLICABLE"),
            (("no_rule_matched", ()), "NOT_APPLICABLE"),
            (("something_new", ()), "REFUSED"),  # fail closed, never ALLOW
            ((None, ()), "REFUSED"),
            ((True, ()), "ALLOW"),
            ((False, ()), "FORBIDDEN"),
            ((False, ("unknown_fact:approval",)), "REFUSED"),
        ]
        for (verdict, reasons), expected in cases:
            with self.subTest(verdict=verdict, reasons=reasons):
                self.assertEqual(lokahi.outcome_for_verdict(verdict, reasons), expected)

    def test_engine_decision_outcome_property_keeps_legacy_verdict(self):
        allowed = Decision(lokahi.COMPLIANT, ["within_manifest"])
        denied = Decision(lokahi.FORBIDDEN, ["forbidden_target:secret_field"])
        refused = Decision(lokahi.FORBIDDEN, ["unsigned_manifest"])
        escalated = Decision(lokahi.ESCALATE, ["insufficient_disjoint_consent"])
        self.assertEqual(
            (allowed.outcome, denied.outcome, refused.outcome, escalated.outcome),
            ("ALLOW", "FORBIDDEN", "REFUSED", "REFUSED"))
        # Legacy verdict words are untouched.
        self.assertEqual(
            (allowed.verdict, denied.verdict, refused.verdict, escalated.verdict),
            ("compliant", "forbidden", "forbidden", "escalate"))
        self.assertTrue(allowed.allowed)
        self.assertFalse(denied.allowed or refused.allowed or escalated.allowed)


class TestLegacyValuesStillMap(unittest.TestCase):
    def test_xacml_word_mapping_unchanged_for_legacy_words(self):
        self.assertEqual(xacml.xacml_decision_for_verdict("compliant"), "Permit")
        self.assertEqual(xacml.xacml_decision_for_verdict("forbidden"), "Deny")
        self.assertEqual(xacml.xacml_decision_for_verdict("escalate"), "Indeterminate")
        self.assertEqual(xacml.xacml_decision_for_verdict("passthrough"), "NotApplicable")
        self.assertEqual(xacml.xacml_decision_for_verdict("???"), "Indeterminate")
        self.assertEqual(xacml.xacml_decision_for_verdict(True), "Permit")
        self.assertEqual(xacml.xacml_decision_for_verdict(False), "Deny")

    def test_xacml_outcome_word_agrees_with_decision(self):
        pairs = [("Permit", "ALLOW"), ("Deny", "FORBIDDEN"),
                 ("Indeterminate", "REFUSED"), ("NotApplicable", "NOT_APPLICABLE")]
        for decision, outcome in pairs:
            with self.subTest(decision=decision):
                out = xacml.decision_to_xacml(
                    {"Decision": decision,
                     "Status": {"StatusCode": {"Value": xacml.STATUS_OK}}})
                self.assertEqual(out["decision"], decision)
                self.assertEqual(out["lokahi_outcome"], outcome)
                self.assertEqual(xacml.lokahi_outcome_for_verdict(decision), outcome)

    def test_engine_evaluate_outcomes(self):
        signer = Signer(KEY)
        # Unsigned manifest: legacy verdict forbidden, outcome REFUSED.
        unsigned = lokahi.evaluate(
            _manifest(signed=False),
            Action(requester="agent:1", tool="read_meter", features=["meter_id"],
                   jurisdiction="IN-DL", reversible=True, stores_in=["IN-DL"]),
            signer=signer, now=NOW)
        self.assertEqual(unsigned.verdict, "forbidden")
        self.assertEqual(unsigned.reasons, ["unsigned_manifest"])
        self.assertEqual(unsigned.outcome, "REFUSED")
        # Compliant fast path: ALLOW.
        ok = lokahi.evaluate(
            _manifest(),
            Action(requester="agent:1", tool="read_meter", features=["meter_id"],
                   jurisdiction="IN-DL", reversible=True, stores_in=["IN-DL"]),
            signer=signer, now=NOW)
        self.assertEqual((ok.verdict, ok.outcome), ("compliant", "ALLOW"))
        # Barred target: a policy said no -- FORBIDDEN.
        barred = lokahi.evaluate(
            _manifest(),
            Action(requester="agent:1", tool="read_meter", features=["secret_field"],
                   jurisdiction="IN-DL", reversible=True, stores_in=["IN-DL"]),
            signer=signer, now=NOW)
        self.assertEqual((barred.verdict, barred.outcome), ("forbidden", "FORBIDDEN"))


class TestNotApplicableIsNotAllow(unittest.TestCase):
    def test_ops_passthrough_outcome(self):
        result = ops.DecideResult(
            allowed=True, verdict=ops.PASSTHROUGH, reasons=[], action_digest="",
            ledger_seq=None, ledger_hash="", approval_status="not_requested",
            response={"passthrough": True})
        # Legacy transport flag stays, but the outcome is plainly not ALLOW.
        self.assertTrue(result.allowed)
        self.assertEqual(result.verdict, "passthrough")
        self.assertEqual(result.outcome, "NOT_APPLICABLE")
        self.assertNotEqual(result.outcome, "ALLOW")
        self.assertEqual(result.to_dict()["outcome"], "NOT_APPLICABLE")

    def test_authzen_passthrough_is_false_with_not_applicable_outcome(self):
        request = authzen.parse_request({
            "subject": {"type": "workload", "id": "agent:outcome-test"},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
            "resource": {"type": "tool", "id": "read_meter"},
            "context": {},
        })
        result = ops.DecideResult(
            allowed=True, verdict=ops.PASSTHROUGH, reasons=[], action_digest="d",
            ledger_seq=None, ledger_hash="", approval_status="not_requested",
            response={})
        response = authzen.decision_response(result, request)
        self.assertFalse(response["decision"])  # bool stays fail-closed
        self.assertEqual(response["context"]["outcome"], "NOT_APPLICABLE")
        self.assertEqual(response["context"]["xacml"]["decision"], "NotApplicable")
        self.assertEqual(response["context"]["xacml"]["lokahi_outcome"], "NOT_APPLICABLE")

    def test_temporal_out_of_scope_is_not_applicable(self):
        config = TemporalConfig(
            tools=("pay_invoice",), amount_arg="amount_usd",
            amount_cap=Decimal(5000), on_exceed="refuse")
        ledger = TemporalLedger(config)
        verdict = ledger.admit([], "read_meter", {}, NOW, "outcome-node")
        self.assertEqual(verdict.verdict, "ALLOW")  # legacy all-clear word
        self.assertEqual(verdict.outcome, "NOT_APPLICABLE")
        self.assertNotEqual(verdict.outcome, "ALLOW")

    def test_ui_passthrough_row(self):
        self.assertEqual(normalize_verdict("passthrough"), "NOT_APPLICABLE")
        row = normalize_row({"verdict": "passthrough", "receipt_id": "r"})
        self.assertEqual(row["verdict"], "NOT_APPLICABLE")
        self.assertEqual(row["outcome"], "NOT_APPLICABLE")

    def test_cerbos_no_match_agrees_across_classifier_xacml_and_ui(self):
        # T-249: EFFECT_NO_MATCH is NOT_APPLICABLE in the T-164 classifier,
        # NotApplicable in the T-250 XACML serialiser, and NOT_APPLICABLE
        # in the decision-log UI -- consistently, and never ALLOW/Deny.
        for raw in ("EFFECT_NO_MATCH", "effect_no_match", "NO_MATCH", "no_rule_matched"):
            with self.subTest(raw=raw):
                self.assertEqual(lokahi.outcome_for_verdict(raw), "NOT_APPLICABLE")
                self.assertEqual(xacml.xacml_decision_for_verdict(raw), "NotApplicable")
                self.assertEqual(xacml.lokahi_outcome_for_verdict(raw), "NOT_APPLICABLE")
                out = xacml.decision_to_xacml({"verdict": raw})
                self.assertEqual((out["decision"], out["lokahi_outcome"]),
                                 ("NotApplicable", "NOT_APPLICABLE"))
                self.assertEqual(normalize_verdict(raw), "NOT_APPLICABLE")
        effect_out = xacml.decision_to_xacml({"effect": "EFFECT_NO_MATCH"})
        self.assertEqual((effect_out["decision"], effect_out["lokahi_outcome"]),
                         ("NotApplicable", "NOT_APPLICABLE"))
        effect_row = normalize_row({"effect": "EFFECT_NO_MATCH", "receipt_id": "r"})
        self.assertEqual((effect_row["verdict"], effect_row["outcome"]),
                         ("NOT_APPLICABLE", "NOT_APPLICABLE"))


class TestRefusedIsNotForbidden(unittest.TestCase):
    def test_xacml_unsigned_manifest_is_indeterminate_not_deny(self):
        out = xacml.decision_to_xacml(Decision("forbidden", ["unsigned_manifest"]))
        self.assertEqual(out["decision"], "Indeterminate")
        self.assertEqual(out["lokahi_outcome"], "REFUSED")
        self.assertEqual(out["status"]["code"], xacml.STATUS_PROCESSING_ERROR)

    def test_xacml_bare_refuse_is_indeterminate_refuse_with_deny_reason_is_deny(self):
        bare = xacml.decision_to_xacml({"verdict": "REFUSE"})
        self.assertEqual((bare["decision"], bare["lokahi_outcome"]),
                         ("Indeterminate", "REFUSED"))
        denied = xacml.decision_to_xacml(
            {"verdict": "REFUSE", "reasons": ["tool_on_pack_deny_list"]})
        self.assertEqual((denied["decision"], denied["lokahi_outcome"]),
                         ("Deny", "FORBIDDEN"))

    def test_dak_step_outcomes(self):
        pack = _pack()
        # Step 1, irreversible class, unmeasured residency: legacy REFUSE,
        # outcome REFUSED (permission could not be established).
        step1 = dak.decide_pdp(
            _facts("delete_file", "write_irreversible", residency="unknown"), pack)
        self.assertEqual(step1.decision, "REFUSE")
        self.assertEqual(step1.outcome, "REFUSED")
        self.assertEqual(step1.to_dict()["outcome"], "REFUSED")
        self.assertEqual(step1.to_xacml_response()["decision"], "Indeterminate")
        self.assertEqual(step1.to_xacml_response()["lokahi_outcome"], "REFUSED")
        # Step 6 deny-list: legacy REFUSE, outcome FORBIDDEN (policy said no).
        denied = dak.decide_pdp(_facts("blocked_write", "write_reversible"), pack)
        self.assertEqual(denied.decision, "REFUSE")
        self.assertEqual(denied.outcome, "FORBIDDEN")
        self.assertEqual(denied.to_xacml_response()["decision"], "Deny")
        self.assertEqual(denied.to_xacml_response()["lokahi_outcome"], "FORBIDDEN")
        # Step 3 money without verified approval: REFUSED, not FORBIDDEN.
        money = dak.decide_pdp(
            _facts("charge_card", "money", approval="missing"), pack)
        self.assertEqual(money.decision, "REFUSE")
        self.assertEqual(money.outcome, "REFUSED")
        # Step 2 egress residency denied: FORBIDDEN.
        egress = dak.decide_pdp(_facts("send_egress", "egress", residency="denied"), pack)
        self.assertEqual((egress.decision, egress.outcome), ("REFUSE", "FORBIDDEN"))
        # Step 5 provenance escalation: legacy ESCALATE, outcome REFUSED.
        escalated = dak.decide_pdp(
            _facts("blocked_write", "write_reversible", provenance="none"), pack)
        self.assertEqual(escalated.decision, "ESCALATE")
        self.assertEqual(escalated.outcome, "REFUSED")
        self.assertEqual(escalated.to_xacml_response()["decision"], "Indeterminate")
        # ALLOW stays ALLOW (legacy word unchanged).
        allowed = dak.decide_pdp(_facts(), pack)
        self.assertEqual((allowed.decision, allowed.outcome), ("ALLOW", "ALLOW"))

    def test_dak_receipt_and_stats_carry_outcome(self):
        pack = _pack()
        issuer = dak.ReceiptIssuer(
            hmac_key=b"outcome-test-hmac-key-0123456789", tenant_id="default")
        evaluator = dak.DAKEvaluator(pack, shadow=False, issuer=issuer)
        result = evaluator.evaluate(
            _facts("delete_file", "write_irreversible", residency="unknown"),
            args={}, now=NOW, nonce="outcome-nonce-1")
        self.assertEqual(result.receipt["outcome"], "REFUSED")
        self.assertEqual(result.receipt["decision"], "REFUSE")  # legacy intact
        self.assertEqual(result.receipt["decision_detail"]["outcome"], "REFUSED")
        self.assertEqual(
            result.receipt["xacml_response"]["lokahi_outcome"], "REFUSED")
        checkpoint = issuer.checkpoint(now=NOW + 1, force=True)
        report = dak.verify_receipt_chain(
            issuer.receipts, [checkpoint],
            hmac_key=b"outcome-test-hmac-key-0123456789", now=NOW + 2)
        self.assertTrue(report.ok, report.render())
        stats = evaluator.would_block_stats()
        self.assertEqual(stats["by_decision"]["REFUSE"], 1)
        self.assertEqual(stats["by_outcome"]["REFUSED"], 1)
        self.assertEqual(stats["by_outcome"]["FORBIDDEN"], 0)

    def test_temporal_unmeasurable_is_refused_cap_exceeded_is_forbidden(self):
        config = TemporalConfig(
            tools=("pay_invoice",), amount_arg="amount_usd",
            amount_cap=Decimal(5000), on_exceed="refuse")
        ledger = TemporalLedger(config)
        unmeasurable = ledger.admit([], "pay_invoice", {}, NOW, "outcome-node")
        self.assertEqual(unmeasurable.verdict, "FORBIDDEN")  # legacy word
        self.assertEqual(unmeasurable.outcome, "REFUSED")
        self.assertEqual(unmeasurable.to_dict()["outcome"], "REFUSED")
        self.assertEqual(unmeasurable.ledger_record()["outcome"], "REFUSED")
        exceeded = ledger.admit(
            [], "pay_invoice", {"amount_usd": 6000}, NOW, "outcome-node")
        self.assertEqual(exceeded.verdict, "FORBIDDEN")
        self.assertEqual(exceeded.outcome, "FORBIDDEN")

    def test_authzen_refused_outcomes(self):
        request = authzen.parse_request({
            "subject": {"type": "workload", "id": "agent:outcome-test"},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
            "resource": {"type": "tool", "id": "read_meter"},
            "context": {},
        })

        def result(**over):
            base = dict(allowed=False, verdict=ops.ESCALATE, reasons=[],
                        action_digest="d", ledger_seq=1, ledger_hash="h",
                        approval_status="pending", response={})
            base.update(over)
            return ops.DecideResult(**base)

        escalated = authzen.decision_response(
            result(reasons=["insufficient_disjoint_consent"]), request)
        self.assertFalse(escalated["decision"])
        self.assertEqual(escalated["context"]["outcome"], "REFUSED")

        forbidden = authzen.decision_response(
            result(verdict=ops.FORBIDDEN, reasons=["forbidden_target:x"],
                   approval_status="refused"), request)
        self.assertFalse(forbidden["decision"])
        self.assertEqual(forbidden["context"]["outcome"], "FORBIDDEN")

        error = authzen.error_response("gateway_failure")
        self.assertFalse(error["decision"])
        self.assertEqual(error["context"]["outcome"], "REFUSED")

    def test_ui_refused_row_is_not_forbidden(self):
        row = normalize_row({
            "verdict": "forbidden", "reasons": ["unsigned_manifest"],
            "receipt_id": "r-1"})
        self.assertEqual(row["verdict"], "REFUSED")
        self.assertEqual(row["outcome"], "REFUSED")
        # Idempotent: re-normalising a normalised row changes nothing.
        again = normalize_row(row)
        self.assertEqual((again["verdict"], again["outcome"]), ("REFUSED", "REFUSED"))
        denied = normalize_row({
            "verdict": "REFUSE", "reasons": ["tool_on_pack_deny_list"],
            "receipt_id": "r-2"})
        self.assertEqual((denied["verdict"], denied["outcome"]),
                         ("FORBIDDEN", "FORBIDDEN"))


class TestAllowShapedVerdictWithRefusedReason(unittest.TestCase):
    """Regression (red-team blocker 3): the refused-reason refinement must
    apply *before* allow-shaped verdicts. ``compliant``/``True`` carrying
    a could-not-establish reason is REFUSED (on-fail exception), never
    ALLOW/noop, and the XACML view agrees."""

    def test_allow_shaped_verdicts_with_refused_reasons_are_refused(self):
        cases = [
            ("compliant", ["unsigned_manifest"]),
            ("allow", ["missing_attribute:context.clearance"]),
            ("permit", ["missing_attribute:clearance"]),
            ("clamped", ["unsigned_manifest"]),
            (True, ["input_unmeasurable"]),
            (True, ["unsigned_manifest"]),
            ("pass", ["input_unmeasurable"]),
        ]
        for verdict, reasons in cases:
            with self.subTest(verdict=verdict, reasons=reasons):
                self.assertEqual(
                    lokahi.outcome_for_verdict(verdict, reasons), "REFUSED")
                self.assertEqual(
                    lokahi.on_fail_for_verdict(verdict, reasons), "exception")
                self.assertEqual(
                    xacml.xacml_decision_for_verdict(verdict, reasons),
                    "Indeterminate")

    def test_allow_without_refused_reason_stays_allow(self):
        self.assertEqual(lokahi.outcome_for_verdict("compliant", []), "ALLOW")
        self.assertEqual(lokahi.outcome_for_verdict(True, []), "ALLOW")
        self.assertEqual(
            lokahi.on_fail_for_verdict("compliant", ["quorum_met"]), "noop")

    def test_is_physical_attribute_error_assumes_physical_safe_hold(self):
        # Nit: _is_physical must not yield actuator "pass" when attribute
        # access raises; assume physical -> safe mechanical hold.
        class _Hostile:
            @property
            def physical_envelope(self):
                raise RuntimeError("hostile object")

        self.assertTrue(lokahi._is_physical(_Hostile(), object()))
        self.assertFalse(lokahi._is_physical(object(), object()))


class TestLedgerOutcome(unittest.TestCase):
    def _action(self):
        return Action(requester="agent:1", tool="read_meter", features=["meter_id"],
                      jurisdiction="IN-DL", reversible=True, stores_in=["IN-DL"])

    def test_new_entries_carry_outcome_inside_the_hash(self):
        ledger = Ledger()
        manifest = _manifest()
        entry = ledger.append(
            Decision("forbidden", ["unsigned_manifest"]), self._action(),
            manifest, ts=int(NOW))
        self.assertEqual(entry["verdict"], "forbidden")  # legacy word intact
        self.assertEqual(entry["outcome"], "REFUSED")
        ok, _bad = ledger.verify()
        self.assertTrue(ok)

    def test_pre_t164_entries_still_verify_and_derive_outcome(self):
        ledger = Ledger()
        entry = ledger.append(
            Decision("forbidden", ["unsigned_manifest"]), self._action(),
            _manifest(), ts=int(NOW))
        # Rebuild the entry exactly as pre-T-164 code wrote it (no outcome
        # key), resealed under canonical version 1.
        old = {k: v for k, v in entry.items() if k != "outcome"}
        old["hash"] = digest(1, {k: v for k, v in old.items() if k != "hash"})
        restored = Ledger.from_entries([old])  # chain-verifies as written
        self.assertNotIn("outcome", restored.entries[0])
        # On read, the outcome derives from verdict + reasons.
        derived = lokahi.outcome_for_verdict(
            restored.entries[0]["verdict"], restored.entries[0]["reasons"])
        self.assertEqual(derived, "REFUSED")
        out = xacml.decision_to_xacml(restored.entries[0])
        self.assertEqual(out["decision"], "Indeterminate")
        self.assertEqual(out["lokahi_outcome"], "REFUSED")


if __name__ == "__main__":
    unittest.main()
