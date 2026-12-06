# -*- coding: utf-8 -*-
"""On-failure action vocabulary tests (T-165).

Guardrails AI validators declare an ``on_fail`` action for what to do when
validation fails (the ``OnFail`` enum in guardrails/types/on_fail.py:
``reask``, ``fix``, ``filter``, ``refrain``, ``noop``, ``exception``,
``fix_reask``, ``custom``). Lokahi adopts that vocabulary additively,
derived from the T-164 outcome by ``lokahi.on_fail_for_verdict`` so the two
fields can never disagree:

    ALLOW (plain)     noop
    ALLOW (clamped)   fix
    FORBIDDEN         filter
    REFUSED           exception
    NOT_APPLICABLE    noop        (not permission -- outcome still governs)

``refrain``/``reask``/``fix_reask``/``custom`` are recognised words Lokahi
never emits. Anything unrecognised -- an unknown verdict word, an unknown
outcome, a non-string -- maps to ``exception``, the most restrictive
action, never ``noop``.

Covers, per T-165:

* the adopted vocabulary shape and the emitted subset;
* the full outcome/verdict/reason mapping, incl. clamped and the
  reason-aware FORBIDDEN/REFUSED split;
* the unknown-input fail-closed cases;
* Decision property, engine evaluate(), ledger entries (inside the hash;
  pre-T-165 entries still verify and derive on read) and the XACML
  serialiser (incl. re-serialisation idempotency), with every legacy
  verdict word unchanged.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import unittest  # noqa: E402

import lokahi  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
from lokahi import Action, BoundedObligation, Decision, Ledger, Manifest, Signer, digest  # noqa: E402

KEY = b"onfail-test-manifest-key-0123456789"
NOW = 1_700_000_000.0


def _manifest(signed=True):
    m = Manifest(
        node="onfail-node",
        informational=["meter_id"],
        forbidden_targets=["secret_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="onfail-steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    )
    return m.sign(Signer(KEY)) if signed else m


def _action(**overrides):
    fields = dict(
        requester="agent:1", tool="read_meter", features=["meter_id"],
        jurisdiction="IN-DL", reversible=True, stores_in=["IN-DL"],
    )
    fields.update(overrides)
    return Action(**fields)


class TestVocabularyShape(unittest.TestCase):
    def test_adopted_vocabulary_is_guardrails_full_set(self):
        # guardrails/types/on_fail.py OnFail, in enum order.
        self.assertEqual(
            lokahi.ON_FAIL_ACTIONS,
            ("reask", "fix", "filter", "refrain", "noop", "exception",
             "fix_reask", "custom"))
        self.assertEqual(len(set(lokahi.ON_FAIL_ACTIONS)), 8)

    def test_emitted_subset_is_the_four_documented_actions(self):
        self.assertEqual(
            lokahi.ON_FAIL_EMITTED, ("noop", "fix", "filter", "exception"))
        for action in lokahi.ON_FAIL_EMITTED:
            self.assertIn(action, lokahi.ON_FAIL_ACTIONS)
        # Recognised but never emitted by a deterministic security gate.
        for action in ("refrain", "reask", "fix_reask", "custom"):
            self.assertNotIn(action, lokahi.ON_FAIL_EMITTED)


class TestOutcomeMapping(unittest.TestCase):
    def test_on_fail_for_outcome_table(self):
        cases = [
            (("ALLOW", False), "noop"),
            (("ALLOW", True), "fix"),          # clamped allow
            (("FORBIDDEN", False), "filter"),
            (("FORBIDDEN", True), "filter"),   # clamp never softens a denial
            (("REFUSED", False), "exception"),
            (("REFUSED", True), "exception"),
            (("NOT_APPLICABLE", False), "noop"),
            (("NOT_APPLICABLE", True), "noop"),
            (("allow", False), "noop"),        # dict consumers, lower-case
            (("forbidden", False), "filter"),
        ]
        for (outcome, clamped), expected in cases:
            with self.subTest(outcome=outcome, clamped=clamped):
                self.assertEqual(
                    lokahi.on_fail_for_outcome(outcome, clamped=clamped), expected)

    def test_unknown_outcome_is_exception_never_noop(self):
        for outcome in ("BOGUS", "", "  ", None, 123, 4.5, [], {}, object()):
            with self.subTest(outcome=repr(outcome)):
                action = lokahi.on_fail_for_outcome(outcome)
                self.assertEqual(action, "exception")
                self.assertNotEqual(action, "noop")


class TestVerdictMapping(unittest.TestCase):
    def test_on_fail_for_verdict_table(self):
        cases = [
            # (verdict, reasons) -> on_fail; outcome noted in the comment.
            (("compliant", ("within_manifest",)), "noop"),          # ALLOW
            (("allow", ()), "noop"),                                # ALLOW
            ((True, ()), "noop"),                                   # ALLOW
            (("clamped", ()), "fix"),                               # ALLOW clamped
            (("CLAMPED", ("sequence_clamped:pay:100:10",)), "fix"),  # temporal
            (("clamped_allowed", ()), "fix"),                       # ALLOW clamped
            (("compliant", ("clamped_to_bound",)), "fix"),          # T-252 clamp
            (("forbidden", ("forbidden_target:secret_field",)), "filter"),
            (("forbidden", ("exception_rate_exceeded",)), "filter"),
            ((False, ()), "filter"),                                # FORBIDDEN
            (("REFUSE", ("tool_on_pack_deny_list",)), "filter"),    # FORBIDDEN
            (("forbidden", ("unsigned_manifest",)), "exception"),   # REFUSED
            (("forbidden", ("sequence_amount_unmeasurable:amount_usd",)),
             "exception"),                                          # REFUSED
            (("escalate", ("insufficient_disjoint_consent",)), "exception"),
            (("pending", ()), "exception"),                         # REFUSED
            (("indeterminate", ()), "exception"),                   # REFUSED
            (("unknown", ()), "exception"),                         # REFUSED
            (("REFUSE", ()), "exception"),                          # REFUSED
            (("REFUSE", ("unknown_fact:residency",)), "exception"),  # REFUSED
            ((False, ("unknown_fact:approval",)), "exception"),     # REFUSED
            (("passthrough", ()), "noop"),                          # NOT_APPLICABLE
            (("not_applicable", ()), "noop"),                       # NOT_APPLICABLE
            (("EFFECT_NO_MATCH", ()), "noop"),                      # NOT_APPLICABLE
        ]
        for (verdict, reasons), expected in cases:
            with self.subTest(verdict=verdict, reasons=reasons):
                self.assertEqual(
                    lokahi.on_fail_for_verdict(verdict, reasons), expected)

    def test_unknown_verdict_or_reason_input_fails_closed(self):
        # The T-165 fail-closed case: an unrecognised verdict (the
        # classifier's REFUSED) and non-string/empty inputs all land on
        # the most restrictive action, never noop.
        for verdict in ("something_new", "???", "", "   ", None, 123, 4.5,
                        [], {}, object()):
            with self.subTest(verdict=repr(verdict)):
                action = lokahi.on_fail_for_verdict(verdict)
                self.assertEqual(action, "exception")
                self.assertNotEqual(action, "noop")
        # An unknown reason string never softens a recognised decision:
        # on a denial it stays filter (blocked); the refused-reason
        # refinement only ever moves filter -> exception.
        self.assertEqual(
            lokahi.on_fail_for_verdict("forbidden", ("brand_new_deny_reason",)),
            "filter")
        self.assertEqual(
            lokahi.on_fail_for_verdict(
                "forbidden", ("brand_new_reason", "unsigned_manifest")),
            "exception")

    def test_bounded_obligation_marks_the_fix_case(self):
        bound = BoundedObligation(limit=100, consumed=30)
        self.assertEqual(
            lokahi.on_fail_for_verdict("compliant", (), obligations=(bound,)),
            "fix")
        self.assertEqual(
            lokahi.on_fail_for_verdict(
                "compliant", (), obligations=({"limit": 5, "consumed": 1},)),
            "fix")
        # A bare obligation-shaped nothing is not a clamp.
        self.assertEqual(
            lokahi.on_fail_for_verdict("compliant", (), obligations=("log",)),
            "noop")
        # Obligations never soften a denial or a refusal.
        self.assertEqual(
            lokahi.on_fail_for_verdict(
                "forbidden", ("forbidden_target:x",), obligations=(bound,)),
            "filter")
        self.assertEqual(
            lokahi.on_fail_for_verdict(
                "forbidden", ("unsigned_manifest",), obligations=(bound,)),
            "exception")

    def test_action_agrees_with_outcome_for_every_case(self):
        # The T-165 invariant: on_fail is derived from the outcome, so the
        # pair is always one of the five documented combinations.
        allowed_pairs = {
            ("ALLOW", "noop"), ("ALLOW", "fix"),
            ("FORBIDDEN", "filter"), ("REFUSED", "exception"),
            ("NOT_APPLICABLE", "noop"),
        }
        cases = [
            ("compliant", ()), ("clamped", ()), ("forbidden", ("x:y",)),
            ("forbidden", ("unsigned_manifest",)), ("escalate", ()),
            ("passthrough", ()), ("something_new", ()), (None, ()),
            (True, ()), (False, ()),
        ]
        for verdict, reasons in cases:
            with self.subTest(verdict=verdict, reasons=reasons):
                pair = (lokahi.outcome_for_verdict(verdict, reasons),
                        lokahi.on_fail_for_verdict(verdict, reasons))
                self.assertIn(pair, allowed_pairs)


class TestDecisionProperty(unittest.TestCase):
    def test_decision_on_fail_property_and_legacy_verdicts(self):
        allowed = Decision(lokahi.COMPLIANT, ["within_manifest"])
        clamped = Decision("CLAMPED", ["sequence_clamped:pay:100:10"])
        denied = Decision(lokahi.FORBIDDEN, ["forbidden_target:secret_field"])
        refused = Decision(lokahi.FORBIDDEN, ["unsigned_manifest"])
        escalated = Decision(lokahi.ESCALATE, ["insufficient_disjoint_consent"])
        passthrough = Decision("passthrough", [])
        unknown = Decision("something_new", [])
        self.assertEqual(
            (allowed.on_fail, clamped.on_fail, denied.on_fail,
             refused.on_fail, escalated.on_fail, passthrough.on_fail,
             unknown.on_fail),
            ("noop", "fix", "filter", "exception", "exception", "noop",
             "exception"))
        # Legacy verdict words and the outcome are untouched.
        self.assertEqual(
            (allowed.verdict, denied.verdict, refused.verdict,
             escalated.verdict),
            ("compliant", "forbidden", "forbidden", "escalate"))
        self.assertEqual(unknown.outcome, "REFUSED")  # fail closed
        self.assertEqual(passthrough.outcome, "NOT_APPLICABLE")
        self.assertNotEqual(passthrough.outcome, "ALLOW")
        # Decision agrees with the standalone helper.
        self.assertEqual(
            denied.on_fail,
            lokahi.on_fail_for_verdict(denied.verdict, denied.reasons))

    def test_decision_with_bounded_obligation_is_fix(self):
        decision = Decision(
            lokahi.COMPLIANT, ["within_manifest", "clamped_to_bound"],
            obligations=(BoundedObligation(limit=100, consumed=30),))
        self.assertEqual(decision.outcome, "ALLOW")
        self.assertEqual(decision.on_fail, "fix")


class TestEngineEvaluate(unittest.TestCase):
    def test_evaluate_on_fail_for_each_engine_path(self):
        signer = Signer(KEY)
        unsigned = lokahi.evaluate(
            _manifest(signed=False), _action(), signer=signer, now=NOW)
        self.assertEqual(
            (unsigned.verdict, unsigned.outcome, unsigned.on_fail),
            ("forbidden", "REFUSED", "exception"))
        ok = lokahi.evaluate(_manifest(), _action(), signer=signer, now=NOW)
        self.assertEqual(
            (ok.verdict, ok.outcome, ok.on_fail),
            ("compliant", "ALLOW", "noop"))
        barred = lokahi.evaluate(
            _manifest(), _action(features=["secret_field"]),
            signer=signer, now=NOW)
        self.assertEqual(
            (barred.verdict, barred.outcome, barred.on_fail),
            ("forbidden", "FORBIDDEN", "filter"))

    def test_evaluate_with_obligation_is_fix(self):
        decision = lokahi.evaluate(
            _manifest(), _action(), signer=Signer(KEY), now=NOW,
            obligation=BoundedObligation(limit=100, consumed=30))
        self.assertEqual(decision.verdict, "compliant")  # legacy word intact
        self.assertEqual(decision.outcome, "ALLOW")
        self.assertIn("clamped_to_bound", decision.reasons)
        self.assertEqual(decision.on_fail, "fix")


class TestLedgerOnFail(unittest.TestCase):
    def test_new_entries_carry_on_fail_inside_the_hash(self):
        ledger = Ledger()
        manifest = _manifest()
        refused = ledger.append(
            Decision("forbidden", ["unsigned_manifest"]), _action(),
            manifest, ts=int(NOW))
        self.assertEqual(refused["verdict"], "forbidden")  # legacy intact
        self.assertEqual(refused["outcome"], "REFUSED")
        self.assertEqual(refused["on_fail"], "exception")
        clamped = ledger.append(
            Decision(lokahi.COMPLIANT, ["clamped_to_bound"],
                     obligations=(BoundedObligation(limit=10, consumed=2),)),
            _action(), manifest, ts=int(NOW) + 1)
        self.assertEqual(clamped["on_fail"], "fix")
        ok, _bad = ledger.verify()
        self.assertTrue(ok)

    def test_pre_t165_entries_still_verify_and_derive_on_fail(self):
        ledger = Ledger()
        entry = ledger.append(
            Decision("forbidden", ["unsigned_manifest"]), _action(),
            _manifest(), ts=int(NOW))
        # Rebuild the entry exactly as pre-T-165 code wrote it (no on_fail
        # key), resealed under canonical version 1.
        old = {k: v for k, v in entry.items() if k != "on_fail"}
        old["hash"] = digest(1, {k: v for k, v in old.items() if k != "hash"})
        restored = Ledger.from_entries([old])  # chain-verifies as written
        self.assertNotIn("on_fail", restored.entries[0])
        # On read, the action derives from verdict + reasons.
        derived = lokahi.on_fail_for_verdict(
            restored.entries[0]["verdict"], restored.entries[0]["reasons"])
        self.assertEqual(derived, entry["on_fail"])
        self.assertEqual(derived, "exception")


class TestXacmlOnFail(unittest.TestCase):
    def test_xacml_on_fail_agrees_with_outcome(self):
        cases = [
            (Decision("compliant", ["within_manifest"]),
             ("Permit", "ALLOW", "noop")),
            (Decision("CLAMPED", ["sequence_clamped:pay:100:10"]),
             ("Permit", "ALLOW", "fix")),
            (Decision(lokahi.COMPLIANT, ["clamped_to_bound"],
                      obligations=(BoundedObligation(limit=100, consumed=30),)),
             ("Permit", "ALLOW", "fix")),
            (Decision("forbidden", ["forbidden_target:secret_field"]),
             ("Deny", "FORBIDDEN", "filter")),
            (Decision("forbidden", ["unsigned_manifest"]),
             ("Indeterminate", "REFUSED", "exception")),
            (Decision("escalate", ["insufficient_disjoint_consent"]),
             ("Indeterminate", "REFUSED", "exception")),
            ({"verdict": "passthrough"},
             ("NotApplicable", "NOT_APPLICABLE", "noop")),
            ({"verdict": "something_new"},
             ("Indeterminate", "REFUSED", "exception")),
        ]
        for source, expected in cases:
            with self.subTest(source=repr(source)):
                out = xacml.decision_to_xacml(source)
                self.assertEqual(
                    (out["decision"], out["lokahi_outcome"], out["on_fail"]),
                    expected)
                # Re-serialising the canonical document is a no-op,
                # clamped fix included.
                self.assertEqual(out, xacml.decision_to_xacml(out))

    def test_pre_t165_canonical_documents_gain_on_fail(self):
        permit = xacml.decision_to_xacml(
            {"Decision": "Permit",
             "Status": {"StatusCode": {"Value": xacml.STATUS_OK}}})
        self.assertEqual(
            (permit["lokahi_outcome"], permit["on_fail"]), ("ALLOW", "noop"))
        deny = xacml.decision_to_xacml(
            {"Decision": "Deny",
             "Status": {"StatusCode": {"Value": xacml.STATUS_OK}}})
        self.assertEqual(
            (deny["lokahi_outcome"], deny["on_fail"]), ("FORBIDDEN", "filter"))

    def test_xacml_reexports_the_helpers(self):
        self.assertEqual(xacml.on_fail_for_outcome("FORBIDDEN"), "filter")
        self.assertEqual(xacml.on_fail_for_outcome("BOGUS"), "exception")
        self.assertEqual(
            xacml.on_fail_for_verdict("escalate"), "exception")
        self.assertEqual(
            xacml.ON_FAIL_ACTIONS, lokahi.ON_FAIL_ACTIONS)


if __name__ == "__main__":
    unittest.main()
