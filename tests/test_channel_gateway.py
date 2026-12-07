# -*- coding: utf-8 -*-
"""Tests for the channel-gateway core (T-349 slice 1).

Standard library only, hermetic: in-memory store, injected ``now``/nonce
values, fixed timestamps. No sleeping, no network, no browser.

Run: python -m pytest tests/test_channel_gateway.py -q
"""
import hashlib
import hmac
import json
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import channel_gateway as cg  # noqa: E402

NOW = 1_800_000_000.0
EXPIRES = NOW + 600.0
SECRET = b"test-only-secret-not-a-real-key-0000"
OTHER_SECRET = b"test-only-other-secret-11111111111"
CARD_ID = "card-0001"
NONCE = "nonce-0001"
SUMMARY = "submission S1 (redacted preview)"
# A raw-argument-shaped string that must never appear in a rendered card
# beyond the caller-supplied summary itself (here it is not even that).
RAW_ARG_SECRET = "sk-test-raw-argument-value-12345"


def make_card(**overrides):
    fields = {
        "card_id": CARD_ID,
        "tool_name": "email_author",
        "target_summary": SUMMARY,
        "created_at": NOW,
        "expires_at": EXPIRES,
    }
    fields.update(overrides)
    return cg.ApprovalCard(**fields)


def tamper(signature):
    """A well-formed 64-hex signature that differs from the given one."""
    first = "0" if signature[0] != "0" else "1"
    return first + signature[1:]


class TestSignVerify(unittest.TestCase):
    def test_roundtrip_approve_and_deny(self):
        for decision in cg.DECISIONS:
            sig = cg.sign_callback(SECRET, CARD_ID, decision, NONCE, EXPIRES)
            self.assertEqual(len(sig), 64)
            int(sig, 16)  # hex
            self.assertTrue(
                cg.verify_callback(SECRET, CARD_ID, decision, NONCE, EXPIRES, sig, now=NOW)
            )

    def test_signature_is_hmac_over_documented_canonical_form(self):
        # Pin the canonical string (design doc section 3) so a silent format
        # change breaks loudly here instead of stranding issued cards.
        canonical = "\n".join(
            (cg.CALLBACK_DOMAIN, CARD_ID, "approve", NONCE, repr(float(EXPIRES)))
        )
        expected = hmac.new(SECRET, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
        self.assertEqual(
            cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES), expected
        )

    def test_int_and_float_expiry_sign_identically(self):
        self.assertEqual(
            cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, int(EXPIRES)),
            cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES),
        )

    def test_tampered_signature_rejected(self):
        sig = cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES)
        self.assertFalse(
            cg.verify_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES, tamper(sig), now=NOW)
        )

    def test_wrong_secret_and_wrong_decision_rejected(self):
        sig = cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES)
        self.assertFalse(
            cg.verify_callback(OTHER_SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig)
        )
        # The approve signature must not authorise a deny (or vice versa).
        self.assertFalse(
            cg.verify_callback(SECRET, CARD_ID, "deny", NONCE, EXPIRES, sig)
        )

    def test_expired_callback_rejected_at_and_after_expiry(self):
        sig = cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES)
        self.assertTrue(
            cg.verify_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig, now=EXPIRES - 1)
        )
        self.assertFalse(
            cg.verify_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig, now=EXPIRES)
        )
        self.assertFalse(
            cg.verify_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig, now=EXPIRES + 1)
        )
        # Crypto-only check (no now) still verifies the signature itself.
        self.assertTrue(cg.verify_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig))

    def test_malformed_verify_inputs_return_false_never_raise(self):
        sig = cg.sign_callback(SECRET, CARD_ID, "approve", NONCE, EXPIRES)
        bad_calls = [
            (b"", CARD_ID, "approve", NONCE, EXPIRES, sig),
            (SECRET, "", "approve", NONCE, EXPIRES, sig),
            (SECRET, "bad|id", "approve", NONCE, EXPIRES, sig),
            (SECRET, CARD_ID, "maybe", NONCE, EXPIRES, sig),
            (SECRET, CARD_ID, "APPROVE", NONCE, EXPIRES, sig),
            (SECRET, CARD_ID, "approve", "", EXPIRES, sig),
            (SECRET, CARD_ID, "approve", NONCE, float("inf"), sig),
            (SECRET, CARD_ID, "approve", NONCE, EXPIRES, ""),
            (SECRET, CARD_ID, "approve", NONCE, EXPIRES, "not-hex"),
            (SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig[:-1]),
            (SECRET, CARD_ID, "approve", NONCE, EXPIRES, sig + "0"),
            (SECRET, CARD_ID, "approve", NONCE, EXPIRES, None),
            (SECRET, CARD_ID, "approve", NONCE, EXPIRES, 1234),
        ]
        for args in bad_calls:
            self.assertFalse(cg.verify_callback(*args), args)

    def test_sign_rejects_malformed_inputs(self):
        for args in [
            (b"", CARD_ID, "approve", NONCE, EXPIRES),
            (SECRET, "bad|id", "approve", NONCE, EXPIRES),
            (SECRET, CARD_ID, "maybe", NONCE, EXPIRES),
            (SECRET, CARD_ID, "approve", "bad nonce", EXPIRES),
            (SECRET, CARD_ID, "approve", NONCE, float("nan")),
        ]:
            with self.assertRaises(ValueError, msg=str(args)):
                cg.sign_callback(*args)


class TestGateway(unittest.TestCase):
    def setUp(self):
        self.gw = cg.Gateway(SECRET)
        self.card = make_card()
        self.gw.issue(self.card)

    def sig(self, decision="approve", nonce=NONCE, card_id=CARD_ID, expires=EXPIRES,
            secret=SECRET):
        return cg.sign_callback(secret, card_id, decision, nonce, expires)

    def handle(self, decision="approve", nonce=NONCE, signature=None, now=NOW,
               card_id=CARD_ID):
        if signature is None:
            signature = self.sig(decision=decision, nonce=nonce, card_id=card_id)
        return self.gw.handle_callback(card_id, decision, nonce, signature, now)

    def test_approve_happy_path_pending_to_approved(self):
        result = self.handle()
        self.assertTrue(result.ok)
        self.assertTrue(result.accepted)
        self.assertEqual(result.reason, "approved")
        self.assertEqual(result.status, "approved")
        self.assertEqual(result.decision, "approve")
        self.assertEqual(self.card.status, "approved")
        self.assertIs(self.gw.get(CARD_ID), self.card)

    def test_deny_path_pending_to_denied(self):
        result = self.handle(decision="deny")
        self.assertTrue(result.ok)
        self.assertEqual(result.reason, "denied")
        self.assertEqual(result.status, "denied")
        self.assertEqual(self.card.status, "denied")

    def test_unknown_card_rejected(self):
        result = self.handle(card_id="card-9999")
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "unknown_card")
        self.assertIsNone(result.status)
        self.assertEqual(self.card.status, "pending")

    def test_tampered_signature_rejected_status_unchanged(self):
        result = self.handle(signature=tamper(self.sig()))
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "invalid_signature")
        self.assertEqual(self.card.status, "pending")

    def test_failed_signature_does_not_spend_nonce(self):
        # An unauthenticated attempt must not burn the legitimate nonce:
        # the same nonce with the correct signature still works after.
        self.assertEqual(
            self.handle(signature=tamper(self.sig())).reason, "invalid_signature"
        )
        result = self.handle()
        self.assertTrue(result.ok)
        self.assertEqual(self.card.status, "approved")

    def test_replayed_nonce_rejected_even_with_valid_signature(self):
        self.assertTrue(self.handle().ok)
        # Same nonce, now carrying a *valid deny signature*: still replay.
        result = self.handle(decision="deny")
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "replayed_nonce")
        self.assertEqual(result.status, "approved")  # unchanged, not flipped
        self.assertEqual(self.card.status, "approved")

    def test_second_decision_with_fresh_nonce_is_not_pending(self):
        self.assertTrue(self.handle().ok)
        result = self.handle(decision="deny", nonce="nonce-0002")
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "not_pending")
        self.assertEqual(self.card.status, "approved")

    def test_expired_card_cannot_approve_but_records_expired(self):
        result = self.handle(now=EXPIRES + 10)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "expired_card")
        self.assertEqual(result.status, "expired")
        self.assertEqual(self.card.status, "expired")
        # Even a later, timely-looking callback can never revive it.
        result2 = self.handle(nonce="nonce-0009", now=NOW)
        self.assertFalse(result2.ok)
        self.assertEqual(result2.reason, "expired_card")
        self.assertEqual(self.card.status, "expired")

    def test_expiry_boundary_now_equal_expires_at_is_too_late(self):
        result = self.handle(now=EXPIRES)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "expired_card")
        self.assertEqual(self.card.status, "expired")

    def test_invalid_decision_rejected_status_unchanged(self):
        result = self.gw.handle_callback(CARD_ID, "maybe", NONCE, self.sig(), NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "invalid_decision")
        self.assertEqual(self.card.status, "pending")

    def test_malformed_callback_never_raises(self):
        cases = [
            ("", "approve", NONCE, self.sig(), NOW),
            (CARD_ID, "approve", "", self.sig(), NOW),
            (CARD_ID, "approve", NONCE, "", NOW),
            (CARD_ID, "approve", NONCE, self.sig(), float("nan")),
            (None, "approve", NONCE, self.sig(), NOW),
        ]
        for args in cases:
            result = self.gw.handle_callback(*args)
            self.assertFalse(result.ok, args)
            self.assertEqual(result.reason, "malformed_callback", args)
            self.assertEqual(self.card.status, "pending")

    def test_issue_rejects_duplicate_and_non_pending(self):
        with self.assertRaises(ValueError):
            self.gw.issue(make_card())
        with self.assertRaises(ValueError):
            self.gw.issue(make_card(card_id="card-0002", status="approved"))
        self.assertIsNone(self.gw.get("card-0002"))

    def test_gateway_requires_non_empty_bytes_secret(self):
        with self.assertRaises(ValueError):
            cg.Gateway(b"")
        with self.assertRaises(ValueError):
            cg.Gateway("a-string-is-not-bytes")


class TestCardValidation(unittest.TestCase):
    def test_defaults_to_pending(self):
        self.assertEqual(make_card().status, "pending")

    def test_rejects_bad_status_and_times(self):
        for overrides in [
            {"status": "maybe"},
            {"expires_at": NOW},  # expiry must be after creation
            {"expires_at": NOW - 1},
            {"created_at": float("inf")},
            {"created_at": True},
            {"card_id": "bad|id"},
            {"card_id": ""},
            {"tool_name": ""},
        ]:
            with self.assertRaises(ValueError, msg=str(overrides)):
                make_card(**overrides)

    def test_int_times_are_coerced_to_float(self):
        card = make_card(created_at=int(NOW), expires_at=int(EXPIRES))
        self.assertIs(type(card.created_at), float)
        self.assertIs(type(card.expires_at), float)


class TestRenderCard(unittest.TestCase):
    def setUp(self):
        self.card = make_card()
        self.rendered = cg.render_card(self.card, SECRET, NONCE)

    def test_render_shape_has_no_unexpected_fields(self):
        self.assertEqual(set(self.rendered), {"text", "buttons"})
        buttons = self.rendered["buttons"]
        self.assertEqual([b["label"] for b in buttons], ["Approve", "Deny"])
        for button in buttons:
            self.assertEqual(set(button), {"label", "callback_data"})

    def test_text_carries_tool_summary_and_card_only(self):
        text = self.rendered["text"]
        self.assertIn("email_author", text)
        self.assertIn(SUMMARY, text)
        self.assertIn(CARD_ID, text)
        self.assertNotIn(RAW_ARG_SECRET, text)

    def test_callback_data_contains_no_summary_tool_or_raw_args(self):
        for button in self.rendered["buttons"]:
            data = button["callback_data"]
            self.assertNotIn(SUMMARY, data)
            self.assertNotIn("email_author", data)
            self.assertNotIn(RAW_ARG_SECRET, data)
            self.assertNotIn(SECRET.decode(), data)

    def test_callback_data_roundtrips_through_gateway(self):
        # Render -> parse both buttons -> drive the gateway with the parsed
        # fields exactly as a transport slice would on a button tap.
        approve = cg.parse_callback_data(self.rendered["buttons"][0]["callback_data"])
        deny = cg.parse_callback_data(self.rendered["buttons"][1]["callback_data"])
        self.assertEqual(
            set(approve), {"card_id", "decision", "nonce", "expires_at", "signature"}
        )
        self.assertEqual(approve["decision"], "approve")
        self.assertEqual(deny["decision"], "deny")
        self.assertEqual(approve["expires_at"], EXPIRES)
        self.assertNotEqual(approve["signature"], deny["signature"])

        gw = cg.Gateway(SECRET)
        gw.issue(self.card)
        result = gw.handle_callback(
            approve["card_id"], approve["decision"], approve["nonce"],
            approve["signature"], NOW,
        )
        self.assertTrue(result.ok)
        self.assertEqual(self.card.status, "approved")

    def test_parse_rejects_malformed_callback_data(self):
        for bad in ["", "lg1|only", "xx1|a|approve|n|1.0|" + "0" * 64,
                    "lg1|bad|id|approve|n|1.0|" + "0" * 64,
                    "lg1|card-1|maybe|n|1.0|" + "0" * 64,
                    "lg1|card-1|approve|n|not-a-float|" + "0" * 64,
                    "lg1|card-1|approve|n|1.0|xyz", None, 42]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                cg.parse_callback_data(bad)

    def test_rendered_blob_has_no_secret_material(self):
        blob = json.dumps(self.rendered, sort_keys=True)
        self.assertNotIn(SECRET.decode(), blob)
        self.assertNotIn(RAW_ARG_SECRET, blob)


if __name__ == "__main__":
    unittest.main(verbosity=2)
