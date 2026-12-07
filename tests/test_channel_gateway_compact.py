# -*- coding: utf-8 -*-
"""Tests for compact (registry) channel callbacks (T-349 slice 2).

Standard library only, hermetic: in-memory store, injected ``now``, and a
deterministic counter-based token factory injected via
``Gateway(..., token_factory=...)`` -- the production CSPRNG default is
exercised only for shape/length, never for exact values. No sleeping, no
network, no browser.

Run: python -m pytest tests/test_channel_gateway_compact.py -q
"""
import json
import os
import re
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import channel_gateway as cg  # noqa: E402

NOW = 1_800_000_000.0
EXPIRES = NOW + 600.0
SECRET = b"test-only-secret-not-a-real-key-0000"
CARD_ID = "card-0001"
NONCE = "nonce-0001"
SUMMARY = "submission S1 (redacted preview)"
RAW_ARG_SECRET = "sk-test-raw-argument-value-12345"
COMPACT_RE = re.compile(r"\Alg2\|[0-9a-f]{12,32}\|(approve|deny)\Z")


def make_factory(start=0):
    """Deterministic tokens: 16 lowercase hex chars, counting up."""
    state = {"n": start}

    def factory():
        state["n"] += 1
        return format(state["n"], "016x")

    return factory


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


def make_gateway(factory=None, card=None):
    gw = cg.Gateway(
        SECRET, token_factory=factory if factory is not None else make_factory()
    )
    issued = card if card is not None else make_card()
    gw.issue(issued)
    return gw, issued


class TestIssueAndRender(unittest.TestCase):
    def test_payload_fits_64_bytes_both_buttons(self):
        gw, card = make_gateway()
        rendered = cg.render_card_compact(card, gw, NOW)
        for button in rendered["buttons"]:
            data = button["callback_data"]
            self.assertLessEqual(len(data.encode("utf-8")), 64, data)
            self.assertRegex(data, COMPACT_RE)

    def test_default_csrng_payload_shape_and_length(self):
        # Production default (secrets.token_hex): shape only, no exact values.
        gw = cg.Gateway(SECRET)
        card = make_card()
        gw.issue(card)
        rendered = cg.render_card_compact(card, gw, NOW)
        for button, decision in zip(rendered["buttons"], ("approve", "deny")):
            data = button["callback_data"]
            self.assertLessEqual(len(data.encode("utf-8")), 64, data)
            token = cg.parse_compact_callback_data(data)["token"]
            self.assertEqual(len(token), 16)
            self.assertEqual(cg.parse_compact_callback_data(data)["decision"], decision)

    def test_tokens_differ_per_issue_and_per_button(self):
        gw, card = make_gateway()
        rendered = cg.render_card_compact(card, gw, NOW)
        approve = cg.parse_compact_callback_data(rendered["buttons"][0]["callback_data"])
        deny = cg.parse_compact_callback_data(rendered["buttons"][1]["callback_data"])
        # Deterministic factory: exact sequence, so inequality is proven.
        self.assertEqual(approve["token"], "0000000000000001")
        self.assertEqual(deny["token"], "0000000000000002")
        self.assertNotEqual(approve["token"], deny["token"])
        again = gw.issue_callback(CARD_ID, "approve", NOW)
        self.assertEqual(again, "0000000000000003")
        self.assertNotEqual(again, approve["token"])

    def test_card_text_unchanged_shape(self):
        gw, card = make_gateway()
        rendered = cg.render_card_compact(card, gw, NOW)
        self.assertEqual(set(rendered), {"text", "buttons"})
        # Byte-identical text to the ux8 full-HMAC rendering.
        self.assertEqual(rendered["text"], cg.render_card(card, SECRET, NONCE)["text"])
        self.assertEqual([b["label"] for b in rendered["buttons"]], ["Approve", "Deny"])
        for button in rendered["buttons"]:
            self.assertEqual(set(button), {"label", "callback_data"})

    def test_callback_data_carries_no_summary_tool_or_secret(self):
        gw, card = make_gateway()
        rendered = cg.render_card_compact(card, gw, NOW)
        blob = json.dumps(rendered, sort_keys=True)
        self.assertNotIn(SECRET.decode(), blob)
        self.assertNotIn(RAW_ARG_SECRET, blob)
        for button in rendered["buttons"]:
            data = button["callback_data"]
            self.assertNotIn(SUMMARY, data)
            self.assertNotIn("email_author", data)
            self.assertNotIn(CARD_ID, data)

    def test_parse_compact_roundtrip_and_rejects(self):
        gw, card = make_gateway()
        rendered = cg.render_card_compact(card, gw, NOW)
        parsed = cg.parse_compact_callback_data(rendered["buttons"][0]["callback_data"])
        self.assertEqual(set(parsed), {"token", "decision"})
        self.assertEqual(parsed["decision"], "approve")
        for bad in [
            "",
            "lg2|only",
            "lg1|0000000000000001|approve",
            "lg2|not-hex-tokenxx|approve",
            "lg2|abc|approve",
            "lg2|0000000000000001|maybe",
            "lg2|0000000000000001|approve|extra",
            None,
            42,
        ]:
            with self.assertRaises(ValueError, msg=repr(bad)):
                cg.parse_compact_callback_data(bad)

    def test_issue_validation(self):
        gw, card = make_gateway()
        with self.assertRaises(ValueError):
            gw.issue_callback("card-9999", "approve", NOW)  # unknown card
        with self.assertRaises(ValueError):
            gw.issue_callback(CARD_ID, "maybe", NOW)  # bad decision
        with self.assertRaises(ValueError):
            gw.issue_callback(CARD_ID, "approve", float("nan"))  # bad now
        for bad_ttl in [0, -1, float("inf"), float("nan"), True, "60"]:
            with self.assertRaises(ValueError, msg=repr(bad_ttl)):
                gw.issue_callback(CARD_ID, "approve", NOW, ttl=bad_ttl)
        with self.assertRaises(ValueError):
            gw.issue_callback(CARD_ID, "approve", EXPIRES)  # card already expired
        # Non-pending card cannot mint.
        token = gw.issue_callback(CARD_ID, "approve", NOW)
        self.assertTrue(gw.handle_compact_callback(f"lg2|{token}|approve", NOW).ok)
        with self.assertRaises(ValueError):
            gw.issue_callback(CARD_ID, "deny", NOW)

    def test_factory_contract_enforced(self):
        with self.assertRaises(ValueError):
            cg.Gateway(SECRET, token_factory="not-callable")
        gw, _card = make_gateway(factory=lambda: "short")
        with self.assertRaises(ValueError):
            gw.issue_callback(CARD_ID, "approve", NOW)
        stuck, _ = make_gateway(factory=lambda: "a" * 16)
        stuck.issue_callback(CARD_ID, "approve", NOW)
        with self.assertRaises(ValueError):
            stuck.issue_callback(CARD_ID, "deny", NOW)  # constant factory collides

    def test_render_requires_issued_card_and_gateway(self):
        gw = cg.Gateway(SECRET, token_factory=make_factory())
        with self.assertRaises(ValueError):
            cg.render_card_compact(make_card(), gw, NOW)  # card not issued
        issued_gw, card = make_gateway()
        with self.assertRaises(ValueError):
            cg.render_card_compact(card, "not-a-gateway", NOW)


class TestHandleCompact(unittest.TestCase):
    def setUp(self):
        self.gw, self.card = make_gateway()
        self.rendered = cg.render_card_compact(self.card, self.gw, NOW)
        self.approve_data = self.rendered["buttons"][0]["callback_data"]
        self.deny_data = self.rendered["buttons"][1]["callback_data"]

    def test_approve_happy_path(self):
        result = self.gw.handle_compact_callback(self.approve_data, NOW)
        self.assertTrue(result.ok)
        self.assertTrue(result.accepted)
        self.assertEqual(result.reason, "approved")
        self.assertEqual(result.card_id, CARD_ID)
        self.assertEqual(result.status, "approved")
        self.assertEqual(result.decision, "approve")
        self.assertEqual(self.card.status, "approved")

    def test_deny_happy_path(self):
        result = self.gw.handle_compact_callback(self.deny_data, NOW)
        self.assertTrue(result.ok)
        self.assertEqual(result.reason, "denied")
        self.assertEqual(result.status, "denied")
        self.assertEqual(result.decision, "deny")
        self.assertEqual(self.card.status, "denied")

    def test_tampered_decision_flip_rejected_and_legit_still_works(self):
        # Attacker flips approve -> deny on the wire. The registry record
        # is authoritative: mismatch rejects, and must NOT burn the token.
        token = cg.parse_compact_callback_data(self.approve_data)["token"]
        result = self.gw.handle_compact_callback(f"lg2|{token}|deny", NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "decision_mismatch")
        self.assertEqual(result.card_id, CARD_ID)
        self.assertEqual(self.card.status, "pending")  # never flipped
        legit = self.gw.handle_compact_callback(self.approve_data, NOW)
        self.assertTrue(legit.ok)
        self.assertEqual(self.card.status, "approved")

    def test_tampered_decision_char_rejected_and_legit_still_works(self):
        token = cg.parse_compact_callback_data(self.approve_data)["token"]
        result = self.gw.handle_compact_callback(f"lg2|{token}|approvf", NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "invalid_decision")
        self.assertEqual(self.card.status, "pending")
        self.assertTrue(self.gw.handle_compact_callback(self.approve_data, NOW).ok)

    def test_replay_rejected(self):
        self.assertTrue(self.gw.handle_compact_callback(self.approve_data, NOW).ok)
        result = self.gw.handle_compact_callback(self.approve_data, NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "replayed_token")
        self.assertEqual(result.status, "approved")
        self.assertEqual(self.card.status, "approved")

    def test_second_button_after_decision_is_not_pending_and_burned(self):
        self.assertTrue(self.gw.handle_compact_callback(self.approve_data, NOW).ok)
        result = self.gw.handle_compact_callback(self.deny_data, NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "not_pending")
        self.assertEqual(self.card.status, "approved")  # not flipped to denied
        # Burn-on-valid-presentation: the deny token is now spent too.
        replay = self.gw.handle_compact_callback(self.deny_data, NOW)
        self.assertEqual(replay.reason, "replayed_token")

    def test_expired_at_boundary_rejected_card_expired_and_burned(self):
        result = self.gw.handle_compact_callback(self.approve_data, EXPIRES)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "expired_card")
        self.assertEqual(result.status, "expired")
        self.assertEqual(self.card.status, "expired")
        # The token was burned by that valid presentation: replay reports
        # replayed_token, and the card can never be revived.
        replay = self.gw.handle_compact_callback(self.approve_data, NOW)
        self.assertFalse(replay.ok)
        self.assertEqual(replay.reason, "replayed_token")
        self.assertEqual(self.card.status, "expired")

    def test_ttl_shortens_token_without_expiring_card(self):
        gw, card = make_gateway()
        token = gw.issue_callback(CARD_ID, "approve", NOW, ttl=60.0)
        result = gw.handle_compact_callback(f"lg2|{token}|approve", NOW + 61)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "expired_card")
        self.assertEqual(result.status, "pending")  # card itself lives on
        self.assertEqual(card.status, "pending")
        replay = gw.handle_compact_callback(f"lg2|{token}|approve", NOW)
        self.assertEqual(replay.reason, "replayed_token")

    def test_ttl_never_extends_past_card_expiry(self):
        gw, card = make_gateway()
        token = gw.issue_callback(CARD_ID, "approve", NOW, ttl=10_000.0)
        result = gw.handle_compact_callback(f"lg2|{token}|approve", EXPIRES + 1)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "expired_card")
        self.assertEqual(card.status, "expired")

    def test_unknown_token_rejected(self):
        result = self.gw.handle_compact_callback("lg2|ffffffffffffffff|approve", NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "unknown_token")
        self.assertIsNone(result.card_id)
        self.assertEqual(self.card.status, "pending")

    def test_token_from_other_gateway_is_unknown_here(self):
        other_gw, _other_card = make_gateway(factory=make_factory(start=0x100))
        foreign = other_gw.issue_callback(CARD_ID, "approve", NOW)
        result = self.gw.handle_compact_callback(f"lg2|{foreign}|approve", NOW)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "unknown_token")
        self.assertEqual(self.card.status, "pending")

    def test_malformed_never_raises(self):
        cases = [
            "",
            "garbage",
            "lg2|only",
            "lg2|zz|approve",
            "lg2|abc|approve",
            "lg1|card-0001|approve|nonce-0001|1.0|" + "0" * 64,
            "lg2|0000000000000001|approve|extra",
            "|0000000000000001|approve",
            None,
            42,
            3.5,
            b"lg2|0000000000000001|approve",
            ["lg2|0000000000000001|approve"],
        ]
        for bad in cases:
            result = self.gw.handle_compact_callback(bad, NOW)
            self.assertFalse(result.ok, repr(bad))
            self.assertEqual(result.reason, "malformed_callback", repr(bad))
            self.assertEqual(self.card.status, "pending", repr(bad))
        # A bad clock is malformed too -- and burns nothing.
        result = self.gw.handle_compact_callback(self.approve_data, float("nan"))
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "malformed_callback")
        self.assertTrue(self.gw.handle_compact_callback(self.approve_data, NOW).ok)

    def test_garbage_decision_on_valid_token_never_raises_or_burns(self):
        token = cg.parse_compact_callback_data(self.approve_data)["token"]
        for presented in ["", "maybe", "APPROVE", "approve ", " approve"]:
            result = self.gw.handle_compact_callback(f"lg2|{token}|{presented}", NOW)
            self.assertFalse(result.ok, repr(presented))
            self.assertEqual(result.reason, "invalid_decision", repr(presented))
            self.assertEqual(self.card.status, "pending", repr(presented))
        self.assertTrue(self.gw.handle_compact_callback(self.approve_data, NOW).ok)


if __name__ == "__main__":
    unittest.main(verbosity=2)
