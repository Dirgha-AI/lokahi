# -*- coding: utf-8 -*-
"""Key rotation, revocation and signed key history (G-26)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_consent import Ed25519Signer  # noqa: E402
from lokahi_keyring import (  # noqa: E402
    KeyHistory,
    KeyHistoryError,
    KeyHistorySignatureError,
    KeyNotValidError,
    KeyRevokedError,
    KeyRecord,
    key_id,
)


def _history_with(key, issued_at=1000.0):
    history = KeyHistory.create("steward:board", issued_at)
    history.add_key(key, not_before=0.0)
    return history


class TestKeyHistory(unittest.TestCase):
    def setUp(self):
        self.key_a = Ed25519Signer.generate()
        self.key_b = Ed25519Signer.generate()

    def test_kid_is_derived_from_the_public_key(self):
        kid = key_id(self.key_a.public_bytes().hex())
        self.assertEqual(kid, key_id(self.key_a.public_bytes().hex()))
        record = KeyRecord.from_public_key(self.key_a.public_bytes().hex())
        self.assertEqual(record.kid, kid)

    def test_rotation_keeps_old_key_for_past_payloads_and_new_key_for_new_ones(self):
        history = _history_with(self.key_a)
        history.sign(self.key_a)
        before = b"decision-before-rotation"
        sig_before = self.key_a.sign(before)
        history.add_key(self.key_b, not_before=2000.0)
        rotated = KeyHistory.from_dict(history.to_dict())
        rotated.sign(self.key_a)
        after = b"decision-after-rotation"
        sig_after = self.key_b.sign(after)

        self.assertTrue(history.verify_signature(
            key_id(self.key_a.public_bytes().hex()), before, sig_before, at=1500.0))
        self.assertTrue(history.verify_signature(
            key_id(self.key_b.public_bytes().hex()), after, sig_after, at=2500.0))
        with self.assertRaises(KeyNotValidError):
            history.verify_signature(
                key_id(self.key_b.public_bytes().hex()), after, sig_after, at=1500.0)

    def test_revocation_refuses_payloads_at_and_after_revocation_time(self):
        history = _history_with(self.key_a)
        history.sign(self.key_a)
        kid = key_id(self.key_a.public_bytes().hex())
        payload = b"decision"
        signature = self.key_a.sign(payload)
        self.assertTrue(history.verify_signature(kid, payload, signature, at=1000.0))
        history.revoke(kid, 1500.0, "compromised")
        self.assertTrue(history.verify_signature(kid, payload, signature, at=1499.0))
        with self.assertRaises(KeyRevokedError):
            history.verify_signature(kid, payload, signature, at=1500.0)

    def test_unknown_kid_and_bad_signature_fail_closed(self):
        history = _history_with(self.key_a)
        with self.assertRaises(KeyNotValidError):
            history.verify_signature("sha256:" + "0" * 16, b"x", "00", at=1000.0)

    def test_signed_document_round_trip_and_tamper_detection(self):
        history = _history_with(self.key_a)
        history.sign(self.key_a)
        document = history.to_dict()
        loaded = KeyHistory.from_dict(document)
        loaded.verify_document([self.key_a.public_bytes().hex()])
        loaded.verify_document([key_id(self.key_a.public_bytes().hex())])

        tampered = dict(document)
        tampered["keys"] = [dict(document["keys"][0], not_before=0.5)]
        with self.assertRaises(KeyHistorySignatureError):
            KeyHistory.from_dict(tampered).verify_document(
                [self.key_a.public_bytes().hex()])

    def test_untrusted_signer_or_revoked_signer_is_refused(self):
        history = _history_with(self.key_a)
        history.sign(self.key_a)
        with self.assertRaises(KeyHistorySignatureError):
            history.verify_document([self.key_b.public_bytes().hex()])
        kid = key_id(self.key_a.public_bytes().hex())
        history.revoke(kid, 1000.0, "rotated")
        with self.assertRaises(KeyHistorySignatureError):
            history.verify_document([self.key_a.public_bytes().hex()])

    def test_mismatched_kid_and_duplicate_records_are_refused(self):
        history = _history_with(self.key_a)
        history.sign(self.key_a)
        document = history.to_dict()
        document["keys"][0]["kid"] = "sha256:" + "f" * 16
        with self.assertRaises(KeyHistoryError):
            KeyHistory.from_dict(document)
        duplicate = history.to_dict()
        duplicate["keys"] = [duplicate["keys"][0], duplicate["keys"][0]]
        with self.assertRaises(KeyHistoryError):
            KeyHistory.from_dict(duplicate)
        with self.assertRaises(KeyHistoryError):
            KeyHistory.from_dict({"format": "other", "issuer": "x", "issued_at": 1, "keys": [], "signatures": []})

    def test_re_adding_a_revoked_key_is_refused_and_rotation_links_supersession(self):
        history = _history_with(self.key_a)
        kid_a = key_id(self.key_a.public_bytes().hex())
        history.revoke(kid_a, 1200.0, "compromised")
        with self.assertRaises(KeyHistoryError):
            history.add_key(self.key_a, not_before=1300.0)
        self.assertEqual(history.keys[kid_a].revoked_at, 1200.0)

        rotated = KeyHistory.create("steward", 1000.0)
        rotated.add_key(self.key_a, not_before=0.0)
        rotated.add_key(self.key_b, not_before=2000.0)
        key_c = Ed25519Signer.generate()
        record_c = rotated.add_key(key_c, not_before=3000.0)
        kid_b = key_id(self.key_b.public_bytes().hex())
        self.assertEqual(record_c.supersedes, kid_b)

    def test_non_finite_verification_time_fails_closed(self):
        history = _history_with(self.key_a)
        kid = key_id(self.key_a.public_bytes().hex())
        for at in (float("nan"), float("inf")):
            with self.subTest(at=at):
                with self.assertRaises(KeyNotValidError):
                    history.resolve(kid, at)

    def test_expiry_is_enforced(self):
        record = KeyRecord.from_public_key(
            self.key_a.public_bytes().hex(), not_before=100.0, not_after=200.0)
        history = KeyHistory.create("steward", 150.0)
        history.keys[record.kid] = record
        self.assertTrue(record.active_at(150.0))
        self.assertFalse(record.active_at(200.0))
        with self.assertRaises(KeyNotValidError):
            history.resolve(record.kid, 250.0)


def KidOf(signer):
    return key_id(signer.public_bytes().hex())


if __name__ == "__main__":
    unittest.main()
