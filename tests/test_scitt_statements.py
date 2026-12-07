# -*- coding: utf-8 -*-
"""SCITT-shaped Signed Statement tests: generation, valid offline verification,
and tamper rejection (payload, signature, policy digest, checkpoint anchor).
"""
from __future__ import annotations

import base64
import copy
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
from lokahi import Signer  # noqa: E402

BASE_NOW = 1_700_000_000.0
HMAC_KEY = b"scitt-test-hmac-key-012345"
HMAC_KID = "dak-test-1"
ED_KID = "scitt-test-ed25519-1"
HS_KID = "scitt-test-hmac-1"

try:
    from lokahi_consent import Ed25519Signer

    _ED_SIGNER = Ed25519Signer.from_private_bytes(bytes(range(32)))
    _ED_PUB_HEX = _ED_SIGNER.public_bytes().hex()
    _ED_AVAILABLE = True
except Exception:  # noqa: BLE001 - cryptography is a soft dependency
    _ED_SIGNER = None
    _ED_PUB_HEX = ""
    _ED_AVAILABLE = False


def make_chain():
    pack = dak.load_pack(os.path.join(ROOT, "policies", "dak-coding-agent-mcp.json"))
    issuer = dak.ReceiptIssuer(
        hmac_key=HMAC_KEY, key_id=HMAC_KID, checkpoint_every=1, ttl_seconds=300
    )
    evaluator = dak.DAKEvaluator(pack, issuer=issuer)
    for i in range(2):
        evaluator.evaluate_tool_call(
            "read_file", {"path": f"file-{i}.txt"},
            principal_kind="agent", residency="allowed",
            provenance="capability_token", now=BASE_NOW, nonce=f"scitt-nonce-{i}",
        )
    return issuer


def anchor_for(issuer, seq):
    for checkpoint in issuer.checkpoints:
        if checkpoint["seq"] == seq:
            return checkpoint
    raise AssertionError(f"no checkpoint for seq {seq}")


def b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


@unittest.skipUnless(_ED_AVAILABLE, "cryptography (Ed25519) not available")
class TestScittEd25519(unittest.TestCase):
    def setUp(self):
        self.issuer = make_chain()
        self.receipts = self.issuer.receipts
        self.checkpoints = self.issuer.checkpoints
        self.keys = {HMAC_KID: HMAC_KEY, ED_KID: _ED_PUB_HEX}

    def _statement(self, index=0, **kw):
        kw.setdefault("checkpoint", anchor_for(self.issuer, self.receipts[index]["seq"]))
        return scitt.build_statement(
            self.receipts[index], signer=_ED_SIGNER, key_id=ED_KID, **kw
        )

    def test_valid_statement_verifies_offline(self):
        statement = self._statement(0)
        self.assertEqual(statement["format"], scitt.ENVELOPE_FORMAT)
        self.assertEqual(statement["protected"]["alg"], "EdDSA")
        self.assertEqual(statement["unprotected"]["kid"], ED_KID)
        payload = scitt.statement_payload(statement)
        self.assertEqual(payload["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(payload["predicateType"], "agent-decision/v1")
        self.assertEqual(
            payload["subject"][0]["digest"]["sha256"], self.receipts[0]["hash"]
        )
        self.assertEqual(payload["predicate"]["checkpoint"]["seq"], 0)
        import hashlib

        self.assertEqual(
            statement["payload_digest"]["sha256"],
            hashlib.sha256(b64url_decode(statement["payload"])).hexdigest(),
        )
        report = scitt.verify_statement(statement, keys=self.keys, now=BASE_NOW)
        self.assertTrue(report.ok, report.render())

    def test_wrap_receipts_and_verify_all(self):
        statements = scitt.wrap_receipts(
            self.receipts, self.checkpoints, signer=_ED_SIGNER, key_id=ED_KID
        )
        self.assertEqual(len(statements), 2)
        report = scitt.verify_statements(statements, keys=self.keys, now=BASE_NOW)
        self.assertTrue(report.ok, report.render())

    def test_wrap_requires_checkpoint_anchor(self):
        with self.assertRaises(scitt.ScittError):
            scitt.wrap_receipts(
                self.receipts, (), signer=_ED_SIGNER, key_id=ED_KID
            )

    def test_one_byte_payload_tamper_rejected(self):
        statement = self._statement(0)
        raw = bytearray(b64url_decode(statement["payload"]))
        raw[len(raw) // 2] ^= 0x01
        tampered = copy.deepcopy(statement)
        tampered["payload"] = b64url_encode(bytes(raw))
        report = scitt.verify_statement(tampered, keys=self.keys, now=BASE_NOW)
        self.assertFalse(report.ok)
        self.assertFalse(report.check("payload digest")["passed"])
        self.assertFalse(report.check("signature")["passed"])

    def test_one_char_serialized_payload_tamper_rejected(self):
        statement = self._statement(0)
        text = json.dumps(statement)
        marker = '"payload": "'
        idx = text.index(marker) + len(marker) + 4
        flipped = "A" if text[idx] != "A" else "B"
        tampered = json.loads(text[:idx] + flipped + text[idx + 1:])
        report = scitt.verify_statement(tampered, keys=self.keys, now=BASE_NOW)
        self.assertFalse(report.ok)

    def test_signature_tamper_rejected(self):
        statement = copy.deepcopy(self._statement(0))
        first = statement["signature"][0]
        statement["signature"] = ("A" if first != "A" else "B") + statement["signature"][1:]
        report = scitt.verify_statement(statement, keys=self.keys, now=BASE_NOW)
        self.assertFalse(report.ok)
        self.assertFalse(report.check("signature")["passed"])
        self.assertTrue(report.check("payload digest")["passed"])

    def test_policy_digest_mismatch_rejected_with_valid_signature(self):
        report = scitt.verify_statement(
            self._statement(0), keys=self.keys, now=BASE_NOW,
            expected_policy_digest="00" * 32,
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.check("policy digest")["passed"])
        self.assertTrue(report.check("signature")["passed"])

    def test_missing_checkpoint_anchor_rejected_with_valid_signature(self):
        statement = scitt.build_statement(
            self.receipts[0], signer=_ED_SIGNER, key_id=ED_KID, checkpoint=None
        )
        report = scitt.verify_statement(statement, keys=self.keys, now=BASE_NOW)
        self.assertFalse(report.ok)
        self.assertFalse(report.check("checkpoint anchor")["passed"])
        self.assertTrue(report.check("signature")["passed"])
        # Explicitly not requiring a checkpoint verifies the same envelope.
        relaxed = scitt.verify_statement(
            statement, keys=self.keys, now=BASE_NOW, require_checkpoint=False
        )
        self.assertTrue(relaxed.ok, relaxed.render())

    def test_wrong_checkpoint_anchor_rejected_with_valid_signature(self):
        # Statement for receipt 0 carrying receipt 1's checkpoint: properly
        # signed by the builder, wrong as an anchor. Verifier must catch it.
        statement = self._statement(0, checkpoint=anchor_for(self.issuer, 1))
        report = scitt.verify_statement(statement, keys=self.keys, now=BASE_NOW)
        self.assertFalse(report.ok)
        self.assertFalse(report.check("checkpoint anchor")["passed"])
        self.assertTrue(report.check("signature")["passed"])

    def test_hs256_forgery_with_raw_ed_pub_fails_under_trusted_ed_key(self):
        # Regression (red-team blocker 1): an HS256 envelope HMAC-signed
        # with the raw Ed25519 *public* key must not verify under that
        # trusted Ed25519 key -- the envelope alg never selects HMAC over
        # a public-key entry. The same bytes *do* verify when configured
        # explicitly as the HMAC secret via ``hmac_key=``.
        raw_pub = _ED_SIGNER.public_bytes()
        statement = scitt.build_statement(
            self.receipts[0], signer=Signer(raw_pub), key_id=ED_KID,
            checkpoint=anchor_for(self.issuer, self.receipts[0]["seq"]),
        )
        self.assertEqual(statement["protected"]["alg"], "HS256")
        forged = scitt.verify_statement(
            statement, keys={ED_KID: raw_pub, HMAC_KID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(forged.ok, forged.render())
        self.assertFalse(forged.check("signature")["passed"])
        self.assertIn("alg/key mismatch", forged.check("signature")["detail"])
        explicit = scitt.verify_statement(
            statement, keys={HMAC_KID: HMAC_KEY}, hmac_key=raw_pub, now=BASE_NOW
        )
        self.assertTrue(explicit.check("signature")["passed"], explicit.render())
        self.assertTrue(explicit.ok, explicit.render())

    def test_unknown_signing_key_rejected(self):
        report = scitt.verify_statement(
            self._statement(0), keys={HMAC_KID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.check("signature")["passed"])

    def test_expired_receipt_rejected(self):
        report = scitt.verify_statement(
            self._statement(0), keys=self.keys, now=BASE_NOW + 10_000
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.check("receipt expiry")["passed"])

    def test_ed25519_signed_receipt_chain_and_statement(self):
        # Receipts/checkpoints signed by a second Ed25519 key, statement by
        # the first: both keyring forms (verifier object for the DAK chain,
        # hex public key for the envelope) must verify offline.
        from lokahi_consent import Ed25519Verifier

        receipt_signer = Ed25519Signer.from_private_bytes(bytes(range(32, 64)))
        pack = dak.load_pack(os.path.join(ROOT, "policies", "dak-coding-agent-mcp.json"))
        issuer = dak.ReceiptIssuer(
            hmac_key=HMAC_KEY, signer=receipt_signer, key_id="dak-ed25519-1",
            checkpoint_every=1, ttl_seconds=300,
        )
        evaluator = dak.DAKEvaluator(pack, issuer=issuer)
        evaluator.evaluate_tool_call(
            "read_file", {"path": "file-ed.txt"},
            principal_kind="agent", residency="allowed",
            provenance="capability_token", now=BASE_NOW, nonce="ed-nonce-0",
        )
        receipt = issuer.receipts[0]
        checkpoint = issuer.checkpoints[0]
        self.assertEqual(len(receipt["sig"]), 128)  # Ed25519 signature, hex
        statement = scitt.build_statement(
            receipt, signer=_ED_SIGNER, key_id=ED_KID, checkpoint=checkpoint
        )
        keys = {
            ED_KID: _ED_PUB_HEX,
            "dak-ed25519-1": Ed25519Verifier.from_public_bytes(receipt_signer.public_bytes()),
        }
        report = scitt.verify_statement(
            statement, keys=keys, now=BASE_NOW,
            receipt_chain=issuer.receipts, receipt_checkpoints=issuer.checkpoints,
        )
        self.assertTrue(report.ok, report.render())

    def test_receipt_chain_truncation_detected_via_statement(self):
        statement = self._statement(1)
        good = scitt.verify_statement(
            statement, keys=self.keys, now=BASE_NOW,
            receipt_chain=self.receipts, receipt_checkpoints=self.checkpoints,
        )
        self.assertTrue(good.ok, good.render())
        truncated = scitt.verify_statement(
            statement, keys=self.keys, now=BASE_NOW,
            receipt_chain=self.receipts[:1], receipt_checkpoints=self.checkpoints,
        )
        self.assertFalse(truncated.ok)
        self.assertFalse(truncated.check("receipt chain")["passed"])


class TestScittHmacFallback(unittest.TestCase):
    """Without Ed25519 the envelope must say HS256, never pretend EdDSA."""

    def test_hmac_statement_verifies_and_labels_alg_honestly(self):
        issuer = make_chain()
        receipt = issuer.receipts[0]
        statement = scitt.build_statement(
            receipt, signer=Signer(HMAC_KEY), key_id=HS_KID,
            checkpoint=anchor_for(issuer, 0),
        )
        self.assertEqual(statement["protected"]["alg"], "HS256")
        keys = {HS_KID: HMAC_KEY, HMAC_KID: HMAC_KEY}
        report = scitt.verify_statement(statement, keys=keys, now=BASE_NOW)
        self.assertTrue(report.ok, report.render())


if __name__ == "__main__":
    unittest.main()
