# -*- coding: utf-8 -*-
"""SCITT CBOR COSE_Sign1 wire envelope (gap G-25).

Covers ``lokahi_scitt.encode_cose_cbor``, ``decode_cose_cbor`` and
``verify_cose_cbor``: a DAK receipt statement is emitted as an RFC 9052 CBOR
COSE_Sign1 Signed Statement, verifies with the generic verifier (the same
path a foreign RFC 9943 statement takes), decodes back to the original
statement, and fails closed on tampering or a wrong key.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
import lokahi_scitt_generic as generic  # noqa: E402
from lokahi import Signer  # noqa: E402

BASE_NOW = 1_700_000_000.0
HMAC_KEY = b"scitt-cbor-test-hmac-key-0123"
HMAC_KID = "dak-cbor-test-1"
ED_KID = "scitt-cbor-ed25519-1"
WRONG_KEY = b"scitt-cbor-wrong-key-0123456789"

try:
    from lokahi_consent import Ed25519Signer

    _ED_SIGNER = Ed25519Signer.from_private_bytes(bytes(range(48, 80)))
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
            "read_file", {"path": f"cbor-file-{i}.txt"},
            principal_kind="agent", residency="allowed",
            provenance="capability_token", now=BASE_NOW, nonce=f"cbor-nonce-{i}",
        )
    return issuer


def anchor_for(issuer, seq):
    for checkpoint in issuer.checkpoints:
        if checkpoint["seq"] == seq:
            return checkpoint
    raise AssertionError(f"no checkpoint for seq {seq}")


class TestCoseCbor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer = make_chain()
        cls.receipts = cls.issuer.receipts
        cls.checkpoints = cls.issuer.checkpoints

    def _json_statement(self, index=0, *, signer=None, key_id=HMAC_KID):
        return scitt.build_statement(
            self.receipts[index],
            signer=signer or Signer(HMAC_KEY),
            key_id=key_id,
            checkpoint=anchor_for(self.issuer, self.receipts[index]["seq"]),
        )

    def test_hs256_cose_cbor_emits_and_verifies_generic(self):
        statement = self._json_statement(0)
        raw = scitt.encode_cose_cbor(statement, signer=Signer(HMAC_KEY), key_id=HMAC_KID)
        self.assertIsInstance(raw, bytes)
        self.assertNotIn(b'"payload"', raw[:8])
        report = generic.verify_generic_scitt_statement(
            raw, trusted_keys={HMAC_KID: HMAC_KEY}, our_key_ids=[HMAC_KID]
        )
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.envelope_format, generic.FORMAT_COSE_CBOR)
        self.assertEqual(report.alg, "HS256")
        self.assertEqual(report.issuer_key_id, HMAC_KID)
        self.assertEqual(report.predicate_type, scitt.PREDICATE_TYPE)
        self.assertEqual(report.origin, generic.ORIGIN_OURS)
        self.assertEqual(report.payload["subject"][0]["digest"]["sha256"],
                         self.receipts[0]["hash"])

    def test_decode_round_trip_matches_payload(self):
        statement = self._json_statement(1)
        raw = scitt.encode_cose_cbor(statement, signer=Signer(HMAC_KEY), key_id=HMAC_KID)
        decoded = scitt.decode_cose_cbor(raw)
        self.assertEqual(decoded["format"], scitt.COSE_CBOR_FORMAT)
        self.assertEqual(decoded["alg"], "HS256")
        self.assertEqual(decoded["kid"], HMAC_KID)
        self.assertEqual(decoded["payload"], statement["payload"])
        self.assertEqual(decoded["statement"], scitt.statement_payload(statement))
        # The CBOR signature covers the CBOR Sig_structure, not the JCS input.
        self.assertNotEqual(decoded["signature"], statement["signature"])
        self.assertTrue(decoded["signature"])

    def test_raw_statement_dict_encodes_canonical_payload(self):
        payload = scitt.statement_payload(self._json_statement(0))
        raw = scitt.encode_cose_cbor(payload, signer=Signer(HMAC_KEY), key_id=HMAC_KID)
        decoded = scitt.decode_cose_cbor(raw)
        self.assertEqual(decoded["statement"], payload)
        report = generic.verify_generic_scitt_statement(
            raw, trusted_keys={HMAC_KID: HMAC_KEY}, our_key_ids=[HMAC_KID]
        )
        self.assertTrue(report.ok, report.render())

    def test_verify_cose_cbor_helper(self):
        statement = self._json_statement(0)
        raw = scitt.encode_cose_cbor(statement, signer=Signer(HMAC_KEY), key_id=HMAC_KID)
        report = scitt.verify_cose_cbor(raw, keys={HMAC_KID: HMAC_KEY}, our_key_ids=[HMAC_KID])
        self.assertTrue(report.ok, report.render())
        bad = scitt.verify_cose_cbor(raw, keys={HMAC_KID: WRONG_KEY})
        self.assertFalse(bad.ok)
        self.assertFalse(bad.signature_valid)
        self.assertEqual(bad.origin, generic.ORIGIN_UNKNOWN)

    def test_tampered_payload_fails_closed(self):
        statement = self._json_statement(0)
        raw = scitt.encode_cose_cbor(statement, signer=Signer(HMAC_KEY), key_id=HMAC_KID)
        tampered = raw.replace(b"cbor-nonce-0", b"cbor-nonce-X")
        self.assertNotEqual(raw, tampered)
        report = generic.verify_generic_scitt_statement(
            tampered, trusted_keys={HMAC_KID: HMAC_KEY}, our_key_ids=[HMAC_KID]
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.signature_valid)

    def test_tampered_signature_fails_closed(self):
        statement = self._json_statement(0)
        raw = bytearray(scitt.encode_cose_cbor(
            statement, signer=Signer(HMAC_KEY), key_id=HMAC_KID
        ))
        raw[-1] ^= 0x01
        report = scitt.verify_cose_cbor(bytes(raw), keys={HMAC_KID: HMAC_KEY})
        self.assertFalse(report.ok)

    def test_malformed_input_fails_closed_never_raises(self):
        report = scitt.verify_cose_cbor(b"\xff\x00not-cbor", keys={HMAC_KID: HMAC_KEY})
        self.assertFalse(report.ok)
        self.assertTrue(report.malformed)
        report = scitt.verify_cose_cbor(json.dumps({"payload": "x"}).encode())
        self.assertFalse(report.ok)
        with self.assertRaises(scitt.ScittError):
            scitt.decode_cose_cbor(b"\xff\x00not-cbor")
        with self.assertRaises(scitt.ScittError):
            scitt.decode_cose_cbor("not-bytes")
        with self.assertRaises(scitt.ScittError):
            scitt.decode_cose_cbor(generic._cbor_encode([b"p", {}, b"q"]))  # noqa: SLF001

    def test_bad_key_id_refused(self):
        statement = self._json_statement(0)
        with self.assertRaises(scitt.ScittError):
            scitt.encode_cose_cbor(statement, signer=Signer(HMAC_KEY), key_id="")

    def test_json_envelope_untouched(self):
        statement = self._json_statement(0)
        before = copy.deepcopy(statement)
        scitt.encode_cose_cbor(statement, signer=Signer(HMAC_KEY), key_id=HMAC_KID)
        self.assertEqual(statement, before)

    @unittest.skipUnless(_ED_AVAILABLE, "cryptography (Ed25519) not available")
    def test_ed25519_cose_cbor_verifies_generic(self):
        statement = self._json_statement(0, signer=_ED_SIGNER, key_id=ED_KID)
        raw = scitt.encode_cose_cbor(statement, signer=_ED_SIGNER, key_id=ED_KID)
        report = generic.verify_generic_scitt_statement(
            raw, trusted_keys={ED_KID: _ED_PUB_HEX}, our_key_ids=[ED_KID]
        )
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.envelope_format, generic.FORMAT_COSE_CBOR)
        self.assertEqual(report.alg, "EdDSA")
        self.assertEqual(report.origin, generic.ORIGIN_OURS)
        decoded = scitt.decode_cose_cbor(raw)
        self.assertEqual(decoded["kid"], ED_KID)
        self.assertEqual(decoded["alg"], "EdDSA")
        # The payload is the same canonical statement as the JSON envelope.
        self.assertEqual(decoded["payload"], statement["payload"])
        self.assertEqual(decoded["statement"], scitt.statement_payload(statement))


if __name__ == "__main__":
    unittest.main()
