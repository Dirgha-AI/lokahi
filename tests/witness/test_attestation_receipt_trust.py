#!/usr/bin/env python3
"""Attestation policy signing requirement and receipt issuer pinning (SANC-609).

F094: supplying trusted_policy_keys must require a signed DSSE policy envelope;
an unsigned plain-JSON policy cannot bypass verification.
F095: a receipt predicate embedded in a trusted envelope must be signed by a key
trusted by the policy (and optionally pinned by the receipt_issuer constraint),
not by an arbitrary self-asserted issuer key.
"""
from __future__ import annotations

import copy
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
os.environ["PYTHONPATH"] = str(TOOLS) + (
    os.pathsep + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""
)
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness.attestation import (  # noqa: E402
    AttestationError,
    PAYLOAD_TYPE_GENERIC,
    POLICY_SCHEMA,
    PREDICATE_DIRGHA_RECEIPT_V1,
    keyid_for_pubkey,
    load_policy,
    make_statement,
    receipt_statement,
    sign_envelope,
    validate_policy,
    verify_attestations,
)
from witness.ledger.receipts import sign_receipt  # noqa: E402
from witness.verifier.verify_witness import canonicalise, public_key_hex  # noqa: E402

KEY_A = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
KEY_B = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
KEY_X = "36a1c6c41e14f4b2c1a2b2f5e9d0c3a7f8e6d5c4b3a291807f6e5d4c3b2a1908"
KEY_P = "5c075529022d18b7c1a3f2b3c9c2cb22bb43440bd5f5a3ac0a1e0f7c0b1c9d63"
PUB = {n: public_key_hex(k) for n, k in (("A", KEY_A), ("B", KEY_B), ("X", KEY_X), ("P", KEY_P))}
KID = {n: keyid_for_pubkey(pub) for n, pub in PUB.items()}
DIGEST = "a" * 64
NOW = 1_798_761_600
EXPIRES = NOW + 3600


def _receipt(signer_hex, pub):
    unsigned = {
        "schema": "hetu-receipt/1",
        "receipt_id": "urn:uuid:11111111-2222-3333-4444-555555555555",
        "issuer": pub,
        "issued_at": NOW - 60,
        "body": {"decision": "ALLOW", "tool": "fs.read", "path": "/etc/hosts"},
    }
    return sign_receipt(unsigned, signer_hex)


def _policy(keys, constraints=None):
    return {
        "schema": POLICY_SCHEMA,
        "name": "receipt-policy",
        "expires": EXPIRES,
        "keys": keys,
        "requirements": [
            {
                "id": "receipt",
                "predicate_type": PREDICATE_DIRGHA_RECEIPT_V1,
                "signers": list(keys),
                "threshold": 1,
                "constraints": constraints or {},
            }
        ],
    }


def _keys(*names):
    return {KID[n]: {"pubkey": PUB[n], "label": n} for n in names}


def _envelope(receipt, signer_hex):
    statement = receipt_statement(receipt)
    return sign_envelope(PAYLOAD_TYPE_GENERIC, canonicalise(statement), signer_hex)


class PolicySignatureRequirementTest(unittest.TestCase):
    def test_plain_json_refused_when_trusted_keys_are_configured(self):
        policy = _policy(_keys("A"))
        with self.assertRaises(AttestationError) as caught:
            load_policy(policy, trusted_policy_keys=[PUB["P"]])
        self.assertEqual(caught.exception.code, "policy_signature_required")
        # Without trusted keys the plain policy still loads.
        loaded, info = load_policy(policy)
        self.assertFalse(info["envelope"])
        self.assertEqual(loaded, validate_policy(policy))


class ReceiptIssuerTrustTest(unittest.TestCase):
    def test_forged_receipt_issuer_is_refused(self):
        receipt = _receipt(KEY_X, PUB["X"])
        envelope = _envelope(receipt, KEY_A)
        result = verify_attestations([envelope], _policy(_keys("A")), now=NOW)
        self.assertFalse(result.ok)
        self.assertFalse(result.envelopes[0].valid)
        self.assertIn("not a trusted policy key", result.envelopes[0].error or "")

    def test_trusted_receipt_issuer_passes(self):
        receipt = _receipt(KEY_A, PUB["A"])
        envelope = _envelope(receipt, KEY_A)
        result = verify_attestations([envelope], _policy(_keys("A")), now=NOW)
        self.assertTrue(result.ok, result.as_dict())

    def test_receipt_issuer_constraint_pins_the_issuer(self):
        receipt = _receipt(KEY_B, PUB["B"])
        envelope = _envelope(receipt, KEY_A)
        wrong = _policy(_keys("A", "B"), constraints={"receipt_issuer": PUB["A"]})
        result = verify_attestations([envelope], wrong, now=NOW)
        self.assertFalse(result.ok)
        right = _policy(_keys("A", "B"), constraints={"receipt_issuer": PUB["B"]})
        result = verify_attestations([envelope], right, now=NOW)
        self.assertTrue(result.ok, result.as_dict())

    def test_revoked_expired_or_future_receipt_issuer_is_refused(self):
        envelope = _envelope(_receipt(KEY_B, PUB["B"]), KEY_A)
        variants = {
            "revoked": {"revoked": True, "revoked_at": NOW - 10},
            "expired": {"expires_at": NOW - 10},
            "future": {"not_before": NOW + 10},
        }
        for name, fields in variants.items():
            with self.subTest(state=name):
                keys = _keys("A", "B")
                keys[KID["B"]].update(fields)
                result = verify_attestations([envelope], _policy(keys), now=NOW)
                self.assertFalse(result.ok, name)
                self.assertFalse(result.envelopes[0].valid, name)
                self.assertIn("not a trusted policy key", result.envelopes[0].error or "")

    def test_receipt_issuer_constraint_must_be_hex64(self):
        bad = _policy(_keys("A"), constraints={"receipt_issuer": "not-a-key"})
        with self.assertRaises(AttestationError) as caught:
            validate_policy(bad)
        self.assertEqual(caught.exception.code, "invalid_policy")


if __name__ == "__main__":
    unittest.main()
