#!/usr/bin/env python3
"""Tests for hybrid Ed25519 + ML-DSA (NIST FIPS 204) receipts.

Real FIPS 204 ML-DSA only: pqcrypto (PQClean) or dilithium-py. When neither
is installed, ML-DSA cases skip with the named extra (lokahi[pq]); the
classical-compatibility, downgrade-policy and tamper cases still run.
"""

from __future__ import annotations

import copy
import subprocess
import sys
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[2] / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness import pq_receipts as pq  # noqa: E402
from witness.ledger.receipts import (  # noqa: E402
    ReceiptError, receipt_digest, sign_receipt, validate_receipt, verify_receipt,
)
from witness.verifier.verify_witness import public_key_hex  # noqa: E402

SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
OTHER_SEED = "4c0883a69102937d6231471b5dbb672475a02f4a1b1ad9c9b0b8e8f5a6b3c4d1"
PQ_SKIP = "ML-DSA backend missing: pip install 'lokahi[pq]'"


def _pq_available() -> bool:
    try:
        pq.pq_backend(pq.HYBRID_44)
        return True
    except ReceiptError:
        return False


def _envelope(issuer: str) -> dict:
    return {
        "schema": "hetu-receipt/1",
        "receipt_id": "urn:uuid:6c0f2b1e-8f6a-4c1e-9a67-2f5f4c9b7e21",
        "issuer": issuer,
        "issued_at": 1700000000,
        "body": {"action": "deploy", "decision": "allow", "sequence": 7},
    }


def _flip(value: str, index: int = 0) -> str:
    raw = bytearray(bytes.fromhex(value))
    raw[index] ^= 0x01
    return raw.hex()


class ClassicalCompatibilityTest(unittest.TestCase):
    """Backwards compatibility, algorithm-downgrade policy and tamper cases."""

    @classmethod
    def setUpClass(cls):
        cls.keypair = pq.generate_keypair(pq.CLASSICAL_ALG, ed25519_private_hex=SEED)
        cls.unsigned = _envelope(cls.keypair.ed25519_public)
        cls.signed = pq.sign_pq_receipt(cls.unsigned, cls.keypair)

    def test_classical_is_byte_for_byte_and_refused_under_pq_policies(self):
        self.assertEqual(self.signed, sign_receipt(self.unsigned, SEED))
        self.assertEqual(set(self.signed["signature"]), set(pq.CLASSICAL_FIELDS))
        self.assertTrue(verify_receipt(self.signed))
        result = pq.verify_pq_receipt(self.signed)
        self.assertEqual((result.ok, result.verdict, result.algorithm, result.reason),
                         (True, "PASS", "ed25519", "ok"))
        result = pq.verify_pq_receipt(self.signed, require_pq=True)
        self.assertEqual((result.ok, result.verdict, result.reason), (False, "FAIL", "pq_required"))
        for minimum in (pq.HYBRID_44, pq.HYBRID_65):
            result = pq.verify_pq_receipt(self.signed, min_alg=minimum)
            self.assertEqual((result.ok, result.verdict, result.reason), (False, "FAIL", "algorithm_downgrade"))

    def test_unknown_algorithm_policy_and_shape_are_refused(self):
        tampered = copy.deepcopy(self.signed)
        tampered["signature"]["alg"] = "ed25519+ml-dsa-87"
        self.assertEqual(pq.verify_pq_receipt(tampered).reason, "unsupported_algorithm")
        for policy in ({"min_alg": "dilithium3"}, {"min_alg": "ed25519+ml-dsa-87"}, {"require_pq": "yes"}):
            self.assertEqual(pq.verify_pq_receipt(self.signed, **policy).reason, "unsupported_policy")
        hybrid_header = copy.deepcopy(self.signed)
        hybrid_header["signature"]["alg"] = pq.HYBRID_44
        self.assertEqual(pq.verify_pq_receipt(hybrid_header).reason, "missing_pq_signature")
        extra = copy.deepcopy(self.signed)
        extra["signature"].update({"pq_alg": pq.HYBRID_44, "pq_pubkey": "00" * 1312, "pq_sig": "00" * 2420})
        self.assertEqual(pq.verify_pq_receipt(extra).reason, "malformed")

    def test_tamper_key_pinning_and_pre_hybrid_validator(self):
        body = copy.deepcopy(self.signed)
        body["body"]["sequence"] = 8
        self.assertEqual(pq.verify_pq_receipt(body).reason, "digest_mismatch")
        signature = copy.deepcopy(self.signed)
        signature["signature"]["sig"] = _flip(signature["signature"]["sig"])
        self.assertEqual(pq.verify_pq_receipt(signature).reason, "bad_signature")
        self.assertTrue(pq.verify_pq_receipt(self.signed, ed25519_public_key_hex=self.keypair.ed25519_public).ok)
        other_pub = public_key_hex(OTHER_SEED)
        self.assertEqual(pq.verify_pq_receipt(self.signed, ed25519_public_key_hex=other_pub).reason, "key_mismatch")
        issuer_tampered = copy.deepcopy(self.signed)
        issuer_tampered["issuer"] = other_pub
        self.assertEqual(pq.verify_pq_receipt(issuer_tampered).reason, "key_mismatch")
        other = pq.generate_keypair(pq.CLASSICAL_ALG, ed25519_private_hex=OTHER_SEED)
        with self.assertRaises(ReceiptError) as ctx:
            pq.sign_pq_receipt(self.unsigned, other)
        self.assertEqual(ctx.exception.reason, "malformed")
        hybrid = copy.deepcopy(self.signed)
        hybrid["signature"]["alg"] = pq.HYBRID_44
        with self.assertRaises(ReceiptError) as ctx:
            validate_receipt(hybrid)
        self.assertEqual(ctx.exception.reason, "malformed")
        for result in (pq.verify_pq_receipt(hybrid), pq.verify_pq_receipt(self.signed, require_pq=True),
                       pq.verify_pq_receipt(self.signed, min_alg=pq.HYBRID_44),
                       pq.verify_pq_receipt(self.signed, min_alg="nope")):
            self.assertIn(result.reason, pq.PQ_REASONS)


@unittest.skipUnless(_pq_available(), PQ_SKIP)
class HybridReceiptTest(unittest.TestCase):
    """Real hybrid Ed25519 + ML-DSA-44/65 signing and offline verification."""

    @classmethod
    def setUpClass(cls):
        cls.keys, cls.signed = {}, {}
        for alg in (pq.HYBRID_44, pq.HYBRID_65):
            cls.keys[alg] = pq.generate_keypair(alg, ed25519_private_hex=SEED)
            cls.signed[alg] = pq.sign_pq_receipt(_envelope(cls.keys[alg].ed25519_public), cls.keys[alg])

    def test_round_trip_sizes_and_shared_digest(self):
        for alg, params in pq.PQ_PARAMS.items():
            signed = self.signed[alg]
            result = pq.verify_pq_receipt(signed, require_pq=True, min_alg=alg)
            self.assertTrue(result.ok, result.as_dict())
            self.assertEqual((result.algorithm, result.reason), (alg, "ok"))
            self.assertEqual(set(signed["signature"]), set(pq.HYBRID_FIELDS))
            self.assertEqual(signed["signature"]["pq_alg"], alg)
            self.assertEqual(len(signed["signature"]["pq_sig"]) // 2, params["sig"])
            self.assertEqual(len(signed["signature"]["pq_pubkey"]) // 2, params["pk"])
            unsigned = {k: v for k, v in signed.items() if k != "signature"}
            self.assertEqual(signed["signature"]["receipt_digest"], receipt_digest(unsigned))

    def test_min_alg_matrix_and_tamper_fail_closed(self):
        self.assertTrue(pq.verify_pq_receipt(self.signed[pq.HYBRID_65], min_alg=pq.HYBRID_44).ok)
        self.assertEqual(pq.verify_pq_receipt(self.signed[pq.HYBRID_44], min_alg=pq.HYBRID_65).reason,
                         "algorithm_downgrade")
        for alg in pq.PQ_PARAMS:
            for field, index in (("pq_sig", 100), ("pq_pubkey", 10)):
                tampered = copy.deepcopy(self.signed[alg])
                tampered["signature"][field] = _flip(tampered["signature"][field], index)
                result = pq.verify_pq_receipt(tampered, require_pq=True, min_alg=alg)
                self.assertEqual((result.verdict, result.reason), ("FAIL", "bad_pq_signature"))
        classical = copy.deepcopy(self.signed[pq.HYBRID_44])
        classical["signature"]["sig"] = _flip(classical["signature"]["sig"])
        self.assertEqual(pq.verify_pq_receipt(classical, require_pq=True, min_alg=pq.HYBRID_44).reason,
                         "bad_signature")
        body = copy.deepcopy(self.signed[pq.HYBRID_65])
        body["body"]["sequence"] = 8
        self.assertEqual(pq.verify_pq_receipt(body, require_pq=True, min_alg=pq.HYBRID_65).reason,
                         "digest_mismatch")

    def test_stripping_pq_half_downgrade_sizes_and_pinning(self):
        stripped = copy.deepcopy(self.signed[pq.HYBRID_44])
        for name in ("pq_alg", "pq_pubkey", "pq_sig"):
            del stripped["signature"][name]
        self.assertEqual(pq.verify_pq_receipt(stripped, require_pq=True).reason, "missing_pq_signature")
        downgraded = copy.deepcopy(stripped)
        downgraded["signature"]["alg"] = pq.CLASSICAL_ALG
        self.assertTrue(pq.verify_pq_receipt(downgraded).ok)
        self.assertEqual(pq.verify_pq_receipt(downgraded, require_pq=True).reason, "pq_required")
        self.assertEqual(pq.verify_pq_receipt(downgraded, min_alg=pq.HYBRID_44).reason, "algorithm_downgrade")
        relabelled = copy.deepcopy(self.signed[pq.HYBRID_44])
        relabelled["signature"]["pq_alg"] = pq.HYBRID_65
        self.assertEqual(pq.verify_pq_receipt(relabelled).reason, "unsupported_algorithm")
        swapped = copy.deepcopy(self.signed[pq.HYBRID_44])
        swapped["signature"].update({"alg": pq.HYBRID_65, "pq_alg": pq.HYBRID_65})
        self.assertEqual(pq.verify_pq_receipt(swapped).reason, "malformed")
        truncated = copy.deepcopy(self.signed[pq.HYBRID_44])
        truncated["signature"]["pq_sig"] = truncated["signature"]["pq_sig"][:-2]
        self.assertEqual(pq.verify_pq_receipt(truncated).reason, "malformed")
        keypair = self.keys[pq.HYBRID_44]
        ok = pq.verify_pq_receipt(self.signed[pq.HYBRID_44], ed25519_public_key_hex=keypair.ed25519_public,
                                  pq_public_key_hex=keypair.pq_public, require_pq=True, min_alg=pq.HYBRID_44)
        self.assertTrue(ok.ok)
        other = pq.generate_keypair(pq.HYBRID_44, ed25519_private_hex=OTHER_SEED)
        self.assertEqual(pq.verify_pq_receipt(self.signed[pq.HYBRID_44], pq_public_key_hex=other.pq_public).reason,
                         "pq_key_mismatch")

    def test_half_signing_missing_backend_and_interop(self):
        half = pq.sign_pq_receipt(_envelope(self.keys[pq.HYBRID_65].ed25519_public),
                                  self.keys[pq.HYBRID_65], alg=pq.CLASSICAL_ALG)
        self.assertEqual(set(half["signature"]), set(pq.CLASSICAL_FIELDS))
        self.assertEqual(pq.verify_pq_receipt(half).algorithm, pq.CLASSICAL_ALG)
        self.assertEqual(pq.verify_pq_receipt(half, require_pq=True).reason, "pq_required")
        code = (
            "import sys; sys.path.insert(0, %r);"
            "sys.modules['pqcrypto'] = None; sys.modules['dilithium_py'] = None\n"
            "from witness import pq_receipts as pq\n"
            "from witness.ledger.receipts import ReceiptError\n"
            "try:\n    pq.pq_backend(pq.HYBRID_44)\n"
            "except ReceiptError as exc:\n    print(exc.reason); sys.exit(0)\n"
            "sys.exit(3)\n" % str(TOOLS)
        )
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual((done.returncode, done.stdout.strip()), (0, "missing_dependency"), done.stderr)
        try:
            from dilithium_py.ml_dsa import ML_DSA_44
            from pqcrypto.sign import ml_dsa_44 as pqcrypto_44
        except ImportError:
            return
        public, secret = ML_DSA_44.keygen()
        message = bytes(range(32))
        signature = ML_DSA_44.sign(secret, message)
        self.assertIsNone(pqcrypto_44.verify(public, message, signature))
        self.assertEqual(len(signature), 2420)


if __name__ == "__main__":
    unittest.main()
