#!/usr/bin/env python3
"""Tests for hybrid Ed25519 + ML-DSA (NIST FIPS 204) receipts.

Real FIPS 204 ML-DSA only: pqcrypto (PQClean) or dilithium-py. When neither is
installed the ML-DSA cases skip with the named extra (lokahi[pq]); the
classical-compatibility, downgrade-policy and tamper cases still run.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness.ledger import pq_receipts as pq  # noqa: E402
from witness.ledger.receipts import (  # noqa: E402
    ReceiptError,
    receipt_digest,
    sign_receipt,
    validate_receipt,
    verify_receipt,
)
from witness.verifier.verify_witness import public_key_hex  # noqa: E402

# Fixed test-only Ed25519 seeds (RFC 8032 vector 1 and a second independent key).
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


def _flip_hex_byte(value: str, index: int = 0) -> str:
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

    def test_classical_signature_is_byte_for_byte_the_existing_receipt(self):
        self.assertEqual(self.signed, sign_receipt(self.unsigned, SEED))
        self.assertEqual(set(self.signed["signature"]), set(pq.CLASSICAL_FIELDS))
        self.assertTrue(verify_receipt(self.signed))

    def test_classical_verifies_under_the_default_policy(self):
        result = pq.verify_pq_receipt(self.signed)
        self.assertTrue(result.ok)
        self.assertEqual(result.verdict, "PASS")
        self.assertEqual((result.algorithm, result.reason), ("ed25519", "ok"))

    def test_classical_only_receipt_is_refused_when_pq_is_required(self):
        result = pq.verify_pq_receipt(self.signed, require_pq=True)
        self.assertFalse(result.ok)
        self.assertEqual(result.verdict, "FAIL")
        self.assertEqual(result.reason, "pq_required")

    def test_classical_only_receipt_is_an_algorithm_downgrade_below_each_hybrid_minimum(self):
        for minimum in (pq.HYBRID_44, pq.HYBRID_65):
            result = pq.verify_pq_receipt(self.signed, min_alg=minimum)
            self.assertFalse(result.ok)
            self.assertEqual(result.verdict, "FAIL")
            self.assertEqual(result.reason, "algorithm_downgrade")

    def test_unknown_algorithm_and_unknown_policy_are_refused(self):
        tampered = copy.deepcopy(self.signed)
        tampered["signature"]["alg"] = "ed25519+ml-dsa-87"
        self.assertEqual(pq.verify_pq_receipt(tampered).reason, "unsupported_algorithm")
        self.assertEqual(pq.verify_pq_receipt(self.signed, min_alg="dilithium3").reason, "unsupported_policy")
        self.assertEqual(pq.verify_pq_receipt(self.signed, min_alg="ed25519+ml-dsa-87").reason, "unsupported_policy")
        self.assertEqual(pq.verify_pq_receipt(self.signed, require_pq="yes").reason, "unsupported_policy")

    def test_hybrid_header_on_a_classical_signature_is_refused(self):
        tampered = copy.deepcopy(self.signed)
        tampered["signature"]["alg"] = pq.HYBRID_44
        result = pq.verify_pq_receipt(tampered)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "missing_pq_signature")

    def test_pq_members_on_a_classical_alg_are_refused(self):
        tampered = copy.deepcopy(self.signed)
        tampered["signature"].update(
            {"pq_alg": pq.HYBRID_44, "pq_pubkey": "00" * 1312, "pq_sig": "00" * 2420}
        )
        result = pq.verify_pq_receipt(tampered)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "malformed")

    def test_tampered_body_and_tampered_signature_are_named_failures(self):
        body = copy.deepcopy(self.signed)
        body["body"]["sequence"] = 8
        self.assertEqual(pq.verify_pq_receipt(body).reason, "digest_mismatch")
        signature = copy.deepcopy(self.signed)
        signature["signature"]["sig"] = _flip_hex_byte(signature["signature"]["sig"])
        self.assertEqual(pq.verify_pq_receipt(signature).reason, "bad_signature")

    def test_key_pinning_and_issuer_mismatch(self):
        self.assertTrue(
            pq.verify_pq_receipt(self.signed, ed25519_public_key_hex=self.keypair.ed25519_public).ok
        )
        other_pub = public_key_hex(OTHER_SEED)
        self.assertEqual(
            pq.verify_pq_receipt(self.signed, ed25519_public_key_hex=other_pub).reason, "key_mismatch"
        )
        tampered = copy.deepcopy(self.signed)
        tampered["issuer"] = other_pub
        self.assertEqual(pq.verify_pq_receipt(tampered).reason, "key_mismatch")

    def test_signing_with_a_key_that_is_not_the_issuer_is_refused(self):
        other = pq.generate_keypair(pq.CLASSICAL_ALG, ed25519_private_hex=OTHER_SEED)
        with self.assertRaises(ReceiptError) as ctx:
            pq.sign_pq_receipt(self.unsigned, other)
        self.assertEqual(ctx.exception.reason, "malformed")

    def test_every_refusal_reason_is_in_the_published_set(self):
        tampered = copy.deepcopy(self.signed)
        tampered["signature"]["alg"] = pq.HYBRID_44
        for result in (
            pq.verify_pq_receipt(tampered),
            pq.verify_pq_receipt(self.signed, require_pq=True),
            pq.verify_pq_receipt(self.signed, min_alg=pq.HYBRID_44),
            pq.verify_pq_receipt(self.signed, min_alg="nope"),
        ):
            self.assertIn(result.reason, pq.PQ_REASONS)

    def test_pre_hybrid_validator_refuses_hybrid_headers_fail_closed(self):
        # The existing hetu-receipt/1 validator knows only alg == "ed25519":
        # it refuses a hybrid header as malformed instead of ignoring PQ bytes.
        hybrid = copy.deepcopy(self.signed)
        hybrid["signature"]["alg"] = pq.HYBRID_44
        with self.assertRaises(ReceiptError) as ctx:
            validate_receipt(hybrid)
        self.assertEqual(ctx.exception.reason, "malformed")


@unittest.skipUnless(_pq_available(), PQ_SKIP)
class HybridReceiptTest(unittest.TestCase):
    """Real hybrid Ed25519 + ML-DSA-44/65 signing and offline verification."""

    @classmethod
    def setUpClass(cls):
        cls.keys = {}
        cls.signed = {}
        for alg in (pq.HYBRID_44, pq.HYBRID_65):
            keypair = pq.generate_keypair(alg, ed25519_private_hex=SEED)
            cls.keys[alg] = keypair
            cls.signed[alg] = pq.sign_pq_receipt(_envelope(keypair.ed25519_public), keypair)

    def test_round_trip_passes_with_fips204_key_and_signature_sizes(self):
        for alg, params in pq.PQ_PARAMS.items():
            signed = self.signed[alg]
            result = pq.verify_pq_receipt(signed, require_pq=True, min_alg=alg)
            self.assertTrue(result.ok, result.as_dict())
            self.assertEqual((result.algorithm, result.reason), (alg, "ok"))
            self.assertEqual(set(signed["signature"]), set(pq.HYBRID_FIELDS))
            self.assertEqual(signed["signature"]["pq_alg"], alg)
            self.assertEqual(len(signed["signature"]["pq_sig"]) // 2, params["sig"])
            self.assertEqual(len(signed["signature"]["pq_pubkey"]) // 2, params["pk"])

    def test_both_halves_sign_the_same_envelope_digest(self):
        for alg, signed in self.signed.items():
            unsigned = {key: value for key, value in signed.items() if key != "signature"}
            self.assertEqual(signed["signature"]["receipt_digest"], receipt_digest(unsigned))

    def test_min_alg_44_accepts_65_and_min_alg_65_refuses_44(self):
        self.assertTrue(pq.verify_pq_receipt(self.signed[pq.HYBRID_65], min_alg=pq.HYBRID_44).ok)
        result = pq.verify_pq_receipt(self.signed[pq.HYBRID_44], min_alg=pq.HYBRID_65)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "algorithm_downgrade")

    def test_tampered_ml_dsa_signature_fails_closed(self):
        for alg in pq.PQ_PARAMS:
            tampered = copy.deepcopy(self.signed[alg])
            tampered["signature"]["pq_sig"] = _flip_hex_byte(tampered["signature"]["pq_sig"], 100)
            result = pq.verify_pq_receipt(tampered, require_pq=True, min_alg=alg)
            self.assertFalse(result.ok)
            self.assertEqual(result.verdict, "FAIL")
            self.assertEqual(result.reason, "bad_pq_signature")

    def test_tampered_classical_half_and_body_fail_closed_under_pq_policy(self):
        classical = copy.deepcopy(self.signed[pq.HYBRID_44])
        classical["signature"]["sig"] = _flip_hex_byte(classical["signature"]["sig"])
        self.assertEqual(
            pq.verify_pq_receipt(classical, require_pq=True, min_alg=pq.HYBRID_44).reason,
            "bad_signature",
        )
        body = copy.deepcopy(self.signed[pq.HYBRID_65])
        body["body"]["sequence"] = 8
        self.assertEqual(
            pq.verify_pq_receipt(body, require_pq=True, min_alg=pq.HYBRID_65).reason,
            "digest_mismatch",
        )

    def test_tampered_ml_dsa_public_key_fails_closed(self):
        tampered = copy.deepcopy(self.signed[pq.HYBRID_44])
        tampered["signature"]["pq_pubkey"] = _flip_hex_byte(tampered["signature"]["pq_pubkey"], 10)
        self.assertEqual(pq.verify_pq_receipt(tampered).reason, "bad_pq_signature")

    def test_stripping_the_pq_half_fails_closed(self):
        stripped = copy.deepcopy(self.signed[pq.HYBRID_44])
        for name in ("pq_alg", "pq_pubkey", "pq_sig"):
            del stripped["signature"][name]
        # Hybrid header with the PQ members removed: missing_pq_signature.
        self.assertEqual(pq.verify_pq_receipt(stripped, require_pq=True).reason, "missing_pq_signature")
        # Header rewritten to classical with the PQ members removed: the
        # Ed25519 half alone still verifies, so a classical-permissive policy
        # accepts the downgrade, while require_pq / min_alg refuse it outright.
        downgraded = copy.deepcopy(stripped)
        downgraded["signature"]["alg"] = pq.CLASSICAL_ALG
        self.assertTrue(pq.verify_pq_receipt(downgraded).ok)
        self.assertEqual(pq.verify_pq_receipt(downgraded, require_pq=True).reason, "pq_required")
        self.assertEqual(
            pq.verify_pq_receipt(downgraded, min_alg=pq.HYBRID_44).reason, "algorithm_downgrade"
        )

    def test_mismatched_pq_alg_or_signature_size_is_refused(self):
        relabelled = copy.deepcopy(self.signed[pq.HYBRID_44])
        relabelled["signature"]["pq_alg"] = pq.HYBRID_65
        self.assertEqual(pq.verify_pq_receipt(relabelled).reason, "unsupported_algorithm")
        swapped = copy.deepcopy(self.signed[pq.HYBRID_44])
        swapped["signature"]["alg"] = pq.HYBRID_65
        swapped["signature"]["pq_alg"] = pq.HYBRID_65
        self.assertEqual(pq.verify_pq_receipt(swapped).reason, "malformed")
        truncated = copy.deepcopy(self.signed[pq.HYBRID_44])
        truncated["signature"]["pq_sig"] = truncated["signature"]["pq_sig"][:-2]
        self.assertEqual(pq.verify_pq_receipt(truncated).reason, "malformed")

    def test_pinned_ml_dsa_key_matches_and_a_different_pin_is_refused(self):
        keypair = self.keys[pq.HYBRID_44]
        ok = pq.verify_pq_receipt(
            self.signed[pq.HYBRID_44],
            ed25519_public_key_hex=keypair.ed25519_public,
            pq_public_key_hex=keypair.pq_public,
            require_pq=True,
            min_alg=pq.HYBRID_44,
        )
        self.assertTrue(ok.ok)
        other = pq.generate_keypair(pq.HYBRID_44, ed25519_private_hex=OTHER_SEED)
        result = pq.verify_pq_receipt(self.signed[pq.HYBRID_44], pq_public_key_hex=other.pq_public)
        self.assertFalse(result.ok)
        self.assertEqual(result.reason, "pq_key_mismatch")

    def test_half_signing_produces_a_classical_only_receipt(self):
        keypair = self.keys[pq.HYBRID_65]
        downgraded = pq.sign_pq_receipt(_envelope(keypair.ed25519_public), keypair, alg=pq.CLASSICAL_ALG)
        self.assertEqual(set(downgraded["signature"]), set(pq.CLASSICAL_FIELDS))
        self.assertEqual(pq.verify_pq_receipt(downgraded).algorithm, pq.CLASSICAL_ALG)
        self.assertEqual(pq.verify_pq_receipt(downgraded, require_pq=True).reason, "pq_required")

    def test_missing_ml_dsa_backend_is_a_named_refusal_not_a_pass(self):
        code = (
            "import sys; sys.path.insert(0, %r);"
            "sys.modules['pqcrypto'] = None; sys.modules['dilithium_py'] = None\n"
            "from witness.ledger import pq_receipts as pq\n"
            "from witness.ledger.receipts import ReceiptError\n"
            "try:\n    pq.pq_backend(pq.HYBRID_44)\n"
            "except ReceiptError as exc:\n    print(exc.reason); sys.exit(0)\n"
            "sys.exit(3)\n" % str(TOOLS)
        )
        done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.strip(), "missing_dependency")

    def test_pqcrypto_and_dilithium_py_interoperate_when_both_are_installed(self):
        try:
            from dilithium_py.ml_dsa import ML_DSA_44
            from pqcrypto.sign import ml_dsa_44 as pqcrypto_44
        except ImportError:
            self.skipTest("interop needs both pqcrypto and dilithium-py")
        public, secret = ML_DSA_44.keygen()
        message = bytes(range(32))
        signature = ML_DSA_44.sign(secret, message)
        self.assertIsNone(pqcrypto_44.verify(public, message, signature))
        self.assertTrue(pqcrypto_44.sign(secret, message))
        self.assertEqual(len(signature), 2420)


@unittest.skipUnless(_pq_available(), PQ_SKIP)
class PqCliTest(unittest.TestCase):
    """CLI contract: exit 0 PASS, 1 FAIL, 2 usage/unreadable/key-exists."""

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(TOOLS) + os.pathsep + env.get("PYTHONPATH", "")
        return subprocess.run(
            [sys.executable, "-m", "witness.ledger.pq_receipts", *args],
            capture_output=True,
            text=True,
            env=env,
        )

    def test_keygen_sign_verify_round_trip_and_downgrade_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            key = Path(tmp) / "key.json"
            unsigned = Path(tmp) / "unsigned.json"
            signed = Path(tmp) / "signed.json"
            unsigned.write_text(json.dumps(_envelope("0" * 64)), encoding="utf-8")
            made = self._run("keygen", "--alg", pq.HYBRID_44, "--out", str(key), "--ed25519-key", SEED)
            self.assertEqual(made.returncode, 0, made.stderr)
            if os.name == "posix":
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            pair = pq.load_keypair(json.loads(key.read_text(encoding="utf-8")))
            unsigned.write_text(json.dumps(_envelope(pair.ed25519_public)), encoding="utf-8")
            again = self._run("keygen", "--alg", pq.HYBRID_44, "--out", str(key), "--ed25519-key", SEED)
            self.assertEqual(again.returncode, 2)
            done = self._run("sign", "--key", str(key), "--in", str(unsigned), "--out", str(signed))
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("signed", done.stdout)
            passed = self._run(
                "verify", "--receipt", str(signed), "--require-pq", "--min-alg", pq.HYBRID_44, "--json"
            )
            self.assertEqual(passed.returncode, 0, passed.stderr)
            self.assertTrue(json.loads(passed.stdout)["ok"])
            classical = Path(tmp) / "classical.json"
            done = self._run(
                "sign", "--key", str(key), "--in", str(unsigned), "--out", str(classical),
                "--alg", pq.CLASSICAL_ALG,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            refused = self._run("verify", "--receipt", str(classical), "--require-pq", "--json")
            self.assertEqual(refused.returncode, 1)
            self.assertEqual(json.loads(refused.stdout)["reason"], "pq_required")
            tab = self._run("verify", "--receipt", str(signed), "--min-alg", "ml-dsa-99")
            self.assertEqual(tab.returncode, 1)
            self.assertIn("unsupported_policy", tab.stdout)
            tampered = json.loads(signed.read_text(encoding="utf-8"))
            tampered["signature"]["pq_sig"] = _flip_hex_byte(tampered["signature"]["pq_sig"])
            signed.write_text(json.dumps(tampered), encoding="utf-8")
            failed = self._run("verify", "--receipt", str(signed), "--require-pq")
            self.assertEqual(failed.returncode, 1)
            self.assertIn("FAIL", failed.stdout)
            self.assertIn("bad_pq_signature", failed.stdout)


if __name__ == "__main__":
    unittest.main()
