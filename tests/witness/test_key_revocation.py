#!/usr/bin/env python3
"""Unified key-history and revocation semantics across the three stores.

One rule set (``witness.ledger.revocation.key_state``): valid before
``revoked_at``, refused at/after; ``revoked`` without ``revoked_at`` is
absolute; expired at/after ``expires_at``.
"""

from __future__ import annotations

import copy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
WITNESS = TOOLS / "witness"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_attestation_policy as AP  # noqa: E402
import test_mint as MT  # noqa: E402
from witness.ledger import revocation as rev  # noqa: E402
from witness.ledger.receipts import ReceiptError, TrustStore, TrustedKey  # noqa: E402
from witness.verifier import verify_witness as vw  # noqa: E402


class KeyStateTest(unittest.TestCase):
    def test_shared_semantics(self):
        self.assertEqual(rev.key_state(now=149, revoked_at=150), "valid")
        self.assertEqual(rev.key_state(now=150, revoked_at=150), "key_revoked")
        self.assertEqual(rev.key_state(now=0, revoked=True), "key_revoked")
        self.assertEqual(rev.key_state(now=149, revoked=True, revoked_at=150), "valid")
        self.assertEqual(rev.key_state(now=150, revoked=True, revoked_at=150), "key_revoked")
        self.assertEqual(rev.key_state(now=99, not_before=100), "key_not_yet_valid")
        self.assertEqual(rev.key_state(now=200, expires_at=200), "key_expired")
        self.assertEqual(rev.key_state(now=199, expires_at=200), "valid")


class AttestationPolicyRevocationTest(unittest.TestCase):
    def _verify_with_key(self, **key_fields):
        statement = AP._statement(AP.PREDICATE_SLSA_PROVENANCE_V1, AP._provenance())
        envelope = AP._envelope(statement, AP.KEY_A)
        keys = AP._keys("A")
        keys[AP.KID["A"]].update(key_fields)
        policy = AP._policy([AP._requirement()], keys=keys)
        return AP.verify_attestations([envelope], policy, now=AP.NOW)

    def test_revoked_at_is_time_aware(self):
        before = self._verify_with_key(revoked_at=AP.NOW + 10)
        self.assertTrue(before.ok, before.as_dict())
        at = self._verify_with_key(revoked_at=AP.NOW)
        self.assertFalse(at.ok)
        self.assertEqual(at.envelopes[0].error, "key_revoked")
        after = self._verify_with_key(revoked_at=AP.NOW - 10)
        self.assertFalse(after.ok)
        self.assertEqual(after.envelopes[0].error, "key_revoked")

    def test_revoked_flag_with_revoked_at_is_time_aware(self):
        before = self._verify_with_key(revoked=True, revoked_at=AP.NOW + 10)
        self.assertTrue(before.ok, before.as_dict())
        at = self._verify_with_key(revoked=True, revoked_at=AP.NOW)
        self.assertFalse(at.ok)
        self.assertEqual(at.envelopes[0].error, "key_revoked")

    def test_revoked_flag_without_revoked_at_is_absolute(self):
        result = self._verify_with_key(revoked=True)
        self.assertFalse(result.ok)
        self.assertEqual(result.envelopes[0].error, "key_revoked")


class ReceiptTrustStoreRevocationTest(unittest.TestCase):
    def test_revoked_flag_with_revoked_at_is_time_aware(self):
        key = TrustedKey(pubkey=AP.PUB["A"], revoked=True, revoked_at=150)
        store = TrustStore([key])
        self.assertEqual(store.resolve(AP.PUB["A"], 149).pubkey, AP.PUB["A"])
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(AP.PUB["A"], 150)
        self.assertEqual(ctx.exception.reason, "key_revoked")

    def test_revoked_flag_without_revoked_at_is_absolute(self):
        store = TrustStore([TrustedKey(pubkey=AP.PUB["A"], revoked=True)])
        with self.assertRaises(ReceiptError) as ctx:
            store.resolve(AP.PUB["A"], 0)
        self.assertEqual(ctx.exception.reason, "key_revoked")


class RevocationStatementTest(unittest.TestCase):
    def test_sign_and_verify_round_trip(self):
        statement = rev.sign_revocation(
            key=MT.MINER_PUB,
            role="miner",
            revoked_at=1_800_000_000,
            reason="key-compromise-confirmed",
            private_key_hex=MT.ISSUER_SEED,
        )
        verified = rev.verify_revocation(statement, MT.ISSUER_PUB)
        self.assertEqual(verified["key"], MT.MINER_PUB)
        self.assertTrue(rev.revocation_applies(statement, MT.MINER_PUB, 1_800_000_000))
        self.assertFalse(rev.revocation_applies(statement, MT.MINER_PUB, 1_799_999_999))

    def test_wrong_root_and_tampering_refused(self):
        statement = rev.sign_revocation(
            key=MT.MINER_PUB,
            role="miner",
            revoked_at=1_800_000_000,
            reason="key-loss",
            private_key_hex=MT.ISSUER_SEED,
        )
        with self.assertRaises(rev.RevocationError):
            rev.verify_revocation(statement, MT.MINER_PUB)
        tampered = copy.deepcopy(statement)
        tampered["revoked_at"] = 1
        with self.assertRaises(rev.RevocationError):
            rev.verify_revocation(tampered, MT.ISSUER_PUB)
        with self.assertRaises(rev.RevocationError):
            rev.validate_revocation({"spec_version": "hetu-revocation/1"})

    def test_malformed_key_history_refused(self):
        for bad in (
            "nope",
            [{"key": "abc", "role": "miner"}],
            [{"key": MT.MINER_PUB, "role": ""}],
            [{"key": MT.MINER_PUB, "role": "miner", "revoked_at": -1}],
            [{"key": MT.MINER_PUB, "role": "miner", "unknown": 1}],
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(rev.RevocationError):
                    rev.validate_key_history(bad)


class WitnessTrustRevocationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.witness, cls.trust = MT.mint()
        cls.base_trust = dict(cls.trust, miner_key=MT.MINER_PUB)

    def _verify(self, trust, **kwargs):
        kwargs.setdefault("manifest", self.policy)
        kwargs.setdefault("prior", MT.PRIOR)
        kwargs.setdefault("run_replay", True)
        return vw.verify(self.witness, trust=trust, **kwargs)

    def test_trust_revoked_at_is_time_aware(self):
        trust = dict(self.base_trust, revoked_at=1_800_000_000)
        before = self._verify(trust, now=1_799_999_999)
        self.assertEqual(before.decision, "ALLOW", before.reasons)
        at = self._verify(trust, now=1_800_000_000)
        self.assertEqual(at.decision, "REFUSE")
        self.assertTrue(any("key_revocation" in r for r in at.reasons), at.reasons)

    def test_trust_revocation_without_now_fails_closed(self):
        trust = dict(self.base_trust, revoked_at=1_800_000_000)
        verdict = self._verify(trust)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any("pass --now" in r for r in verdict.reasons), verdict.reasons)

    def test_key_history_revokes_pinned_miner_key(self):
        trust = dict(
            self.base_trust,
            key_history=[
                {"key": MT.MINER_PUB, "role": "miner", "not_before": 0, "revoked_at": 1_800_000_000},
                {"key": MT.ISSUER_PUB, "role": "root", "not_before": 0, "revoked_at": None},
            ],
        )
        before = self._verify(trust, now=1_799_999_999)
        self.assertEqual(before.decision, "ALLOW", before.reasons)
        at = self._verify(trust, now=1_800_000_000)
        self.assertEqual(at.decision, "REFUSE")
        self.assertTrue(any("pinned miner_key" in r for r in at.reasons), at.reasons)

    def test_signed_revocation_statement_anchored_in_trust(self):
        statement = rev.sign_revocation(
            key=MT.MINER_PUB,
            role="miner",
            revoked_at=1_800_000_000,
            reason="key-compromise-confirmed",
            private_key_hex=MT.ISSUER_SEED,
        )
        trust = dict(self.base_trust, revocations=[statement])
        before = self._verify(trust, now=1_799_999_999)
        self.assertEqual(before.decision, "ALLOW", before.reasons)
        at = self._verify(trust, now=1_800_000_000)
        self.assertEqual(at.decision, "REFUSE")
        self.assertTrue(any("signed statement" in r for r in at.reasons), at.reasons)

    def test_forged_revocation_statement_refused(self):
        statement = rev.sign_revocation(
            key=MT.MINER_PUB,
            role="miner",
            revoked_at=1_800_000_000,
            reason="key-loss",
            private_key_hex=MT.MINER_SEED,
        )
        trust = dict(self.base_trust, revocations=[statement])
        verdict = self._verify(trust, now=1_799_999_999)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any("revocation statement refused" in r for r in verdict.reasons), verdict.reasons)

    def test_malformed_trust_revocation_fields_refused(self):
        for bad in (
            {"revoked": "yes"},
            {"revoked_at": -1},
            {"key_history": "nope"},
            {"revocations": "nope"},
        ):
            with self.subTest(bad=bad):
                verdict = self._verify(dict(self.base_trust, **bad), now=1_800_000_000)
                self.assertEqual(verdict.decision, "REFUSE")
                self.assertTrue(any("trust_root" in r for r in verdict.reasons), verdict.reasons)


if __name__ == "__main__":
    unittest.main(verbosity=2)
