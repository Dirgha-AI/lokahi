# -*- coding: utf-8 -*-
"""Disjointness attestation graph for threshold consent (G-28)."""
from __future__ import annotations

import copy
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_disjointness as dj  # noqa: E402

try:
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519 = True
except Exception:  # pragma: no cover - cryptography absent
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519 = False


def _claims(entity: str, custody: str, infra: str) -> dict:
    return {
        "legal_entity": {"value": entity, "evidence": f"registry:{entity}"},
        "key_custody": {"value": custody, "evidence": f"hsm:{custody}"},
        "infrastructure": {"value": infra, "evidence": f"provider:{infra}"},
    }


@unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
class TestAttestation(unittest.TestCase):
    def setUp(self):
        self.signer = Ed25519Signer.generate()
        self.verifier = Ed25519Verifier.from_public_bytes(self.signer.public_bytes())

    def test_sign_and_verify_round_trip(self):
        doc = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"),
            self.signer, issued_at=1000.0, expires_at=2000.0,
        )
        self.assertEqual(doc["format"], dj.ATTESTATION_FORMAT)
        record = dj.verify_attestation(doc, self.verifier, now=1500.0)
        self.assertEqual(record["operator"], "op-1")
        self.assertEqual(record["claims"]["legal_entity"]["value"], "acme-llc")
        self.assertTrue(record["sha256"].startswith("sha256:"))
        # Deterministic canonical bytes: same input, same signature.
        again = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"),
            self.signer, issued_at=1000.0, expires_at=2000.0,
        )
        self.assertEqual(doc["signature"], again["signature"])

    def test_tampered_claims_fail_verification(self):
        doc = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"), self.signer, issued_at=1000.0,
        )
        tampered = copy.deepcopy(doc)
        tampered["claims"]["legal_entity"]["value"] = "other-llc"
        with self.assertRaises(dj.DisjointnessError) as ctx:
            dj.verify_attestation(tampered, self.verifier, now=1500.0)
        self.assertEqual(ctx.exception.code, "signature_invalid")
        wrong = Ed25519Signer.generate()
        wrong_verifier = Ed25519Verifier.from_public_bytes(wrong.public_bytes())
        with self.assertRaises(dj.DisjointnessError) as ctx:
            dj.verify_attestation(doc, wrong_verifier, now=1500.0)
        self.assertEqual(ctx.exception.code, "signature_invalid")

    def test_expired_and_future_attestations_are_refused(self):
        doc = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"),
            self.signer, issued_at=1000.0, expires_at=2000.0,
        )
        with self.assertRaises(dj.DisjointnessError) as ctx:
            dj.verify_attestation(doc, self.verifier, now=2000.0)
        self.assertEqual(ctx.exception.code, "attestation_expired")
        with self.assertRaises(dj.DisjointnessError) as ctx:
            dj.verify_attestation(doc, self.verifier, now=500.0)
        self.assertEqual(ctx.exception.code, "attestation_not_yet_valid")

    def test_whitespace_evidence_round_trips(self):
        doc = dj.sign_attestation(
            "op-1",
            {"legal_entity": {"value": "acme", "evidence": "   "},
             "key_custody": {"value": "hsm-a", "evidence": "  "},
             "infrastructure": {"value": "cloud-a", "evidence": "\t"}},
            self.signer, issued_at=1000.0, expires_at=2000.0,
        )
        record = dj.verify_attestation(doc, self.verifier, now=1500.0)
        self.assertNotIn("evidence", record["claims"]["legal_entity"])
        with self.assertRaises(dj.DisjointnessError):
            dj.verify_attestation({**doc, "issued_at": 10 ** 400}, self.verifier, now=1500.0)

    def test_non_finite_timestamps_are_refused(self):
        with self.assertRaises(dj.DisjointnessError):
            dj.sign_attestation(
                "op-1", _claims("acme-llc", "hsm-a", "cloud-a"), self.signer,
                issued_at=float("nan"),
            )
        doc = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"), self.signer, issued_at=1000.0,
        )
        doc["expires_at"] = float("inf")
        with self.assertRaises(dj.DisjointnessError):
            dj.verify_attestation(doc, self.verifier, now=1500.0)

    def test_missing_dimension_and_unsigned_documents_are_refused(self):
        bad = _claims("acme-llc", "hsm-a", "cloud-a")
        del bad["key_custody"]
        with self.assertRaises(dj.DisjointnessError) as ctx:
            dj.sign_attestation("op-1", bad, self.signer, issued_at=1000.0)
        self.assertEqual(ctx.exception.code, "claims_incomplete")
        doc = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"), self.signer, issued_at=1000.0,
        )
        unsigned = dict(doc)
        unsigned.pop("signature")
        with self.assertRaises(dj.DisjointnessError) as ctx:
            dj.verify_attestation(unsigned, self.verifier, now=1500.0)
        self.assertEqual(ctx.exception.code, "signature_missing")


@unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
class TestQuorumGraph(unittest.TestCase):
    def setUp(self):
        self.signers = [Ed25519Signer.generate() for _ in range(4)]
        self.verifiers = {
            f"op-{i + 1}": Ed25519Verifier.from_public_bytes(s.public_bytes())
            for i, s in enumerate(self.signers)
        }

    def _docs(self, combos):
        return [
            dj.sign_attestation(
                f"op-{i + 1}", _claims(*combo), self.signers[i],
                issued_at=1000.0, expires_at=5000.0,
            )
            for i, combo in enumerate(combos)
        ]

    def test_three_pairwise_disjoint_operators_meet_quorum(self):
        docs = self._docs([
            ("acme-llc", "hsm-a", "cloud-a"),
            ("beta-inc", "hsm-b", "cloud-b"),
            ("gamma-gmbh", "hsm-c", "cloud-c"),
        ])
        result = dj.check_attested_quorum(docs, self.verifiers, 3, now=1500.0)
        self.assertTrue(result["sufficient"])
        self.assertEqual(result["operators"], ["op-1", "op-2", "op-3"])
        self.assertEqual(result["graph"]["shared"], [])
        self.assertEqual(result["graph"]["refusals"], {})

    def test_shared_control_reduces_the_quorum(self):
        docs = self._docs([
            ("acme-llc", "hsm-a", "cloud-a"),
            ("beta-inc", "hsm-a", "cloud-b"),  # shared key custodian
            ("gamma-gmbh", "hsm-c", "cloud-c"),
            ("delta-llc", "hsm-d", "cloud-d"),
        ])
        result = dj.check_attested_quorum(docs, self.verifiers, 3, now=1500.0)
        self.assertTrue(result["sufficient"])
        self.assertEqual(len(result["operators"]), 3)
        self.assertIn("op-1", result["operators"])
        self.assertNotIn("op-2", result["operators"])
        result = dj.check_attested_quorum(docs, self.verifiers, 4, now=1500.0)
        self.assertFalse(result["sufficient"])
        self.assertTrue(any(edge["dimension"] == "key_custody"
                            for edge in result["graph"]["shared"]))

    def test_unverifiable_and_duplicate_operators_are_excluded(self):
        docs = self._docs([
            ("acme-llc", "hsm-a", "cloud-a"),
            ("beta-inc", "hsm-b", "cloud-b"),
        ])
        # A duplicate operator id under a different key is refused, not counted twice.
        duplicate = copy.deepcopy(docs[0])
        result = dj.operator_graph(
            [docs[0], docs[1], duplicate],
            {**self.verifiers, "op-1": Ed25519Verifier.from_public_bytes(self.signers[0].public_bytes())},
            now=1500.0,
        )
        self.assertEqual(result["refusals"].get("op-1"), "operator_duplicate")
        self.assertEqual(result["duplicates"], ["op-1"])
        self.assertEqual(result["operators"], {"op-2": result["operators"]["op-2"]})
        quorum = dj.check_attested_quorum([docs[0], docs[1], duplicate], self.verifiers, 1, now=1500.0)
        self.assertFalse(quorum["sufficient"])
        result = dj.check_attested_quorum(docs, {"op-1": self.verifiers["op-1"]}, 2, now=1500.0)
        self.assertFalse(result["sufficient"])
        self.assertIn("op-2", result["graph"]["refusals"])

    def test_exact_search_finds_a_disjoint_quorum_greedy_would_miss(self):
        # op-1 conflicts with both op-2 and op-3; op-2 and op-3 are disjoint
        # from each other, so a quorum of 2 exists even though greedy would
        # pick op-1 first and stop.
        docs = self._docs([
            ("acme-llc", "hsm-a", "cloud-a"),
            ("acme-llc", "hsm-b", "cloud-b"),
            ("gamma-gmbh", "hsm-a", "cloud-c"),
        ])
        result = dj.check_attested_quorum(docs, self.verifiers, 2, now=1500.0)
        self.assertTrue(result["sufficient"])
        self.assertEqual(set(result["operators"]), {"op-2", "op-3"})

    def test_duplicate_id_with_divergent_key_fails_closed(self):
        other = Ed25519Signer.generate()
        other_verifier = Ed25519Verifier.from_public_bytes(other.public_bytes())
        first = dj.sign_attestation(
            "op-1", _claims("acme-llc", "hsm-a", "cloud-a"), self.signers[0],
            issued_at=1000.0, expires_at=5000.0,
        )
        second = dj.sign_attestation(
            "op-1", _claims("beta-inc", "hsm-b", "cloud-b"), other,
            issued_at=1000.0, expires_at=5000.0,
        )
        result = dj.operator_graph(
            [first, second],
            {"op-1": self.verifiers["op-1"]},
            now=1500.0,
        )
        self.assertIn("op-1", result["duplicates"])
        self.assertEqual(result["operators"], {})
        quorum = dj.check_attested_quorum(
            [first, second], {"op-1": self.verifiers["op-1"]}, 1, now=1500.0,
        )
        self.assertFalse(quorum["sufficient"])

    def test_iterator_dimensions_and_callable_verifier_resolver(self):
        docs = self._docs([
            ("acme-llc", "hsm-a", "cloud-a"),
            ("beta-inc", "hsm-b", "cloud-b"),
        ])
        dims = iter(dj.REQUIRED_DIMENSIONS)
        result = dj.check_attested_quorum(
            docs, lambda op: self.verifiers.get(op), 2, now=1500.0, dimensions=dims,
        )
        self.assertTrue(result["sufficient"])
        shared = self._docs([
            ("acme-llc", "hsm-a", "cloud-a"),
            ("acme-llc", "hsm-b", "cloud-b"),
        ])
        result = dj.check_attested_quorum(
            shared, lambda op: self.verifiers.get(op), 2, now=1500.0,
            dimensions=iter(dj.REQUIRED_DIMENSIONS),
        )
        self.assertFalse(result["sufficient"])
        with self.assertRaises(dj.DisjointnessError):
            dj.check_attested_quorum(docs, self.verifiers, 2, now=1500.0, dimensions=())
        with self.assertRaises(dj.DisjointnessError):
            dj.check_attested_quorum(docs, self.verifiers, 2, now=1500.0, dimensions=["bogus"])
        partial = dj.check_attested_quorum(
            docs, self.verifiers, 2, now=1500.0, dimensions=("legal_entity",),
        )
        self.assertTrue(partial["sufficient"])

    def test_invalid_quorum_is_refused(self):
        for bad in (0, -1, True, "3", None):
            with self.subTest(bad=bad):
                with self.assertRaises(dj.DisjointnessError):
                    dj.check_attested_quorum([], {}, bad)


if __name__ == "__main__":
    unittest.main()
