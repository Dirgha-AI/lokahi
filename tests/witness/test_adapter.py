#!/usr/bin/env python3
"""Tests for the dirgha.witness.v1 adapter (hetu-witness/1 compatibility kept)."""

from __future__ import annotations

import copy
import json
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

import test_mint as MT  # noqa: E402
from witness import adapter  # noqa: E402
from witness.verifier import verify_witness as vw  # noqa: E402


def _certificate(**overrides):
    cert = {
        "kind": "EVALUATION_VERDICT",
        "version": "1",
        "product": "savvy-twinsight",
        "gate": {
            "schema": "twinsight.gate/v1",
            "status": "pass",
            "run": "run-2026-12-28",
            "dataset": {"name": "pairs-v1", "n_pairs": 40, "digest": "a" * 64},
            "counts": {"pass": 40, "fail": 0},
            "tolerance": 0,
        },
        "configHash": "b" * 64,
        "issuedAt": 1798500000,
        "expiresAt": 1798586400,
        "signatures": [{"alg": "Ed25519", "keyId": "c" * 64, "value": "d" * 128}],
    }
    cert.update(overrides)
    return cert


class AdapterTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.witness, cls.trust = MT.mint()

    def test_wrap_unwrap_round_trip_keeps_hetu_v1_bytes(self):
        envelope = adapter.wrap(self.witness)
        self.assertEqual(envelope["schema"], "dirgha.witness.v1")
        self.assertEqual(envelope["witness_spec"], "hetu-witness/1")
        self.assertEqual(envelope["witness"], self.witness)
        self.assertEqual(envelope["witness_digest"], vw.witness_digest(self.witness).hex())
        self.assertEqual(adapter.unwrap(envelope), self.witness)
        self.assertEqual(adapter.normalise(envelope), self.witness)
        self.assertEqual(adapter.normalise(self.witness), self.witness)

    def test_adapter_verify_matches_direct_verify(self):
        envelope = adapter.wrap(self.witness)
        kwargs = dict(
            manifest=self.policy,
            prior=MT.PRIOR,
            run_replay=True,
            trust={"root_key": MT.ISSUER_PUB, "min_rotation": 0},
        )
        direct = vw.verify(self.witness, **kwargs)
        wrapped = adapter.verify(envelope, **kwargs)
        self.assertEqual(wrapped.as_dict(), direct.as_dict())
        self.assertEqual(wrapped.decision, "ALLOW")

    def test_tampered_envelope_digest_refused(self):
        envelope = adapter.wrap(self.witness)
        envelope["witness_digest"] = "0" * 64
        with self.assertRaises(adapter.WitnessAdapterError) as ctx:
            adapter.unwrap(envelope)
        self.assertEqual(ctx.exception.code, "digest_mismatch")

    def test_tampered_inner_witness_refused(self):
        envelope = adapter.wrap(self.witness)
        envelope["witness"]["boundary"]["declared"] = "something else"
        with self.assertRaises(adapter.WitnessAdapterError) as ctx:
            adapter.unwrap(envelope)
        self.assertEqual(ctx.exception.code, "digest_mismatch")

    def test_wrong_schema_and_spec_refused(self):
        with self.assertRaises(adapter.WitnessAdapterError) as ctx:
            adapter.unwrap({"schema": "other.v1"})
        self.assertEqual(ctx.exception.code, "unsupported_schema")
        envelope = adapter.wrap(self.witness)
        envelope["witness_spec"] = "hetu-witness/2"
        with self.assertRaises(adapter.WitnessAdapterError) as ctx:
            adapter.unwrap(envelope)
        self.assertEqual(ctx.exception.code, "unsupported_witness_spec")
        with self.assertRaises(adapter.WitnessAdapterError):
            adapter.wrap({"spec_version": "hetu-witness/2"})

    def test_floats_refused(self):
        bad = copy.deepcopy(self.witness)
        bad["claim"]["cpu_ms"] = 1.5
        with self.assertRaises(adapter.WitnessAdapterError) as ctx:
            adapter.wrap(bad)
        self.assertEqual(ctx.exception.code, "float_not_permitted")

    def test_evaluation_verdict_is_bounded_evidence_only(self):
        record = adapter.validate_evaluation_verdict(_certificate())
        self.assertTrue(record["bounded"])
        self.assertTrue(record["never_allow"])
        self.assertEqual(record["kind"], "EVALUATION_VERDICT")
        envelope = adapter.wrap(self.witness, evidence=[record])
        self.assertEqual(len(envelope["evidence"]), 1)
        self.assertEqual(adapter.unwrap(envelope), self.witness)

    def test_savvy_twinsight_certificate_shape_accepted(self):
        cert = {
            "kind": "EVALUATION_VERDICT",
            "version": 1,
            "product": "savvy-twinsight",
            "gate": {
                "schema": "twinsight.gate/1",
                "status": "pass",
                "run": "run-1",
                "dataset": {"name": "twinsight-v0.3", "n_pairs": 240, "digest": "e" * 32},
                "counts": {"checks": 37, "failing": 0},
                "tolerance_ppm": 30000,
            },
            "configHash": "f" * 64,
            "issuedAt": 1798500000,
            "expiresAt": None,
            "signatures": [
                {"alg": "Ed25519", "keyId": "a" * 64, "pubkey": "b" * 64, "value": "c" * 128}
            ],
        }
        record = adapter.validate_evaluation_verdict(cert)
        self.assertTrue(record["bounded"] and record["never_allow"])
        self.assertIsNone(record["expires_at"])
        self.assertEqual(record["n_pairs"], 240)

    def test_unbounded_evidence_refused(self):
        record = adapter.validate_evaluation_verdict(_certificate())
        record["never_allow"] = False
        with self.assertRaises(adapter.WitnessAdapterError) as ctx:
            adapter.wrap(self.witness, evidence=[record])
        self.assertEqual(ctx.exception.code, "unbounded_evidence")

    def test_malformed_evaluation_verdict_refused(self):
        for bad in (
            _certificate(kind="OTHER"),
            _certificate(gate={"schema": "x"}),
            _certificate(issuedAt=1.5),
            _certificate(expiresAt=1, issuedAt=2),
            _certificate(signatures=[]),
            _certificate(signatures=[{"alg": "RSA", "keyId": "k", "value": "v"}]),
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(adapter.WitnessAdapterError):
                    adapter.validate_evaluation_verdict(bad)

    def test_evidence_does_not_change_verification_outcome(self):
        # A bounded EVALUATION_VERDICT never turns a REFUSE into an ALLOW.
        record = adapter.validate_evaluation_verdict(_certificate())
        envelope = adapter.wrap(self.witness, evidence=[record])
        verdict = adapter.verify(
            envelope,
            manifest=self.policy,
            prior=MT.PRIOR,
            run_replay=True,
            trust={"root_key": "0" * 64, "min_rotation": 0},
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertTrue(any("trust_root" in r for r in verdict.reasons), verdict.reasons)


if __name__ == "__main__":
    unittest.main(verbosity=2)
