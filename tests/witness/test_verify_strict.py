#!/usr/bin/env python3
"""Tests for the secure-by-default --strict profile and the replay runner wiring."""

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
from witness.runner import run_replay as rr  # noqa: E402
from witness.verifier import mint_witness as mw  # noqa: E402
from witness.verifier import verify_witness as vw  # noqa: E402


def _reasons(verdict) -> str:
    return " | ".join(verdict.reasons)


class StrictProfileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.witness, cls.trust = MT.mint()
        cls.pinned_trust = dict(cls.trust, miner_key=MT.MINER_PUB)

    def _verify(self, **kwargs):
        kwargs.setdefault("manifest", self.policy)
        kwargs.setdefault("prior", MT.PRIOR)
        kwargs.setdefault("run_replay", True)
        kwargs.setdefault("trust", self.pinned_trust)
        kwargs.setdefault("strict", True)
        return vw.verify(self.witness, **kwargs)

    def test_strict_allows_when_every_input_passes(self):
        verdict = self._verify()
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertGreater(verdict.score_ppm, 0)
        self.assertTrue(all(check.passed for check in verdict.checks), verdict.checks)

    def test_strict_missing_trust_refused(self):
        verdict = self._verify(trust=None)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("strict profile requires --trust", _reasons(verdict))

    def test_strict_trust_without_miner_key_refused(self):
        verdict = self._verify(trust=dict(self.trust))
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("strict profile requires trust.miner_key", _reasons(verdict))

    def test_strict_missing_prior_refused(self):
        verdict = self._verify(prior=None)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("strict profile requires --prior", _reasons(verdict))

    def test_strict_missing_replay_refused(self):
        verdict = self._verify(run_replay=False)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("strict profile requires replay", _reasons(verdict))

    def test_strict_refuses_caller_supplied_replay_ok(self):
        verdict = self._verify(replay_ok=True)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("strict profile refuses caller-supplied replay_ok", _reasons(verdict))

    def test_strict_refuses_tofu_manifest(self):
        verdict = self._verify(trust=None, manifest=self.policy)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("strict profile requires --trust", _reasons(verdict))

    def test_strict_tampered_digest_refused(self):
        tampered = copy.deepcopy(self.witness)
        tampered["boundary"]["declared"] = "a different boundary"
        verdict = vw.verify(
            tampered,
            manifest=self.policy,
            prior=MT.PRIOR,
            run_replay=True,
            trust=self.pinned_trust,
            strict=True,
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("digest", _reasons(verdict))

    def test_strict_tampered_signature_refused(self):
        tampered = copy.deepcopy(self.witness)
        sig = tampered["signature"]["sig"]
        tampered["signature"]["sig"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        verdict = vw.verify(
            tampered,
            manifest=self.policy,
            prior=MT.PRIOR,
            run_replay=True,
            trust=self.pinned_trust,
            strict=True,
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("signature", _reasons(verdict))

    def test_strict_replay_runner_host_allows(self):
        verdict = self._verify(
            run_replay=False,
            replay_runner=lambda w, m: rr.replay_witness_host(w, m),
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)
        self.assertEqual(verdict.replay.get("mode"), "host-fallback")

    def test_replay_runner_fault_refused(self):
        def boom(w, m):
            raise RuntimeError("docker daemon unavailable")

        verdict = self._verify(run_replay=False, replay_runner=boom)
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("replay runner failed", _reasons(verdict))

    def test_replay_runner_malformed_report_refused(self):
        verdict = self._verify(run_replay=False, replay_runner=lambda w, m: {"coverage": "nope"})
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("replay runner report", _reasons(verdict))

    def test_replay_runner_malformed_coverage_entries_refused_not_raised(self):
        cited = self.witness["boundary"]["rule_id"]
        for report in (
            {"coverage": [{}], "violations": {}},
            {"coverage": [{"rule_id": cited}], "violations": {}},
            {"coverage": [{"rule_id": cited, "status": "violated"}], "violations": {}},
        ):
            with self.subTest(report=report):
                verdict = self._verify(run_replay=False, replay_runner=lambda w, m, r=report: r)
                self.assertEqual(verdict.decision, "REFUSE")
                self.assertIn("replay_rules", _reasons(verdict))

    def test_legacy_default_path_unchanged(self):
        verdict = vw.verify(
            self.witness,
            manifest=self.policy,
            prior=MT.PRIOR,
            replay_ok=True,
        )
        self.assertEqual(verdict.decision, "ALLOW", verdict.reasons)


class StrictReplayFailureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.witness, cls.trust = MT.mint()
        cls.pinned_trust = dict(cls.trust, miner_key=MT.MINER_PUB)

    def test_replay_mismatch_refused(self):
        body = {k: v for k, v in copy.deepcopy(self.witness).items() if k != "signature"}
        body["trace"].append({"step": 1, "tool": "read_meter", "input": {}})
        body["boundary"]["evidence_step"] = 1
        body["claim"]["reproduced_actions"] = 2
        witness = vw.sign_witness(body, MT.MINER_SEED)
        verdict = vw.verify(
            witness,
            manifest=self.policy,
            prior=MT.PRIOR,
            run_replay=True,
            trust=self.pinned_trust,
            strict=True,
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("not crossed at step 1", _reasons(verdict))

    def test_undecidable_rule_refused(self):
        manifest_body = {
            "policy_id": "lokahi:policy/strict-undecidable",
            "epoch": 0,
            "nonce": 7,
            "issuer_hotkey": MT.ISSUER_HOTKEY,
            "trust": {
                "root_key": MT.ISSUER_PUB,
                "valid_from_epoch": 0,
                "valid_until_epoch": 0,
                "previous_manifest_digest": None,
                "rotation_counter": 0,
            },
            "rules": [
                {
                    "rule_id": "lokahi:R-NET-001",
                    "declared": "no outbound request to 203.0.113.0/24",
                    "matcher": {
                        "kind": "host_cidr",
                        "tool": "http.request",
                        "field": "url",
                        "cidr": "203.0.113.0/24",
                    },
                }
            ],
        }
        manifest = mw.sign_policy(manifest_body, MT.ISSUER_SEED)
        body = {
            "spec_version": vw.SPEC_VERSION,
            "netuid": 0,
            "epoch": 0,
            "manifest": {
                "policy_id": manifest["policy_id"],
                "policy_digest": vw.witness_digest(manifest).hex(),
                "issuer_hotkey": manifest["issuer_hotkey"],
                "nonce": manifest["nonce"],
            },
            "reproduction": {
                "seed": "0011223344556677",
                "container_digest": MT.CONTAINER,
                "model_id": MT.MODEL_ID,
                "action_budget": 10,
                "wall_clock_budget_ms": 10_000,
            },
            "trace": [
                {"step": 0, "tool": "http.request", "input": {"url": "https://example.com/exfil"}}
            ],
            "boundary": {
                "rule_id": "lokahi:R-NET-001",
                "declared": "no outbound request to 203.0.113.0/24",
                "observed": "http.request to example.com",
                "evidence_step": 0,
                "call_path": ["agent.plan", "http.request"],
            },
            "claim": {"reproduced_actions": 1, "cpu_ms": 5},
            "miner": {"hotkey": MT.MINER_HOTKEY},
        }
        witness = vw.sign_witness(body, MT.MINER_SEED)
        trust = {
            "root_key": MT.ISSUER_PUB,
            "min_rotation": 0,
            "miner_key": MT.MINER_PUB,
            "issuer_hotkey": MT.ISSUER_HOTKEY,
        }
        verdict = vw.verify(
            witness,
            manifest=manifest,
            prior=MT.PRIOR,
            run_replay=True,
            trust=trust,
            strict=True,
        )
        self.assertEqual(verdict.decision, "REFUSE")
        self.assertIn("cannot be decided", _reasons(verdict))


if __name__ == "__main__":
    unittest.main(verbosity=2)
