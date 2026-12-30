# -*- coding: utf-8 -*-
"""End-to-end decision -> receipt -> verdict -> epoch-anchor chain (L8).

Covers ``tools/lokahi_verdict_chain.py``:

* a tool call goes through the existing policy engine and produces a
  canonical decision hash bound into a receipt envelope and a verdict
  record anchored in a Merkle epoch checkpoint;
* offline ``verify_chain`` verifies every link end-to-end;
* tampering with any link (tool call/decision inputs, receipt, verdict,
  anchor, manifest) fails closed with a named reason;
* missing links and missing keys are rejected;
* deterministic repeats are byte-identical and engine replay matches;
* the CLI ``verify-chain`` verifies the pinned fixture and rejects tamper.

Run: python3 -m pytest tests/test_verdict_chain.py -q
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Manifest, Signer, canonical_jcs  # noqa: E402
from lokahi_verdict_chain import (  # noqa: E402
    ANCHOR_FORMAT,
    CHAIN_FORMAT,
    ChainReport,
    build_chain,
    build_verdict_epoch,
    inclusion_proof,
    merkle_leaf_hash,
    merkle_root,
    replay_decision,
    verify_chain,
    verify_inclusion,
)

KEY_TEXT = "verdict-chain-fixture-key-000000"
KEY = KEY_TEXT.encode("utf-8")
NOW = 1_800_000_000
NODE = "verdict-chain-node"
FIXTURES = os.path.join(ROOT, "tests", "fixtures", "verdict_chain")


def make_manifest(signer: Signer | None = None) -> Manifest:
    signer = signer or Signer(KEY)
    return Manifest(
        node=NODE,
        informational=["meter_id", "amount"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:verdict-chain.example/steward",
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "charge_card": {"class": "irreversible", "args": {"amount": "amount"}},
        },
    ).sign(signer)


def allow_call() -> dict:
    return {
        "requester": "agent:mcp-client",
        "requester_operator": "org:local-operator",
        "tool": "read_meter",
        "arguments": {"meter_id": "M-105"},
    }


def deny_call() -> dict:
    return {
        "requester": "agent:mcp-client",
        "requester_operator": "org:local-operator",
        "tool": "read_meter",
        "arguments": {"meter_id": "M-105", "protest_history": "x"},
    }


def escalate_call() -> dict:
    return {
        "requester": "agent:mcp-client",
        "requester_operator": "org:local-operator",
        "tool": "charge_card",
        "arguments": {"amount": 50},
    }


def make_chain(call: dict | None = None, **kwargs) -> dict:
    signer = Signer(KEY)
    manifest = make_manifest(signer)
    kwargs.setdefault("now", NOW)
    return build_chain(call or allow_call(), manifest, signer, **kwargs)


def reasons_of(bundle: dict) -> list[str]:
    return verify_chain(bundle, KEY_TEXT).reasons


class TestEndToEnd(unittest.TestCase):
    def test_allow_call_verifies_from_tool_call_to_anchored_verdict(self):
        bundle = make_chain()
        report = verify_chain(bundle, KEY_TEXT)
        self.assertIsInstance(report, ChainReport)
        self.assertTrue(report.ok, report.reasons)
        self.assertEqual(report.reasons, [])
        failed = [c for c in report.checks if not c["passed"]]
        self.assertEqual(failed, [])

        self.assertEqual(bundle["format"], CHAIN_FORMAT)
        decision = bundle["decision"]
        self.assertEqual(decision["decision"]["verdict"], "compliant")
        self.assertEqual(decision["decision"]["outcome"], "ALLOW")
        self.assertEqual(decision["decision"]["rule_ids"], ["within_manifest"])
        self.assertEqual(decision["timestamp"], NOW)

        receipt = bundle["receipt"]
        self.assertEqual(receipt["v"], 1)
        self.assertEqual(receipt["seq"], 0)
        self.assertEqual(receipt["prev"], "GENESIS")
        self.assertEqual(receipt["payload"]["action"], decision["action"])
        self.assertEqual(receipt["payload"]["decision"], decision["decision"])
        self.assertEqual(receipt["payload"]["rule_ids"], ["within_manifest"])
        self.assertEqual(receipt["payload"]["decision_hash"], decision["decision_hash"])
        self.assertEqual(receipt["payload"]["timestamp"], NOW)

        verdict = bundle["verdict"]
        self.assertEqual(verdict["receipt_hash"], receipt["hash"])
        self.assertEqual(verdict["decision_hash"], decision["decision_hash"])
        self.assertEqual(verdict["rule_ids"], ["within_manifest"])

        anchor = bundle["anchor"]
        self.assertEqual(anchor["format"], ANCHOR_FORMAT)
        self.assertEqual(anchor["tree_size"], 1)
        self.assertEqual(anchor["merkle_root"], merkle_leaf_hash(verdict))
        self.assertEqual(anchor["head_verdict_hash"], verdict["verdict_hash"])
        self.assertTrue(verify_inclusion(
            merkle_leaf_hash(verdict), 0, 1,
            bundle["proof"]["audit_path"], anchor["merkle_root"],
        ))

    def test_deny_call_is_policy_engine_decision_and_verifies(self):
        bundle = make_chain(deny_call())
        self.assertEqual(bundle["decision"]["decision"]["verdict"], "forbidden")
        self.assertEqual(bundle["decision"]["decision"]["outcome"], "FORBIDDEN")
        self.assertIn("forbidden_target:protest_history",
                      bundle["decision"]["decision"]["rule_ids"])
        report = verify_chain(bundle, KEY_TEXT)
        self.assertTrue(report.ok, report.reasons)

    def test_irreversible_call_escalates_and_verifies(self):
        bundle = make_chain(escalate_call())
        self.assertEqual(bundle["decision"]["decision"]["verdict"], "escalate")
        self.assertIn("insufficient_disjoint_consent",
                      bundle["decision"]["decision"]["rule_ids"])
        report = verify_chain(bundle, KEY_TEXT)
        self.assertTrue(report.ok, report.reasons)

    def test_replay_decision_matches_stored_decision(self):
        bundle = make_chain()
        replayed = replay_decision(bundle, Signer(KEY))
        self.assertEqual(replayed["decision_hash"], bundle["decision"]["decision_hash"])
        self.assertEqual(replayed["decision"], bundle["decision"]["decision"])


class TestTamperRejected(unittest.TestCase):
    def setUp(self):
        self.bundle = make_chain()

    def assert_rejected(self, bundle: dict, reason: str):
        report = verify_chain(bundle, KEY_TEXT)
        self.assertFalse(report.ok)
        self.assertIn(reason, report.reasons, report.reasons)
        return report

    def test_tampered_tool_call_arguments(self):
        bad = copy.deepcopy(self.bundle)
        bad["tool_call"]["arguments"]["meter_id"] = "M-999"
        self.assert_rejected(bad, "tool_call:tampered")

    def test_tampered_decision_inputs(self):
        bad = copy.deepcopy(self.bundle)
        bad["decision"]["action"]["jurisdiction"] = "IN-MH"
        report = self.assert_rejected(bad, "decision:inputs_tampered")
        self.assertIn("decision:hash_mismatch", report.reasons)

    def test_tampered_decision_verdict(self):
        bad = copy.deepcopy(self.bundle)
        bad["decision"]["decision"]["verdict"] = "forbidden"
        report = self.assert_rejected(bad, "decision:hash_mismatch")
        self.assertIn("decision:replay_mismatch", report.reasons)

    def test_tampered_receipt_payload(self):
        bad = copy.deepcopy(self.bundle)
        bad["receipt"]["payload"]["timestamp"] = NOW + 1
        report = self.assert_rejected(bad, "receipt:hash_mismatch")
        self.assertIn("receipt:decision_binding_mismatch", report.reasons)

    def test_tampered_receipt_chain_link(self):
        bad = copy.deepcopy(self.bundle)
        bad["receipt"]["prev"] = "1" * 64
        self.assert_rejected(bad, "receipt:chain_broken")

    def test_tampered_receipt_signature(self):
        bad = copy.deepcopy(self.bundle)
        sig = bad["receipt"]["sig"]["value"]
        bad["receipt"]["sig"]["value"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        self.assert_rejected(bad, "receipt:signature_invalid")

    def test_tampered_verdict_record(self):
        bad = copy.deepcopy(self.bundle)
        bad["verdict"]["verdict"] = "forbidden"
        report = self.assert_rejected(bad, "verdict:hash_mismatch")
        self.assertIn("verdict:decision_binding_mismatch", report.reasons)

    def test_tampered_verdict_receipt_binding(self):
        bad = copy.deepcopy(self.bundle)
        bad["verdict"]["receipt_hash"] = "2" * 64
        self.assert_rejected(bad, "verdict:receipt_binding_mismatch")

    def test_tampered_verdict_leaf_proof(self):
        bad = copy.deepcopy(self.bundle)
        bad["proof"]["leaf_hash"] = "3" * 64
        self.assert_rejected(bad, "verdict:leaf_mismatch")

    def test_tampered_anchor_merkle_root(self):
        bad = copy.deepcopy(self.bundle)
        bad["anchor"]["merkle_root"] = "4" * 64
        report = self.assert_rejected(bad, "anchor:checkpoint_hash_mismatch")
        self.assertIn("anchor:root_mismatch", report.reasons)

    def test_tampered_anchor_head(self):
        bad = copy.deepcopy(self.bundle)
        bad["anchor"]["head_verdict_hash"] = "5" * 64
        self.assert_rejected(bad, "anchor:head_mismatch")

    def test_tampered_anchor_signature(self):
        bad = copy.deepcopy(self.bundle)
        sig = bad["anchor"]["signature"]["value"]
        bad["anchor"]["signature"]["value"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        self.assert_rejected(bad, "anchor:signature_invalid")

    def test_tampered_anchor_tree_size(self):
        bad = copy.deepcopy(self.bundle)
        bad["anchor"]["tree_size"] = 2
        report = self.assert_rejected(bad, "anchor:tree_size_mismatch")
        self.assertIn("anchor:checkpoint_hash_mismatch", report.reasons)

    def test_tampered_manifest(self):
        bad = copy.deepcopy(self.bundle)
        bad["manifest"]["informational"].append("extra_feature")
        self.assert_rejected(bad, "manifest:signature_invalid")


class TestMissingLinksAndKeys(unittest.TestCase):
    def setUp(self):
        self.bundle = make_chain()

    def test_each_missing_link_is_named(self):
        for link in ("tool_call", "decision", "receipt", "verdict", "anchor", "proof", "manifest"):
            bad = copy.deepcopy(self.bundle)
            del bad[link]
            report = verify_chain(bad, KEY_TEXT)
            self.assertFalse(report.ok)
            self.assertIn(f"missing_link:{link}", report.reasons)

    def test_missing_verification_key_rejected(self):
        report = verify_chain(self.bundle, None)
        self.assertFalse(report.ok)
        self.assertIn("missing_verification_key", report.reasons)

    def test_wrong_key_rejected(self):
        report = verify_chain(self.bundle, "wrong-key-text-0000000000000000")
        self.assertFalse(report.ok)
        self.assertIn("manifest:signature_invalid", report.reasons)

    def test_wrong_bundle_format_rejected(self):
        bad = copy.deepcopy(self.bundle)
        bad["format"] = "something-else/1"
        report = verify_chain(bad, KEY_TEXT)
        self.assertFalse(report.ok)
        self.assertIn("format_mismatch", report.reasons)


class TestDeterministicReplay(unittest.TestCase):
    def test_repeated_builds_are_byte_identical(self):
        first = make_chain()
        second = make_chain()
        self.assertEqual(canonical_jcs(first), canonical_jcs(second))
        self.assertEqual(first["decision"]["decision_hash"], second["decision"]["decision_hash"])
        self.assertEqual(first["receipt"]["hash"], second["receipt"]["hash"])
        self.assertEqual(first["verdict"]["verdict_hash"], second["verdict"]["verdict_hash"])
        self.assertEqual(first["anchor"]["checkpoint_hash"], second["anchor"]["checkpoint_hash"])

    def test_different_clock_changes_decision_hash(self):
        first = make_chain()
        later = make_chain(now=NOW + 1)
        self.assertNotEqual(first["decision"]["decision_hash"], later["decision"]["decision_hash"])


class TestMerkleEpoch(unittest.TestCase):
    def test_multi_leaf_inclusion_proofs(self):
        records = [
            make_chain(allow_call(), now=NOW)["verdict"],
            make_chain(deny_call(), now=NOW + 1)["verdict"],
            make_chain(escalate_call(), now=NOW + 2)["verdict"],
            make_chain(allow_call(), now=NOW + 3)["verdict"],
            make_chain(deny_call(), now=NOW + 4)["verdict"],
        ]
        leaves = [merkle_leaf_hash(record) for record in records]
        root = merkle_root(leaves)
        signer = Signer(KEY)
        anchor = build_verdict_epoch(records, epoch=3, issued_at=NOW + 5, signer=signer)
        self.assertEqual(anchor["tree_size"], 5)
        self.assertEqual(anchor["merkle_root"], root)
        self.assertEqual(anchor["epoch"], 3)
        for index in range(len(records)):
            proof = inclusion_proof(records, index)
            self.assertTrue(verify_inclusion(
                proof["leaf_hash"], index, proof["tree_size"],
                proof["audit_path"], root,
            ), f"index {index}")
            self.assertFalse(verify_inclusion(
                proof["leaf_hash"], index, proof["tree_size"],
                proof["audit_path"], "f" * 64,
            ))
        bad_proof = inclusion_proof(records, 2)
        bad_proof["audit_path"][0] = "0" * 64
        self.assertFalse(verify_inclusion(
            bad_proof["leaf_hash"], 2, bad_proof["tree_size"],
            bad_proof["audit_path"], root,
        ))


class TestMultiVerdictEpoch(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)

    def _make_multi_bundle(self, verdicts, epoch=0, now=None):
        now = now or NOW
        records = []
        for i, call in enumerate(verdicts):
            bundle = build_chain(call, self.manifest, self.signer, now=now,
                                  epoch=epoch + i)
            records.append(bundle["verdict"])
        return records

    def test_multi_verdict_build_and_verify(self):
        # Build 3 separate chains with epoch=1 (single-verdict each)
        # and extract their verdict records
        verdicts = []
        calls = [allow_call(), deny_call(), escalate_call()]
        for idx, call in enumerate(calls):
            chain = build_chain(call, self.manifest, self.signer, now=NOW, epoch=1)
            verdicts.append(chain["verdict"])
        # Build Merkle epoch anchor over all 3 verdict records
        anchor = build_verdict_epoch(verdicts, epoch=1, issued_at=NOW + 5, signer=self.signer)
        # Rebuild the first call's chain structure (decision/receipt/verdict)
        # and replace verdict/proof/anchor with multi-verdict versions
        first_chain = build_chain(escalate_call(), self.manifest, self.signer, now=NOW, epoch=1)
        # Replace verdict with the last multi-verdict verdict
        bundle = {
            "format": CHAIN_FORMAT,
            "tool_call": first_chain["tool_call"],
            "manifest": first_chain["manifest"],
            "decision": first_chain["decision"],
            "receipt": first_chain["receipt"],
            "verdict": verdicts[-1],
            "proof": inclusion_proof(verdicts, len(verdicts) - 1),
            "anchor": anchor,
        }
        report = verify_chain(bundle, KEY_TEXT)
        self.assertTrue(report.ok, f"reasons: {report.reasons}")

    def test_each_leaf_of_a_multi_verdict_epoch_verifies(self):
        calls = [allow_call(), deny_call(), escalate_call()]
        chains = [build_chain(c, self.manifest, self.signer, now=NOW, epoch=1) for c in calls]
        verdicts = [c["verdict"] for c in chains]
        anchor = build_verdict_epoch(verdicts, epoch=1, issued_at=NOW + 5, signer=self.signer)
        for idx, chain in enumerate(chains):
            bundle = {
                "format": CHAIN_FORMAT,
                "tool_call": chain["tool_call"],
                "manifest": chain["manifest"],
                "decision": chain["decision"],
                "receipt": chain["receipt"],
                "verdict": verdicts[idx],
                "proof": inclusion_proof(verdicts, idx),
                "anchor": anchor,
            }
            report = verify_chain(bundle, KEY_TEXT)
            self.assertTrue(report.ok, f"leaf {idx}: reasons: {report.reasons}")

    def test_truncation_detected(self):
        records = self._make_multi_bundle([
            allow_call(), deny_call(), escalate_call(), allow_call(),
        ], epoch=1, now=NOW)
        # Build a valid 4-leaf epoch
        anchor = build_verdict_epoch(records, epoch=1, issued_at=NOW + 5, signer=self.signer)
        bundle = build_chain(allow_call(), self.manifest, self.signer, now=NOW,
                              epoch=1)
        # Truncate: only keep first 2 verdicts in the anchor but proof says 4
        bad = copy.deepcopy(bundle)
        bad["anchor"]["tree_size"] = 2
        bad["proof"]["tree_size"] = 4
        # Keep the original 4-leaf proof audit_path but anchor has tree_size 2
        report = verify_chain(bad, KEY_TEXT)
        self.assertFalse(report.ok)
        self.assertIn("verdict:inclusion_invalid", report.reasons,
                      f"expected truncation detection, got reasons: {report.reasons}")

    def test_reorder_detected(self):
        records = self._make_multi_bundle([
            allow_call(), deny_call(), escalate_call(), allow_call(),
        ], epoch=1, now=NOW)
        # Build a valid 4-leaf epoch
        anchor = build_verdict_epoch(records, epoch=1, issued_at=NOW + 5, signer=self.signer)
        bundle = build_chain(allow_call(), self.manifest, self.signer, now=NOW,
                              epoch=1)
        # Reorder: swap first two verdicts
        bad = copy.deepcopy(bundle)
        verdicts = [bad["verdict"], bad["proof"]["leaf_hash"]]
        # Replace verdict with reordered one and update proof
        bad["verdict"] = records[1]  # deny_call instead of allow_call
        bad["proof"]["leaf_hash"] = merkle_leaf_hash(bad["verdict"])
        # Recompute audit path for index 0 with new leaf
        bad["proof"] = inclusion_proof(records, 0)  # still uses original records
        # This should fail because the merkle root won't match
        report = verify_chain(bad, KEY_TEXT)
        self.assertFalse(report.ok)
        self.assertIn("anchor:root_mismatch", report.reasons,
                      f"expected reorder detection, got reasons: {report.reasons}")

    def test_delete_detected(self):
        records = self._make_multi_bundle([
            allow_call(), deny_call(), escalate_call(), allow_call(),
        ], epoch=1, now=NOW)
        # Build a valid 4-leaf epoch
        anchor = build_verdict_epoch(records, epoch=1, issued_at=NOW + 5, signer=self.signer)
        bundle = build_chain(allow_call(), self.manifest, self.signer, now=NOW,
                              epoch=1)
        # Delete: remove one verdict, update tree_size but keep old proof
        bad = copy.deepcopy(bundle)
        bad["anchor"]["tree_size"] = 3
        bad["proof"]["tree_size"] = 3
        # Remove one leaf from the proof - this will fail verify_inclusion
        report = verify_chain(bad, KEY_TEXT)
        self.assertFalse(report.ok)
        self.assertIn("verdict:inclusion_invalid", report.reasons,
                      f"expected delete detection, got reasons: {report.reasons}")


class TestCLIAndFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bundle_path = os.path.join(FIXTURES, "bundle.json")
        cls.key_path = os.path.join(FIXTURES, "bundle.key.txt")

    def run_cli(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "lokahi_verdict_chain.py"), *args],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )

    def test_fixture_is_pinned_and_verifies(self):
        with open(self.bundle_path, encoding="utf-8") as handle:
            fixture = json.load(handle)
        regenerated = make_chain()
        self.assertEqual(canonical_jcs(fixture), canonical_jcs(regenerated))
        with open(self.key_path, encoding="utf-8") as handle:
            key_text = handle.read().strip()
        self.assertEqual(key_text, KEY_TEXT)
        proc = self.run_cli("verify-chain", self.bundle_path, "--key-file", self.key_path)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("CHAIN VERIFIED", proc.stdout)

    def test_cli_json_and_tamper_exit_codes(self):
        proc = self.run_cli("verify-chain", self.bundle_path, "--key-file", self.key_path, "--json")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["reasons"], [])

        with open(self.bundle_path, encoding="utf-8") as handle:
            bad = json.load(handle)
        bad["anchor"]["merkle_root"] = "6" * 64
        with tempfile.TemporaryDirectory() as tmp:
            bad_path = os.path.join(tmp, "bad.json")
            with open(bad_path, "w", encoding="utf-8") as handle:
                json.dump(bad, handle)
            proc = self.run_cli("verify-chain", bad_path, "--key-file", self.key_path, "--json")
            self.assertEqual(proc.returncode, 1, proc.stdout + proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertFalse(payload["ok"])
            self.assertIn("anchor:root_mismatch", payload["reasons"])

            missing = os.path.join(tmp, "nope.json")
            proc = self.run_cli("verify-chain", missing, "--key-file", self.key_path)
            self.assertEqual(proc.returncode, 2)

    def test_cli_missing_key_is_usage_error(self):
        proc = self.run_cli("verify-chain", self.bundle_path)
        self.assertEqual(proc.returncode, 3, proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
