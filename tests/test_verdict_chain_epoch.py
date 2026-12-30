# -*- coding: utf-8 -*-
"""Multi-verdict verdict-chain epochs (gap G-23).

Covers ``tools/lokahi_verdict_epoch.py`` and the ``verify_chain`` dispatch:

* an ordered epoch of tool calls builds one anchored bundle with chained
  receipts, verdicts and a Merkle inclusion proof per verdict;
* ``verify_chain`` verifies the epoch bundle offline and replays every
  decision;
* truncation, deletion, reordering, duplication and tampering with any
  link fail closed with a named reason;
* deterministic repeats are byte-identical and the CLI verifies the bundle.

Run: python3 -m pytest tests/test_verdict_chain_epoch.py -q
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

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_verdict_chain import (  # noqa: E402
    CHAIN_EPOCH_FORMAT,
    ChainReport,
    verify_chain,
)
from lokahi_verdict_epoch import build_epoch_chain  # noqa: E402

KEY_TEXT = "verdict-epoch-fixture-key-00000"
KEY = KEY_TEXT.encode("utf-8")
NOW = 1_800_000_000
NODE = "verdict-epoch-node"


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
        steward="did:web:verdict-epoch.example/steward",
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
        "arguments": {"meter_id": "M-101"},
    }


def deny_call() -> dict:
    return {
        "requester": "agent:mcp-client",
        "requester_operator": "org:local-operator",
        "tool": "read_meter",
        "arguments": {"meter_id": "M-102", "protest_history": "x"},
    }


def escalate_call() -> dict:
    return {
        "requester": "agent:mcp-client",
        "requester_operator": "org:local-operator",
        "tool": "charge_card",
        "arguments": {"amount": 50},
    }


def make_epoch(calls=None, **kwargs) -> dict:
    signer = Signer(KEY)
    manifest = make_manifest(signer)
    kwargs.setdefault("now", NOW)
    return build_epoch_chain(calls or [allow_call(), deny_call(), escalate_call()],
                             manifest, signer, **kwargs)


def reasons_of(bundle) -> list[str]:
    return verify_chain(bundle, KEY_TEXT).reasons


class TestEpochBuildAndVerify(unittest.TestCase):
    def test_epoch_verifies_end_to_end(self):
        bundle = make_epoch()
        self.assertEqual(bundle["format"], CHAIN_EPOCH_FORMAT)
        self.assertEqual(len(bundle["entries"]), 3)
        report = verify_chain(bundle, KEY_TEXT)
        self.assertIsInstance(report, ChainReport)
        self.assertTrue(report.ok, report.reasons)
        self.assertEqual(report.reasons, [])
        self.assertEqual([c for c in report.checks if not c["passed"]], [])

    def test_receipts_and_verdicts_are_ordered_links(self):
        bundle = make_epoch()
        entries = bundle["entries"]
        self.assertEqual([e["receipt"]["seq"] for e in entries], [0, 1, 2])
        self.assertEqual(entries[0]["receipt"]["prev"], "GENESIS")
        for prev, current in zip(entries, entries[1:]):
            self.assertEqual(current["receipt"]["prev"], prev["receipt"]["hash"])
        self.assertEqual([e["verdict"]["seq"] for e in entries], [0, 1, 2])
        self.assertEqual([e["proof"]["leaf_index"] for e in entries], [0, 1, 2])
        self.assertEqual({e["proof"]["tree_size"] for e in entries}, {3})
        anchor = bundle["anchor"]
        self.assertEqual(anchor["tree_size"], 3)
        self.assertEqual(anchor["head_verdict_hash"], entries[-1]["verdict"]["verdict_hash"])
        self.assertEqual(anchor["receipt_chain_head"], entries[-1]["receipt"]["hash"])
        self.assertEqual(
            sorted({e["decision"]["decision"]["verdict"] for e in entries}),
            ["compliant", "escalate", "forbidden"],
        )

    def test_repeat_build_is_byte_identical(self):
        first = json.dumps(make_epoch(), sort_keys=True, separators=(",", ":"))
        second = json.dumps(make_epoch(), sort_keys=True, separators=(",", ":"))
        self.assertEqual(first, second)

    def test_empty_epoch_refused(self):
        signer = Signer(KEY)
        manifest = make_manifest(signer)
        with self.assertRaises(Exception):
            build_epoch_chain([], manifest, signer, now=NOW)

    def test_missing_key_fails_closed(self):
        report = verify_chain(make_epoch(), None)
        self.assertFalse(report.ok)
        self.assertIn("missing_verification_key", report.reasons)

    def test_wrong_key_fails_closed(self):
        report = verify_chain(make_epoch(), "some-other-key-00000000000000")
        self.assertFalse(report.ok)
        self.assertIn("manifest:signature_invalid", report.reasons)


class TestEpochTamperDetection(unittest.TestCase):
    def test_delete_entry_detected(self):
        bundle = make_epoch()
        del bundle["entries"][1]
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertTrue(
            {"anchor:tree_size_mismatch", "anchor:verdicts_digest_mismatch",
             "anchor:root_mismatch", "entry[1]:verdict:inclusion_invalid"}
            & set(reasons),
            reasons,
        )

    def test_truncate_tail_detected(self):
        bundle = make_epoch()
        bundle["entries"] = bundle["entries"][:2]
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("anchor:tree_size_mismatch", reasons)
        self.assertIn("anchor:verdicts_digest_mismatch", reasons)
        self.assertIn("anchor:head_mismatch", reasons)

    def test_reorder_entries_detected(self):
        bundle = make_epoch()
        bundle["entries"][0], bundle["entries"][1] = bundle["entries"][1], bundle["entries"][0]
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("entry[0]:receipt:chain_broken", reasons)
        self.assertIn("entry[0]:verdict:inclusion_invalid", reasons)

    def test_duplicate_last_entry_detected(self):
        bundle = make_epoch()
        bundle["entries"].append(copy.deepcopy(bundle["entries"][-1]))
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("anchor:tree_size_mismatch", reasons)

    def test_tamper_one_decision_detected(self):
        bundle = make_epoch()
        bundle["entries"][1]["decision"]["decision"]["verdict"] = "allow"
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("entry[1]:decision:hash_mismatch", reasons)

    def test_tamper_receipt_payload_detected(self):
        bundle = make_epoch()
        bundle["entries"][0]["receipt"]["payload"]["decision"]["verdict"] = "forbidden"
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("entry[0]:receipt:hash_mismatch", reasons)

    def test_tamper_verdict_detected(self):
        bundle = make_epoch()
        bundle["entries"][2]["verdict"]["verdict"] = "allow"
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("entry[2]:verdict:hash_mismatch", reasons)

    def test_tamper_anchor_root_detected(self):
        bundle = make_epoch()
        bundle["anchor"]["merkle_root"] = "00" * 32
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("anchor:root_mismatch", reasons)
        self.assertIn("anchor:checkpoint_hash_mismatch", reasons)

    def test_tamper_anchor_head_detected(self):
        bundle = make_epoch()
        bundle["anchor"]["head_verdict_hash"] = "11" * 32
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("anchor:head_mismatch", reasons)

    def test_tamper_anchor_signature_detected(self):
        bundle = make_epoch()
        sig = bundle["anchor"]["signature"]["value"]
        bundle["anchor"]["signature"]["value"] = ("0" if sig[0] != "0" else "1") + sig[1:]
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("anchor:signature_invalid", reasons)

    def test_tamper_manifest_fails_closed(self):
        bundle = make_epoch()
        bundle["manifest"]["jurisdiction"] = "US"
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("manifest:signature_invalid", reasons)

    def test_unexpected_epoch_field_rejected(self):
        bundle = make_epoch()
        bundle["extra"] = True
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("epoch:malformed", reasons)

    def test_missing_entry_link_rejected(self):
        bundle = make_epoch()
        del bundle["entries"][1]["proof"]
        reasons = reasons_of(bundle)
        self.assertFalse(verify_chain(bundle, KEY_TEXT).ok)
        self.assertIn("entry[1]:missing_link:proof", reasons)

    def test_malformed_bundle_never_raises(self):
        for candidate in (
            {"format": CHAIN_EPOCH_FORMAT},
            {"format": CHAIN_EPOCH_FORMAT, "manifest": {}, "entries": [], "anchor": {}},
            {"format": CHAIN_EPOCH_FORMAT, "manifest": None,
             "entries": [None], "anchor": None},
            {"format": CHAIN_EPOCH_FORMAT, "manifest": {}, "entries": "nope", "anchor": {}},
        ):
            report = verify_chain(candidate, KEY_TEXT)
            self.assertFalse(report.ok)


class TestEpochCLI(unittest.TestCase):
    def test_cli_verifies_epoch_bundle(self):
        bundle = make_epoch()
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = os.path.join(tmp, "epoch.json")
            key_path = os.path.join(tmp, "key.txt")
            with open(bundle_path, "w", encoding="utf-8") as handle:
                json.dump(bundle, handle)
            with open(key_path, "w", encoding="utf-8") as handle:
                handle.write(KEY_TEXT)
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "lokahi_verdict_chain.py"),
                 "verify-chain", bundle_path, "--key-file", key_path, "--json"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["reasons"], [])

            tampered = copy.deepcopy(bundle)
            tampered["entries"][0]["verdict"]["verdict"] = "forbidden"
            with open(bundle_path, "w", encoding="utf-8") as handle:
                json.dump(tampered, handle)
            proc = subprocess.run(
                [sys.executable, os.path.join(ROOT, "tools", "lokahi_verdict_chain.py"),
                 "verify-chain", bundle_path, "--key-file", key_path, "--json"],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
