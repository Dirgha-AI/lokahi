#!/usr/bin/env python3
"""Split-view consistency for a size-0 older head (SANC-609 F136).

A size-0 head with an arbitrary root used to be accepted as agreeing with a
larger head because ``m == 0`` returned early. The empty tree root is fixed
(sha256 of the empty string), so any other root at size 0 is a split.
"""
from __future__ import annotations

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

from witness.ledger.head import head_digest, sign_head, verdicts_digest  # noqa: E402
from witness.ledger.merkle import EMPTY_ROOT_HEX, MerkleTree  # noqa: E402
from witness.monitor.splitview import detect_split_view  # noqa: E402
from witness.monitor.view import View  # noqa: E402
from witness.verifier.verify_witness import canonicalise  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402

KEY = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
NOW = 1_700_000_000


def _pubkey(private_hex: str) -> str:
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex))
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


def _verdicts(count: int):
    return [
        {"hotkey": "5Hotkey%03d" % i, "decision": "ALLOW", "score_ppm": i * 1000,
         "reason": "rule %d" % i}
        for i in range(count)
    ]


def _head(epoch, verdicts, prev, *, root_override=None):
    tree = MerkleTree.from_leaves([canonicalise(entry) for entry in verdicts])
    body = {
        "netuid": 12,
        "epoch": epoch,
        "tree_size": tree.tree_size,
        "root_hex": root_override if root_override is not None else tree.root_hex(),
        "prev_head_digest": prev,
        "verdicts_digest": verdicts_digest(verdicts),
        "issued_at": NOW - 100 + epoch,
        "signer": _pubkey(KEY),
    }
    return sign_head(body, KEY)


def _view(name, heads, verdicts):
    return View(name=name, heads=heads, verdicts=verdicts)


def _report(older_root):
    older = _head(1, [], None, root_override=older_root)
    newer_verdicts = _verdicts(3)
    newer = _head(2, newer_verdicts, head_digest(older))
    return detect_split_view(
        [
            _view("a", [older], {1: []}),
            _view("b", [newer], {2: newer_verdicts}),
        ]
    )


class EmptyTreeConsistencyTest(unittest.TestCase):
    def test_arbitrary_size_zero_root_is_a_split(self):
        report = _report("ab" * 32)
        self.assertTrue(report.split)
        self.assertEqual(report.state, "split")
        self.assertIn("INCONSISTENT_EMPTY_ROOT", [f.code for f in report.findings])

    def test_true_empty_root_still_agrees(self):
        report = _report(EMPTY_ROOT_HEX)
        self.assertFalse(report.split)
        self.assertEqual(report.state, "ok")


if __name__ == "__main__":
    unittest.main()
