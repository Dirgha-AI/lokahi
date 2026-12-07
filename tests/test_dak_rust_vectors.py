# -*- coding: utf-8 -*-
"""Shared Rust/Python differential vectors for DAK (R1, RUST-PARITY S2.7).

The Rust workspace in dak/ is differential-tested against the Python oracle
on dak/tests/vectors/equivalence.json; this test pins the Python side of the
same corpus so a drift in either implementation fails a suite.
"""
from __future__ import annotations

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402

VECTORS = os.path.join(ROOT, "dak", "tests", "vectors")


class TestRustVectorParity(unittest.TestCase):
    def test_oracle_matches_shared_equivalence_vectors(self):
        with open(os.path.join(VECTORS, "pack.json"), encoding="utf-8") as f:
            pack = dak.PolicyPack.from_dict(json.load(f))
        with open(os.path.join(VECTORS, "equivalence.json"), encoding="utf-8") as f:
            vectors = json.load(f)
        self.assertEqual(vectors["pack_digest"], pack.digest)
        cases = vectors["cases"]
        self.assertGreaterEqual(len(cases), 864)
        for i, case in enumerate(cases):
            raw = case["facts"]
            facts = dak.Facts(
                tool_name=raw.get("tool_name"),
                tool_class=raw.get("tool_class", "unknown"),
                principal_kind=raw.get("principal_kind", "unknown"),
                approval=raw.get("approval", "unknown"),
                residency=raw.get("residency", "unknown"),
                provenance=raw.get("provenance", "none"),
                args_schema_valid=raw.get("args_schema_valid", "unknown"),
                tenant_id=raw.get("tenant_id", "default"),
            )
            expected = case["expected"]
            got = dak.decide_pdp(facts, pack)
            with self.subTest(case=i):
                self.assertEqual(got.decision, expected["decision"])
                self.assertEqual(got.reason, expected["reason"])
                self.assertEqual(got.step, expected["step"])
                self.assertEqual(got.outcome, expected["outcome"])
                self.assertEqual(list(got.reasons), expected["reasons"])
                self.assertEqual(list(got.obligations), expected["obligations"])
                self.assertEqual(
                    got.extraction_coverage, expected["extraction_coverage"]
                )


if __name__ == "__main__":
    unittest.main()
