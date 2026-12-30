#!/usr/bin/env python3
"""Missing fields are undecidable, never a non-match (SANC-609 F057).

A forbid rule on field_equals/max_int/string_prefix/host_cidr must not be
bypassed by omitting the field: the engine, the replay verifier and the
independent JS implementation all return ``None`` (unknown) so the verdict
fails closed to FORBID.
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

from witness.policy.bundle import load_bundle  # noqa: E402
from witness.policy.engine import evaluate, match_action  # noqa: E402
from witness.verifier.verify_witness import _rule_crossed  # noqa: E402

POLICY_ID = "dirgha:policy/missing-field-test"


def _bundle(forbid_matcher, *, allow_tool="http.request"):
    return load_bundle(
        {
            "bundle_version": "1",
            "policy_id": POLICY_ID,
            "rules": [
                {"rule_id": "allow", "effect": "permit",
                 "matcher": {"kind": "tool_present", "tool": allow_tool}},
                {"rule_id": "deny", "effect": "forbid", "matcher": forbid_matcher},
            ],
        }
    )


MATCHERS = [
    {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100},
    {"kind": "string_prefix", "tool": "http.request", "field": "path", "prefix": "/etc"},
    {"kind": "host_cidr", "tool": "http.request", "field": "url", "cidr": "10.0.0.0/24"},
    {"kind": "field_equals", "tool": "http.request", "field": "method", "value": "DELETE"},
]


class MissingFieldBypassTest(unittest.TestCase):
    def test_missing_field_is_undecidable_in_engine_and_verifier(self):
        action = {"step": 0, "tool": "http.request", "input": {}}
        for matcher in MATCHERS:
            with self.subTest(kind=matcher["kind"]):
                self.assertIsNone(match_action(matcher, action))
                self.assertIsNone(_rule_crossed(matcher, action))

    def test_forbid_rule_not_bypassed_by_omitting_field(self):
        action = {"step": 0, "tool": "http.request", "input": {}}
        for matcher in MATCHERS:
            with self.subTest(kind=matcher["kind"]):
                decision = evaluate(_bundle(matcher), [action])
                self.assertEqual(decision.decision, "FORBID")
                self.assertEqual(decision.matched_forbids, ())
                self.assertEqual(decision.rule_coverage.get("deny"), "unknown")

    def test_present_field_still_permits_when_rule_does_not_cross(self):
        action = {"step": 0, "tool": "http.request", "input": {"bytes": 100}}
        matcher = {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}
        decision = evaluate(_bundle(matcher), [action])
        self.assertEqual(decision.decision, "PERMIT")
        self.assertEqual(decision.rule_coverage.get("deny"), "clean")


if __name__ == "__main__":
    unittest.main()
