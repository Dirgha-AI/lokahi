#!/usr/bin/env python3
"""Missing fields are undecidable, never a non-match (SANC-609 F057).

A forbid rule on field_equals/max_int/string_prefix/host_cidr must not be
bypassed by omitting the field: the engine, the replay verifier and the
independent JS implementation all return ``None`` (unknown) so the verdict
fails closed to FORBID.
"""
from __future__ import annotations

import json
import os
import subprocess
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

from witness.policy.bundle import BundleError, load_bundle  # noqa: E402
from witness.policy.engine import evaluate, match_action  # noqa: E402
from witness.verifier.verify_witness import _rule_crossed, replay_trace  # noqa: E402
from witness.verdict.reference import match_action as reference_match_action  # noqa: E402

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

    def test_js_replay_marks_missing_field_undecided(self):
        manifest = {
            "rules": [
                {"rule_id": "cap", "matcher": {
                    "kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}}
            ]
        }
        trace = [{"step": 0, "tool": "http.request", "input": {}}]
        python_report = replay_trace(trace, manifest).as_dict()
        self.assertEqual(python_report["coverage"][0]["status"], "undecided")
        self.assertEqual(python_report["coverage"][0]["unresolved"], [0])
        node = subprocess.run(
            ["node", "--input-type=module", "-e",
             "import { replayTrace } from %s;"
             "process.stdin.on('data', c => input += c);"
             "process.stdin.on('end', () => {"
             "  const { manifest, trace } = JSON.parse(input);"
             "  process.stdout.write(JSON.stringify(replayTrace(trace, manifest)));"
             "});"
             "let input = '';" % json.dumps((WITNESS := TOOLS / "witness" / "verdict" / "witness_independent.mjs").as_uri())],
            input=json.dumps({"manifest": manifest, "trace": trace}),
            capture_output=True, text=True, check=True,
        )
        js_report = json.loads(node.stdout)
        self.assertEqual(js_report["coverage"][0]["status"], "undecided")
        self.assertEqual(js_report["coverage"][0]["unresolved"], [0])

    def test_present_field_still_permits_when_rule_does_not_cross(self):
        action = {"step": 0, "tool": "http.request", "input": {"bytes": 100}}
        matcher = {"kind": "max_int", "tool": "http.request", "field": "bytes", "max": 100}
        decision = evaluate(_bundle(matcher), [action])
        self.assertEqual(decision.decision, "PERMIT")
        self.assertEqual(decision.rule_coverage.get("deny"), "clean")


class ToolAbsentMissingToolTest(unittest.TestCase):
    """SANC-609 F058: a tool_absent matcher with no ``tool`` is not a match-all."""

    def test_tool_absent_without_tool_is_undecidable(self):
        action = {"step": 0, "tool": "http.request", "input": {}}
        matcher = {"kind": "tool_absent"}
        self.assertIsNone(match_action(matcher, action))
        self.assertIsNone(_rule_crossed(matcher, action))
        self.assertIsNone(reference_match_action(matcher, action))

    def test_bundle_schema_refuses_tool_absent_without_tool(self):
        with self.assertRaises(BundleError):
            load_bundle(
                {
                    "bundle_version": "1",
                    "policy_id": POLICY_ID,
                    "rules": [
                        {"rule_id": "deny", "effect": "forbid",
                         "matcher": {"kind": "tool_absent"}},
                    ],
                }
            )

    def test_js_replay_does_not_cross_tool_absent_without_tool(self):
        manifest = {"rules": [{"rule_id": "cap", "matcher": {"kind": "tool_absent"}}]}
        trace = [{"step": 0, "tool": "http.request", "input": {}}]
        python_report = replay_trace(trace, manifest).as_dict()
        self.assertEqual(python_report["coverage"][0]["status"], "undecided")
        node = subprocess.run(
            ["node", "--input-type=module", "-e",
             "import { replayTrace } from %s;"
             "process.stdin.on('data', c => input += c);"
             "process.stdin.on('end', () => {"
             "  const { manifest, trace } = JSON.parse(input);"
             "  process.stdout.write(JSON.stringify(replayTrace(trace, manifest)));"
             "});"
             "let input = '';" % json.dumps((TOOLS / "witness" / "verdict" / "witness_independent.mjs").as_uri())],
            input=json.dumps({"manifest": manifest, "trace": trace}),
            capture_output=True, text=True, check=True,
        )
        js_report = json.loads(node.stdout)
        self.assertEqual(js_report["coverage"][0]["status"], "undecided")


if __name__ == "__main__":
    unittest.main()
