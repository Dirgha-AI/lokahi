# -*- coding: utf-8 -*-
"""Tests for the dry-run policy simulator (tools/policy_simulator.py).

Standard library only, hermetic: the editorial-desk example manifest signed
with a throwaway key (the test_content_classifier.py harness pattern), an
in-memory throwaway ledger, fixed timestamps. Synthetic, documentation-
shaped secret values only -- never a real credential.

Run: python -m pytest tests/test_policy_simulator.py -q
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import lokahi  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
import policy_simulator  # noqa: E402
from policy_simulator import RecordingExecutor, SimulationDispatchError, simulate  # noqa: E402

NOW = 1_800_000_000.0
DEMO_KEY = b"demo-only-key-not-secret-0123456789"
GENERIC_VALUE = "sk-test-value-12345"
GENERIC_TEXT = f'config: api_key = "{GENERIC_VALUE}"'
JWT_EXAMPLE = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
CLEAN_ARGS = {"submission_id": "S1", "manuscript_text": "story"}


def example_document():
    with open(os.path.join(ROOT, "examples", "editorial-desk.manifest.json"), encoding="utf-8") as f:
        return json.load(f)


def signed_manifest():
    signer = lokahi.Signer(DEMO_KEY)
    return lokahi.Manifest.from_dict(example_document()).sign(signer), signer


def write_signed_manifest(directory):
    manifest, signer = signed_manifest()
    document = manifest.to_dict()
    document["signature"] = manifest.signature
    path = os.path.join(directory, "manifest.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(document, f)
    return path, signer


def demo_gateway(ledger_path=None):
    manifest, signer = signed_manifest()
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, signer, ledger_path=ledger_path,
        default_requester="agent:demo", default_operator="ops:demo",
    )


class TestVerdicts(unittest.TestCase):
    def test_allow_case(self):
        manifest, signer = signed_manifest()
        result = simulate(
            "summarize_submission", dict(CLEAN_ARGS),
            manifest=manifest, signer=signer, now=NOW, content_classifier_mode="advisory",
        )
        self.assertEqual(result.verdict, "compliant")
        self.assertTrue(result.allowed)
        self.assertEqual(result.reasons, ("within_manifest",))
        self.assertFalse(result.dispatched)
        self.assertEqual(result.tool, "summarize_submission")
        self.assertIsNotNone(result.content_classifier)
        self.assertEqual(result.content_classifier["verdict"], "clear")
        self.assertEqual(result.content_classifier["findings"], [])

    def test_forbidden_tool_not_in_manifest(self):
        manifest, signer = signed_manifest()
        result = simulate(
            "drop_all_records", {},
            manifest=manifest, signer=signer, now=NOW, content_classifier_mode="advisory",
        )
        self.assertEqual(result.verdict, "forbidden")
        self.assertFalse(result.allowed)
        self.assertEqual(result.reasons, ("tool_not_in_manifest:drop_all_records",))
        self.assertFalse(result.dispatched)

    def test_content_classifier_escalates_under_advisory_default(self):
        # No mode pinned and no env var: the gateway default is advisory,
        # so a secret-shaped argument escalates a compliant call.
        manifest, signer = signed_manifest()
        with mock.patch.dict(os.environ):
            os.environ.pop("LOKAHI_CONTENT_CLASSIFIER", None)
            os.environ.pop("LOKAHI_CONTENT_MASK", None)
            result = simulate(
                "summarize_submission",
                {"submission_id": "S1", "manuscript_text": GENERIC_TEXT},
                manifest=manifest, signer=signer, now=NOW,
            )
        self.assertEqual(result.verdict, "escalate")
        self.assertFalse(result.allowed)
        self.assertEqual(
            result.reasons,
            ("content_classifier:GENERIC_SECRET_ASSIGNMENT:manuscript_text",),
        )
        self.assertEqual(result.content_classifier["verdict"], "escalate")
        self.assertEqual(
            result.content_classifier["findings"],
            [{"type": "GENERIC_SECRET_ASSIGNMENT", "arg_path": "manuscript_text", "score_milli": 1000}],
        )
        self.assertFalse(result.dispatched)
        # The matched secret text itself never reaches the result.
        self.assertNotIn(GENERIC_VALUE, json.dumps(result.to_dict(), sort_keys=True))

    def test_non_dict_arguments_get_gateway_malformed_verdict(self):
        manifest, signer = signed_manifest()
        result = simulate(
            "summarize_submission", ["story"],
            manifest=manifest, signer=signer, now=NOW,
        )
        self.assertEqual(result.verdict, "forbidden")
        self.assertEqual(result.reasons, ("malformed_arguments",))
        self.assertFalse(result.dispatched)

    def test_identical_policy_override_still_verifies(self):
        manifest, signer = signed_manifest()
        result = simulate(
            "summarize_submission", dict(CLEAN_ARGS),
            manifest=manifest, signer=signer, policy=example_document()["tools"], now=NOW,
        )
        self.assertEqual(result.verdict, "compliant")
        self.assertFalse(result.dispatched)


class TestNoDispatchNoWrites(unittest.TestCase):
    def test_recording_executor_is_never_called(self):
        tripwire = RecordingExecutor()
        with self.assertRaises(SimulationDispatchError):
            tripwire.dispatch({"jsonrpc": "2.0", "method": "tools/call"})
        self.assertEqual(len(tripwire.calls), 1)

        executor = RecordingExecutor()
        manifest, signer = signed_manifest()
        result = simulate(
            "summarize_submission", dict(CLEAN_ARGS),
            manifest=manifest, signer=signer, now=NOW, executor=executor,
        )
        # An ALLOW simulation would have dispatched had the seam been wired:
        # it returned normally, the tripwire stayed silent, nothing recorded.
        self.assertEqual(result.verdict, "compliant")
        self.assertEqual(executor.calls, [])
        self.assertEqual(result.executor_calls, ())
        self.assertFalse(result.dispatched)

    def test_caller_arguments_are_not_mutated(self):
        manifest, signer = signed_manifest()
        args = {"submission_id": "S1", "manuscript_text": {"note": GENERIC_TEXT, "tags": ["a"]}}
        before = copy.deepcopy(args)
        result = simulate(
            "summarize_submission", args,
            manifest=manifest, signer=signer, now=NOW, content_classifier_mode="advisory",
        )
        self.assertEqual(result.verdict, "escalate")
        self.assertEqual(args, before)

    def test_masking_env_does_not_mutate_caller_arguments(self):
        # Masking is opt-in via env and operates on the evaluated copy only.
        manifest, signer = signed_manifest()
        args = {"submission_id": "S1", "manuscript_text": f"auth {JWT_EXAMPLE} end"}
        before = copy.deepcopy(args)
        with mock.patch.dict(os.environ, {"LOKAHI_CONTENT_MASK": "on"}):
            result = simulate(
                "summarize_submission", args,
                manifest=manifest, signer=signer, now=NOW, content_classifier_mode="enforce",
            )
        self.assertEqual(args, before)
        self.assertEqual(result.verdict, "compliant")  # masked JWT no longer tightens
        self.assertIn("masked", result.content_classifier)
        self.assertNotIn(JWT_EXAMPLE, json.dumps(result.to_dict(), sort_keys=True))

    def test_no_files_created_or_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path, signer = write_signed_manifest(tmp)
            key_path = os.path.join(tmp, "manifest.key")
            with open(key_path, "wb") as f:
                f.write(DEMO_KEY)
            policy_path = os.path.join(tmp, "policy.json")
            with open(policy_path, "w", encoding="utf-8") as f:
                json.dump({"tools": example_document()["tools"]}, f)

            def snapshot():
                return {
                    name: open(os.path.join(tmp, name), "rb").read()
                    for name in sorted(os.listdir(tmp))
                }

            before = snapshot()
            result = simulate(
                "summarize_submission", dict(CLEAN_ARGS),
                manifest=manifest_path, signer=signer, policy=policy_path, now=NOW,
            )
            self.assertEqual(result.verdict, "compliant")
            self.assertEqual(snapshot(), before)
            self.assertNotIn(".lokahi-ledger.jsonl", os.listdir(tmp))
            self.assertFalse(any("ledger" in name for name in os.listdir(tmp)))

    def test_gateway_factory_with_ledger_path_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            gateway = demo_gateway(ledger_path=ledger_path)
            with self.assertRaises(ValueError):
                simulate(
                    "summarize_submission", dict(CLEAN_ARGS),
                    gateway_factory=lambda: gateway, now=NOW,
                )
            self.assertFalse(os.path.exists(ledger_path))

    def test_gateway_factory_in_memory_is_accepted(self):
        result = simulate(
            "summarize_submission", dict(CLEAN_ARGS),
            gateway_factory=demo_gateway, now=NOW, content_classifier_mode=None,
        )
        self.assertEqual(result.verdict, "compliant")
        self.assertFalse(result.dispatched)


class TestCli(unittest.TestCase):
    def run_cli(self, argv, tmp):
        manifest_path, _signer = write_signed_manifest(tmp)
        key_path = os.path.join(tmp, "manifest.key")
        with open(key_path, "wb") as f:
            f.write(DEMO_KEY)
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env.pop("LOKAHI_CONTENT_CLASSIFIER", None)
        env.pop("LOKAHI_CONTENT_MASK", None)
        env.pop("LOKAHI_MANIFEST_KEY", None)
        full = [sys.executable, "-m", "tools.policy_simulator", *argv(manifest_path, key_path)]
        return subprocess.run(
            full, cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
        )

    def test_cli_allow_prints_verdict_json_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(
                lambda m, k: [
                    "--manifest", m, "--key-file", k, "--now", str(NOW),
                    "--tool", "summarize_submission", "--args", json.dumps(CLEAN_ARGS),
                ],
                tmp,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["verdict"], "compliant")
        self.assertEqual(out["reasons"], ["within_manifest"])
        self.assertEqual(out["tool"], "summarize_submission")
        self.assertFalse(out["dispatched"])

    def test_cli_forbidden_verdict_is_still_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(
                lambda m, k: [
                    "--manifest", m, "--key-file", k, "--now", str(NOW),
                    "--tool", "drop_all_records", "--args", "{}",
                ],
                tmp,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = json.loads(proc.stdout)
        self.assertEqual(out["verdict"], "forbidden")
        self.assertEqual(out["reasons"], ["tool_not_in_manifest:drop_all_records"])
        self.assertFalse(out["dispatched"])

    def test_cli_malformed_args_json_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(
                lambda m, k: [
                    "--manifest", m, "--key-file", k,
                    "--tool", "summarize_submission", "--args", "{not json",
                ],
                tmp,
            )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout.strip(), "")
        self.assertIn("--args", proc.stderr)

    def test_cli_non_object_args_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(
                lambda m, k: [
                    "--manifest", m, "--key-file", k,
                    "--tool", "summarize_submission", "--args", '["story"]',
                ],
                tmp,
            )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout.strip(), "")

    def test_cli_without_key_or_draft_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            proc = self.run_cli(
                lambda m, k: ["--manifest", m, "--tool", "summarize_submission"],
                tmp,
            )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("--key-file", proc.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
