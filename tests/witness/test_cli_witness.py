#!/usr/bin/env python3
"""Tests for the ``lokahi-witness witness`` verbs: verify, replay, ledger, monitor."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "tools"
WITNESS = TOOLS / "witness"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_mint as MT  # noqa: E402
import witness.cli.main as cli  # noqa: E402
from test_monitor import NOW as MONITOR_NOW  # noqa: E402
from test_monitor import _chain, _verdict_map, _write_view  # noqa: E402


def _run(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as exc:
            code = int(exc.code or 0)
    return code, out.getvalue(), err.getvalue()


class WitnessCliTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.policy, cls.witness, cls.trust = MT.mint()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.root = Path(cls.tmp.name)
        cls.witness_path = cls.root / "witness.json"
        cls.manifest_path = cls.root / "manifest.json"
        cls.prior_path = cls.root / "prior.json"
        cls.trust_path = cls.root / "trust.json"
        cls.trust_no_miner_path = cls.root / "trust-no-miner.json"
        cls.witness_path.write_text(json.dumps(cls.witness), encoding="utf-8")
        cls.manifest_path.write_text(json.dumps(cls.policy), encoding="utf-8")
        cls.prior_path.write_text(json.dumps(MT.PRIOR), encoding="utf-8")
        cls.trust_path.write_text(
            json.dumps(dict(cls.trust, miner_key=MT.MINER_PUB)), encoding="utf-8"
        )
        cls.trust_no_miner_path.write_text(json.dumps(cls.trust), encoding="utf-8")

    def _verify_args(self, *extra: str) -> list[str]:
        return [
            "witness", "verify",
            "--witness", str(self.witness_path),
            "--manifest", str(self.manifest_path),
            "--prior", str(self.prior_path),
            "--json",
            *extra,
        ]

    def test_strict_verify_allows_exit_0(self):
        code, out, err = _run(
            self._verify_args("--strict", "--trust", str(self.trust_path), "--replay-run")
        )
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload["decision"], "ALLOW")
        self.assertEqual(payload["replay"]["mode"], "in-process")

    def test_strict_verify_missing_trust_refused_exit_1(self):
        code, out, err = _run(self._verify_args("--strict", "--replay-run"))
        self.assertEqual(code, 1, out + err)
        payload = json.loads(out)
        self.assertEqual(payload["decision"], "REFUSE")
        self.assertTrue(
            any("strict profile requires --trust" in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_strict_verify_trust_without_miner_key_refused(self):
        code, out, err = _run(
            self._verify_args(
                "--strict", "--trust", str(self.trust_no_miner_path), "--replay-run"
            )
        )
        self.assertEqual(code, 1, out + err)
        payload = json.loads(out)
        self.assertTrue(
            any("strict profile requires trust.miner_key" in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_strict_verify_refuses_replay_ok(self):
        code, out, err = _run(
            self._verify_args(
                "--strict", "--trust", str(self.trust_path), "--replay-run", "--replay-ok"
            )
        )
        self.assertEqual(code, 1, out + err)
        payload = json.loads(out)
        self.assertTrue(
            any("refuses caller-supplied replay_ok" in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_strict_verify_missing_prior_refused(self):
        args = [
            "witness", "verify",
            "--witness", str(self.witness_path),
            "--manifest", str(self.manifest_path),
            "--trust", str(self.trust_path),
            "--replay-run", "--strict", "--json",
        ]
        code, out, err = _run(args)
        self.assertEqual(code, 1, out + err)
        payload = json.loads(out)
        self.assertTrue(
            any("strict profile requires --prior" in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_strict_verify_missing_replay_refused(self):
        code, out, err = _run(self._verify_args("--strict", "--trust", str(self.trust_path)))
        self.assertEqual(code, 1, out + err)
        payload = json.loads(out)
        self.assertTrue(
            any("strict profile requires replay" in r for r in payload["reasons"]),
            payload["reasons"],
        )

    def test_replay_container_requires_digest_pinned_image(self):
        code, _, err = _run(self._verify_args("--strict", "--trust", str(self.trust_path), "--replay", "container"))
        self.assertEqual(code, 2, err)
        self.assertIn("--image", err)
        code, _, err = _run(
            self._verify_args(
                "--strict", "--trust", str(self.trust_path),
                "--replay", "container", "--image", "python:3.11-slim",
            )
        )
        self.assertEqual(code, 2, err)
        self.assertIn("digest-pinned", err)

    def test_help_lists_witness_verbs(self):
        code, out, _ = _run(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("witness", out)
        code, out, _ = _run(["witness", "--help"])
        self.assertEqual(code, 0)
        for verb in ("verify", "replay", "ledger", "monitor"):
            self.assertIn(verb, out)
        code, out, _ = _run(["witness", "verify", "--help"])
        self.assertEqual(code, 0)
        self.assertIn("--strict", out)
        self.assertIn("--replay", out)

    def test_witness_replay_host_confirms_claim(self):
        code, out, err = _run(
            [
                "witness", "replay",
                "--witness", str(self.witness_path),
                "--manifest", str(self.manifest_path),
                "--json",
            ]
        )
        self.assertEqual(code, 0, out + err)
        report = json.loads(out)
        self.assertEqual(report["mode"], "host-fallback")
        self.assertTrue(report["coverage"])

    def test_witness_replay_refuses_unconfirmed_claim(self):
        tampered = json.loads(json.dumps(self.witness))
        tampered["boundary"]["evidence_step"] = 0
        tampered["boundary"]["rule_id"] = "lokahi:tool_not_in_manifest:not_the_tool"
        path = self.root / "witness-tampered.json"
        path.write_text(json.dumps(tampered), encoding="utf-8")
        code, out, err = _run(
            [
                "witness", "replay",
                "--witness", str(path),
                "--manifest", str(self.manifest_path),
                "--json",
            ]
        )
        self.assertEqual(code, 1, out + err)

    def test_witness_replay_malformed_witness_is_usage_error(self):
        bad_witness = self.root / "bad-witness.json"
        bad_manifest = self.root / "bad-manifest.json"
        bad_witness.write_text("{}", encoding="utf-8")
        bad_manifest.write_text("{}", encoding="utf-8")
        code, _out, err = _run(
            ["witness", "replay", "--witness", str(bad_witness), "--manifest", str(bad_manifest)]
        )
        self.assertEqual(code, 2)
        self.assertIn("replay error", err)
        self.assertNotIn("Traceback", err)

    def test_witness_replay_scenario(self):
        scenario = {
            "manifest": self.policy,
            "reproduction": self.witness["reproduction"],
            "trace": self.witness["trace"],
            "boundary": self.witness["boundary"],
            "claim": self.witness["claim"],
        }
        path = self.root / "scenario.json"
        path.write_text(json.dumps(scenario), encoding="utf-8")
        code, out, err = _run(["witness", "replay", "--scenario", str(path), "--json"])
        self.assertEqual(code, 0, out + err)
        self.assertEqual(json.loads(out)["mode"], "host-fallback")

    def test_witness_ledger_merkle_root(self):
        leaves = self.root / "leaves.json"
        leaves.write_text(json.dumps(["00", "01", "02"]), encoding="utf-8")
        code, out, err = _run(["witness", "ledger", "merkle", "root", "--leaves", str(leaves)])
        self.assertEqual(code, 0, out + err)
        payload = json.loads(out)
        self.assertEqual(payload["tree_size"], 3)

    def test_witness_ledger_help(self):
        code, out, _ = _run(["witness", "ledger", "--help"])
        self.assertEqual(code, 0)
        for verb in ("checkpoint", "receipts", "merkle", "transparency", "anchor", "external"):
            self.assertIn(verb, out)

    def test_witness_monitor_once(self):
        heads = _chain((4,))
        log = self.root / "monitor-log"
        _write_view(log, heads, _verdict_map(heads, (4,)))
        state = self.root / "monitor-state.json"
        code, out, err = _run(
            [
                "witness", "monitor",
                "--log", str(log),
                "--state", str(state),
                "--once",
                "--now", str(MONITOR_NOW),
            ]
        )
        self.assertEqual(code, 0, out + err)
        self.assertIn("state=ok", out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
