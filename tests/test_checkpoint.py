# -*- coding: utf-8 -*-
"""T-322: signed checkpoint anchoring against ledger tail truncation.

Run: python -m pytest tests/test_checkpoint.py
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import GENESIS, Action, Decision, Ledger, Manifest, Signer, digest  # noqa: E402
from lokahi_checkpoint import (  # noqa: E402
    build_checkpoint,
    verify_checkpoint,
    write_checkpoint,
)

KEY = b"checkpoint-manifest-key-000000000"
NOW = 1_800_000_000.0
NODE = "checkpoint-node"


def make_manifest(signer: Signer) -> Manifest:
    return Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:checkpoint.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer)


def make_entries(manifest: Manifest, count: int = 4) -> list[dict]:
    ledger = Ledger()
    for index in range(count):
        action = Action(
            requester="agent:mcp-client",
            tool="read_meter",
            features=["meter_id"],
            jurisdiction="IN-DL",
            requester_operator="org:local-operator",
            purpose="mcp:read_meter",
        )
        ledger.append(
            Decision("compliant", ["within_manifest"]), action, manifest, ts=NOW + index
        )
    return ledger.entries


def rehash_chain(entries: list[dict]) -> list[dict]:
    """Attacker rewrite: fix prev links and recompute every hash after an edit."""
    out = copy.deepcopy(entries)
    prev = GENESIS
    for entry in out:
        entry["prev"] = prev
        body = {k: v for k, v in entry.items() if k != "hash"}
        entry["hash"] = digest(int(entry.get("canon", 1)), body)
        prev = entry["hash"]
    return out


class TestCheckpoint(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)
        self.entries = make_entries(self.manifest)

    def checkpoint(self, signer=None, entries=None, **kw) -> dict:
        kw.setdefault("ts", NOW)
        return build_checkpoint(
            self.entries if entries is None else entries,
            NODE,
            self.signer if signer is None else signer,
            **kw,
        )

    def test_current_checkpoint_verifies(self):
        cp = self.checkpoint()
        self.assertEqual(cp["seq"], 3)
        self.assertEqual(cp["head_hash"], self.entries[-1]["hash"])
        self.assertEqual(cp["signature_algorithm"], "hmac-sha256")
        report = verify_checkpoint(cp, self.entries, key=KEY.decode())
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.status, "current")
        self.assertIn("CHECKPOINT VERIFIED (current at seq 3)", report.render())

    def test_stale_checkpoint_is_valid_to_its_seq(self):
        cp = self.checkpoint(entries=self.entries[:2], ts=NOW)
        self.assertEqual(cp["seq"], 1)
        report = verify_checkpoint(cp, self.entries, key=KEY.decode())
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.status, "stale")
        self.assertIn("(stale:", report.render())

    def test_tail_truncation_detected(self):
        cp = self.checkpoint()
        truncated = copy.deepcopy(self.entries[:-2])  # last two entries cut
        # The truncated prefix is internally a perfectly valid chain...
        from lokahi import Ledger as _Ledger

        probe = _Ledger()
        probe.entries = copy.deepcopy(truncated)
        self.assertTrue(probe.verify()[0])
        # ...which is exactly why the anchor exists.
        report = verify_checkpoint(cp, truncated, key=KEY.decode())
        self.assertFalse(report.ok)
        self.assertEqual(report.status, "truncated")
        self.assertIn("TRUNCATED", report.render())

    def test_rehashed_rewrite_detected_as_head_mismatch(self):
        cp = self.checkpoint(entries=self.entries[:3], ts=NOW)  # anchors seq 2
        rewritten = copy.deepcopy(self.entries)
        rewritten[2]["verdict"] = "forbidden"  # erase an approval on paper
        rewritten = rehash_chain(rewritten)  # attacker fixes the whole chain
        report = verify_checkpoint(cp, rewritten, key=KEY.decode())
        self.assertFalse(report.ok)
        self.assertEqual(report.status, "head_mismatch")
        self.assertIn("HEAD MISMATCH", report.render())

    def test_reorder_detected(self):
        cp = self.checkpoint()
        reordered = copy.deepcopy(self.entries)
        reordered[1], reordered[2] = reordered[2], reordered[1]
        report = verify_checkpoint(cp, reordered, key=KEY.decode())
        self.assertFalse(report.ok)
        failed = [c["check"] for c in report.checks if not c["passed"]]
        self.assertTrue({"chain sequence", "chain link", "entry hashes"} & set(failed))

    def test_checkpoint_tamper_detected(self):
        cp = self.checkpoint()
        tampered = copy.deepcopy(cp)
        tampered["head_hash"] = "0" * 64
        report = verify_checkpoint(tampered, self.entries, key=KEY.decode())
        self.assertFalse(report.ok)
        failed = [c["check"] for c in report.checks if not c["passed"]]
        self.assertIn("checkpoint signature", failed)

        tampered_seq = copy.deepcopy(cp)
        tampered_seq["seq"] = 1
        tampered_seq["entry_count"] = 2  # keep fields mutually consistent
        report2 = verify_checkpoint(tampered_seq, self.entries, key=KEY.decode())
        self.assertFalse(report2.ok)
        self.assertIn("checkpoint signature", [c["check"] for c in report2.checks if not c["passed"]])

    def test_unsigned_checkpoint_coverage_is_explicit(self):
        cp = build_checkpoint(self.entries, NODE, None, ts=NOW)
        with_key = verify_checkpoint(cp, self.entries, key=KEY.decode())
        self.assertFalse(with_key.ok)  # a key was demanded but no signature exists
        without_key = verify_checkpoint(cp, self.entries)
        self.assertTrue(without_key.ok, without_key.render())
        self.assertIn("unsigned checkpoint", without_key.render())

    def test_signed_checkpoint_without_key_reports_coverage(self):
        cp = self.checkpoint()
        report = verify_checkpoint(cp, self.entries)  # no key supplied
        self.assertTrue(report.ok, report.render())
        self.assertIn("checkpoint coverage", [c["check"] for c in report.checks])

    def test_wrong_key_fails_signature(self):
        cp = self.checkpoint()
        report = verify_checkpoint(cp, self.entries, key="attacker-key-000000000000")
        self.assertFalse(report.ok)
        self.assertIn("checkpoint signature", [c["check"] for c in report.checks if not c["passed"]])

    def test_genesis_checkpoint_over_empty_ledger(self):
        cp = build_checkpoint([], NODE, self.signer, ts=NOW)
        self.assertEqual((cp["seq"], cp["head_hash"]), (-1, GENESIS))
        report = verify_checkpoint(cp, [], key=KEY.decode())
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.status, "current")

    def test_build_rejects_sliced_or_foreign_entries(self):
        with self.assertRaises(ValueError):
            build_checkpoint(self.entries[1:], NODE, self.signer)
        foreign = copy.deepcopy(self.entries)
        foreign[0]["node"] = "someone-else"
        with self.assertRaises(ValueError):
            build_checkpoint(foreign, NODE, self.signer)

    def test_verify_is_read_only(self):
        cp = self.checkpoint()
        entries_before = json.dumps(self.entries, sort_keys=True)
        cp_before = json.dumps(cp, sort_keys=True)
        verify_checkpoint(cp, self.entries, key=KEY.decode())
        self.assertEqual(json.dumps(self.entries, sort_keys=True), entries_before)
        self.assertEqual(json.dumps(cp, sort_keys=True), cp_before)

    def test_ed25519_signed_checkpoint(self):
        try:
            from lokahi_consent import Ed25519Signer
        except ImportError:
            self.skipTest("cryptography package not available")
        signer = Ed25519Signer.generate()
        cp = build_checkpoint(self.entries, NODE, signer, ts=NOW)
        self.assertEqual(cp["signature_algorithm"], "ed25519")
        key_text = "ed25519pub:" + signer.public_bytes().hex()
        report = verify_checkpoint(cp, self.entries, key=key_text)
        self.assertTrue(report.ok, report.render())


class TestCheckpointCli(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)
        self.entries = make_entries(self.manifest)

    def test_cli_create_verify_and_truncation_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w", encoding="utf-8") as f:
                for entry in self.entries:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
            anchor_dir = os.path.join(tmp, "anchor")
            os.makedirs(anchor_dir)
            cp_path = os.path.join(anchor_dir, "checkpoint.json")
            key_path = os.path.join(tmp, "checkpoint.key")
            with open(key_path, "w", encoding="ascii") as f:
                f.write(KEY.decode())

            script = os.path.join(ROOT, "tools", "lokahi_checkpoint.py")
            r = subprocess.run(
                [sys.executable, script, "create", "--ledger", ledger_path,
                 "--node", NODE, "--out", cp_path, "--sign-key", key_path, "--ts", str(int(NOW))],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("signed checkpoint at seq 3", r.stdout)

            r = subprocess.run(
                [sys.executable, script, "verify", cp_path, "--ledger", ledger_path,
                 "--key-file", key_path],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("CHECKPOINT VERIFIED", r.stdout)

            # Truncate the ledger file's tail and re-verify: exit 1, TRUNCATED.
            with open(ledger_path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines[:2]) + "\n")
            r = subprocess.run(
                [sys.executable, script, "verify", cp_path, "--ledger", ledger_path,
                 "--key-file", key_path],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("TRUNCATED", r.stdout)

    def test_cli_warns_when_checkpoint_written_into_ledger_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w", encoding="utf-8") as f:
                for entry in self.entries:
                    f.write(json.dumps(entry, sort_keys=True) + "\n")
            cp_path = os.path.join(tmp, "checkpoint.json")
            script = os.path.join(ROOT, "tools", "lokahi_checkpoint.py")
            r = subprocess.run(
                [sys.executable, script, "create", "--ledger", ledger_path,
                 "--node", NODE, "--out", cp_path],
                cwd=ROOT, capture_output=True, text=True, timeout=120,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("outside that directory", r.stderr)


if __name__ == "__main__":
    unittest.main()
