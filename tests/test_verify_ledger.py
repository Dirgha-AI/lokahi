# -*- coding: utf-8 -*-
"""Tests for the standalone offline ledger verifier (tools/verify_ledger.py).

Standard library only, hermetic: a real ledger built through the Ledger
API in a temp directory, fixed timestamps. The Ed25519 cases reuse the
repo's existing verifier (lokahi_consent, the `cryptography` extra) and
skip unless that extra is installed.

Run: python -m pytest tests/test_verify_ledger.py -q
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import lokahi  # noqa: E402
import verify_ledger  # noqa: E402

NOW = 1_800_000_000.0
CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None


def make_entries(count=3):
    """A real ledger through the Ledger API (append_event), fixed ts."""
    ledger = lokahi.Ledger()
    for i in range(count):
        ledger.append_event("compliant", ["within_manifest"], "node:test", ts=NOW + i)
    assert ledger.verify() == (True, count)
    return [dict(e) for e in ledger.entries]


def ledger_from(entries):
    ledger = lokahi.Ledger()
    ledger.entries = [dict(e) for e in entries]
    return ledger


def write_ledger(directory, entries, name="ledger.jsonl"):
    """JSONL in the gateway's append_ledger_line shape: one sorted object per line."""
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    return path


def run_cli(argv):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "tools.verify_ledger", *argv],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


class TestChainVerdicts(unittest.TestCase):
    def test_valid_chain_human_and_json_exit_0(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(3))
            human = run_cli(["--ledger", path])
            self.assertEqual(human.returncode, 0, human.stderr)
            self.assertIn("3 entries", human.stdout)
            self.assertIn("valid", human.stdout)

            as_json = run_cli(["--ledger", path, "--json"])
            self.assertEqual(as_json.returncode, 0, as_json.stderr)
            report = json.loads(as_json.stdout)
            self.assertTrue(report["valid"])
            self.assertEqual(report["entries"], 3)
            self.assertIsNone(report["first_bad_line"])
            self.assertIsNone(report["reason"])
            self.assertEqual(report["signatures"], "not_requested")

    def test_agrees_with_ledger_verify_on_valid_and_tampered(self):
        entries = make_entries(3)
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, entries)
            report = verify_ledger.verify_ledger_file(path)
            self.assertTrue(report["valid"])
            self.assertEqual(ledger_from(entries).verify(), (True, 3))

            # Tamper entry 2 (index 1) without rehashing: both must blame it.
            tampered = [dict(e) for e in entries]
            tampered[1]["verdict"] = "forbidden"
            path2 = write_ledger(tmp, tampered, "tampered.jsonl")
            report2 = verify_ledger.verify_ledger_file(path2)
            self.assertFalse(report2["valid"])
            self.assertEqual(report2["first_bad_line"], 2)
            self.assertEqual(report2["reason"], "hash-mismatch")
            self.assertEqual(ledger_from(tampered).verify(), (False, 1))

    def test_tamper_entry2_field_is_hash_mismatch_line2(self):
        entries = make_entries(3)
        entries[1]["node"] = "node:evil"
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(["--ledger", write_ledger(tmp, entries), "--json"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["valid"])
        self.assertEqual(report["reason"], "hash-mismatch")
        self.assertEqual(report["first_bad_line"], 2)
        self.assertEqual(report["entries"], 3)

    def test_deleted_middle_entry_is_chain_break(self):
        entries = make_entries(3)
        holed = [entries[0], entries[2]]
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, holed)
            report = verify_ledger.verify_ledger_file(path)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "chain-break")
            self.assertEqual(report["first_bad_line"], 2)
            # Ledger.verify blames the same (0-based) position, and
            # from_entries refuses the holed chain outright.
            self.assertEqual(ledger_from(holed).verify(), (False, 1))
            with self.assertRaises(ValueError):
                lokahi.Ledger.from_entries(holed)

    def test_truncated_last_line_is_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(3))
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
            lines[-1] = lines[-1][:20]  # mid-object cut, no newline needed
            with open(path, "w", encoding="utf-8") as f:
                f.writelines(lines)
            proc = run_cli(["--ledger", path, "--json"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["reason"], "malformed-json")
        self.assertEqual(report["first_bad_line"], 3)

    def test_garbage_file_is_malformed_json_line1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "garbage.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("not json at all\nsecond garbage line\n")
            proc = run_cli(["--ledger", path, "--json"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertFalse(report["valid"])
        self.assertEqual(report["reason"], "malformed-json")
        self.assertEqual(report["first_bad_line"], 1)

    def test_missing_fields_line(self):
        entries = make_entries(3)
        del entries[1]["hash"]
        with tempfile.TemporaryDirectory() as tmp:
            proc = run_cli(["--ledger", write_ledger(tmp, entries), "--json"])
        self.assertEqual(proc.returncode, 1, proc.stderr)
        report = json.loads(proc.stdout)
        self.assertEqual(report["reason"], "missing-fields")
        self.assertEqual(report["first_bad_line"], 2)

    def test_missing_file_exit_2_human_and_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = os.path.join(tmp, "nope.jsonl")
            human = run_cli(["--ledger", missing])
            self.assertEqual(human.returncode, 2)  # inconclusive: no evidence
            self.assertIn("unreadable", human.stdout + human.stderr)
            as_json = run_cli(["--ledger", missing, "--json"])
            self.assertEqual(as_json.returncode, 2)
            report = json.loads(as_json.stdout)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "unreadable")
            self.assertEqual(report["entries"], 0)

    def test_empty_file_is_valid_zero_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "empty.jsonl")
            with open(path, "w", encoding="utf-8"):
                pass
            human = run_cli(["--ledger", path])
            self.assertEqual(human.returncode, 0, human.stderr)
            as_json = run_cli(["--ledger", path, "--json"])
            self.assertEqual(as_json.returncode, 0, as_json.stderr)
            report = json.loads(as_json.stdout)
            self.assertTrue(report["valid"])
            self.assertEqual(report["entries"], 0)
            self.assertIsNone(report["first_bad_line"])

    def test_blank_lines_are_skipped_with_physical_line_numbers(self):
        entries = make_entries(2)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "blanky.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n")
                f.write(json.dumps(entries[0], sort_keys=True) + "\n")
                f.write("   \n")
                f.write(json.dumps(entries[1], sort_keys=True) + "\n")
            report = verify_ledger.verify_ledger_file(path)
            self.assertTrue(report["valid"], report)
            self.assertEqual(report["entries"], 2)

    def test_read_only_content_and_mtime_pinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(3))
            with open(path, "rb") as f:
                before_bytes = f.read()
            before_mtime = os.stat(path).st_mtime_ns
            for argv in (["--ledger", path], ["--ledger", path, "--json"]):
                proc = run_cli(argv)
                self.assertEqual(proc.returncode, 0, proc.stderr)
            with open(path, "rb") as f:
                self.assertEqual(f.read(), before_bytes)
            self.assertEqual(os.stat(path).st_mtime_ns, before_mtime)


class TestUsage(unittest.TestCase):
    def test_missing_ledger_argument_exit_3(self):
        proc = run_cli([])
        self.assertEqual(proc.returncode, 3)

    def test_bad_key_file_exit_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(1))
            key_path = os.path.join(tmp, "bad.key")
            with open(key_path, "w", encoding="utf-8") as f:
                f.write("not-a-key\n")
            proc = run_cli(["--ledger", path, "--key", key_path])
            self.assertEqual(proc.returncode, 3)
            as_json = run_cli(["--ledger", path, "--key", key_path, "--json"])
            self.assertEqual(as_json.returncode, 3)
            self.assertEqual(json.loads(as_json.stdout)["reason"], "bad-key")

    def test_missing_key_file_exit_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(1))
            proc = run_cli(["--ledger", path, "--key", os.path.join(tmp, "nope.key")])
            self.assertEqual(proc.returncode, 3)


def signed_entries(signer, count=3):
    """Chain entries carrying a signature seated inside the entry hash.

    Signature over canonical(entry without hash/signature); hash then
    seals the entry including the signature, so Ledger.verify() still
    agrees on the signed fixture.
    """
    from lokahi import CANON_PY, GENESIS, canonical, digest

    entries = []
    prev = GENESIS
    for i in range(count):
        body = {
            "seq": i, "ts": int(NOW + i), "node": "node:test", "kind": "event",
            "verdict": "compliant", "reasons": ["within_manifest"], "extra": {}, "prev": prev,
        }
        entry = dict(body)
        entry["signature"] = signer.sign(canonical(body))
        entry["hash"] = digest(CANON_PY, entry)
        entries.append(entry)
        prev = entry["hash"]
    return entries


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestSignatures(unittest.TestCase):
    def setUp(self):
        from lokahi_consent import Ed25519Signer

        self.signer = Ed25519Signer.generate()
        self.other = Ed25519Signer.generate()
        self.entries = signed_entries(self.signer)

    def _key_file(self, tmp, signer, form="hex", name="signer.pub"):
        path = os.path.join(tmp, name)
        text = signer.public_bytes().hex()
        if form == "prefixed":
            text = "ed25519pub:" + text
        with open(path, "w", encoding="ascii") as f:
            f.write(text + "\n")
        return path

    def test_signed_fixture_agrees_with_ledger_verify(self):
        self.assertEqual(ledger_from(self.entries).verify(), (True, 3))

    def test_valid_signature_passes_with_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, self.entries)
            for form in ("hex", "prefixed"):
                proc = run_cli(["--ledger", path, "--key", self._key_file(tmp, self.signer, form), "--json"])
                self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
                report = json.loads(proc.stdout)
                self.assertTrue(report["valid"])
                self.assertEqual(report["signatures"], "checked")
                self.assertEqual(report["signatures_checked"], 3)

    def test_wrong_key_is_signature_invalid_line1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, self.entries)
            proc = run_cli(["--ledger", path, "--key", self._key_file(tmp, self.other), "--json"])
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "signature-invalid")
            self.assertEqual(report["first_bad_line"], 1)

    def test_unsigned_entries_fail_closed_when_key_supplied(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(2))
            proc = run_cli(["--ledger", path, "--key", self._key_file(tmp, self.signer), "--json"])
            self.assertEqual(proc.returncode, 1, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertEqual(report["reason"], "signature-invalid")
            self.assertEqual(report["first_bad_line"], 1)


@unittest.skipIf(CRYPTOGRAPHY_AVAILABLE, "cryptography extra installed; verifier exists")
class TestSignaturesWithoutVerifier(unittest.TestCase):
    def test_key_without_verifier_says_not_checked_and_is_inconclusive(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, make_entries(2))
            key_path = os.path.join(tmp, "signer.pub")
            with open(key_path, "w", encoding="ascii") as f:
                f.write("ab" * 32 + "\n")
            proc = run_cli(["--ledger", path, "--key", key_path])
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertIn("signatures NOT checked: no verifier available", proc.stdout)
            as_json = run_cli(["--ledger", path, "--key", key_path, "--json"])
            report = json.loads(as_json.stdout)
            self.assertEqual(report["signatures"], "not_checked_no_verifier")
            self.assertEqual(report["note"], "signatures NOT checked: no verifier available")


if __name__ == "__main__":
    unittest.main(verbosity=2)
