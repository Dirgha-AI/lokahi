# -*- coding: utf-8 -*-
"""Tests for opt-in Ed25519 ledger signing (ux17).

Signing lives at the Ledger layer: ``Ledger._seal`` (tools/lokahi.py) signs
each entry over ``canonical(entry minus hash minus signature)`` before the
hash is computed, so the gateway's ``_record``, the relay's post-dispatch
records and kill-switch/fail-secure events on the same ledger are all
sealed through the one choke point. These tests pin:

* the unsigned default is byte-identical in shape (no ``signature`` key,
  hash recomputes exactly as before this feature);
* signed entries pass ``Ledger.verify()``, the ``tools.verify_ledger``
  library check with ``signatures="checked"``, and the verifier CLI with
  ``--key``; a wrong key is ``signature-invalid`` and a tampered signed
  entry is a ``hash-mismatch`` at the same line ``Ledger.verify()`` blames;
* key-loading forms (``ed25519:<seed>``, bare hex seed, PEM private key,
  key-file path) mirror the verifier's accepted forms;
* set-but-unusable signing config (invalid key, missing ``cryptography``
  extra) is a startup ``GatewayConfigError`` — never silently unsigned —
  and no ledger entry is written.

Standard library only, hermetic: the editorial-desk example manifest
signed with a throwaway HMAC key (the test_content_classifier.py harness
pattern), fixed timestamps, throwaway Ed25519 seeds only -- never a real
credential. Ed25519 cases skip unless the ``cryptography`` extra is
installed (the missing-extra case itself is simulated by patching the
availability flag, so it runs either way).

Run: python -m pytest tests/test_ledger_signing.py -q
"""
import hashlib
import importlib.util
import io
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

import ledger_signing  # noqa: E402
import lokahi  # noqa: E402
import lokahi_receipt_compat  # noqa: E402
import mcp_relay  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
import policy_simulator  # noqa: E402
import verify_ledger  # noqa: E402

NOW = 1_800_000_000.0
DEMO_KEY = b"demo-only-key-not-secret-0123456789"
ENV_VAR = ledger_signing.ENV_VAR
CRYPTOGRAPHY_AVAILABLE = importlib.util.find_spec("cryptography") is not None

SEED = bytes(range(32))  # throwaway test seed, never a real credential
SEED_HEX = SEED.hex()


def demo_gateway(ledger_signer=None, ledger_path=None, ledger=None, env_sign_key=None):
    """Editorial-desk gateway; signing env popped unless `env_sign_key` given.

    The manifest signer is the throwaway HMAC key, independent of any
    ledger signer under test.
    """
    with open(os.path.join(ROOT, "examples", "editorial-desk.manifest.json"), encoding="utf-8") as f:
        document = json.load(f)
    signer = lokahi.Signer(DEMO_KEY)
    manifest = lokahi.Manifest.from_dict(document).sign(signer)
    kwargs = {
        "ledger_path": ledger_path,
        "ledger_signer": ledger_signer,
        "content_classifier_mode": "advisory",
        "default_requester": "agent:demo",
        "default_operator": "ops:demo",
    }
    if ledger is not None:
        kwargs["ledger"] = ledger
        kwargs["ledger_path"] = None
    with mock.patch.dict(os.environ):
        os.environ.pop(ENV_VAR, None)
        os.environ.pop("LOKAHI_CONTENT_MASK", None)
        if env_sign_key is not None:
            os.environ[ENV_VAR] = env_sign_key
        return mcp_stdio_proxy.LokahiMCPGateway(manifest, signer, **kwargs)


def clean_call(msg_id=1):
    return {
        "jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
        "params": {"name": "summarize_submission",
                   "arguments": {"submission_id": "S1", "manuscript_text": "story"}},
    }


def write_ledger(directory, entries, name="ledger.jsonl"):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as f:
        for entry in entries:
            f.write(json.dumps(entry, sort_keys=True) + "\n")
    return path


def read_entries(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def run_verify_cli(argv):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "tools.verify_ledger", *argv],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


def checked_report(path, signer):
    from lokahi_consent import Ed25519Verifier

    verifier = Ed25519Verifier.from_public_bytes(signer.public_bytes())
    return verify_ledger.verify_ledger_file(
        path, verifier=verifier, signatures=verify_ledger.SIGNATURES_CHECKED,
    )


def write_pub_key(directory, signer, name="signer.pub"):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="ascii") as f:
        f.write(signer.public_bytes().hex() + "\n")
    return path


def write_seed_file(directory, text, name="ledger-sign.key"):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="ascii") as f:
        f.write(text + "\n")
    return path


class TestUnsignedDefault(unittest.TestCase):
    """No signer configured: entries byte-identical in shape to before."""

    def test_ledger_without_signer_is_byte_identical_shape(self):
        ledger = lokahi.Ledger()
        entry = ledger.append_event("compliant", ["within_manifest"], "node:test", ts=NOW)
        self.assertNotIn("signature", entry)
        self.assertEqual(
            set(entry),
            {"seq", "ts", "node", "kind", "verdict", "reasons", "extra", "prev", "hash"},
        )
        body = {k: v for k, v in entry.items() if k != "hash"}
        self.assertEqual(entry["hash"], lokahi.digest(lokahi.CANON_PY, body))
        self.assertEqual(hashlib.sha256(lokahi.canonical(body)).hexdigest(), entry["hash"])
        self.assertEqual(ledger.verify(), (True, 1))

    def test_gateway_without_sign_key_records_unsigned(self):
        gw = demo_gateway()
        self.assertIsNone(gw.ledger_signer)
        self.assertIsNone(gw.ledger.signer)
        res = gw.intercept(clean_call(), now=NOW)
        self.assertTrue(res.get("allowed"), res)
        self.assertNotIn("signature", gw.ledger.entries[-1])
        self.assertEqual(gw.ledger.verify(), (True, 1))

    def test_relay_record_unsigned_by_default(self):
        gw = demo_gateway()
        relay = mcp_relay.McpRelay(
            gw, [sys.executable, "-c", "pass"],
            agent_in=io.BytesIO(b""), agent_out=io.BytesIO(), error_out=io.StringIO(),
        )
        relay._record_response(
            tool="summarize_submission", action_digest="ab" * 32, request_id=1,
            mode="advisory",
            findings=[{"type": "GENERIC_SECRET_ASSIGNMENT", "arg_path": "x", "score_milli": 1000}],
            masked_record=[], result_subtree={"text": "story"},
        )
        self.assertNotIn("signature", gw.ledger.entries[-1])
        self.assertEqual(gw.ledger.verify(), (True, 1))


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestSignEntryUnit(unittest.TestCase):
    def setUp(self):
        from lokahi_consent import Ed25519Signer

        self.signer = Ed25519Signer.from_private_bytes(SEED)

    def test_sign_entry_strips_hash_and_signature_and_verifies(self):
        body = {"seq": 0, "ts": int(NOW), "node": "node:test", "prev": lokahi.GENESIS}
        entry = dict(body, hash="deadbeef", signature="cafe")
        sig = ledger_signing.sign_entry(entry, self.signer)
        self.assertEqual(sig, ledger_signing.sign_entry(body, self.signer))
        self.assertTrue(self.signer.verify(lokahi.canonical(body), sig))
        self.assertEqual(len(sig), 128)

    def test_ledger_seal_signature_equals_sign_entry(self):
        # Ed25519 is deterministic: Ledger._seal's inlined payload must
        # produce byte-identical signatures to ledger_signing.sign_entry.
        ledger = lokahi.Ledger(signer=self.signer)
        entry = ledger.append_event("compliant", ["within_manifest"], "node:test", ts=NOW)
        self.assertEqual(entry["signature"], ledger_signing.sign_entry(entry, self.signer))


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestSignedLedger(unittest.TestCase):
    def setUp(self):
        from lokahi_consent import Ed25519Signer

        self.signer = Ed25519Signer.from_private_bytes(SEED)
        self.other = Ed25519Signer.generate()
        ledger = lokahi.Ledger(signer=self.signer)
        for i in range(3):
            ledger.append_event("compliant", ["within_manifest"], "node:test", ts=NOW + i)
        self.entries = [dict(e) for e in ledger.entries]
        self.ledger = ledger

    def test_signed_entries_pass_ledger_verify(self):
        self.assertEqual(self.ledger.verify(), (True, 3))
        for entry in self.entries:
            self.assertIn("signature", entry)
            self.assertEqual(len(entry["signature"]), 128)

    def test_signed_entries_pass_library_and_cli_checked(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, self.entries)
            report = checked_report(path, self.signer)
            self.assertTrue(report["valid"], report)
            self.assertEqual(report["signatures_checked"], 3)

            proc = run_verify_cli(["--ledger", path, "--key", write_pub_key(tmp, self.signer), "--json"])
            self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
            cli_report = json.loads(proc.stdout)
            self.assertTrue(cli_report["valid"])
            self.assertEqual(cli_report["signatures"], "checked")
            self.assertEqual(cli_report["signatures_checked"], 3)

    def test_wrong_key_is_signature_invalid_line1(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, self.entries)
            report = checked_report(path, self.other)
            self.assertFalse(report["valid"])
            self.assertEqual(report["reason"], "signature-invalid")
            self.assertEqual(report["first_bad_line"], 1)

            proc = run_verify_cli(["--ledger", path, "--key", write_pub_key(tmp, self.other), "--json"])
            self.assertEqual(proc.returncode, 1, proc.stderr)
            self.assertEqual(json.loads(proc.stdout)["reason"], "signature-invalid")

    def test_tampered_signed_entry_is_hash_mismatch_line2(self):
        tampered = [dict(e) for e in self.entries]
        tampered[1]["verdict"] = "forbidden"
        with tempfile.TemporaryDirectory() as tmp:
            path = write_ledger(tmp, tampered)
            report = verify_ledger.verify_ledger_file(path)
        self.assertFalse(report["valid"])
        self.assertEqual(report["reason"], "hash-mismatch")
        self.assertEqual(report["first_bad_line"], 2)
        rebuilt = lokahi.Ledger()
        rebuilt.entries = tampered
        self.assertEqual(rebuilt.verify(), (False, 1))


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestKeyLoading(unittest.TestCase):
    def setUp(self):
        from lokahi_consent import Ed25519Signer

        self.pub = Ed25519Signer.from_private_bytes(SEED).public_bytes()

    def _pem_private(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey.from_private_bytes(SEED).private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii")

    def test_signer_from_text_forms(self):
        for text in (f"ed25519:{SEED_HEX}", SEED_HEX, self._pem_private()):
            signer = ledger_signing.signer_from_text(text)
            self.assertEqual(signer.public_bytes(), self.pub, text[:24])

    def test_load_signer_inline_and_path_forms(self):
        self.assertEqual(ledger_signing.load_signer(f"ed25519:{SEED_HEX}").public_bytes(), self.pub)
        self.assertEqual(ledger_signing.load_signer(SEED_HEX).public_bytes(), self.pub)
        with tempfile.TemporaryDirectory() as tmp:
            for content in (f"ed25519:{SEED_HEX}", SEED_HEX, self._pem_private()):
                path = write_seed_file(tmp, content)
                self.assertEqual(ledger_signing.load_signer(path).public_bytes(), self.pub)

    def test_public_only_and_garbage_forms_rejected(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        pub_pem = Ed25519PrivateKey.from_private_bytes(SEED).public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        for bad in ("not-a-key", f"ed25519pub:{self.pub.hex()}", pub_pem, "ab" * 16, ""):
            with self.assertRaises(ValueError, msg=bad[:24]):
                ledger_signing.signer_from_text(bad)

    def test_load_signer_missing_path_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(OSError):
                ledger_signing.load_signer(os.path.join(tmp, "nope.key"))


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestGatewayWiring(unittest.TestCase):
    def setUp(self):
        from lokahi_consent import Ed25519Signer

        self.signer = Ed25519Signer.from_private_bytes(SEED)

    def test_explicit_ledger_signer_signs_record_entries(self):
        gw = demo_gateway(ledger_signer=self.signer)
        self.assertIs(gw.ledger_signer, self.signer)
        res = gw.intercept(clean_call(), now=NOW)
        self.assertTrue(res.get("allowed"), res)
        entry = gw.ledger.entries[-1]
        self.assertIn("signature", entry)
        self.assertEqual(entry["signature"], ledger_signing.sign_entry(entry, self.signer))
        self.assertEqual(gw.ledger.verify(), (True, 1))
        with tempfile.TemporaryDirectory() as tmp:
            report = checked_report(write_ledger(tmp, gw.ledger.entries), self.signer)
        self.assertTrue(report["valid"], report)

    def test_env_inline_and_path_sign(self):
        for env_value in (f"ed25519:{SEED_HEX}", SEED_HEX):
            gw = demo_gateway(env_sign_key=env_value)
            self.assertEqual(gw.ledger_signer.public_bytes(), self.signer.public_bytes())
        with tempfile.TemporaryDirectory() as tmp:
            gw = demo_gateway(env_sign_key=write_seed_file(tmp, f"ed25519:{SEED_HEX}"))
            self.assertEqual(gw.ledger_signer.public_bytes(), self.signer.public_bytes())
            res = gw.intercept(clean_call(), now=NOW)
            self.assertTrue(res.get("allowed"), res)
            self.assertIn("signature", gw.ledger.entries[-1])

    def test_explicit_signer_wins_over_env(self):
        from lokahi_consent import Ed25519Signer

        other = Ed25519Signer.generate()
        gw = demo_gateway(ledger_signer=other, env_sign_key=f"ed25519:{SEED_HEX}")
        self.assertIs(gw.ledger_signer, other)

    def test_conflicting_supplied_ledger_signer_refuses(self):
        supplied = lokahi.Ledger(signer=self.signer)
        with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
            demo_gateway(ledger=supplied, env_sign_key="ed25519:" + "22" * 32)

    def test_supplied_signed_ledger_adopted_without_env(self):
        supplied = lokahi.Ledger(signer=self.signer)
        gw = demo_gateway(ledger=supplied)
        self.assertIs(gw.ledger_signer, self.signer)
        gw.intercept(clean_call(), now=NOW)
        self.assertIn("signature", supplied.entries[-1])

    def test_invalid_key_file_refuses_startup_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            bad_key = write_seed_file(tmp, "not-a-key")
            with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
                demo_gateway(ledger_path=ledger_path, env_sign_key=bad_key)
            self.assertFalse(os.path.exists(ledger_path))

    def test_missing_key_path_refuses_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
                demo_gateway(env_sign_key=os.path.join(tmp, "nope.key"))

    def test_relay_records_signed_when_gateway_signs(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            gw = demo_gateway(ledger_signer=self.signer, ledger_path=ledger_path)
            relay = mcp_relay.McpRelay(
                gw, [sys.executable, "-c", "pass"],
                agent_in=io.BytesIO(b""), agent_out=io.BytesIO(), error_out=io.StringIO(),
            )
            relay._record_response(
                tool="summarize_submission", action_digest="ab" * 32, request_id=1,
                mode="advisory",
                findings=[{"type": "GENERIC_SECRET_ASSIGNMENT", "arg_path": "x", "score_milli": 1000}],
                masked_record=[], result_subtree={"text": "story"},
            )
            entry = gw.ledger.entries[-1]
            self.assertIn("signature", entry)
            self.assertEqual(gw.ledger.verify(), (True, 1))
            persisted = read_entries(ledger_path)
            self.assertIn("signature", persisted[-1])
            report = checked_report(ledger_path, self.signer)
            self.assertTrue(report["valid"], report)

    def test_rehydrated_unsigned_prefix_then_signed_appends(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            unsigned = lokahi.Ledger()
            unsigned.append_event("compliant", ["within_manifest"], "node:test", ts=NOW)
            write_ledger(tmp, unsigned.entries)
            gw = demo_gateway(ledger_path=ledger_path, env_sign_key=f"ed25519:{SEED_HEX}")
            res = gw.intercept(clean_call(), now=NOW)
            self.assertTrue(res.get("allowed"), res)

            entries = read_entries(ledger_path)
            self.assertEqual(len(entries), 2)
            self.assertNotIn("signature", entries[0])
            self.assertIn("signature", entries[1])
            self.assertEqual(lokahi.Ledger.from_jsonl(ledger_path).verify(), (True, 2))
            # Chain-only verification passes on the mixed chain; --key
            # verification fails closed on the unsigned prefix (line 1).
            self.assertTrue(verify_ledger.verify_ledger_file(ledger_path)["valid"])
            report = checked_report(ledger_path, self.signer)
            self.assertEqual((report["valid"], report["reason"], report["first_bad_line"]),
                             (False, "signature-invalid", 1))


class TestMissingCryptography(unittest.TestCase):
    """Env-set signing without the cryptography extra must fail loud.

    Simulated by patching the availability flag in lokahi_receipt_compat
    (the module ledger_signing delegates key parsing to), so this runs
    whether or not the host actually has the extra installed.
    """

    def test_signer_from_text_raises_without_cryptography(self):
        with mock.patch.object(lokahi_receipt_compat, "_CRYPTOGRAPHY_AVAILABLE", False):
            with self.assertRaises(ValueError):
                ledger_signing.signer_from_text(f"ed25519:{SEED_HEX}")

    def test_gateway_refuses_startup_without_cryptography(self):
        with mock.patch.object(lokahi_receipt_compat, "_CRYPTOGRAPHY_AVAILABLE", False):
            with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
                demo_gateway(env_sign_key=f"ed25519:{SEED_HEX}")


@unittest.skipUnless(CRYPTOGRAPHY_AVAILABLE, "cryptography extra not installed")
class TestSimulatorUnchanged(unittest.TestCase):
    def test_factory_with_ledger_path_still_refused_when_signing(self):
        with tempfile.TemporaryDirectory() as tmp:
            holder = {}

            def factory():
                gw = demo_gateway(
                    ledger_path=os.path.join(tmp, "ledger.jsonl"),
                    env_sign_key=f"ed25519:{SEED_HEX}",
                )
                holder["gw"] = gw
                return gw

            with self.assertRaises(ValueError) as ctx:
                policy_simulator.simulate(
                    "summarize_submission", {"submission_id": "S1", "manuscript_text": "story"},
                    gateway_factory=factory, now=NOW,
                )
            self.assertIn("ledger_path", str(ctx.exception))
            # The refusal is positional, not signing-related: the factory
            # gateway really was signing-configured when refused.
            self.assertIsNotNone(holder["gw"].ledger_signer)


if __name__ == "__main__":
    unittest.main(verbosity=2)
