# -*- coding: utf-8 -*-
"""Credential injection broker and Vault/OS-keychain backends (G-39)."""
from __future__ import annotations

import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_vault as vault  # noqa: E402

SECRET = "s3cr3t-value-for-tests"  # secret-scan:allow


class TestStaticAndRedaction(unittest.TestCase):
    def test_inject_replaces_references_and_audits_without_the_secret(self):
        broker = vault.CredentialBroker(
            vault.StaticCredentialBackend({"db/password": SECRET})
        )
        args = {
            "host": "db.internal",
            "password": "cred://db/password",
            "nested": [{"token": "cred://db/password"}],
        }
        resolved, records = broker.inject(args)
        self.assertEqual(resolved["password"], SECRET)
        self.assertEqual(resolved["nested"][0]["token"], SECRET)
        self.assertEqual(args["password"], "cred://db/password")
        self.assertEqual(len(records), 2)
        for record in records:
            self.assertEqual(record["credential"], "db/password")
            self.assertEqual(record["backend"], "static")
            self.assertTrue(record["fingerprint"].startswith("sha256:"))
            self.assertNotIn(SECRET, json.dumps(record))
        self.assertNotIn(SECRET, repr(broker))

    def test_missing_credential_fails_closed(self):
        broker = vault.CredentialBroker(vault.StaticCredentialBackend({}))
        with self.assertRaises(vault.CredentialError) as ctx:
            broker.inject({"password": "cred://none"})
        self.assertEqual(ctx.exception.code, "credential_not_found")
        self.assertNotIn(SECRET, str(ctx.exception))

    def test_embedded_reference_is_refused(self):
        broker = vault.CredentialBroker(vault.StaticCredentialBackend({"k": SECRET}))
        with self.assertRaises(vault.CredentialError) as ctx:
            broker.inject({"url": "https://x/?token=cred://k"})
        self.assertEqual(ctx.exception.code, "credential_ref_embedded")

    def test_leading_hyphen_names_are_refused(self):
        broker = vault.CredentialBroker(vault.StaticCredentialBackend({"--option": SECRET}))
        with self.assertRaises(vault.CredentialError) as ctx:
            broker.inject({"arg": "cred://--option"})
        self.assertEqual(ctx.exception.code, "credential_name_invalid")
        backend = vault.CommandCredentialBackend(["echo"])
        with self.assertRaises(vault.CredentialError):
            backend.resolve("--option")

    def test_inject_traverses_tuples_and_refuses_credential_keys(self):
        broker = vault.CredentialBroker(vault.StaticCredentialBackend({"k": SECRET}))
        resolved, records = broker.inject({"pair": ("cred://k", 2)})
        self.assertEqual(resolved["pair"], (SECRET, 2))
        self.assertEqual(len(records), 1)
        with self.assertRaises(vault.CredentialError) as ctx:
            broker.inject({"cred://k": "value"})
        self.assertEqual(ctx.exception.code, "credential_ref_embedded")

    def test_credential_references_lists_every_reference(self):
        self.assertEqual(
            sorted(vault.credential_references({"a": "cred://one", "b": ["cred://two", 1]})),
            ["one", "two"],
        )
        with self.assertRaises(vault.CredentialError):
            vault.credential_references({"a": "cred://../bad"})

    def test_redact_secrets_removes_values(self):
        text = f"upstream said {SECRET} loudly"
        redacted = vault.redact_secrets(text, [SECRET])
        self.assertNotIn(SECRET, redacted)
        self.assertIn("[REDACTED:" + vault.secret_fingerprint(SECRET) + "]", redacted)


class TestFileAndCommandBackends(unittest.TestCase):
    def setUp(self):
        self.tmp = __import__("tempfile").TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def _write(self, mode):
        path = os.path.join(self.tmp.name, "secrets.json")
        with open(path, "w", encoding="utf-8") as handle:
            json.dump({"api-key": SECRET}, handle)
        os.chmod(path, mode)
        return path

    def test_file_backend_reads_owner_only_file(self):
        path = self._write(0o600)
        broker = vault.CredentialBroker(vault.FileCredentialBackend(path))
        resolved, _ = broker.inject({"key": "cred://api-key"})
        self.assertEqual(resolved["key"], SECRET)

    def test_file_backend_refuses_loose_permissions(self):
        path = self._write(0o644)
        with self.assertRaises(vault.CredentialError) as ctx:
            vault.FileCredentialBackend(path).resolve("api-key")
        self.assertEqual(ctx.exception.code, "credential_file_permissions")

    def test_command_backend_parses_json(self):
        program = "import json,sys; print(json.dumps({'api-key': 'from-command'}))"
        backend = vault.CommandCredentialBackend([sys.executable, "-c", program])
        broker = vault.CredentialBroker(backend)
        resolved, records = broker.inject({"key": "cred://api-key"})
        self.assertEqual(resolved["key"], "from-command")
        self.assertEqual(records[0]["backend"], "command")

    def test_command_backend_nonzero_is_refused(self):
        backend = vault.CommandCredentialBackend([sys.executable, "-c", "raise SystemExit(2)"])
        with self.assertRaises(vault.CredentialError) as ctx:
            vault.CredentialBroker(backend).inject({"key": "cred://api-key"})
        self.assertEqual(ctx.exception.code, "backend_unavailable")


class _VaultHandler(BaseHTTPRequestHandler):
    seen_token = None

    def log_message(self, fmt, *args):  # quiet
        pass

    def do_GET(self):  # noqa: N802
        type(self).seen_token = self.headers.get("X-Vault-Token")
        if self.path == "/v1/secret/data/api-key":
            body = json.dumps({"data": {"data": {"value": SECRET}}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class TestVaultBackend(unittest.TestCase):
    def setUp(self):
        self.tmp = __import__("tempfile").TemporaryDirectory()
        self.token_file = os.path.join(self.tmp.name, "token")
        with open(self.token_file, "w", encoding="utf-8") as handle:
            handle.write("vault-token-not-a-secret")
        os.chmod(self.token_file, 0o600)
        _VaultHandler.seen_token = None
        self.server = HTTPServer(("127.0.0.1", 0), _VaultHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.address = f"http://127.0.0.1:{self.server.server_address[1]}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_vault_kv_v2_read_sends_token_header(self):
        backend = vault.VaultCredentialBackend(self.address, self.token_file)
        broker = vault.CredentialBroker(backend)
        resolved, records = broker.inject({"key": "cred://api-key"})
        self.assertEqual(resolved["key"], SECRET)
        self.assertEqual(_VaultHandler.seen_token, "vault-token-not-a-secret")
        self.assertEqual(records[0]["backend"], "vault")

    def test_vault_missing_secret_is_refused(self):
        backend = vault.VaultCredentialBackend(self.address, self.token_file)
        with self.assertRaises(vault.CredentialError) as ctx:
            backend.resolve("other")
        self.assertEqual(ctx.exception.code, "credential_not_found")

    def test_vault_token_comes_from_file_only(self):
        original = os.environ.get("VAULT_TOKEN")
        os.environ["VAULT_TOKEN"] = "env-token-must-not-be-used"
        try:
            backend = vault.VaultCredentialBackend(self.address, self.token_file)
            backend.resolve("api-key")
            self.assertEqual(_VaultHandler.seen_token, "vault-token-not-a-secret")
        finally:
            if original is None:
                os.environ.pop("VAULT_TOKEN", None)
            else:
                os.environ["VAULT_TOKEN"] = original

    def test_vault_requires_https_except_loopback_and_refuses_redirects(self):
        with self.assertRaises(vault.CredentialError) as ctx:
            vault.VaultCredentialBackend("http://vault.example.com:8200", self.token_file)
        self.assertEqual(ctx.exception.code, "backend_insecure_address")
        with self.assertRaises(vault.CredentialError) as ctx:
            vault.VaultCredentialBackend("https://user:pw@vault.example.com", self.token_file)
        self.assertEqual(ctx.exception.code, "backend_invalid")
        # https address is accepted
        vault.VaultCredentialBackend("https://vault.example.com:8200", self.token_file)
        # redirect response is not followed
        hits = []

        class _StealHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_GET(self):  # noqa: N802
                hits.append(self.path)
                self.send_response(200)
                self.end_headers()
        steal = HTTPServer(("127.0.0.1", 0), _StealHandler)
        threading.Thread(target=steal.serve_forever, daemon=True).start()

        class _RedirectHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass
            def do_GET(self):  # noqa: N802
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{steal.server_address[1]}/steal")
                self.end_headers()
        server = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            backend = vault.VaultCredentialBackend(
                f"http://127.0.0.1:{server.server_address[1]}", self.token_file,
            )
            with self.assertRaises(vault.CredentialError):
                backend.resolve("api-key")
            self.assertEqual(hits, [])
        finally:
            server.shutdown()
            server.server_close()
            steal.shutdown()
            steal.server_close()

    def test_vault_token_file_must_be_owner_only(self):
        os.chmod(self.token_file, 0o644)
        backend = vault.VaultCredentialBackend(self.address, self.token_file)
        with self.assertRaises(vault.CredentialError) as ctx:
            backend.resolve("api-key")
        self.assertEqual(ctx.exception.code, "token_file_permissions")


if __name__ == "__main__":
    unittest.main()
