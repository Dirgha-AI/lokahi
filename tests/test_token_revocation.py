# -*- coding: utf-8 -*-
"""Token/client revocation and HS256 binding policy tests (WP-A4).

Real temp SQLite files, the real CLI, and a real ``mcp_stdio_proxy.py`` HTTP
server subprocess on a loopback socket: no mocks.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import HttpTransportError, build_server  # noqa: E402
from lokahi_oauth import JWTVerifier, OAuthError  # noqa: E402
from lokahi_revocation import RevocationStore, RevocationStoreError  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"revocation-manifest-key-000000000"
ISSUER = "https://idp.example/realms/water"
AUDIENCE = "https://lokahi.example/mcp"
SECRET = b"revocation-hs256-test-secret-0000"
HS256_SECRET_TEXT = SECRET.decode("utf-8")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _make_hs256_jwt(claims: dict, secret: bytes = SECRET) -> str:
    head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps(claims).encode("utf-8"))
    sig = hmac.new(secret, f"{head}.{payload}".encode("ascii"), hashlib.sha256).digest()
    return f"{head}.{payload}.{_b64url(sig)}"


def _manifest() -> Manifest:
    manifest = Manifest(
        node="revocation-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="revocation-steward",
        tools={
            "read_meter": {"class": "read", "stores_in": ["IN-DL"], "args": {"meter_id": "meter_id"}},
            "cut_valve": {"class": "irreversible", "stores_in": ["IN-DL"], "args": {"valve_id": "valve_id"}},
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(_manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore())


def _claims(jti: str = "jti-1", **over) -> dict:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user:alice",
        "client_id": "team:water-ops",
        "jti": jti,
        "exp": now + 300,
        "nbf": now - 5,
    }
    claims.update(over)
    return claims


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


class TestRevocationStore(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="wp-a4-")
        self.db_path = os.path.join(self.tmpdir, "revocation.sqlite")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_jti_and_client_revocation_persist_across_reopen(self):
        store = RevocationStore(self.db_path)
        now = time.time()
        store.revoke_jti("jti-1", now + 300, now=now)
        store.revoke_client("team:bad", now=now)
        self.assertTrue(store.is_jti_revoked("jti-1", now=now))
        self.assertFalse(store.is_jti_revoked("jti-other", now=now))
        self.assertTrue(store.is_client_revoked("team:bad"))
        store.close()
        reopened = RevocationStore(self.db_path)
        self.assertTrue(reopened.is_jti_revoked("jti-1", now=now))
        self.assertTrue(reopened.is_client_revoked("team:bad"))
        self.assertTrue(reopened.unrevoke_jti("jti-1"))
        self.assertFalse(reopened.unrevoke_jti("jti-1"))
        self.assertTrue(reopened.unrevoke_client("team:bad"))
        self.assertFalse(reopened.is_jti_revoked("jti-1", now=now))
        reopened.close()

    def test_expired_jti_rows_are_garbage_collected(self):
        store = RevocationStore(self.db_path)
        now = time.time()
        store.revoke_jti("jti-old", now - 10, now=now - 20)
        store.revoke_jti("jti-live", now + 300, now=now)
        self.assertFalse(store.is_jti_revoked("jti-old", now=now))
        self.assertTrue(store.is_jti_revoked("jti-live", now=now))
        listing = store.list_revoked(now=now)
        self.assertEqual([row["jti"] for row in listing["jti"]], ["jti-live"])
        conn = sqlite3.connect(self.db_path)
        rows = conn.execute("SELECT jti FROM revoked_jti").fetchall()
        conn.close()
        self.assertEqual(rows, [("jti-live",)])
        self.assertEqual(store.gc(now=now), 0)
        store.close()

    def test_refuses_memory_without_explicit_opt_in_and_bad_inputs(self):
        with self.assertRaises(RevocationStoreError):
            RevocationStore(":memory:")
        memory = RevocationStore(":memory:", test_only_memory=True)
        memory.revoke_jti("jti-mem", time.time() + 60)
        self.assertTrue(memory.is_jti_revoked("jti-mem"))
        memory.close()
        with self.assertRaises(RevocationStoreError):
            RevocationStore("   ")
        store = RevocationStore(self.db_path)
        with self.assertRaises(RevocationStoreError):
            store.revoke_jti("", time.time() + 60)
        with self.assertRaises(RevocationStoreError):
            store.revoke_jti("jti-x", 0)
        with self.assertRaises(RevocationStoreError):
            store.revoke_client("")
        store.close()

    def test_cli_revoke_unrevoke_list(self):
        expires = int(time.time()) + 300
        env = {**os.environ, "PYTHONPATH": ROOT}
        def run(*args):
            return subprocess.run(
                [sys.executable, "-m", "tools.lokahi_revocation", "--db", self.db_path, *args],
                cwd=ROOT, capture_output=True, text=True, timeout=60, env=env,
            )
        result = run("revoke", "--jti", "cli-jti", "--expires-at", str(expires), "--client", "cli-client")
        self.assertEqual(result.returncode, 0, result.stderr)
        listing = run("list", "--json")
        self.assertEqual(listing.returncode, 0, listing.stderr)
        data = json.loads(listing.stdout)
        self.assertEqual([row["jti"] for row in data["jti"]], ["cli-jti"])
        self.assertEqual([row["client_id"] for row in data["clients"]], ["cli-client"])
        result = run("unrevoke", "--jti", "cli-jti")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["removed"]["jti"], True)
        self.assertEqual(json.loads(run("list", "--json").stdout)["jti"], [])


class TestVerifierRevocation(unittest.TestCase):
    def test_verifier_refuses_revoked_jti_and_client(self):
        tmpdir = tempfile.mkdtemp(prefix="wp-a4-verify-")
        try:
            store = RevocationStore(os.path.join(tmpdir, "revocation.sqlite"))
            verifier = JWTVerifier(
                issuers=[ISSUER], audience=AUDIENCE, algorithms=["HS256"],
                hs256_secret=SECRET, revocation_store=store,
            )
            token = _make_hs256_jwt(_claims("jti-verify"))
            self.assertEqual(verifier.verify_token(token).subject, "user:alice")
            store.revoke_jti("jti-verify", time.time() + 300)
            with self.assertRaises(OAuthError) as ctx:
                verifier.verify_token(token)
            self.assertEqual(ctx.exception.reason, "token_revoked")
            other = _make_hs256_jwt(_claims("jti-other"))
            store.revoke_client("team:water-ops")
            with self.assertRaises(OAuthError) as ctx:
                verifier.verify_token(other)
            self.assertEqual(ctx.exception.reason, "client_revoked")
            store.close()
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


class TestHS256BindingPolicy(unittest.TestCase):
    def _hs256_verifier(self, **kw) -> JWTVerifier:
        return JWTVerifier(
            issuers=[ISSUER], audience=AUDIENCE, algorithms=["HS256"],
            hs256_secret=SECRET, **kw,
        )

    def test_hs256_refused_on_non_loopback_bind_without_explicit_opt_in(self):
        with self.assertRaises(HttpTransportError):
            build_server(_gateway(), "0.0.0.0", 0, oauth_verifier=self._hs256_verifier())
        server = build_server(
            _gateway(), "0.0.0.0", 0, oauth_verifier=self._hs256_verifier(allow_hs256_insecure=True)
        )
        server.server_close()
        loopback = build_server(_gateway(), "127.0.0.1", 0, oauth_verifier=self._hs256_verifier())
        loopback.server_close()

    def test_rs256_verifier_is_allowed_on_non_loopback_bind(self):
        verifier = JWTVerifier(
            issuers=[ISSUER], audience=AUDIENCE, algorithms=["RS256"],
            jwks_url="http://127.0.0.1:9/.well-known/jwks.json",
        )
        server = build_server(_gateway(), "0.0.0.0", 0, oauth_verifier=verifier)
        server.server_close()


class _Proxy:
    def __init__(self, tmpdir: str, revocation_db: str) -> None:
        manifest_path = os.path.join(tmpdir, "manifest.json")
        key_path = os.path.join(tmpdir, "manifest.key")
        manifest = _manifest()
        doc = dict(manifest.to_dict())
        doc["signature"] = manifest.signature
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(doc, handle)
        with open(key_path, "wb") as handle:
            handle.write(KEY)
        self.port = _free_port()
        self.proc = subprocess.Popen(
            [
                sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
                "--manifest", manifest_path, "--key-file", key_path,
                "--ledger", os.path.join(tmpdir, "ledger.jsonl"),
                "--http-listen", f"127.0.0.1:{self.port}",
                "--oauth-issuer", ISSUER, "--oauth-audience", AUDIENCE,
                "--oauth-alg", "HS256", "--oauth-hs256-secret", HS256_SECRET_TEXT,
                "--revocation-db", revocation_db,
            ],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"proxy exited early: {self.proc.stderr.read()[-800:]}")
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=1) as resp:
                    if resp.status == 200:
                        return
            except Exception:  # noqa: BLE001
                time.sleep(0.05)
        self.close()
        raise RuntimeError("proxy did not start")

    def post(self, token: str):
        payload = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}},
        }
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/mcp",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8")
            try:
                return exc.code, json.loads(raw)
            except ValueError:
                return exc.code, {"raw": raw}

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


class TestRevocationLiveSocket(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="wp-a4-live-")
        self.db_path = os.path.join(self.tmpdir, "revocation.sqlite")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_live_revocation_survives_restart_and_gc_removes_expired_rows(self):
        proxy = _Proxy(self.tmpdir, self.db_path)
        try:
            token = _make_hs256_jwt(_claims("jti-live"))
            status, body = proxy.post(token)
            self.assertEqual(status, 200, body)
            store = RevocationStore(self.db_path)
            store.revoke_jti("jti-live", time.time() + 300)
            status, body = proxy.post(token)
            self.assertEqual(status, 401, body)
            self.assertEqual(body.get("reason"), "token_revoked")
            proxy.close()
            proxy = _Proxy(self.tmpdir, self.db_path)
            status, body = proxy.post(token)
            self.assertEqual(status, 401, body)
            self.assertEqual(body.get("reason"), "token_revoked")
            fresh = _make_hs256_jwt(_claims("jti-fresh"))
            status, _ = proxy.post(fresh)
            self.assertEqual(status, 200)
            store.revoke_client("team:water-ops")
            status, body = proxy.post(fresh)
            self.assertEqual(status, 401, body)
            self.assertEqual(body.get("reason"), "client_revoked")
            store.unrevoke_client("team:water-ops")
            status, _ = proxy.post(fresh)
            self.assertEqual(status, 200)
            expired = _make_hs256_jwt(_claims("jti-expired", exp=int(time.time()) - 3600))
            store.revoke_jti("jti-expired", time.time() - 10)
            status, body = proxy.post(expired)
            self.assertEqual(status, 401, body)
            self.assertEqual(body.get("reason"), "token_expired")
            listing = store.list_revoked()
            self.assertNotIn("jti-expired", [row["jti"] for row in listing["jti"]])
            store.close()
        finally:
            proxy.close()


if __name__ == "__main__":
    unittest.main()
