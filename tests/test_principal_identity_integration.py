# -*- coding: utf-8 -*-
"""Verified principal identity integration tests (WP-A1).

Real RSA keys generated in the test, a real loopback JWKS endpoint and the
real ``tools/mcp_stdio_proxy.py`` HTTP server spawned as a subprocess: no
mocked verifier and no injected JWKS object. The ledger the server writes is
verified offline with ``tools/verify_ledger.py``.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_principal as principal_mod  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import HttpTransportError, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - cryptography is installed in CI
    HAVE_CRYPTO = False

KEY = b"principal-identity-manifest-key-000"
ISSUER = "https://idp.example/realms/water"
AUDIENCE = "https://lokahi.example/mcp"
KID = "wp-a1-key-1"
STATIC_TOKEN = "wp-a1-static-bearer-token"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _jwk(public_key) -> dict:
    numbers = public_key.public_numbers()
    n = numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")
    e = numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")
    return {"kty": "RSA", "kid": KID, "use": "sig", "alg": "RS256",
            "n": _b64url(n), "e": _b64url(e)}


def _sign_rs256(private_key, claims: dict) -> str:
    head = _b64url(json.dumps({"alg": "RS256", "typ": "JWT", "kid": KID},
                              separators=(",", ":")).encode("utf-8"))
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{head}.{payload}".encode("ascii")
    signature = private_key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{payload}.{_b64url(signature)}"


def _unsigned_token(claims: dict) -> str:
    head = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    payload = _b64url(json.dumps(claims, separators=(",", ":")).encode("utf-8"))
    return f"{head}.{payload}."


def _manifest() -> Manifest:
    manifest = Manifest(
        node="wp-a1-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="wp-a1-steward",
        tools={
            "read_meter": {"class": "read", "stores_in": ["IN-DL"],
                           "args": {"meter_id": "meter_id"}},
            "cut_valve": {"class": "irreversible", "stores_in": ["IN-DL"],
                          "args": {"valve_id": "valve_id"}},
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(_manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore())


def _manifest_doc() -> dict:
    manifest = _manifest()
    doc = dict(manifest.to_dict())
    doc["signature"] = manifest.signature
    return doc


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _tools_call(msg_id=1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}},
    }


def _post(port: int, payload: dict, token=None, headers=None):
    request_headers = {"Content-Type": "application/json"}
    if token is not None:
        request_headers["Authorization"] = f"Bearer {token}"
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers=request_headers,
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


class _JWKSServer:
    def __init__(self, jwk_doc: dict) -> None:
        document = json.dumps({"keys": [jwk_doc]}).encode("utf-8")

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):  # noqa: N802
                if self.path != "/.well-known/jwks.json":
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(document)))
                self.end_headers()
                self.wfile.write(document)

            def log_message(self, *args):
                return

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/.well-known/jwks.json"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class _Proxy:
    """Real mcp_stdio_proxy.py HTTP server in a subprocess."""

    def __init__(self, tmpdir: str, *, jwks_url: str) -> None:
        manifest_path = os.path.join(tmpdir, "manifest.json")
        key_path = os.path.join(tmpdir, "manifest.key")
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump(_manifest_doc(), handle)
        with open(key_path, "wb") as handle:
            handle.write(KEY)
        self.ledger_path = os.path.join(tmpdir, "ledger.jsonl")
        self.decision_log_path = os.path.join(tmpdir, "decisions.ndjson")
        self.port = _free_port()
        self.proc = subprocess.Popen(
            [
                sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
                "--manifest", manifest_path, "--key-file", key_path,
                "--ledger", self.ledger_path,
                "--decision-log-path", self.decision_log_path,
                "--http-listen", f"127.0.0.1:{self.port}",
                "--oauth-issuer", ISSUER, "--oauth-audience", AUDIENCE,
                "--oauth-jwks", jwks_url, "--oauth-alg", "RS256",
            ],
            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.proc.poll() is not None:
                raise RuntimeError(f"proxy exited early: {self.proc.stderr.read()[-800:]}")
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/health", timeout=1
                ) as response:
                    if response.status == 200:
                        return
            except Exception:  # noqa: BLE001
                time.sleep(0.05)
        self.close()
        raise RuntimeError("proxy did not start")

    def ledger_entries(self) -> list[dict]:
        if not os.path.exists(self.ledger_path):
            return []
        with open(self.ledger_path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def decision_records(self) -> list[dict]:
        if not os.path.exists(self.decision_log_path):
            return []
        with open(self.decision_log_path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestVerifiedPrincipalIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="wp-a1-")
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwks = _JWKSServer(_jwk(cls.rsa_key.public_key()))
        cls.proxy = _Proxy(cls.tmpdir, jwks_url=cls.jwks.url)
        cls.now = int(time.time())

    @classmethod
    def tearDownClass(cls):
        cls.proxy.close()
        cls.jwks.close()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _token(self, subject: str, **over) -> str:
        claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": subject,
                  "client_id": "team:water-ops", "exp": self.now + 300,
                  "nbf": self.now - 5}
        claims.update(over)
        return _sign_rs256(self.rsa_key, claims)

    def test_five_distinct_subjects_are_isolated(self):
        subjects = [f"user:member-{i}" for i in range(1, 6)]
        start = len(self.proxy.ledger_entries())
        for index, subject in enumerate(subjects, start=1):
            status, body = _post(self.proxy.port, _tools_call(index), token=self._token(subject))
            self.assertEqual(status, 200, body)
            receipt = body["result"]["_meta"]["lokahi"]
            self.assertEqual(receipt["principal_id"], subject)
        entries = self.proxy.ledger_entries()[start:]
        self.assertEqual([e.get("principal") for e in entries], subjects)
        # The legacy consumer identity is unchanged: the OAuth client id still
        # drives tool ACLs and the requester field.
        self.assertEqual({e["requester"] for e in entries}, {"consumer:team:water-ops"})
        self.assertEqual(len({e["principal"] for e in entries}), 5)
        records = [r for r in self.proxy.decision_records() if r["action"] == "read_meter"]
        self.assertEqual([r["principal"] for r in records[-5:]], subjects)

    def test_spoofed_principal_header_is_ignored(self):
        start = len(self.proxy.ledger_entries())
        status, body = _post(
            self.proxy.port, _tools_call(), token=self._token("user:alice"),
            headers={"x-dirgha-principal": "agent:admin"},
        )
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"]["_meta"]["lokahi"]["principal_id"], "user:alice")
        (entry,) = self.proxy.ledger_entries()[start:]
        self.assertEqual(entry["principal"], "user:alice")
        self.assertEqual(entry["requester"], "consumer:team:water-ops")
        self.assertNotIn("agent:admin", json.dumps(entry))

    def test_invalid_tokens_are_401_and_not_ledgered(self):
        before = len(self.proxy.ledger_entries())
        bad_tokens = {
            "alg_none": _unsigned_token({"iss": ISSUER, "aud": AUDIENCE, "sub": "user:alice",
                                         "exp": self.now + 300}),
            "wrong_aud": self._token("user:alice", aud="https://other.example"),
            "expired": self._token("user:alice", exp=self.now - 3600),
            "wrong_iss": self._token("user:alice", iss="https://evil.example"),
        }
        for label, token in bad_tokens.items():
            with self.subTest(label=label):
                status, body = _post(self.proxy.port, _tools_call(), token=token)
                self.assertEqual(status, 401, body)
                self.assertEqual(body.get("error"), "unauthorized")
        self.assertEqual(len(self.proxy.ledger_entries()), before)

    def test_ledger_verifies_offline(self):
        status, _ = _post(self.proxy.port, _tools_call(99), token=self._token("user:offline-check"))
        self.assertEqual(status, 200)
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "verify_ledger.py"),
             "--ledger", self.proxy.ledger_path, "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report.get("ok", report.get("valid", True)), report)


class TestTrustedPepHeaderAllowlist(unittest.TestCase):
    def _fingerprint(self) -> str:
        return "bearer:" + hashlib.sha256(STATIC_TOKEN.encode("utf-8")).hexdigest()[:16]

    def _call(self, **handler_kwargs):
        gateway = _gateway()
        handler = make_handler(gateway, bearer_tokens=[STATIC_TOKEN], **handler_kwargs)
        port = _free_port()
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        try:
            status, body = _post(
                port, _tools_call(), token=STATIC_TOKEN,
                headers={"x-dirgha-principal": "agent:admin"},
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        return status, body, gateway.ledger.entries[-1]

    def test_header_ignored_without_allowlist(self):
        status, body, entry = self._call()
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"]["_meta"]["lokahi"]["principal_id"], self._fingerprint())
        self.assertEqual(entry["principal"], self._fingerprint())
        self.assertEqual(entry["requester"], "agent:mcp-client")

    def test_header_accepted_from_allowlisted_peer(self):
        status, body, entry = self._call(trusted_pep_ips=["127.0.0.0/8"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"]["_meta"]["lokahi"]["principal_id"], "agent:admin")
        self.assertEqual(entry["principal"], "agent:admin")

    def test_header_ignored_from_other_peer(self):
        status, body, entry = self._call(trusted_pep_ips=["10.0.0.0/8"])
        self.assertEqual(status, 200, body)
        self.assertEqual(body["result"]["_meta"]["lokahi"]["principal_id"], self._fingerprint())
        self.assertEqual(entry["principal"], self._fingerprint())

    def test_invalid_trusted_pep_ips_refused_at_construction(self):
        with self.assertRaises(HttpTransportError):
            make_handler(_gateway(), trusted_pep_ips=["not-an-address"])
        with self.assertRaises(HttpTransportError):
            make_handler(_gateway(), trusted_pep_ips="127.0.0.1")


class TestPrincipalDerivation(unittest.TestCase):
    def test_oauth_subject_fallback_and_qualification(self):
        principal = principal_mod.from_oauth(
            "user:alice", "team:water-ops", credential_fingerprint="team:water-ops"
        )
        self.assertEqual((principal.id, principal.kind), ("user:alice", "oauth"))
        self.assertEqual(principal.credential_fingerprint, "team:water-ops")
        qualified = principal_mod.from_oauth("user:alice", "team:water-ops",
                                             issuer_prefix=f"{ISSUER}#")
        self.assertEqual(qualified.id, f"{ISSUER}#user:alice")
        self.assertEqual(principal_mod.from_oauth("", "team:water-ops").id, "team:water-ops")
        with self.assertRaises(principal_mod.PrincipalError):
            principal_mod.from_oauth(None, None)
        with self.assertRaises(principal_mod.PrincipalError):
            principal_mod.from_oauth("   ", "")

    def test_bearer_and_other_credential_kinds(self):
        mapped = principal_mod.from_bearer("tok-1", {"tok-1": "agent:bound"})
        self.assertEqual(mapped.id, "agent:bound")
        self.assertEqual(mapped.credential_fingerprint,
                         "bearer:" + hashlib.sha256(b"tok-1").hexdigest()[:16])
        unmapped = principal_mod.from_bearer("tok-2")
        self.assertEqual(unmapped.id, "bearer:" + hashlib.sha256(b"tok-2").hexdigest()[:16])
        self.assertEqual(principal_mod.from_basic("alice").id, "basic:alice")
        spiffe = principal_mod.from_spiffe("spiffe://example.org/ns/a/sa/b", "pep:1")
        self.assertEqual((spiffe.kind, spiffe.id), ("spiffe", "spiffe://example.org/ns/a/sa/b"))
        cert = principal_mod.from_client_cert("agent:cert", "ab" * 32)
        self.assertEqual(cert.credential_fingerprint, "cert:" + ("ab" * 32)[:16])
        self.assertEqual(principal_mod.from_manifest("node-1").id, "node:node-1")

    def test_trusted_header_principal_requires_allowlisted_peer(self):
        headers = {"X-Dirgha-Principal": "agent:admin"}
        networks = principal_mod.parse_trusted_pep_ips(["127.0.0.0/8", "::1"])
        self.assertIsNone(principal_mod.trusted_header_principal(
            headers, peer_ip="127.0.0.1", trusted_pep_ips=()))
        self.assertEqual(principal_mod.trusted_header_principal(
            headers, peer_ip="127.0.0.1", trusted_pep_ips=networks), "agent:admin")
        self.assertIsNone(principal_mod.trusted_header_principal(
            headers, peer_ip="10.1.2.3", trusted_pep_ips=networks))
        self.assertEqual(principal_mod.trusted_header_principal(
            headers, peer_ip="::ffff:127.0.0.1", trusted_pep_ips=networks), "agent:admin")
        self.assertIsNone(principal_mod.trusted_header_principal(
            {"x-dirgha-principal": "bad\nvalue"}, peer_ip="127.0.0.1",
            trusted_pep_ips=networks))


if __name__ == "__main__":
    unittest.main()
