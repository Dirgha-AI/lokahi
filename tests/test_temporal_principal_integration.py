# -*- coding: utf-8 -*-
"""Per-principal windows over the real HTTP gateway (WP-A2).

Real RSA keys generated in the test, a real loopback JWKS endpoint, and the
real ``tools/mcp_stdio_proxy.py`` HTTP server in a subprocess: 40 distinct
OAuth subjects hit one gateway and each gets its own window while the
manifest-wide cap keeps applying. The ledger the server writes is verified
offline with ``tools/verify_ledger.py``.

Run: python3 -m pytest tests/test_temporal_principal_integration.py
"""
from __future__ import annotations

import base64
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

from lokahi import Manifest, Signer  # noqa: E402

try:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa

    HAVE_CRYPTO = True
except ImportError:  # pragma: no cover - cryptography is installed in CI
    HAVE_CRYPTO = False

KEY = b"temporal-principal-integration-key"
ISSUER = "https://idp.example/realms/swarm"
AUDIENCE = "https://lokahi.example/mcp"
KID = "wp-a2-key-1"

PER_AGENT = {
    "window_seconds": 86400,
    "tools": ["read_meter"],
    "max_calls": 200,
    "principal_scope": "per_agent",
    "principal_max_calls": 3,
}
AGGREGATE = {**PER_AGENT, "max_calls": 5}
RESERVED = {
    "window_seconds": 86400,
    "tools": ["read_meter"],
    "amount_arg": "amount_usd",
    "amount_cap": 100,
    "on_exceed": "refuse",
    "reservation": {"per_call_cap": 30, "ttl_seconds": 60},
}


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


def _manifest(sequence: dict) -> Manifest:
    manifest = Manifest(
        node="wp-a2-node",
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 50},
        expires="2030-01-01T00:00:00Z",
        steward="wp-a2-steward",
        approval_window_seconds=60,
        tools={
            "read_meter": {"class": "read", "stores_in": ["IN-DL"],
                           "args": {"meter_id": "meter_id", "amount_usd": ""}},
        },
        sequence=dict(sequence),
    )
    manifest.sign(Signer(KEY))
    return manifest


def _receipt(body: dict) -> dict:
    """The Lokahi receipt: MCP result envelope on allow and on in-band deny."""
    return (body.get("result") or {}).get("_meta", {}).get("lokahi", {})


def _reasons(body: dict) -> list[str]:
    if "error" in body:
        return list(body["error"]["data"]["reasons"])
    return list(_receipt(body).get("reasons", []))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _tools_call(msg_id=1, amount=None) -> dict:
    arguments = {"meter_id": "M-1"}
    if amount is not None:
        arguments["amount_usd"] = amount
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": "read_meter", "arguments": arguments},
    }


def _post_retry(port: int, payload: dict, token: str, attempts: int = 6):
    """The threading HTTP server keeps a backlog of 5, so a burst can reset."""
    for attempt in range(attempts):
        try:
            return _post(port, payload, token)
        except (ConnectionResetError, urllib.error.URLError):
            if attempt == attempts - 1:
                raise
            time.sleep(0.05)


def _post(port: int, payload: dict, token: str):
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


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

    def __init__(self, tmpdir: str, sequence: dict, *, jwks_url: str) -> None:
        manifest = _manifest(sequence)
        manifest_path = os.path.join(tmpdir, "manifest.json")
        key_path = os.path.join(tmpdir, "manifest.key")
        with open(manifest_path, "w", encoding="utf-8") as handle:
            json.dump({**manifest.to_dict(), "signature": manifest.signature}, handle)
        with open(key_path, "wb") as handle:
            handle.write(KEY)
        self.ledger_path = os.path.join(tmpdir, "ledger.jsonl")
        self.port = _free_port()
        self.proc = subprocess.Popen(
            [
                sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
                "--manifest", manifest_path, "--key-file", key_path,
                "--ledger", self.ledger_path,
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

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5)


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class TestPerPrincipalWindowsOverHttp(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.mkdtemp(prefix="wp-a2-http-")
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.jwks = _JWKSServer(_jwk(cls.rsa_key.public_key()))
        cls.now = int(time.time())

    @classmethod
    def tearDownClass(cls):
        cls.jwks.close()
        shutil.rmtree(cls.tmpdir, ignore_errors=True)

    def _proxy(self, sequence: dict, name: str) -> _Proxy:
        tmpdir = os.path.join(self.tmpdir, name)
        os.makedirs(tmpdir, exist_ok=True)
        proxy = _Proxy(tmpdir, sequence, jwks_url=self.jwks.url)
        self.addCleanup(proxy.close)
        return proxy

    def _token(self, subject: str) -> str:
        return _sign_rs256(self.rsa_key, {
            "iss": ISSUER, "aud": AUDIENCE, "sub": subject,
            "client_id": "team:swarm-ops", "exp": self.now + 300,
            "nbf": self.now - 5,
        })

    def test_forty_subjects_each_get_their_own_window(self):
        proxy = self._proxy(PER_AGENT, "forty")
        subjects = [f"user:member-{i}" for i in range(40)]
        for index, subject in enumerate(subjects):
            for turn in range(3):
                status, body = _post(proxy.port, _tools_call(index * 10 + turn), self._token(subject))
                self.assertEqual(status, 200, body)
                self.assertTrue(body.get("result"), body)
        denied_status, denied = _post(proxy.port, _tools_call(999), self._token(subjects[0]))
        self.assertEqual(denied_status, 200)  # MCP envelope carries the refusal
        self.assertTrue(denied["result"]["isError"], denied)
        reasons = _reasons(denied)
        self.assertTrue(any(r.startswith("sequence_principal_calls_exceeded") for r in reasons),
                        reasons)
        # A fresh subject is still admitted: the cap is per subject.
        status, body = _post(proxy.port, _tools_call(1000), self._token("user:member-40"))
        self.assertEqual(status, 200, body)
        self.assertTrue(body.get("result"), body)

        entries = proxy.ledger_entries()
        compliant = [e for e in entries if e.get("verdict") == "compliant"]
        self.assertEqual(len(compliant), 121)
        self.assertEqual(len({e["principal"] for e in compliant}), 41)
        self.assertEqual(sorted(e["principal"] for e in compliant).count("user:member-0"), 3)
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "tools", "verify_ledger.py"),
             "--ledger", proxy.ledger_path, "--json"],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_manifest_aggregate_cap_still_applies_over_http(self):
        proxy = self._proxy(AGGREGATE, "aggregate")
        for turn in range(3):
            status, body = _post(proxy.port, _tools_call(turn), self._token("user:alice"))
            self.assertEqual(status, 200, body)
            self.assertTrue(body.get("result"), body)
        for turn in range(2):
            status, body = _post(proxy.port, _tools_call(10 + turn), self._token("user:bob"))
            self.assertEqual(status, 200, body)
            self.assertTrue(body.get("result"), body)
        status, denied = _post(proxy.port, _tools_call(20), self._token("user:carol"))
        self.assertEqual(status, 200)
        self.assertTrue(denied["result"]["isError"], denied)
        reasons = _reasons(denied)
        self.assertTrue(any(r.startswith("sequence_calls_exceeded:5>=5") for r in reasons), reasons)

    def test_concurrent_calls_cannot_overshoot_the_window(self):
        proxy = self._proxy(RESERVED, "concurrent")
        token = self._token("user:alice")
        barrier = threading.Barrier(20)
        results = []
        results_lock = threading.Lock()

        def worker(index):
            barrier.wait()
            status, body = _post_retry(proxy.port, _tools_call(index, amount=20), token)
            with results_lock:
                results.append((status, body))

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        self.assertEqual(len(results), 20)
        allowed = [
            body for _, body in results
            if not (body.get("result") or {}).get("isError", False)
        ]
        self.assertGreaterEqual(len(allowed), 1)
        entries = [e for e in proxy.ledger_entries() if e.get("verdict") == "compliant"]
        executed = [
            e["sequence"]["executed"]["amount_usd"]
            for e in entries if isinstance(e.get("sequence"), dict)
        ]
        self.assertLessEqual(sum(executed), 100)
        self.assertEqual(sum(executed), len(allowed) * 20)
        self.assertTrue(all(e["sequence"].get("reservation") for e in entries))

    def test_reservation_is_ledgered_and_settled(self):
        proxy = self._proxy(RESERVED, "reserved")
        status, first = _post(proxy.port, _tools_call(1, amount=20), self._token("user:alice"))
        self.assertEqual(status, 200, first)
        sequence = first["result"]["_meta"]["lokahi"]["sequence"]
        self.assertTrue(sequence["reservation"].startswith("res-"), sequence)
        entry = proxy.ledger_entries()[-1]
        self.assertEqual(entry["sequence"]["reservation"], sequence["reservation"])
        # Settled with the ledgered actual: 20 spent, not 20 plus a 30 hold.
        status, second = _post(proxy.port, _tools_call(2, amount=80), self._token("user:alice"))
        self.assertEqual(status, 200, second)
        self.assertTrue(second.get("result"), second)
        self.assertEqual(
            second["result"]["_meta"]["lokahi"]["sequence"]["used_before"]["amount_usd"], 20.0
        )


    def test_concurrent_requests_above_per_call_cap_cannot_overspend(self):
        proxy = self._proxy(RESERVED, "concurrent_gt_cap")
        token = self._token("user:alice")
        barrier, results, lock = threading.Barrier(8), [], threading.Lock()
        def worker(idx):
            barrier.wait()
            status, body = _post_retry(proxy.port, _tools_call(idx, amount=60), token)
            with lock:
                results.append((status, body))
        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        allowed = [b for _, b in results if not (b.get("result") or {}).get("isError", False)]
        self.assertEqual(len(allowed), 1)
        entries = [e for e in proxy.ledger_entries() if e.get("verdict") == "compliant"]
        self.assertEqual(sum(e["sequence"]["executed"]["amount_usd"] for e in entries), 60.0)


if __name__ == "__main__":
    unittest.main()
