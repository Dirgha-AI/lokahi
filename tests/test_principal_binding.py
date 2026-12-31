# -*- coding: utf-8 -*-
"""Principal-binding regression tests (SANC-306 / Kimi SW02).

The PEP-principal trust hole: the AuthZEN and planner routes authenticated the
transport (static bearer or OAuth) but evaluated ``subject.id`` from the
request body. Under OAuth the token's ``sub``/``client_id`` was discarded, so
any holder of a valid token could assert any principal (cross-workspace,
privilege confusion). These tests pin the bound behaviour: the evaluated
principal derives from the authenticated transport identity; a body subject
that differs is refused (403 / per-entry decision:false) unless the caller is
an explicitly configured trusted PEP.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_authzen as authzen  # noqa: E402
import lokahi_planner as planner  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import (  # noqa: E402
    HttpTransportError,
    ThreadingHTTPServer,
    make_handler,
)
from lokahi_oauth import JWTVerifier  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"principal-binding-manifest-key-0000"
TOKEN = "principal-binding-bearer-token"
SECRET = b"principal-binding-oauth-secret-000"
ISSUER = "https://idp.example/realms/water"
AUDIENCE = "https://lokahi.example/mcp"

PLANNER_IR = {
    "version": "1.0",
    "rules": [
        {
            "id": "allow-eu-read",
            "effect": "permit",
            "principal": {"role": "reader"},
            "action": {"name": "read_meter"},
            "resource": {"type": "Meter"},
            "condition": {"eq": {"args.region": "eu"}},
        }
    ],
}


def _manifest() -> Manifest:
    manifest = Manifest(
        node="principal-binding-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="principal-binding-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            },
            "cut_valve": {
                "class": "irreversible",
                "stores_in": ["IN-DL"],
                "args": {"valve_id": "valve_id"},
            },
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


class _ACL:
    def __init__(self):
        self.seen = []
        self.denied = {"agent:denied"}

    def may_invoke(self, consumer, tool):
        self.seen.append((consumer, tool))
        return consumer not in self.denied, "consumer_not_allowed"


def _gateway(*, tool_acl=None) -> LokahiMCPGateway:
    return LokahiMCPGateway(
        _manifest(),
        Signer(KEY),
        approvers={},
        approval_store=ApprovalStore(),
        tool_acl=tool_acl,
    )


def _payload(*, subject_id="user:alice", tool="read_meter", arguments=None) -> dict:
    return {
        "subject": {"type": "workload", "id": subject_id},
        "action": {"name": tool, "properties": arguments or {"meter_id": "M-1"}},
        "resource": {"type": "tool", "id": tool, "properties": {"synthetic": True}},
        "context": {"source": "principal-binding-test"},
    }


def _b64url(chunk: bytes) -> str:
    return base64.urlsafe_b64encode(chunk).rstrip(b"=").decode("ascii")


def _make_jwt(claims: dict, secret: bytes = SECRET) -> str:
    head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    sig = hmac.new(secret, f"{head}.{payload}".encode(), hashlib.sha256).digest()
    return f"{head}.{payload}.{_b64url(sig)}"


def _verifier() -> JWTVerifier:
    return JWTVerifier(
        issuers=[ISSUER],
        audience=AUDIENCE,
        algorithms=["HS256"],
        hs256_secret=SECRET,
    )


def _oauth_claims(**over) -> dict:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user:alice",
        "client_id": "team:water-ops",
        "exp": now + 300,
        "nbf": now - 5,
    }
    claims.update(over)
    return claims


def _token_fingerprint(token: str) -> str:
    return "bearer:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


class _Server:
    def __init__(self, gateway, **kwargs):
        self.gateway = gateway
        self.handler = make_handler(gateway, **kwargs)
        self.port = self._free_port()
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), self.handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.05)

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def post(self, path, payload, *, token=TOKEN, request_id=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if request_id is not None:
            headers["X-Request-ID"] = request_id
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class TestOAuthPrincipalBinding(unittest.TestCase):
    def setUp(self):
        self.acl = _ACL()
        self.gateway = _gateway(tool_acl=self.acl)
        self.server = _Server(self.gateway, oauth_verifier=_verifier())
        self.token = _make_jwt(_oauth_claims())

    def tearDown(self):
        self.server.close()

    def test_body_subject_cannot_escalate_privilege(self):
        # The token authenticates user:alice (client team:water-ops). Asserting
        # agent:admin in the body must not reach the ACL or the gateway.
        status, body, headers = self.server.post(
            authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
            token=self.token, request_id="corr-escalate",
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "principal_mismatch")
        self.assertEqual(body["authenticated"], "user:alice")
        self.assertEqual(body["asserted"], "agent:admin")
        self.assertEqual(headers.get("X-Request-ID"), "corr-escalate")
        self.assertEqual(self.acl.seen, [])
        self.assertEqual(self.gateway.ledger.entries, [])

    def test_cross_workspace_principal_denied(self):
        status, body, _ = self.server.post(
            authzen.AUTHZEN_PATH, _payload(subject_id="agent:other-workspace"),
            token=self.token,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "principal_mismatch")
        self.assertEqual(self.acl.seen, [])

    def test_matching_token_subject_is_evaluated_and_pep_echoed(self):
        status, body, _ = self.server.post(
            authzen.AUTHZEN_PATH, _payload(subject_id="user:alice"),
            token=self.token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        self.assertEqual(body["context"]["consumer"], "user:alice")
        self.assertEqual(body["context"]["pep"], "team:water-ops")
        self.assertIn(("user:alice", "read_meter"), self.acl.seen)

    def test_client_credentials_token_binds_to_subject(self):
        # A client-credentials token has sub == client_id; that identity is the
        # evaluated principal, and any other body subject is refused.
        token = _make_jwt(_oauth_claims(sub="team:water-ops", client_id="team:water-ops"))
        status, body, _ = self.server.post(
            authzen.AUTHZEN_PATH, _payload(subject_id="team:water-ops"), token=token,
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        self.assertEqual(body["context"]["consumer"], "team:water-ops")
        status, body, _ = self.server.post(
            authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"), token=token,
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "principal_mismatch")

    def test_batch_mismatch_is_per_entry_deny(self):
        batch = {
            "evaluations": [
                _payload(subject_id="user:alice"),
                _payload(subject_id="agent:admin"),
            ]
        }
        status, body, _ = self.server.post(
            authzen.AUTHZEN_BATCH_PATH, batch, token=self.token,
        )
        self.assertEqual(status, 200)
        evaluations = body["evaluations"]
        self.assertEqual(len(evaluations), 2)
        self.assertTrue(evaluations[0]["decision"])
        self.assertEqual(evaluations[0]["context"]["consumer"], "user:alice")
        self.assertFalse(evaluations[1]["decision"])
        self.assertEqual(evaluations[1]["context"]["error"], "principal_mismatch")
        self.assertEqual(self.acl.seen, [("user:alice", "read_meter")])

    def test_plan_route_rejects_mismatched_principal(self):
        server = _Server(
            _gateway(tool_acl=self.acl),
            oauth_verifier=_verifier(),
            planner_ir=PLANNER_IR,
        )
        try:
            status, body, _ = server.post(
                planner.PLAN_PATH,
                {"principal": "agent:admin", "action": "read_meter",
                 "resource_type": "Meter"},
                token=self.token,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            status, body, _ = server.post(
                planner.PLAN_PATH,
                {"principal": "user:alice", "action": "read_meter",
                 "resource_type": "Meter"},
                token=self.token,
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["context"]["consumer"], "user:alice")
        finally:
            server.close()

    def test_batch_fallback_single_evaluation_binds_principal(self):
        for payload in (
            _payload(subject_id="agent:admin"),
            {**_payload(subject_id="agent:admin"), "evaluations": []},
        ):
            status, body, _ = self.server.post(
                authzen.AUTHZEN_BATCH_PATH, payload, token=self.token,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
        self.assertEqual(self.acl.seen, [])

    def test_plan_route_authzen_shape_rejects_mismatched_principal(self):
        server = _Server(
            _gateway(tool_acl=self.acl),
            oauth_verifier=_verifier(),
            planner_ir=PLANNER_IR,
        )
        try:
            status, body, _ = server.post(
                planner.PLAN_PATH,
                {
                    "subject": {"type": "agent", "id": "agent:admin"},
                    "action": {"name": "read_meter"},
                    "resource": {"type": "Meter"},
                },
                token=self.token,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            status, body, _ = server.post(
                planner.PLAN_PATH,
                {
                    "subject": {"type": "agent", "id": "user:alice"},
                    "action": {"name": "read_meter"},
                    "resource": {"type": "Meter"},
                },
                token=self.token,
            )
            self.assertEqual(status, 200)
            self.assertEqual(body["context"]["consumer"], "user:alice")
        finally:
            server.close()

    def test_multi_issuer_principals_are_qualified(self):
        other_issuer = "https://idp.example/realms/other"
        verifier = JWTVerifier(
            issuers=[ISSUER, other_issuer],
            audience=AUDIENCE,
            algorithms=["HS256"],
            hs256_secret=SECRET,
        )
        acl = _ACL()
        server = _Server(_gateway(tool_acl=acl), oauth_verifier=verifier)
        try:
            token = _make_jwt(_oauth_claims())
            qualified = f"{ISSUER}#user:alice"
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="user:alice"), token=token,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id=qualified), token=token,
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], qualified)
            self.assertEqual(body["context"]["pep"], f"{ISSUER}#team:water-ops")
            other_token = _make_jwt(_oauth_claims(iss=other_issuer))
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id=qualified), token=other_token,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
        finally:
            server.close()

    def test_cli_principal_binding_flags_are_wired(self):
        manifest = _manifest()
        manifest_doc = dict(manifest.to_dict())
        manifest_doc["signature"] = manifest.signature
        with tempfile.TemporaryDirectory() as tmp:
            manifest_path = os.path.join(tmp, "manifest.json")
            key_path = os.path.join(tmp, "manifest.key")
            principals_path = os.path.join(tmp, "principals.json")
            with open(manifest_path, "w", encoding="utf-8") as handle:
                json.dump(manifest_doc, handle)
            with open(key_path, "wb") as handle:
                handle.write(KEY)
            with open(principals_path, "w", encoding="utf-8") as handle:
                json.dump({TOKEN: "agent:bound"}, handle)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            proc = subprocess.Popen(
                [
                    sys.executable,
                    os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
                    "--manifest", manifest_path,
                    "--key-file", key_path,
                    "--http-listen", f"127.0.0.1:{port}",
                    "--http-token", TOKEN,
                    "--principal-binding", "bound",
                    "--trusted-pep-client", "team:water-ops",
                    "--bearer-principals", principals_path,
                ],
                cwd=ROOT,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            try:
                deadline = time.time() + 10
                last_error = None
                while time.time() < deadline:
                    if proc.poll() is not None:
                        self.fail(f"CLI exited early: {proc.stderr.read()[-500:]}")
                    try:
                        with urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/health", timeout=1
                        ) as response:
                            if response.status == 200:
                                break
                    except Exception as exc:  # noqa: BLE001
                        last_error = exc
                        time.sleep(0.05)
                else:
                    self.fail(f"CLI HTTP server did not start: {last_error}")
                request = urllib.request.Request(
                    f"http://127.0.0.1:{port}{authzen.AUTHZEN_PATH}",
                    data=json.dumps(_payload(subject_id="agent:admin")).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {TOKEN}",
                    },
                    method="POST",
                )
                try:
                    urllib.request.urlopen(request, timeout=5)
                    self.fail("mismatched principal was not refused")
                except urllib.error.HTTPError as exc:
                    self.assertEqual(exc.code, 403)
                    body = json.loads(exc.read().decode("utf-8"))
                    self.assertEqual(body["error"], "principal_mismatch")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_trusted_pep_client_may_assert_subject(self):
        server = _Server(
            _gateway(tool_acl=self.acl),
            oauth_verifier=_verifier(),
            trusted_pep_clients=["team:water-ops"],
        )
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
                token=self.token,
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:admin")
            self.assertEqual(body["context"]["pep"], "team:water-ops")
            self.assertIn(("agent:admin", "read_meter"), self.acl.seen)
        finally:
            server.close()

    def test_untrusted_client_cannot_assert_subject_even_with_other_trusted_pep(self):
        server = _Server(
            _gateway(tool_acl=self.acl),
            oauth_verifier=_verifier(),
            trusted_pep_clients=["team:other-pep"],
        )
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
                token=self.token,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            self.assertEqual(self.acl.seen, [])
        finally:
            server.close()

    def test_mcp_route_consumer_is_authenticated_client(self):
        rpc = {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}},
        }
        status, body, _ = self.server.post("/mcp", rpc, token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(self.gateway.ledger.entries[-1]["requester"],
                         "consumer:team:water-ops")

    def test_forged_token_is_401(self):
        forged = _make_jwt(_oauth_claims(), secret=b"wrong-secret-000000000000000000")
        status, body, _ = self.server.post(
            authzen.AUTHZEN_PATH, _payload(subject_id="user:alice"), token=forged,
        )
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")
        self.assertEqual(self.acl.seen, [])


class TestStaticBearerPrincipalBinding(unittest.TestCase):
    def test_bound_mode_binds_to_configured_principal(self):
        acl = _ACL()
        server = _Server(
            _gateway(tool_acl=acl),
            bearer_tokens=[TOKEN],
            principal_binding="bound",
            bearer_principals={TOKEN: "agent:bound"},
        )
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            self.assertEqual(acl.seen, [])
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:bound"),
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:bound")
            self.assertEqual(body["context"]["pep"], _token_fingerprint(TOKEN))
        finally:
            server.close()

    def test_bound_mode_defaults_to_token_fingerprint(self):
        acl = _ACL()
        server = _Server(
            _gateway(tool_acl=acl),
            bearer_tokens=[TOKEN],
            principal_binding="bound",
        )
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id=_token_fingerprint(TOKEN)),
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], _token_fingerprint(TOKEN))
        finally:
            server.close()

    def test_bound_mode_trusted_pep_token_may_assert_subject(self):
        acl = _ACL()
        server = _Server(
            _gateway(tool_acl=acl),
            bearer_tokens=[TOKEN],
            principal_binding="bound",
            trusted_pep_tokens=[TOKEN],
        )
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:admin")
            self.assertEqual(body["context"]["pep"], _token_fingerprint(TOKEN))
        finally:
            server.close()

    def test_default_static_bearer_is_bound_mode(self):
        acl = _ACL()
        server = _Server(_gateway(tool_acl=acl), bearer_tokens=[TOKEN])
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            self.assertEqual(acl.seen, [])
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id=_token_fingerprint(TOKEN)),
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], _token_fingerprint(TOKEN))
            self.assertEqual(body["context"]["pep"], _token_fingerprint(TOKEN))
        finally:
            server.close()

    def test_explicit_pep_mode_echoes_pep(self):
        acl = _ACL()
        server = _Server(
            _gateway(tool_acl=acl), bearer_tokens=[TOKEN], principal_binding="pep"
        )
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH, _payload(subject_id="agent:admin"),
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:admin")
            self.assertEqual(body["context"]["pep"], _token_fingerprint(TOKEN))
        finally:
            server.close()

    def test_invalid_principal_binding_rejected(self):
        with self.assertRaises(HttpTransportError):
            make_handler(_gateway(), bearer_tokens=[TOKEN], principal_binding="bogus")


class TestAnonymousPrincipalBinding(unittest.TestCase):
    def test_auto_and_bound_refuse_anonymous_body_principals(self):
        # G-09: an absent transport identity is not a trusted PEP. Both auto
        # and explicit bound mode must fail closed on every evaluation route.
        for binding in ("auto", "bound"):
            with self.subTest(binding=binding):
                acl = _ACL()
                server = _Server(
                    _gateway(tool_acl=acl),
                    principal_binding=binding,
                    planner_ir=PLANNER_IR,
                )
                try:
                    status, body, _ = server.post(
                        authzen.AUTHZEN_PATH,
                        _payload(subject_id="agent:admin"),
                        token=None,
                    )
                    self.assertEqual(status, 403)
                    self.assertEqual(body["error"], "principal_mismatch")
                    self.assertIsNone(body["authenticated"])
                    self.assertEqual(body["asserted"], "agent:admin")

                    batch = {"evaluations": [_payload(subject_id="agent:admin")]}
                    status, body, _ = server.post(
                        authzen.AUTHZEN_BATCH_PATH, batch, token=None
                    )
                    self.assertEqual(status, 200)
                    self.assertFalse(body["evaluations"][0]["decision"])
                    self.assertEqual(
                        body["evaluations"][0]["context"]["error"],
                        "principal_mismatch",
                    )

                    status, body, _ = server.post(
                        planner.PLAN_PATH,
                        {"principal": "agent:admin", "action": "read_meter",
                         "resource_type": "Meter"},
                        token=None,
                    )
                    self.assertEqual(status, 403)
                    self.assertEqual(body["error"], "principal_mismatch")
                    self.assertEqual(acl.seen, [])
                    self.assertEqual(server.gateway.ledger.entries, [])
                finally:
                    server.close()

    def test_anonymous_loopback_requires_explicit_pep_opt_in(self):
        # Keep the legacy mode as an explicit operator decision, never as the
        # implicit destination of principal_binding="auto".
        server = _Server(_gateway(), principal_binding="pep")
        try:
            status, body, _ = server.post(
                authzen.AUTHZEN_PATH,
                _payload(subject_id="agent:admin"),
                token=None,
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:admin")
        finally:
            server.close()


if __name__ == "__main__":
    unittest.main()
