# -*- coding: utf-8 -*-
"""AuthZEN Authorization API 1.0 adapter tests (T-177)."""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_authzen as authzen  # noqa: E402
import lokahi_ops as ops  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import MAX_BODY_BYTES, ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"authzen-test-manifest-key-000000"
TOKEN = "authzen-test-bearer"


def _manifest() -> Manifest:
    manifest = Manifest(
        node="authzen-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="authzen-steward",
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


def _gateway(*, tool_acl=None) -> LokahiMCPGateway:
    return LokahiMCPGateway(
        _manifest(),
        Signer(KEY),
        approvers={},
        approval_store=ApprovalStore(),
        tool_acl=tool_acl,
    )


def _payload(
    *,
    subject_id: str = "agent:authzen-test",
    tool: str = "read_meter",
    arguments: dict | None = None,
) -> dict:
    return {
        "subject": {"type": "workload", "id": subject_id},
        "action": {"name": tool, "properties": arguments or {}},
        "resource": {"type": "tool", "id": tool, "properties": {"synthetic": True}},
        "context": {"source": "authzen-test"},
    }


class _ACL:
    def __init__(self):
        self.seen = []

    def may_invoke(self, consumer, tool):
        self.seen.append((consumer, tool))
        return consumer != "agent:denied", "consumer_not_allowed"


class TestAuthZENParsing(unittest.TestCase):
    def test_valid_request_maps_to_existing_operation_contract(self):
        request = authzen.parse_request(_payload(arguments={"meter_id": "M-1"}))
        self.assertEqual(request.subject_id, "agent:authzen-test")
        self.assertEqual(request.action_name, "read_meter")
        decide = request.decide_request()
        self.assertEqual(decide.tool, "read_meter")
        self.assertEqual(decide.arguments, {"meter_id": "M-1"})
        self.assertEqual(decide.consumer, "agent:authzen-test")

    def test_malformed_requests_are_rejected(self):
        bad = []
        missing_subject = _payload()
        del missing_subject["subject"]
        bad.append(missing_subject)
        bad_id = _payload()
        bad_id["subject"]["id"] = ""
        bad.append(bad_id)
        bad_action = _payload()
        bad_action["action"]["properties"] = []
        bad.append(bad_action)
        bad_resource = _payload()
        del bad_resource["resource"]["id"]
        bad.append(bad_resource)
        bad_context = _payload()
        bad_context["context"] = []
        bad.append(bad_context)
        for payload in bad:
            with self.subTest(payload=payload):
                with self.assertRaises(authzen.AuthZENError):
                    authzen.parse_request(payload)

    def test_request_id_validation(self):
        self.assertEqual(authzen.validate_request_id("req-123"), "req-123")
        self.assertIsNone(authzen.validate_request_id(None))
        for value in ("", "bad id", "bad\nid", "x" * 129, "caf\u00e9"):
            with self.subTest(value=value):
                with self.assertRaises(authzen.AuthZENError):
                    authzen.validate_request_id(value)

    def test_only_compliant_allowed_results_become_true(self):
        request = authzen.parse_request(_payload())
        base = dict(
            allowed=True,
            verdict=ops.PASSTHROUGH,
            reasons=[],
            action_digest="digest",
            ledger_seq=1,
            ledger_hash="hash",
            approval_status="not_requested",
            response={},
        )
        self.assertFalse(authzen.decision_response(ops.DecideResult(**base), request)["decision"])
        base["verdict"] = ops.COMPLIANT
        self.assertTrue(authzen.decision_response(ops.DecideResult(**base), request)["decision"])
        base["verdict"] = ops.ESCALATE
        self.assertFalse(authzen.decision_response(ops.DecideResult(**base), request)["decision"])


class TestAuthZENLiveHTTP(unittest.TestCase):
    def setUp(self):
        self.port = self._free_port()
        self.acl = _ACL()
        self.gateway = _gateway(tool_acl=self.acl)
        handler = make_handler(self.gateway, bearer_tokens=[TOKEN], principal_binding="pep")
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.05)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _post(self, payload=None, *, raw=None, token=TOKEN, request_id=None, content_type="application/json", port=None):
        url = f"http://127.0.0.1:{port or self.port}{authzen.AUTHZEN_PATH}"
        data = raw if raw is not None else json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": content_type, "Authorization": f"Bearer {token}"}
        if request_id is not None:
            headers["X-Request-ID"] = request_id
        request = urllib.request.Request(url, data=data, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)

    def test_allow_returns_authzen_decision_and_receipt_context(self):
        status, body, _ = self._post(_payload(arguments={"meter_id": "M-1"}), request_id="req-allow")
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        self.assertEqual(body["context"]["approval_status"], "not_requested")
        self.assertEqual(body["context"]["resource_id"], "read_meter")
        self.assertEqual(body["context"]["request_id"], "req-allow")
        self.assertEqual(body["context"]["consumer"], "agent:authzen-test")
        self.assertTrue(body["context"]["action_digest"])

    def test_forbidden_tool_is_a_200_deny_not_a_protocol_error(self):
        status, body, _ = self._post(_payload(tool="not_in_manifest", arguments={}))
        self.assertEqual(status, 200)
        self.assertFalse(body["decision"])
        self.assertIn("tool_not_in_manifest:not_in_manifest", body["context"]["reasons"])

    def test_irreversible_tool_escalates_fail_closed(self):
        status, body, _ = self._post(_payload(tool="cut_valve", arguments={"valve_id": "V-1"}))
        self.assertEqual(status, 200)
        self.assertFalse(body["decision"])
        self.assertEqual(body["context"]["approval_status"], "pending")

    def test_subject_identity_reaches_consumer_acl(self):
        status, body, _ = self._post(_payload(subject_id="agent:denied", arguments={"meter_id": "M-1"}))
        self.assertEqual(status, 200)
        self.assertFalse(body["decision"])
        self.assertIn(("agent:denied", "read_meter"), self.acl.seen)
        self.assertIn("consumer_not_allowed", body["context"]["reasons"])

    def test_request_id_is_echoed(self):
        status, _, headers = self._post(_payload(arguments={"meter_id": "M-1"}), request_id="corr-42")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Request-ID"), "corr-42")

    def test_malformed_request_is_400(self):
        status, body, _ = self._post({"subject": {"type": "user", "id": "u"}})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_request")

    def test_unauthenticated_request_is_401(self):
        status, body, _ = self._post(_payload(arguments={"meter_id": "M-1"}), token="wrong")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")

    def test_wrong_content_type_is_415(self):
        status, body, _ = self._post(_payload(arguments={"meter_id": "M-1"}), content_type="text/plain")
        self.assertEqual(status, 415)
        self.assertEqual(body["error"], "unsupported_media_type")

    def test_oversized_body_is_413(self):
        # Send only the headers: the server must reject the declared length
        # before attempting to read a >1 MiB body.
        request = (
            f"POST {authzen.AUTHZEN_PATH} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Authorization: Bearer {TOKEN}\r\n"
            "Content-Type: application/json\r\n"
            f"Content-Length: {MAX_BODY_BYTES + 1}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(request)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
            response = b"".join(chunks)
        self.assertIn(b" 413 ", response.split(b"\r\n", 1)[0])
        self.assertIn(b"body_too_large", response)

    def _raw_post(self, request_bytes, port=None):
        with socket.create_connection(("127.0.0.1", port or self.port), timeout=5) as sock:
            sock.sendall(request_bytes)
            chunks = []
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                chunks.append(chunk)
        return b"".join(chunks)

    def test_empty_body_is_400_not_413(self):
        # T-177 F2: Content-Length: 0 is malformed, not oversized.
        request = (
            f"POST {authzen.AUTHZEN_PATH} HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.port}\r\n"
            f"Authorization: Bearer {TOKEN}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        response = self._raw_post(request)
        self.assertIn(b" 400 ", response.split(b"\r\n", 1)[0])
        self.assertIn(b"empty_body", response)

    def test_deeply_nested_json_is_400_not_dropped(self):
        # T-177 F4: RecursionError from json.loads must become a 400.
        raw = ("[" * 5000 + "]" * 5000).encode("ascii")
        status, body, _ = self._post(raw=raw)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_json")

    def test_request_id_echoed_on_post_auth_400(self):
        # T-177 F3: validated X-Request-ID echoes on post-auth errors too.
        status, body, headers = self._post({"subject": {"type": "user", "id": "u"}}, request_id="corr-400")
        self.assertEqual(status, 400)
        self.assertEqual(headers.get("X-Request-ID"), "corr-400")

    def test_oauth_subject_is_bound_to_authenticated_principal(self):
        # SANC-306 / SW02 (supersedes T-177 F1): with OAuth configured, the
        # evaluated principal is the token's authenticated ``sub``. A body
        # subject that differs is refused 403 principal_mismatch before the
        # ACL or gateway is touched; the response echoes both consumer and pep.
        # An explicitly configured trusted PEP client may still assert a
        # subject, and the asserted consumer is echoed.
        import base64 as _b64
        import hashlib as _hashlib
        import hmac as _hmac

        from lokahi_oauth import JWTVerifier

        def _b64url(chunk: bytes) -> str:
            return _b64.urlsafe_b64encode(chunk).rstrip(b"=").decode("ascii")

        secret = b"authzen-oauth-test-secret-0000"
        now = int(time.time())
        claims = {
            "iss": "https://idp.example/realms/water",
            "aud": "https://lokahi.example/mcp",
            "sub": "user:alice",
            "client_id": "team:water-ops",
            "exp": now + 300,
            "nbf": now - 5,
        }
        head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        payload = _b64url(json.dumps(claims).encode())
        sig = _hmac.new(secret, f"{head}.{payload}".encode(), _hashlib.sha256).digest()
        token = f"{head}.{payload}.{_b64url(sig)}"

        verifier = JWTVerifier(
            issuers=["https://idp.example/realms/water"],
            audience="https://lokahi.example/mcp",
            algorithms=["HS256"],
            hs256_secret=secret,
        )
        acl = _ACL()
        handler = make_handler(_gateway(tool_acl=acl), oauth_verifier=verifier)
        port = self._free_port()
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # Body subject differs from the token's sub: refused before the ACL.
            status, body, _ = self._post(
                _payload(subject_id="agent:denied", arguments={"meter_id": "M-1"}),
                token=token, port=port,
            )
            self.assertEqual(status, 403)
            self.assertEqual(body["error"], "principal_mismatch")
            self.assertEqual(body["authenticated"], "user:alice")
            self.assertEqual(acl.seen, [])
            # Matching subject under the same token: evaluated, consumer and
            # authenticated PEP both echoed.
            status, body, _ = self._post(
                _payload(subject_id="user:alice", arguments={"meter_id": "M-1"}),
                token=token, port=port,
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "user:alice")
            self.assertEqual(body["context"]["pep"], "team:water-ops")
            self.assertIn(("user:alice", "read_meter"), acl.seen)
            self.assertNotIn(("team:water-ops", "read_meter"), acl.seen)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        # Explicit trusted PEP client: body-asserted subjects are evaluated.
        acl.seen.clear()
        pep_handler = make_handler(
            _gateway(tool_acl=acl), oauth_verifier=verifier,
            trusted_pep_clients=["team:water-ops"],
        )
        pep_port = self._free_port()
        pep_server = ThreadingHTTPServer(("127.0.0.1", pep_port), pep_handler)
        pep_thread = threading.Thread(target=pep_server.serve_forever, daemon=True)
        pep_thread.start()
        try:
            status, body, _ = self._post(
                _payload(subject_id="agent:denied", arguments={"meter_id": "M-1"}),
                token=token, port=pep_port,
            )
            self.assertEqual(status, 200)
            self.assertFalse(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:denied")
            self.assertEqual(body["context"]["pep"], "team:water-ops")
            self.assertIn(("agent:denied", "read_meter"), acl.seen)
            status, body, _ = self._post(
                _payload(subject_id="agent:authzen-test", arguments={"meter_id": "M-1"}),
                token=token, port=pep_port,
            )
            self.assertEqual(status, 200)
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["consumer"], "agent:authzen-test")
            self.assertIn(("agent:authzen-test", "read_meter"), acl.seen)
        finally:
            pep_server.shutdown()
            pep_server.server_close()
            pep_thread.join(timeout=2)

    def test_gateway_exception_is_500_and_fail_closed(self):
        class BrokenGateway:
            def intercept(self, message, now=None, consumer=None):
                raise RuntimeError("synthetic failure")

        handler = make_handler(BrokenGateway(), bearer_tokens=[TOKEN], principal_binding="pep")
        broken_port = self._free_port()
        server = ThreadingHTTPServer(("127.0.0.1", broken_port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, body, _ = self._post(_payload(arguments={"meter_id": "M-1"}), port=broken_port)
            self.assertEqual(status, 500)
            self.assertFalse(body["decision"])
            self.assertEqual(body["context"]["error"], "gateway_failure")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
