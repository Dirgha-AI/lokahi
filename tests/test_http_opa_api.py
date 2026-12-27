# -*- coding: utf-8 -*-
"""OPA-compatible HTTP surfaces: /v1/data, /v1/status, /v1/health, and the
deterministic decision_id on DecideResult.

Run: python -m pytest tests/test_http_opa_api.py -q
"""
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

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from lokahi_ops import DecideResult  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"k" * 32
TOKEN = "test-bearer-token"
ANY = {"operator": "any", "value": None}

DATA_IR = {
    "format": "lokahi-rule-ir/1",
    "rules": [
        {"id": "deny-cutoff", "kind": "deny", "effect": "REFUSE", "verdict": "REFUSE",
         "principal": ANY,
         "action": {"operator": "==", "value": "Action::cutoff"},
         "resource": ANY, "conditions": []},
        {"id": "allow-read", "kind": "allow", "effect": "ALLOW", "verdict": "ALLOW",
         "principal": {"operator": "==", "value": "User::alice"},
         "action": {"operator": "==", "value": "Action::read"},
         "resource": ANY,
         "conditions": [{"operand": "context.region", "operator": "==",
                         "value": "eu", "negated": False}]},
    ],
}


def _gateway():
    manifest = Manifest(
        node="opa-api-node", informational=["region"],
        forbidden_targets=["unlisted"], jurisdiction="IN-DL",
        residency=["IN-DL"], exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z", steward="opa-api-steward",
        tools={"read_meter": {"class": "read", "stores_in": ["IN-DL"],
                              "args": {"region": "region"}}},
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return LokahiMCPGateway(manifest, Signer(KEY), approvers={},
                            approval_store=ApprovalStore())


class TestOpaHttpApi(unittest.TestCase):
    def setUp(self):
        self.gateway = _gateway()
        self._servers = []
        self.port = self._start(planner_ir=DATA_IR)

    def tearDown(self):
        for server, thread in self._servers:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    @staticmethod
    def _free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _start(self, **handler_kwargs):
        handler = make_handler(self.gateway, bearer_tokens=[TOKEN], **handler_kwargs)
        port = self._free_port()
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        self._servers.append((server, thread))
        return port

    def _post(self, payload, *, path="/v1/data/lokahi/allow", token=TOKEN, port=None,
              content_type="application/json"):
        url = f"http://127.0.0.1:{port or self.port}{path}"
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        headers = {"Content-Type": content_type}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, data=data, method="POST", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    def _get(self, path, *, token=TOKEN, port=None):
        url = f"http://127.0.0.1:{port or self.port}{path}"
        headers = {}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url, method="GET", headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode())

    def _allow_input(self, region="eu"):
        return {"input": {
            "principal": "User::alice", "action": "Action::read",
            "resource": "Meter::M-104", "context": {"region": region}}}

    def test_data_allow_true_and_false(self):
        status, body = self._post(self._allow_input())
        self.assertEqual(status, 200)
        self.assertIs(body["result"], True)
        self.assertTrue(body["decision_id"].startswith("dec-"))
        status, body = self._post(self._allow_input("us"))
        self.assertEqual(status, 200)
        self.assertIs(body["result"], False)
        self.assertTrue(body["decision_id"].startswith("dec-"))

    def test_data_deny_decision_and_package_roots(self):
        status, body = self._post(self._allow_input("us"), path="/v1/data/lokahi/deny")
        self.assertEqual(status, 200)
        self.assertEqual(body["result"], ["default"])
        status, body = self._post(
            {"input": {"action": "Action::cutoff"}}, path="/v1/data/lokahi/deny")
        self.assertEqual(body["result"], ["deny-cutoff"])
        status, body = self._post(self._allow_input(), path="/v1/data/lokahi/decision")
        decision = body["result"]
        self.assertEqual(decision["verdict"], "ALLOW")
        self.assertEqual(decision["outcome"], "ALLOW")
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["matched_allow"], ["allow-read"])
        self.assertIsNone(decision["policy_version"])
        status, body = self._post(self._allow_input(), path="/v1/data/lokahi")
        self.assertIs(body["result"]["allow"], True)
        self.assertEqual(body["result"]["deny"], [])
        self.assertIn("decision", body["result"])
        status, body = self._post(self._allow_input(), path="/v1/data")
        self.assertIs(body["result"]["lokahi"]["allow"], True)

    def test_data_decision_id_is_deterministic(self):
        _, first = self._post(self._allow_input())
        _, second = self._post(self._allow_input())
        _, other = self._post(self._allow_input("us"))
        self.assertEqual(first["decision_id"], second["decision_id"])
        self.assertNotEqual(first["decision_id"], other["decision_id"])

    def test_data_indeterminate_deny_and_outcome(self):
        status, body = self._post(
            {"input": {"principal": "User::alice", "action": "Action::read"}},
            path="/v1/data/lokahi/decision")
        self.assertEqual(status, 200)
        decision = body["result"]
        self.assertEqual(decision["verdict"], "INDETERMINATE")
        self.assertEqual(decision["outcome"], "REFUSED")
        self.assertEqual(decision["reasons"], ["INDETERMINATE"])
        status, body = self._post({"input": {"action": "Action::cutoff"}},
                                  path="/v1/data/lokahi/decision")
        self.assertEqual(body["result"]["outcome"], "FORBIDDEN")
        self.assertEqual(body["result"]["matched_refuse"], ["deny-cutoff"])

    def test_data_unknown_path_returns_empty_document(self):
        status, body = self._post(self._allow_input(), path="/v1/data/lokahi/nope")
        self.assertEqual(status, 200)
        self.assertEqual(body, {})

    def test_data_requires_auth(self):
        status, body = self._post(self._allow_input(), token="wrong")
        self.assertEqual(status, 401)
        self.assertEqual(body["error"], "unauthorized")
        status, body = self._post(self._allow_input(), token=None)
        self.assertEqual(status, 401)

    def test_data_503_when_no_ir_configured(self):
        port = self._start()
        status, body = self._post(self._allow_input(), port=port)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "policy_not_configured")

    def test_data_503_when_planner_disabled(self):
        port = self._start(planner_ir=DATA_IR, planner_enabled=False)
        status, body = self._post(self._allow_input(), port=port)
        self.assertEqual(status, 503)
        self.assertEqual(body["error"], "policy_not_configured")

    def test_data_transport_validation(self):
        status, body = self._post(b"{not json")
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_json")
        status, body = self._post([1, 2, 3])
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_request")
        status, body = self._post({"input": "nope"})
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_input")
        status, body = self._post(self._allow_input(), content_type="text/plain")
        self.assertEqual(status, 415)
        status, body = self._get("/v1/data/lokahi/allow")
        self.assertEqual(status, 405)
        self.assertEqual(body["error"], "method_not_allowed")

    def test_status_route(self):
        status, body = self._get("/v1/status")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["policy_ir_configured"])
        self.assertIsNone(body["policy_version"])
        self.assertIn("stats", body)
        status, body = self._get("/v1/status", token="wrong")
        self.assertEqual(status, 401)

    def test_health_route_is_open(self):
        status, body = self._get("/v1/health", token=None)
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertTrue(body["ready"])


class TestDecideResultDecisionId(unittest.TestCase):
    def _result(self, **over):
        base = dict(allowed=True, verdict="compliant", reasons=[],
                    action_digest="d", ledger_seq=1, ledger_hash="h",
                    approval_status="not_requested", response={})
        base.update(over)
        return DecideResult(**base)

    def test_decision_id_is_deterministic_and_in_to_dict(self):
        first = self._result()
        second = self._result()
        self.assertTrue(first.decision_id.startswith("dec-"))
        self.assertEqual(first.decision_id, second.decision_id)
        self.assertEqual(first.to_dict()["decision_id"], first.decision_id)
        other = self._result(action_digest="other")
        self.assertNotEqual(first.decision_id, other.decision_id)

    def test_explicit_decision_id_is_kept(self):
        result = self._result(decision_id="dec-explicit")
        self.assertEqual(result.decision_id, "dec-explicit")
        self.assertEqual(result.to_dict()["decision_id"], "dec-explicit")
