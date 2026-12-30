# -*- coding: utf-8 -*-
"""Admin API role-based access control (G-11)."""
from __future__ import annotations

import json
import sys
import threading
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402
from lokahi_policy_repository import MemoryDriver  # noqa: E402

CONSUMER_TOKEN = "rbac-consumer-token"
VIEWER = "rbac-viewer-token"
OPERATOR = "rbac-operator-token"
ADMIN = "rbac-admin-token"


def _pack(version: str) -> dict:
    return {
        "pack_id": "rbac-test-pack",
        "version": version,
        "tool_class_map": {"read_meter": "read"},
        "deny_tools": [],
    }


class AdminRBACCase(unittest.TestCase):
    def setUp(self):
        self.servers = []

    def tearDown(self):
        for server, thread in reversed(self.servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

    def start(self, repo, **kw):
        kw.setdefault("bearer_tokens", [CONSUMER_TOKEN])
        kw.setdefault("admin_enabled", True)
        server = build_server(types.SimpleNamespace(), "127.0.0.1", 0,
                              policy_repository=repo, **kw)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append((server, thread))
        return server, server.server_address[1]

    def request(self, port, method, path, token, body=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}",
                                     data=data, method=method)
        if token is not None:
            req.add_header("Authorization", f"Bearer {token}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            payload = exc.read().decode("utf-8")
            return exc.code, json.loads(payload) if payload else {}


class TestAdminRBAC(AdminRBACCase):
    def test_role_tokens_are_validated(self):
        with self.assertRaises(HttpTransportError):
            make_handler(types.SimpleNamespace(), admin_enabled=True,
                         policy_repository=MemoryDriver(),
                         admin_role_tokens={"tok": "superuser"})
        with self.assertRaises(HttpTransportError):
            make_handler(types.SimpleNamespace(), admin_enabled=True,
                         policy_repository=MemoryDriver(),
                         admin_role_tokens=["not-a-mapping"])

    def test_viewer_reads_but_cannot_mutate(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        _server, port = self.start(repo, admin_role_tokens={VIEWER: "viewer"})
        status, body = self.request(port, "GET", "/admin/policies", VIEWER)
        self.assertEqual(status, 200)
        self.assertEqual(body["policy_count"], 1)
        status, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                    VIEWER, body=_pack("2"))
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "forbidden")
        self.assertEqual(body["role"], "viewer")
        status, _ = self.request(port, "POST", "/admin/reload", VIEWER)
        self.assertEqual(status, 403)
        status, _ = self.request(port, "DELETE", "/admin/policies/pack.json", VIEWER)
        self.assertEqual(status, 403)

    def test_operator_can_put_and_reload_but_not_delete(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        _server, port = self.start(repo, admin_role_tokens={OPERATOR: "operator"})
        status, _ = self.request(port, "PUT", "/admin/policies/pack.json",
                                 OPERATOR, body=_pack("2"))
        self.assertEqual(status, 200)
        status, _ = self.request(port, "POST", "/admin/reload", OPERATOR)
        self.assertEqual(status, 200)
        status, body = self.request(port, "DELETE", "/admin/policies/pack.json", OPERATOR)
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "forbidden")

    def test_admin_deletes_and_audit_records_the_role(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        server, port = self.start(repo, admin_role_tokens={ADMIN: "admin"})
        status, _ = self.request(port, "DELETE", "/admin/policies/pack.json", ADMIN)
        self.assertEqual(status, 200)
        audit = server.admin_audit
        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["action"], "delete")
        self.assertEqual(audit[0]["role"], "admin")

    def test_legacy_admin_bearer_tokens_stay_full_admin(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        _server, port = self.start(repo, admin_bearer_tokens=[ADMIN],
                                   admin_role_tokens={VIEWER: "viewer"})
        status, _ = self.request(port, "DELETE", "/admin/policies/pack.json", ADMIN)
        self.assertEqual(status, 200)
        status, _ = self.request(port, "DELETE", "/admin/policies/pack.json", VIEWER)
        self.assertEqual(status, 403)

    def test_unauthenticated_and_consumer_tokens_are_refused(self):
        repo = MemoryDriver()
        _server, port = self.start(repo, admin_role_tokens={VIEWER: "viewer"})
        for token in (None, CONSUMER_TOKEN, "bogus"):
            with self.subTest(token=token):
                status, _ = self.request(port, "GET", "/admin/policies", token)
                self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
