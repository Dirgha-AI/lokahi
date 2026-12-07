# -*- coding: utf-8 -*-
"""Admin API for policies (Cerbos parity gap 3).

Covers: config-gating (off by default -> 404; enabling without a repository
or an admin bearer refuses construction), separate admin-bearer auth
(401 for missing/consumer/wrong tokens), list/get/put/delete/revision,
validate-first mutations (an invalid pack-shaped policy is refused 400/422
and the old revision stays active), POST /admin/reload over a file-backed
repository, the in-memory audit trail recording each applied mutation, and
the live-reload watcher keeping pace with admin + external changes.

No network beyond loopback to the handler under test (mirroring
tests/test_policy_repository.py).

Run: python -m pytest tests/test_admin_api.py
"""
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402
from lokahi_policy_repository import FileDriver, MemoryDriver  # noqa: E402

CONSUMER_TOKEN = "admin-api-consumer-token"
ADMIN_TOKEN = "admin-api-admin-token"
BAD_TOKEN = "admin-api-wrong-token"


def _pack(version: str) -> dict:
    return {
        "pack_id": "admin-api-test-pack",
        "version": version,
        "tool_class_map": {"read_meter": "read", "cut_valve": "write_irreversible"},
        "deny_tools": ["cut_valve"],
    }


def _bogus_pack() -> dict:
    # Pack-shaped, but the tool class is outside the DAK enum: load-refused.
    return {
        "pack_id": "admin-api-bad-pack",
        "version": "1",
        "tool_class_map": {"read_meter": "bogus_class"},
    }


def _write_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _bump_mtime(path: Path, seconds: float = 5.0) -> None:
    info = path.stat()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + int(seconds * 1e9)))


class AdminServerCase(unittest.TestCase):
    def setUp(self):
        self._servers: list[tuple] = []

    def tearDown(self):
        for server, thread in reversed(self._servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
        self._servers.clear()

    def start_server(self, repo, **kw):
        kw.setdefault("bearer_tokens", [CONSUMER_TOKEN])
        kw.setdefault("admin_enabled", True)
        kw.setdefault("admin_bearer_tokens", [ADMIN_TOKEN])
        server = build_server(types.SimpleNamespace(), "127.0.0.1", 0,
                              policy_repository=repo, **kw)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append((server, thread))
        return server, server.server_address[1]

    def request(self, port, method, path, token=ADMIN_TOKEN, body=None, raw=None):
        data = None
        if raw is not None:
            data = raw
        elif body is not None:
            data = json.dumps(body).encode("utf-8")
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

    def wait_for_revision(self, port, revision, timeout=5.0):
        deadline = time.time() + timeout
        body = {}
        while time.time() < deadline:
            code, body = self.request(port, "GET", "/admin/revision")
            if code == 200 and body.get("revision") == revision:
                return body
            time.sleep(0.02)
        return body


class TestAdminDisabled(AdminServerCase):
    def test_disabled_by_default_answers_404(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        _server, port = self.start_server(repo, admin_enabled=False)

        code, body = self.request(port, "GET", "/admin/policies")
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "admin_not_configured")

        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  body=_pack("2"))
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "admin_not_configured")

        code, _body = self.request(port, "POST", "/admin/reload")
        self.assertEqual(code, 404)
        code, _body = self.request(port, "GET", "/admin/audit")
        self.assertEqual(code, 404)
        # Nothing mutated while disabled.
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.get("pack.json")["version"], "1")

    def test_enabling_without_repository_or_token_refuses_construction(self):
        repo = MemoryDriver()
        gateway = types.SimpleNamespace()
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, admin_enabled=True, policy_repository=repo)
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, admin_enabled=True,
                         admin_bearer_tokens=[ADMIN_TOKEN])
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, admin_enabled=True, policy_repository=repo,
                         admin_bearer_tokens=[""])
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, admin_enabled=True, policy_repository=object(),
                         admin_bearer_tokens=[ADMIN_TOKEN])


class TestAdminAuth(AdminServerCase):
    def test_missing_consumer_and_wrong_tokens_are_401(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        _server, port = self.start_server(repo)

        for token in (None, CONSUMER_TOKEN, BAD_TOKEN):
            code, body = self.request(port, "GET", "/admin/policies", token=token)
            self.assertEqual(code, 401, token)
            self.assertEqual(body["error"], "unauthorized")

        code, _body = self.request(port, "PUT", "/admin/policies/pack.json",
                                   token=CONSUMER_TOKEN, body=_pack("2"))
        self.assertEqual(code, 401)
        self.assertEqual(repo.revision(), 1)

        code, _body = self.request(port, "DELETE", "/admin/policies/pack.json",
                                   token=BAD_TOKEN)
        self.assertEqual(code, 401)
        self.assertEqual(repo.list(), ["pack.json"])

        code, _body = self.request(port, "GET", "/admin/policies")
        self.assertEqual(code, 200)


class TestAdminCrud(AdminServerCase):
    def test_list_get_put_delete_flow(self):
        repo = MemoryDriver()
        _server, port = self.start_server(repo)

        code, body = self.request(port, "GET", "/admin/revision")
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 0)
        self.assertEqual(body["policy_count"], 0)

        # Create.
        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  body=_pack("1"))
        self.assertEqual(code, 201)
        self.assertTrue(body["created"])
        self.assertEqual(body["revision"], 1)

        # A generic (non-pack) JSON document is a valid repository policy.
        code, body = self.request(port, "PUT", "/admin/policies/sub/note.json",
                                  body={"note": "hi"})
        self.assertEqual(code, 201)
        self.assertEqual(body["revision"], 2)

        # List carries ids, the global revision, and documents.
        code, body = self.request(port, "GET", "/admin/policies")
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        self.assertEqual([p["id"] for p in body["policies"]],
                         ["pack.json", "sub/note.json"])
        self.assertEqual(body["policies"][0]["revision"], 2)
        self.assertEqual(body["policies"][0]["policy"]["version"], "1")
        self.assertEqual(body["policies"][1]["policy"], {"note": "hi"})

        # Get one; missing and malformed ids.
        code, body = self.request(port, "GET", "/admin/policies/pack.json")
        self.assertEqual(code, 200)
        self.assertEqual(body["policy"], _pack("1"))
        code, body = self.request(port, "GET", "/admin/policies/missing.json")
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "policy_not_found")
        self.assertEqual(body["revision"], 2)
        code, body = self.request(port, "GET", "/admin/policies/%2e%2e/evil.json")
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "invalid_policy_id")

        # Update in place.
        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  body=_pack("2"))
        self.assertEqual(code, 200)
        self.assertFalse(body["created"])
        self.assertEqual(body["revision"], 3)
        code, body = self.request(port, "GET", "/admin/policies/pack.json")
        self.assertEqual(body["policy"]["version"], "2")

        # Delete; a second delete is a 404 at the same revision.
        code, body = self.request(port, "DELETE", "/admin/policies/sub/note.json")
        self.assertEqual(code, 200)
        self.assertTrue(body["deleted"])
        self.assertEqual(body["revision"], 4)
        code, body = self.request(port, "DELETE", "/admin/policies/sub/note.json")
        self.assertEqual(code, 404)
        self.assertEqual(body["revision"], 4)

        # Deleting the last pack-shaped policy is a valid candidate too.
        code, body = self.request(port, "DELETE", "/admin/policies/pack.json")
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 5)
        code, body = self.request(port, "GET", "/admin/policies")
        self.assertEqual(body["policies"], [])
        self.assertEqual(body["revision"], 5)

    def test_invalid_policy_refused_and_old_revision_kept(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        _server, port = self.start_server(repo)

        # Pack-shaped but unloadable (unknown tool class) over the live pack.
        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  body=_bogus_pack())
        self.assertEqual(code, 422)
        self.assertEqual(body["error"], "invalid_policy")
        self.assertEqual(body["revision"], 1)

        # Pack-shaped but unloadable (missing version) as a new document,
        # even though a valid pack already exists earlier in id order.
        code, body = self.request(port, "PUT", "/admin/policies/zzbad.json",
                                  body={"pack_id": "bad",
                                        "tool_class_map": {"read_meter": "read"}})
        self.assertEqual(code, 422)
        self.assertEqual(body["revision"], 1)

        # Non-object and malformed bodies are refused before any mutation.
        code, body = self.request(port, "PUT", "/admin/policies/list.json",
                                  body=[1, 2, 3])
        self.assertEqual(code, 400)
        self.assertEqual(body["revision"], 1)
        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  raw=b"{ not json")
        self.assertEqual(code, 400)
        self.assertEqual(body["revision"], 1)

        # The active revision never moved and nothing invalid was stored.
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.list(), ["pack.json"])
        code, body = self.request(port, "GET", "/admin/policies/pack.json")
        self.assertEqual(body["policy"]["version"], "1")
        code, body = self.request(port, "GET", "/admin/audit")
        self.assertEqual(body["count"], 0)

        # A subsequent valid mutation still applies cleanly.
        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  body=_pack("2"))
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        code, body = self.request(port, "GET", "/admin/audit")
        self.assertEqual(body["count"], 1)

    def test_audit_records_each_applied_mutation(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        server, port = self.start_server(repo)

        code, _ = self.request(port, "PUT", "/admin/policies/pack.json", body=_pack("2"))
        self.assertEqual(code, 200)
        code, _ = self.request(port, "PUT", "/admin/policies/note.json",
                               body={"note": "hi"})
        self.assertEqual(code, 201)
        code, _ = self.request(port, "DELETE", "/admin/policies/note.json")
        self.assertEqual(code, 200)
        code, _ = self.request(port, "POST", "/admin/reload")
        self.assertEqual(code, 200)

        code, body = self.request(port, "GET", "/admin/audit")
        self.assertEqual(code, 200)
        self.assertEqual(body["count"], 4)
        audit = body["audit"]
        self.assertEqual([r["action"] for r in audit],
                         ["put", "put", "delete", "reload"])
        self.assertEqual([r["policy_id"] for r in audit],
                         ["pack.json", "note.json", "note.json", None])
        # Memory reload is a no-change reload at the same revision.
        self.assertEqual([r["revision"] for r in audit], [2, 3, 4, 4])
        self.assertEqual([r["seq"] for r in audit], [1, 2, 3, 4])
        for record in audit:
            self.assertTrue(record["who"].startswith("admin:"))
            self.assertIn("at", record)
            self.assertIn("timestamp", record)
        # The in-memory list is the same one exposed on the server.
        self.assertEqual(len(server.admin_audit), 4)
        self.assertTrue(server.admin_enabled)


class TestAdminFileBacked(AdminServerCase):
    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "policies"
        self.root.mkdir(parents=True)
        _write_json(self.root / "pack.json", _pack("1"))

    def tearDown(self):
        super().tearDown()
        self._tmp.cleanup()

    def test_reload_picks_up_external_change_and_refuses_malformed(self):
        repo = FileDriver(self.root)
        _server, port = self.start_server(repo)
        self.assertEqual(repo.revision(), 1)

        _write_json(self.root / "pack.json", _pack("2"))
        _bump_mtime(self.root / "pack.json")
        # read_candidate observes v2 without swapping anything in.
        candidate = repo.read_candidate()
        self.assertEqual(candidate["pack.json"]["version"], "2")
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.get("pack.json")["version"], "1")

        code, body = self.request(port, "POST", "/admin/reload")
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        self.assertTrue(body["changed"])
        self.assertEqual(body["updated"], ["pack.json"])
        code, body = self.request(port, "GET", "/admin/policies/pack.json")
        self.assertEqual(body["policy"]["version"], "2")

        # A no-change reload keeps the revision.
        code, body = self.request(port, "POST", "/admin/reload")
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        self.assertFalse(body["changed"])

        # A malformed source file is refused; the last good revision stays.
        (self.root / "pack.json").write_text("{ broken", encoding="utf-8")
        _bump_mtime(self.root / "pack.json")
        code, body = self.request(port, "POST", "/admin/reload")
        self.assertEqual(code, 422)
        self.assertEqual(body["revision"], 2)
        self.assertEqual(repo.revision(), 2)
        self.assertEqual(repo.get("pack.json")["version"], "2")

        # Fixing the file lets the next reload through.
        _write_json(self.root / "pack.json", _pack("3"))
        _bump_mtime(self.root / "pack.json")
        code, body = self.request(port, "POST", "/admin/reload")
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 3)
        self.assertEqual(repo.get("pack.json")["version"], "3")

    def test_live_reload_watcher_sees_admin_and_external_changes(self):
        repo = FileDriver(self.root)
        server, port = self.start_server(repo, policy_live_reload_interval=0.05)
        watcher = server.policy_live_reload_watcher
        self.assertIsNotNone(watcher)
        self.assertTrue(watcher.running)

        # Admin mutation writes through to disk and bumps the revision.
        code, body = self.request(port, "PUT", "/admin/policies/pack.json",
                                  body=_pack("2"))
        self.assertEqual(code, 200)
        self.assertEqual(body["revision"], 2)
        body = self.wait_for_revision(port, 2)
        self.assertEqual(body["revision"], 2)

        # An external edit is then picked up by the watcher on its own.
        _write_json(self.root / "pack.json", _pack("3"))
        _bump_mtime(self.root / "pack.json")
        body = self.wait_for_revision(port, 3)
        self.assertEqual(body["revision"], 3)
        self.assertEqual(repo.get("pack.json")["version"], "3")
        # The revision swaps inside reload() just before the watcher records
        # the success, so poll the counter rather than asserting it inline.
        status = watcher.status()
        deadline = time.time() + 5.0
        while time.time() < deadline and status["reload_count"] < 1:
            time.sleep(0.02)
            status = watcher.status()
        self.assertEqual(status["revision"], 3)
        self.assertGreaterEqual(status["reload_count"], 1)
        self.assertIsNone(status["last_error"])


if __name__ == "__main__":
    unittest.main()
