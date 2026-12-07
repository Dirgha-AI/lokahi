# -*- coding: utf-8 -*-
"""Policy repository + storage drivers + live reload (Cerbos parity gap 2).

Covers: per-driver CRUD + revision (memory / file / verified bundle),
file-driver added/changed/removed detection by mtime+hash, malformed
files keeping the last good revision, bundle verification failure
refusing (construction and reload), live-reload swap on clean reload and
keep-old-revision on failure, single-flight checks, and the optional
`lokahi_http` wiring (off by default; revision on `/management/status`
when discovery is on).

No network: bundle sources are local tarballs/directories built in a
temp dir, the discovery fetcher is injected, and the only sockets are
loopback to the handler under test (mirroring tests/test_discovery.py).

Run: python -m pytest tests/test_policy_repository.py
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

from lokahi_bundle import create_bundle  # noqa: E402
from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402
from lokahi_policy_repository import (  # noqa: E402
    BundleVerificationError,
    FileDriver,
    InvalidPolicyError,
    InvalidPolicyIdError,
    LiveReloadConfigError,
    MalformedPolicyError,
    MemoryDriver,
    PolicyExistsError,
    PolicyLiveReloadWatcher,
    PolicyNotFoundError,
    RepositoryConfigError,
    RepositoryReadOnlyError,
    VerifiedBundleDriver,
)

KEY = b"policy-repo-test-hmac-key-0000000000"
OTHER_KEY = b"policy-repo-test-other-key-0000000"
TOKEN = "policy-repo-test-token"
EPOCH = 1_700_000_000.0  # 2023-11-14T22:13:20+00:00


def _pack(version: str) -> dict:
    return {
        "pack_id": "policy-repo-test-pack",
        "version": version,
        "tool_class_map": {"read_meter": "read", "cut_valve": "write_irreversible"},
        "deny_tools": ["cut_valve"],
    }


def _write_json(path: Path, doc: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _bump_mtime(path: Path, seconds: float = 5.0) -> None:
    info = path.stat()
    os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns + int(seconds * 1e9)))


class TestMemoryDriver(unittest.TestCase):
    def test_crud_and_revision(self):
        repo = MemoryDriver()
        self.assertEqual(repo.revision(), 0)
        self.assertEqual(repo.list(), [])

        self.assertEqual(repo.add("b.json", {"v": 2}), 1)
        self.assertEqual(repo.add("a.json", {"v": 1}), 2)
        self.assertEqual(repo.list(), ["a.json", "b.json"])
        self.assertEqual(repo.get("a.json"), {"v": 1})

        with self.assertRaises(PolicyExistsError):
            repo.add("a.json", {"v": 99})
        self.assertEqual(repo.revision(), 2)

        self.assertEqual(repo.update("a.json", {"v": 10}), 3)
        self.assertEqual(repo.get("a.json"), {"v": 10})
        with self.assertRaises(PolicyNotFoundError):
            repo.update("missing.json", {"v": 0})
        with self.assertRaises(PolicyNotFoundError):
            repo.get("missing.json")

        self.assertEqual(repo.delete("b.json"), 4)
        self.assertEqual(repo.list(), ["a.json"])
        with self.assertRaises(PolicyNotFoundError):
            repo.delete("b.json")
        self.assertEqual(repo.revision(), 4)

    def test_initial_policies_and_copy_isolation(self):
        repo = MemoryDriver({"pack.json": _pack("1")})
        self.assertEqual(repo.revision(), 1)
        doc = repo.get("pack.json")
        doc["version"] = "mutated"
        self.assertEqual(repo.get("pack.json")["version"], "1")
        report = repo.reload()
        self.assertFalse(report.changed)
        self.assertEqual(report.revision, 1)

    def test_invalid_ids_and_documents_refused(self):
        repo = MemoryDriver()
        for bad_id in ("../evil.json", "/abs.json", "a//b.json", "", "a\\b.json"):
            with self.assertRaises(InvalidPolicyIdError, msg=bad_id):
                repo.add(bad_id, {"v": 1})
        with self.assertRaises(InvalidPolicyError):
            repo.add("list.json", [1, 2, 3])  # type: ignore[arg-type]
        with self.assertRaises(InvalidPolicyError):
            repo.add("bad.json", {"v": object()})
        self.assertEqual(repo.revision(), 0)
        self.assertEqual(repo.list(), [])


class FileCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "policies"
        self.root.mkdir(parents=True)
        _write_json(self.root / "pack.json", _pack("1"))
        _write_json(self.root / "sub" / "note.json", {"note": "hi"})

    def tearDown(self):
        self._tmp.cleanup()

    def make_driver(self) -> FileDriver:
        return FileDriver(self.root)


class TestFileDriver(FileCase):
    def test_initial_load_and_no_change_reload(self):
        repo = self.make_driver()
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.list(), ["pack.json", "sub/note.json"])
        self.assertEqual(repo.get("pack.json")["version"], "1")

        report = repo.reload()
        self.assertFalse(report.changed)
        self.assertEqual((report.added, report.updated, report.removed), ((), (), ()))
        self.assertEqual(repo.revision(), 1)

    def test_added_changed_removed_detection(self):
        repo = self.make_driver()

        _write_json(self.root / "extra.json", {"v": 3})
        report = repo.reload()
        self.assertEqual(report.added, ("extra.json",))
        self.assertEqual(report.updated, ())
        self.assertEqual(report.removed, ())
        self.assertEqual(repo.revision(), 2)

        _write_json(self.root / "pack.json", _pack("2"))
        _bump_mtime(self.root / "pack.json")
        report = repo.reload()
        self.assertEqual(report.updated, ("pack.json",))
        self.assertEqual(repo.revision(), 3)
        self.assertEqual(repo.get("pack.json")["version"], "2")

        (self.root / "sub" / "note.json").unlink()
        report = repo.reload()
        self.assertEqual(report.removed, ("sub/note.json",))
        self.assertEqual(repo.revision(), 4)
        self.assertEqual(repo.list(), ["extra.json", "pack.json"])

    def test_mtime_touch_without_content_change_is_noop(self):
        repo = self.make_driver()
        _bump_mtime(self.root / "pack.json", seconds=60.0)
        report = repo.reload()
        self.assertFalse(report.changed)
        self.assertEqual(repo.revision(), 1)

    def test_malformed_file_keeps_last_good_revision(self):
        repo = self.make_driver()
        target = self.root / "pack.json"
        good = repo.get("pack.json")

        target.write_text("{ not json", encoding="utf-8")
        _bump_mtime(target)
        with self.assertRaises(MalformedPolicyError) as ctx:
            repo.reload()
        self.assertEqual(ctx.exception.policy_id, "pack.json")
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.get("pack.json"), good)
        self.assertIn("MalformedPolicyError", repo.last_reload_error)

        # A malformed *new* file is refused the same way.
        _write_json(self.root / "pack.json", _pack("1"))  # restore good bytes
        (self.root / "evil.json").write_text("[1, 2, 3]", encoding="utf-8")  # non-object
        with self.assertRaises(MalformedPolicyError):
            repo.reload()
        self.assertEqual(repo.revision(), 1)
        self.assertNotIn("evil.json", repo.list())

        # Fixing the tree lets the next reload through cleanly.
        (self.root / "evil.json").unlink()
        _write_json(self.root / "pack.json", _pack("2"))
        _bump_mtime(self.root / "pack.json")
        report = repo.reload()
        self.assertEqual(report.updated, ("pack.json",))
        self.assertEqual(repo.revision(), 2)
        self.assertEqual(repo.get("pack.json")["version"], "2")
        self.assertIsNone(repo.last_reload_error)

    def test_malformed_at_construction_refuses(self):
        (self.root / "sub" / "note.json").write_text("nope", encoding="utf-8")
        with self.assertRaises(MalformedPolicyError):
            self.make_driver()

    def test_crud_writes_through_to_disk(self):
        repo = self.make_driver()
        self.assertEqual(repo.add("new/nested.json", {"v": 1}), 2)
        on_disk = json.loads((self.root / "new" / "nested.json").read_text(encoding="utf-8"))
        self.assertEqual(on_disk, {"v": 1})

        self.assertEqual(repo.update("new/nested.json", {"v": 2}), 3)
        on_disk = json.loads((self.root / "new" / "nested.json").read_text(encoding="utf-8"))
        self.assertEqual(on_disk, {"v": 2})

        # The write-through updated the scan cache: reload is a no-op.
        report = repo.reload()
        self.assertFalse(report.changed)
        self.assertEqual(repo.revision(), 3)

        self.assertEqual(repo.delete("new/nested.json"), 4)
        self.assertFalse((self.root / "new" / "nested.json").exists())
        self.assertEqual(repo.list(), ["pack.json", "sub/note.json"])

    def test_crud_refusals(self):
        repo = self.make_driver()
        with self.assertRaises(PolicyExistsError):
            repo.add("pack.json", {"v": 1})
        # A file that appeared on disk but was never reloaded is not clobbered.
        _write_json(self.root / "untracked.json", {"v": 1})
        with self.assertRaises(PolicyExistsError):
            repo.add("untracked.json", {"v": 2})
        with self.assertRaises(InvalidPolicyIdError):
            repo.add("../escape.json", {"v": 1})
        with self.assertRaises(InvalidPolicyIdError):
            repo.add("notes.txt", {"v": 1})
        with self.assertRaises(RepositoryConfigError):
            FileDriver(self.root / "does-not-exist")


class BundleCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.td = Path(self._tmp.name)
        self.src = self.td / "src"
        (self.src / "policy").mkdir(parents=True)
        _write_json(self.src / "policy" / "pack.json", _pack("1"))
        _write_json(self.src / "policy" / "note.json", {"note": "hi"})
        self.tar_path = self.td / "bundle.tar.gz"
        create_bundle(self.src, KEY, self.tar_path)

    def tearDown(self):
        self._tmp.cleanup()

    def remake_bundle(self, version: str, key=KEY) -> None:
        _write_json(self.src / "policy" / "pack.json", _pack(version))
        create_bundle(self.src, key, self.tar_path)


class TestVerifiedBundleDriver(BundleCase):
    def test_loads_policies_and_revision(self):
        repo = VerifiedBundleDriver(self.tar_path, [KEY])
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.list(), ["policy/note.json", "policy/pack.json"])
        self.assertEqual(repo.get("policy/pack.json")["version"], "1")
        self.assertEqual(len(repo.bundle_digest), 64)
        self.assertIsNotNone(repo.loaded_bundle)

        report = repo.reload()
        self.assertFalse(report.changed)
        self.assertEqual(repo.revision(), 1)

    def test_verification_failure_refuses_construction_and_reload(self):
        with self.assertRaises(BundleVerificationError):
            VerifiedBundleDriver(self.tar_path, [OTHER_KEY])
        with self.assertRaises(RepositoryConfigError):
            VerifiedBundleDriver(self.tar_path, [])

        repo = VerifiedBundleDriver(self.tar_path, [KEY])
        digest_before = repo.bundle_digest
        # Replace the bundle with one signed by an untrusted key.
        self.remake_bundle("evil", key=OTHER_KEY)
        with self.assertRaises(BundleVerificationError):
            repo.reload()
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.get("policy/pack.json")["version"], "1")
        self.assertEqual(repo.bundle_digest, digest_before)
        self.assertIn("BundleVerificationError", repo.last_reload_error)

        # A properly re-signed bundle swaps cleanly.
        self.remake_bundle("2")
        report = repo.reload()
        self.assertEqual(report.updated, ("policy/pack.json",))
        self.assertEqual(repo.revision(), 2)
        self.assertEqual(repo.get("policy/pack.json")["version"], "2")

    def test_read_only(self):
        repo = VerifiedBundleDriver(self.tar_path, [KEY])
        with self.assertRaises(RepositoryReadOnlyError):
            repo.add("policy/new.json", {"v": 1})
        with self.assertRaises(RepositoryReadOnlyError):
            repo.update("policy/pack.json", _pack("9"))
        with self.assertRaises(RepositoryReadOnlyError):
            repo.delete("policy/pack.json")
        self.assertEqual(repo.revision(), 1)

    def test_from_loaded_bundle(self):
        from lokahi_bundle import load_bundle

        loaded = load_bundle(self.tar_path, [KEY])
        repo = VerifiedBundleDriver.from_loaded_bundle(loaded)
        self.assertEqual(repo.list(), ["policy/note.json", "policy/pack.json"])
        self.assertEqual(repo.revision(), 1)
        with self.assertRaises(RepositoryConfigError):
            repo.reload()


class WatcherCase(FileCase):
    def setUp(self):
        super().setUp()
        self.now = [EPOCH]

    def make_watcher(self, repo, **kw) -> PolicyLiveReloadWatcher:
        kw.setdefault("clock", lambda: self.now[0])
        return PolicyLiveReloadWatcher(repo, **kw)


class TestLiveReloadWatcher(WatcherCase):
    def test_swaps_on_clean_reload(self):
        repo = self.make_driver()
        watcher = self.make_watcher(repo)
        self.assertTrue(watcher.check_once())  # first check: no source change
        self.assertEqual(watcher.status()["last_check_at"], "2023-11-14T22:13:20+00:00")
        self.assertEqual(repo.revision(), 1)

        _write_json(self.root / "pack.json", _pack("2"))
        _bump_mtime(self.root / "pack.json")
        self.now[0] += 60
        self.assertTrue(watcher.check_once())
        self.assertEqual(repo.revision(), 2)
        self.assertEqual(repo.get("pack.json")["version"], "2")
        status = watcher.status()
        self.assertEqual(status["revision"], 2)
        self.assertEqual(status["reload_count"], 1)
        self.assertIsNone(status["last_error"])

    def test_failed_reload_keeps_old_revision_and_records_error(self):
        repo = self.make_driver()
        watcher = self.make_watcher(repo)
        self.assertTrue(watcher.check_once())

        target = self.root / "pack.json"
        target.write_text("{ broken", encoding="utf-8")
        _bump_mtime(target)
        self.assertFalse(watcher.check_once())
        self.assertEqual(repo.revision(), 1)
        self.assertEqual(repo.get("pack.json")["version"], "1")
        status = watcher.status()
        self.assertIn("MalformedPolicyError", status["last_error"])
        self.assertEqual(status["failure_count"], 1)
        self.assertEqual(status["revision"], 1)

        # Fix the file: the next poll retries (token never advanced) and swaps.
        _write_json(target, _pack("3"))
        _bump_mtime(target)
        self.assertTrue(watcher.check_once())
        self.assertEqual(repo.revision(), 2)
        self.assertEqual(repo.get("pack.json")["version"], "3")
        self.assertIsNone(watcher.status()["last_error"])

    def test_single_flight(self):
        repo = self.make_driver()
        gate = threading.Event()
        entered = threading.Event()
        calls = {"n": 0}

        def blocking_scanner(r):
            calls["n"] += 1
            entered.set()
            gate.wait(timeout=10.0)
            return r.source_fingerprint()

        watcher = self.make_watcher(repo, scanner=blocking_scanner)
        results: list[bool] = []
        thread = threading.Thread(target=lambda: results.append(watcher.check_once()))
        thread.start()
        try:
            self.assertTrue(entered.wait(timeout=5.0), "first check never entered the scanner")
            self.assertFalse(watcher.check_once())  # concurrent check: skipped
            self.assertEqual(calls["n"], 1)
            self.assertEqual(watcher.status()["skipped_count"], 1)
        finally:
            gate.set()
        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [True])

    def test_start_stop_polling(self):
        repo = self.make_driver()
        watcher = self.make_watcher(repo, poll_interval=0.05)
        self.assertTrue(watcher.start())
        self.assertFalse(watcher.start())  # already running
        try:
            deadline = time.time() + 5.0
            while watcher.status()["check_count"] < 1 and time.time() < deadline:
                time.sleep(0.01)
            self.assertGreaterEqual(watcher.status()["check_count"], 1)

            _write_json(self.root / "pack.json", _pack("2"))
            _bump_mtime(self.root / "pack.json")
            deadline = time.time() + 5.0
            while repo.revision() < 2 and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(repo.revision(), 2)
        finally:
            self.assertTrue(watcher.stop())
        self.assertFalse(watcher.status()["running"])
        self.assertTrue(watcher.stop())  # idempotent

    def test_config_refusals(self):
        repo = self.make_driver()
        with self.assertRaises(LiveReloadConfigError):
            PolicyLiveReloadWatcher(repo, poll_interval=0)
        with self.assertRaises(LiveReloadConfigError):
            PolicyLiveReloadWatcher(repo, scanner="not-callable")
        with self.assertRaises(LiveReloadConfigError):
            PolicyLiveReloadWatcher(repo, clock=42)
        with self.assertRaises(LiveReloadConfigError):
            PolicyLiveReloadWatcher(object(), poll_interval=1.0)


class TestHttpWiring(FileCase, BundleCase):
    # One temp dir holding both fixtures (calling both parents' setUp
    # would let the first TemporaryDirectory be GC-finalised away).
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.td = Path(self._tmp.name)
        self.root = self.td / "policies"
        self.root.mkdir(parents=True)
        _write_json(self.root / "pack.json", _pack("1"))
        _write_json(self.root / "sub" / "note.json", {"note": "hi"})
        self.src = self.td / "src"
        (self.src / "policy").mkdir(parents=True)
        _write_json(self.src / "policy" / "pack.json", _pack("1"))
        _write_json(self.src / "policy" / "note.json", {"note": "hi"})
        self.tar_path = self.td / "bundle.tar.gz"
        create_bundle(self.src, KEY, self.tar_path)
        self._servers: list[tuple] = []

    def tearDown(self):
        for server, thread in reversed(self._servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
        self._tmp.cleanup()

    def _fetcher(self, url):
        return self.tar_path.read_bytes()

    def _start_server(self, **kw):
        gateway = types.SimpleNamespace()
        server = build_server(
            gateway,
            "127.0.0.1",
            0,
            bearer_tokens=[TOKEN],
            **kw,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append((server, thread))
        return gateway, server, server.server_address[1]

    def _get_status(self, port: int):
        req = urllib.request.Request(f"http://127.0.0.1:{port}/management/status")
        req.add_header("Authorization", f"Bearer {TOKEN}")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_repository_revision_on_management_status(self):
        repo = self.make_driver()
        gateway, server, port = self._start_server(
            policy_repository=repo,
            discovery_url="https://control-plane.example/lokahi/bundle.tar.gz",
            discovery_trusted_keys=[KEY],
            discovery_fetcher=self._fetcher,
            discovery_poll_interval=60.0,
        )
        self.assertIs(gateway.policy_repository, repo)
        self.assertIs(server.policy_repository, repo)
        self.assertIsNone(server.policy_live_reload_watcher)

        code, body = self._get_status(port)
        self.assertEqual(code, 200)
        self.assertEqual(body["policy_repository_revision"], 1)
        self.assertEqual(body["policy_repository"]["revision"], 1)
        self.assertEqual(body["policy_repository"]["driver"], "file")
        self.assertEqual(body["policy_repository"]["live_reload"], {"enabled": False})

        repo.reload()
        _write_json(self.root / "pack.json", _pack("2"))
        _bump_mtime(self.root / "pack.json")
        repo.reload()
        code, body = self._get_status(port)
        self.assertEqual(code, 200)
        self.assertEqual(body["policy_repository_revision"], 2)

    def test_status_404_when_discovery_off_even_with_repository(self):
        repo = self.make_driver()
        _gateway, _server, port = self._start_server(policy_repository=repo)
        code, body = self._get_status(port)
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "discovery_not_configured")

    def test_live_reload_watcher_lifecycle_in_build_server(self):
        repo = self.make_driver()
        gateway, server, port = self._start_server(
            policy_repository=repo,
            policy_live_reload_interval=0.05,
            discovery_url="https://control-plane.example/lokahi/bundle.tar.gz",
            discovery_trusted_keys=[KEY],
            discovery_fetcher=self._fetcher,
            discovery_poll_interval=60.0,
        )
        watcher = server.policy_live_reload_watcher
        self.assertIsNotNone(watcher)
        self.assertTrue(watcher.running)

        _write_json(self.root / "pack.json", _pack("2"))
        _bump_mtime(self.root / "pack.json")
        deadline = time.time() + 5.0
        body = {}
        while time.time() < deadline:
            code, body = self._get_status(port)
            if code == 200 and body.get("policy_repository_revision") == 2:
                break
            time.sleep(0.02)
        self.assertEqual(body.get("policy_repository_revision"), 2)
        self.assertEqual(body["policy_repository"]["live_reload"]["enabled"], True)

        server.shutdown()
        server.server_close()
        thread = self._servers[-1][1]
        thread.join(timeout=5.0)
        self.assertFalse(watcher.running, "live-reload thread survived server_close")
        self._servers.pop()  # already closed; tearDown must not double-close

    def test_config_refusals(self):
        repo = self.make_driver()
        gateway = types.SimpleNamespace()
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, policy_repository=repo, bundle_path=str(self.tar_path),
                         bundle_trusted_keys=[KEY])
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, policy_live_reload_interval=1.0)
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, policy_repository=object())
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, policy_repository=repo, policy_live_reload_interval=0)

        # Off by default: a plain handler has no repository/watcher.
        handler = make_handler(types.SimpleNamespace())
        self.assertIsNone(handler.policy_repository)
        self.assertIsNone(handler.policy_live_reload_watcher)


if __name__ == "__main__":
    unittest.main()
