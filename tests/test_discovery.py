# -*- coding: utf-8 -*-
"""Management / discovery client (OPA parity gap 2).

Covers: verified swap, failed verification keeps the old bundle, failed
fetch keeps the old bundle, the status JSON surface, single-flight checks,
clean start/stop, the default ``file://`` fetcher, and the
``GET /management/status`` route (auth-consistent, config-gated, 404 when
discovery is off).

No network: the bundle source is always an injected fetcher (or a local
``file://`` tarball). The only sockets used are loopback to the handler
under test, mirroring ``tests/test_e2e_live_http.py``.

Run: python -m pytest tests/test_discovery.py
"""
import json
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

from lokahi_bundle import create_bundle, load_bundle  # noqa: E402
from lokahi_discovery import (  # noqa: E402
    DiscoveryClient,
    DiscoveryConfigError,
    management_status,
)
from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402

KEY = b"discovery-test-hmac-key-0000000000"
OTHER_KEY = b"discovery-test-other-key-00000000"
TOKEN = "discovery-test-token"
URL = "https://control-plane.example/lokahi/bundle.tar.gz"
EPOCH = 1_700_000_000.0  # 2023-11-14T22:13:20+00:00


def _pack(version: str) -> dict:
    return {
        "pack_id": "discovery-test-pack",
        "version": version,
        "tool_class_map": {"read_meter": "read", "cut_valve": "write_irreversible"},
        "deny_tools": ["cut_valve"],
    }


def _make_tar(root: Path, name: str, version: str, key=KEY):
    """Create a signed tarball bundle; return (tar_path, tar_bytes)."""
    src = root / f"src-{name}"
    (src / "policy").mkdir(parents=True)
    (src / "policy" / "pack.json").write_text(json.dumps(_pack(version)), encoding="utf-8")
    tar_path = root / f"{name}.tar.gz"
    create_bundle(src, key, tar_path)
    return tar_path, tar_path.read_bytes()


class FakeFetcher:
    """Injectable fetcher: records calls, optionally blocks, returns/raises."""

    def __init__(self, result=None, exc=None, gate=None):
        self.result = result
        self.exc = exc
        self.gate = gate
        self.entered = threading.Event()
        self.calls = 0
        self.urls: list[str] = []
        self._lock = threading.Lock()

    def __call__(self, url: str):
        with self._lock:
            self.calls += 1
            self.urls.append(url)
        self.entered.set()
        if self.gate is not None:
            self.gate.wait(timeout=10.0)
        if self.exc is not None:
            raise self.exc
        return self.result


class DiscoveryCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.v1_path, self.v1_bytes = _make_tar(self.root, "v1", "1")
        _v2_path, self.v2_bytes = _make_tar(self.root, "v2", "2")
        _evil_path, self.evil_bytes = _make_tar(self.root, "evil", "evil", key=OTHER_KEY)
        self.now = [EPOCH]

    def tearDown(self):
        self._tmp.cleanup()

    def make_client(self, fetcher, **kw) -> DiscoveryClient:
        kw.setdefault("clock", lambda: self.now[0])
        return DiscoveryClient(URL, [KEY], fetcher=fetcher, **kw)

    def pack_version(self, client: DiscoveryClient) -> str:
        return client.active_bundle.policies["policy/pack.json"]["version"]


class TestDiscoveryClient(DiscoveryCase):
    def test_successful_swap(self):
        fetcher = FakeFetcher(result=self.v1_bytes)
        client = self.make_client(fetcher)
        self.assertIsNone(client.active_bundle)

        self.assertTrue(client.check_once())
        first = client.active_bundle
        self.assertEqual(self.pack_version(client), "1")
        status = client.status()
        self.assertIsNotNone(status["last_success_at"])
        self.assertEqual(len(status["active_bundle_digest"]), 64)
        self.assertEqual(fetcher.urls, [URL])

        fetcher.result = self.v2_bytes
        self.now[0] += 60
        self.assertTrue(client.check_once())
        self.assertIsNot(client.active_bundle, first)
        self.assertEqual(self.pack_version(client), "2")
        self.assertNotEqual(client.status()["active_bundle_digest"], status["active_bundle_digest"])

    def test_failed_verification_keeps_old_bundle(self):
        fetcher = FakeFetcher(result=self.v1_bytes)
        client = self.make_client(fetcher)
        self.assertTrue(client.check_once())
        active = client.active_bundle
        success_at = client.status()["last_success_at"]

        fetcher.result = self.evil_bytes  # signed with an untrusted key
        self.assertFalse(client.check_once())
        self.assertIs(client.active_bundle, active)
        self.assertEqual(self.pack_version(client), "1")
        status = client.status()
        self.assertIn("UntrustedKeyError", status["last_error"])
        self.assertEqual(status["last_success_at"], success_at)
        self.assertEqual(status["failure_count"], 1)

    def test_failed_fetch_keeps_old_bundle(self):
        fetcher = FakeFetcher(exc=OSError("control plane unreachable"))
        client = self.make_client(fetcher)
        self.assertFalse(client.check_once())
        self.assertIsNone(client.active_bundle)
        self.assertIn("control plane unreachable", client.status()["last_error"])

        fetcher.exc = None
        fetcher.result = self.v1_bytes
        self.assertTrue(client.check_once())
        active = client.active_bundle
        fetcher.exc = OSError("control plane unreachable again")
        self.assertFalse(client.check_once())
        self.assertIs(client.active_bundle, active)
        self.assertIn("unreachable again", client.status()["last_error"])

    def test_status_json_contents(self):
        fetcher = FakeFetcher(result=self.v1_bytes)
        client = self.make_client(fetcher)
        self.assertTrue(client.check_once())

        status = management_status(client)
        parsed = json.loads(json.dumps(status))  # must be JSON-serialisable as-is
        self.assertEqual(parsed["enabled"], True)
        self.assertEqual(parsed["url"], URL)
        self.assertEqual(parsed["poll_interval_s"], 60.0)
        self.assertEqual(parsed["running"], False)
        self.assertEqual(parsed["last_check_at"], "2023-11-14T22:13:20+00:00")
        self.assertEqual(parsed["last_success_at"], "2023-11-14T22:13:20+00:00")
        self.assertIsNone(parsed["last_error"])
        self.assertEqual(parsed["active_bundle"]["version"], "lokahi-bundle/v1")
        self.assertEqual(parsed["active_bundle_digest"], parsed["active_bundle"]["digest"])
        self.assertEqual(parsed["active_bundle_version"], "lokahi-bundle/v1")
        self.assertEqual(len(parsed["active_bundle_digest"]), 64)
        self.assertEqual(parsed["check_count"], 1)
        self.assertEqual(parsed["success_count"], 1)
        self.assertEqual(parsed["failure_count"], 0)
        self.assertEqual(parsed["skipped_count"], 0)

        self.now[0] += 120
        fetcher.exc = OSError("boom")
        self.assertFalse(client.check_once())
        status = client.status()
        self.assertEqual(status["last_check_at"], "2023-11-14T22:15:20+00:00")
        self.assertEqual(status["last_error_at"], "2023-11-14T22:15:20+00:00")
        self.assertEqual(status["last_success_at"], "2023-11-14T22:13:20+00:00")
        self.assertIn("boom", status["last_error"])

    def test_single_flight(self):
        gate = threading.Event()
        fetcher = FakeFetcher(result=self.v1_bytes, gate=gate)
        client = self.make_client(fetcher)
        results: list[bool] = []
        thread = threading.Thread(target=lambda: results.append(client.check_once()))
        thread.start()
        try:
            self.assertTrue(fetcher.entered.wait(timeout=5.0), "first check never entered the fetcher")
            # A concurrent check must not start a second fetch.
            self.assertFalse(client.check_once())
            self.assertEqual(fetcher.calls, 1)
            self.assertEqual(client.status()["skipped_count"], 1)
        finally:
            gate.set()
        thread.join(timeout=5.0)
        self.assertFalse(thread.is_alive())
        self.assertEqual(results, [True])
        self.assertEqual(fetcher.calls, 1)
        self.assertEqual(self.pack_version(client), "1")

    def test_start_stop_polling_is_clean(self):
        fetcher = FakeFetcher(result=self.v1_bytes)
        client = self.make_client(fetcher, poll_interval=0.05)
        self.assertTrue(client.start())
        self.assertFalse(client.start())  # already running
        deadline = time.time() + 5.0
        while fetcher.calls < 1 and time.time() < deadline:
            time.sleep(0.01)
        self.assertGreaterEqual(fetcher.calls, 1)
        self.assertTrue(client.status()["running"])

        self.assertTrue(client.stop())
        self.assertFalse(client.status()["running"])
        calls_at_stop = fetcher.calls
        time.sleep(0.2)
        self.assertEqual(fetcher.calls, calls_at_stop)
        self.assertTrue(client.stop())  # idempotent

    def test_default_file_fetcher_no_network(self):
        client = DiscoveryClient(
            self.v1_path.as_uri(), [KEY], clock=lambda: self.now[0]
        )
        self.assertTrue(client.check_once())
        self.assertEqual(self.pack_version(client), "1")

    def test_initial_bundle_seeded_and_unchanged_is_not_a_swap(self):
        seeded = load_bundle(self.v1_path, [KEY])
        applied: list = []
        fetcher = FakeFetcher(result=self.v1_bytes)
        client = self.make_client(
            fetcher, initial_bundle=seeded, apply_bundle=applied.append
        )
        before = client.status()
        self.assertIsNotNone(before["active_bundle_digest"])
        self.assertEqual(before["active_bundle_version"], "lokahi-bundle/v1")

        self.assertTrue(client.check_once())  # verified success...
        self.assertIs(client.active_bundle, seeded)  # ...but no swap
        self.assertEqual(applied, [])

    def test_config_refusals(self):
        with self.assertRaises(DiscoveryConfigError):
            DiscoveryClient(URL, None)
        with self.assertRaises(DiscoveryConfigError):
            DiscoveryClient(URL, [])
        with self.assertRaises(DiscoveryConfigError):
            DiscoveryClient("", [KEY])
        with self.assertRaises(DiscoveryConfigError):
            DiscoveryClient(URL, [KEY], poll_interval=0)
        with self.assertRaises(DiscoveryConfigError):
            DiscoveryClient(URL, [KEY], timeout=0)
        with self.assertRaises(DiscoveryConfigError):
            DiscoveryClient(URL, [KEY], fetcher="not-callable")


class TestHttpStatusRoute(DiscoveryCase):
    def setUp(self):
        super().setUp()
        self._servers: list[tuple] = []

    def tearDown(self):
        for server, thread, client in reversed(self._servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)
            if client is not None:
                self.assertFalse(client.running, "discovery thread survived server_close")
        super().tearDown()

    def _start_server(self, fetcher, **kw):
        gateway = types.SimpleNamespace()
        server = build_server(
            gateway,
            "127.0.0.1",
            0,
            bearer_tokens=[TOKEN],
            discovery_url=URL,
            discovery_trusted_keys=[KEY],
            discovery_fetcher=fetcher,
            discovery_poll_interval=60.0,
            **kw,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append((server, thread, server.discovery_client))
        return gateway, server, server.server_address[1]

    def _get(self, port: int, path: str, token: str | None = TOKEN):
        req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
        if token is not None:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def _wait_for_bundle(self, gateway, version: str):
        deadline = time.time() + 5.0
        while time.time() < deadline:
            bundle = getattr(gateway, "bundle", None)
            if bundle is not None and bundle.policies["policy/pack.json"]["version"] == version:
                return bundle
            time.sleep(0.01)
        self.fail(f"gateway bundle never became version {version!r}")

    def test_status_route_auth_and_gateway_binding(self):
        fetcher = FakeFetcher(result=self.v1_bytes)
        gateway, _server, port = self._start_server(fetcher)
        bound = self._wait_for_bundle(gateway, "1")  # build_server started polling

        code, body = self._get(port, "/management/status", token=None)
        self.assertEqual(code, 401)

        code, body = self._get(port, "/management/status")
        self.assertEqual(code, 200)
        digest_v1 = body["active_bundle_digest"]
        self.assertEqual(body["enabled"], True)
        self.assertEqual(body["url"], URL)
        self.assertEqual(body["active_bundle_version"], "lokahi-bundle/v1")
        self.assertEqual(len(body["active_bundle_digest"]), 64)
        self.assertIsNotNone(body["last_success_at"])
        self.assertIsNone(body["last_error"])

        # Failed verification keeps the gateway on the old bundle...
        client = _server.discovery_client
        fetcher.result = self.evil_bytes
        self.assertFalse(client.check_once())
        self.assertIs(gateway.bundle, bound)

        # ...and a verified bundle swaps the gateway binding.
        fetcher.result = self.v2_bytes
        self.assertTrue(client.check_once())
        self.assertEqual(gateway.bundle.policies["policy/pack.json"]["version"], "2")
        _code, body = self._get(port, "/management/status")
        self.assertNotEqual(body["active_bundle_digest"], digest_v1)
        self.assertEqual(len(body["active_bundle_digest"]), 64)

    def test_status_route_404_when_discovery_not_configured(self):
        gateway = types.SimpleNamespace()
        server = build_server(gateway, "127.0.0.1", 0, bearer_tokens=[TOKEN])
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self._servers.append((server, thread, None))
        port = server.server_address[1]

        code, body = self._get(port, "/management/status")
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "discovery_not_configured")
        code, _body = self._get(port, "/management/status", token=None)
        self.assertEqual(code, 404)  # config gate answers before auth

    def test_make_handler_requires_trusted_keys_and_does_not_poll(self):
        fetcher = FakeFetcher(result=self.v1_bytes)
        with self.assertRaises(HttpTransportError):
            make_handler(
                types.SimpleNamespace(),
                discovery_url=URL,
                discovery_fetcher=fetcher,
            )
        handler = make_handler(
            types.SimpleNamespace(),
            discovery_url=URL,
            discovery_trusted_keys=[KEY],
            discovery_fetcher=fetcher,
        )
        client = handler.discovery_client
        self.assertIsNotNone(client)
        self.assertFalse(client.running)  # build_server owns start/stop
        self.assertEqual(fetcher.calls, 0)


if __name__ == "__main__":
    unittest.main()
