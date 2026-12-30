# -*- coding: utf-8 -*-
"""Gateway wiring for the signed policy bundle store (G-19).

The gateway can start from the active bundle in a ``PolicyBundleStore`` and
hot-swap on store activation or rollback without a restart; a failed refresh
keeps the last good bundle. Also pins the store watcher's single-flight
behaviour and failure accounting.
"""
from __future__ import annotations

import sys
import tempfile
import time
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402
from lokahi_policy_bundles import (  # noqa: E402
    BundleStoreError,
    BundleStoreWatcher,
    PolicyBundleStore,
    sign_policy_bundle,
)

try:
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519 = True
except Exception:  # pragma: no cover - cryptography absent
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519 = False


def _payload(version: int) -> dict:
    return {"rules": [{"id": f"allow-read-{version}", "effect": "allow",
                       "conditions": {"tool": "read_meter"}}]}


@unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
class TestBundleStoreGateway(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = Ed25519Signer.generate()
        self.verifier = Ed25519Verifier.from_public_bytes(self.signer.public_bytes())
        self.store = PolicyBundleStore(self.root / "store")
        self.v1 = sign_policy_bundle("safety", 1, _payload(1), self.signer)
        self.v2 = sign_policy_bundle("safety", 2, _payload(2), self.signer)
        self.store.activate(self.v1, self.verifier)

    def tearDown(self):
        self._tmp.cleanup()

    def _gateway(self):
        return types.SimpleNamespace()

    def _wait(self, predicate, timeout=3.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.02)
        return predicate()

    def test_gateway_starts_from_the_active_store_bundle(self):
        gateway = self._gateway()
        handler = make_handler(
            gateway,
            bundle_store_path=str(self.root / "store"),
            bundle_trusted_keys=[self.verifier],
        )
        self.assertEqual(gateway.bundle.payload, _payload(1))
        watcher = getattr(handler, "bundle_store_watcher")
        self.assertIsNotNone(watcher)
        self.assertEqual(watcher.status()["applied_version"], 1)

    def test_store_bundle_id_is_inferred_for_a_single_bundle(self):
        gateway = self._gateway()
        make_handler(
            gateway,
            bundle_store_path=str(self.root / "store"),
            bundle_trusted_keys=[self.verifier],
        )
        self.assertEqual(gateway.bundle.payload, _payload(1))

    def test_unknown_bundle_store_bundle_id_is_refused(self):
        with self.assertRaises(HttpTransportError):
            make_handler(
                self._gateway(),
                bundle_store_path=str(self.root / "store"),
                bundle_store_bundle_id="does-not-exist",
                bundle_trusted_keys=[self.verifier],
            )

    def test_store_loads_the_rules_payload_and_hot_swaps(self):
        gateway = self._gateway()
        handler = make_handler(
            gateway,
            bundle_store_path=str(self.root / "store"),
            bundle_trusted_keys=[self.verifier],
            dak_mode="enforce",
        )
        self.assertEqual(gateway.bundle.policies["bundle.json"]["rules"], _payload(1)["rules"])
        watcher = handler.bundle_store_watcher
        self.store.activate(self.v2, self.verifier)
        self.assertTrue(watcher.check_once())
        self.assertEqual(gateway.bundle.payload, _payload(2))

    def test_missing_trusted_keys_is_refused(self):
        with self.assertRaises(HttpTransportError):
            make_handler(self._gateway(), bundle_store_path=str(self.root / "store"))

    def test_empty_store_is_refused(self):
        empty = Path(self._tmp.name) / "empty"
        with self.assertRaises(HttpTransportError):
            make_handler(
                self._gateway(), bundle_store_path=str(empty), bundle_trusted_keys=[self.verifier],
            )

    def test_ambiguous_store_requires_bundle_id(self):
        other = sign_policy_bundle("other", 1, _payload(9), self.signer)
        self.store.activate(other, self.verifier)
        with self.assertRaises(HttpTransportError):
            make_handler(
                self._gateway(),
                bundle_store_path=str(self.root / "store"),
                bundle_trusted_keys=[self.verifier],
            )
        gateway = self._gateway()
        make_handler(
            gateway,
            bundle_store_path=str(self.root / "store"),
            bundle_store_bundle_id="safety",
            bundle_trusted_keys=[self.verifier],
        )
        self.assertEqual(gateway.bundle.payload, _payload(1))

    def test_bundle_path_and_store_path_are_alternatives(self):
        with self.assertRaises(HttpTransportError):
            make_handler(
                self._gateway(),
                bundle_path=str(self.root / "some-bundle"),
                bundle_store_path=str(self.root / "store"),
                bundle_trusted_keys=[self.verifier],
            )

    def test_activation_and_rollback_hot_swap_without_restart(self):
        gateway = self._gateway()
        server = build_server(
            gateway,
            "127.0.0.1",
            0,
            bundle_store_path=str(self.root / "store"),
            bundle_trusted_keys=[self.verifier],
            bundle_store_poll_interval=0.02,
        )
        try:
            self.assertTrue(server.bundle_store_watcher.running)
            self.store.activate(self.v2, self.verifier)
            self.assertTrue(self._wait(lambda: server.bundle_store_watcher.status()["swaps"] == 1))
            self.assertEqual(gateway.bundle.payload, _payload(2))
            self.store.rollback("safety", trusted_keys=self.verifier)
            self.assertTrue(self._wait(lambda: server.bundle_store_watcher.status()["swaps"] == 2))
            self.assertEqual(gateway.bundle.payload, _payload(1))
        finally:
            server.server_close()
        self.assertFalse(server.bundle_store_watcher.running)

    def test_tampered_active_bundle_keeps_the_last_good_bundle(self):
        gateway = self._gateway()
        handler = make_handler(
            gateway,
            bundle_store_path=str(self.root / "store"),
            bundle_trusted_keys=[self.verifier],
        )
        watcher = handler.bundle_store_watcher
        watcher.seed(1)
        self.store.activate(self.v2, self.verifier)
        stored = self.root / "store" / "bundles" / "safety" / "2.json"
        stored.write_text(stored.read_text(encoding="utf-8").replace("allow-read-2", "allow-read-X"), encoding="utf-8")
        self.assertFalse(watcher.check_once())
        self.assertEqual(gateway.bundle.payload, _payload(1))
        self.assertGreaterEqual(watcher.status()["failures"], 1)
        self.assertIn("last_error", watcher.status())


@unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
class TestBundleStoreWatcher(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = Ed25519Signer.generate()
        self.verifier = Ed25519Verifier.from_public_bytes(self.signer.public_bytes())
        self.store = PolicyBundleStore(self.root / "store")
        self.store.activate(sign_policy_bundle("safety", 1, _payload(1), self.signer), self.verifier)
        self.seen = []
        self.watcher = BundleStoreWatcher(
            self.store, "safety", [self.verifier], poll_interval=1.0,
            on_change=self.seen.append,
        )

    def tearDown(self):
        self.watcher.stop()
        self._tmp.cleanup()

    def test_check_once_swaps_only_on_change_and_can_be_seeded(self):
        self.watcher.seed(1)
        self.assertTrue(self.watcher.check_once())
        self.assertEqual(self.seen, [])
        self.store.activate(sign_policy_bundle("safety", 2, _payload(2), self.signer), self.verifier)
        self.assertTrue(self.watcher.check_once())
        self.assertEqual(len(self.seen), 1)
        self.assertEqual(self.seen[0]["payload"], _payload(2))
        self.assertEqual(self.watcher.status()["swaps"], 1)
        self.assertTrue(self.watcher.check_once())
        self.assertEqual(len(self.seen), 1)

    def test_invalid_poll_interval_is_refused(self):
        for bad in (0, -1, "1", True, 9999):
            with self.subTest(bad=bad):
                with self.assertRaises(BundleStoreError):
                    BundleStoreWatcher(self.store, "safety", [self.verifier], poll_interval=bad)


if __name__ == "__main__":
    unittest.main()
