# -*- coding: utf-8 -*-
"""Authenticated VLA latch reset and external silence watchdog (G-41)."""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from vla.physical_manifest import load_physical_vla  # noqa: E402
from vla.vla_gate import (  # noqa: E402
    ARMED,
    E_STOP,
    LokahiVLAGate,
    VLAResetUnauthorized,
    sign_reset_authorization,
)
from vla.watchdog import ExternalWatchdog  # noqa: E402

try:
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519 = True
except Exception:  # pragma: no cover - cryptography absent
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519 = False


def _manifest() -> dict:
    return {
        "node": "robot:reset-test",
        "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
        "physical_vla": {
            "max_action_age_ms": 150.0,
            "watchdog_timeout_ms": 500.0,
            "control_period_ms": 20.0,
            "max_gate_eval_us": 10_000_000.0,
            "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
            "keep_out_aabbs": [],
            "kinematic_limits": {"max_pos_delta_m": 0.25},
        },
    }


def _gate(**kwargs) -> LokahiVLAGate:
    config = load_physical_vla(_manifest(), verifier=lambda _doc: True)
    return LokahiVLAGate(config, **kwargs)


@unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
class TestAuthenticatedReset(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = self._tmp
        self.signer = Ed25519Signer.generate()
        self.verifier = Ed25519Verifier.from_public_bytes(self.signer.public_bytes())
        self.gate = _gate(reset_verifier=self.verifier, gate_id="test-gate")
        self.gate.trip_watchdog("test_latch")
        self.ts = time.time_ns()

    def tearDown(self):
        self._tmp.cleanup()

    def test_reset_requires_a_valid_operator_authorization(self):
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            self.gate.human_reset("operator:salik", self.ts)
        self.assertEqual(str(ctx.exception), "reset_authorization_missing")
        self.assertEqual(self.gate.state, E_STOP)

        bad = sign_reset_authorization(self.signer, "operator:salik", E_STOP, self.ts, gate_id=self.gate.gate_id)
        bad["operator"] = "operator:someone-else"
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            self.gate.human_reset("operator:salik", self.ts, authorization=bad)
        self.assertEqual(str(ctx.exception), "reset_authorization_mismatch")

        wrong_state = sign_reset_authorization(self.signer, "operator:salik", ARMED, self.ts, gate_id=self.gate.gate_id)
        with self.assertRaises(VLAResetUnauthorized):
            self.gate.human_reset("operator:salik", self.ts, authorization=wrong_state)

        bad_sig = sign_reset_authorization(self.signer, "operator:salik", E_STOP, self.ts, gate_id=self.gate.gate_id)
        bad_sig["signature"] = "00" * 64
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            self.gate.human_reset("operator:salik", self.ts, authorization=bad_sig)
        self.assertEqual(str(ctx.exception), "reset_authorization_invalid")
        self.assertEqual(self.gate.state, E_STOP)

        auth = sign_reset_authorization(self.signer, "operator:salik", E_STOP, self.ts, gate_id=self.gate.gate_id)
        entry = self.gate.human_reset("operator:salik", authorization=auth)
        self.assertTrue(entry["authorization_verified"])
        self.assertEqual(entry["previous_state"], E_STOP)
        self.assertEqual(self.gate.state, ARMED)

    def test_another_operators_key_is_refused(self):
        other = Ed25519Signer.generate()
        auth = sign_reset_authorization(other, "operator:salik", E_STOP, self.ts, gate_id=self.gate.gate_id)
        with self.assertRaises(VLAResetUnauthorized):
            self.gate.human_reset("operator:salik", self.ts, authorization=auth)
        self.assertEqual(self.gate.state, E_STOP)

    def test_replayed_or_stale_authorization_is_refused(self):
        auth = sign_reset_authorization(self.signer, "operator:salik", E_STOP, self.ts, gate_id=self.gate.gate_id)
        self.gate.human_reset("operator:salik", authorization=auth)
        self.gate.trip_watchdog("second_latch")
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            self.gate.human_reset("operator:salik", authorization=auth)
        self.assertEqual(str(ctx.exception), "reset_authorization_replayed")
        old_ts = time.time_ns() - 10_000_000_000_000
        old_auth = sign_reset_authorization(self.signer, "operator:salik", E_STOP, old_ts, gate_id=self.gate.gate_id)
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            self.gate.human_reset("operator:salik", authorization=old_auth)
        self.assertEqual(str(ctx.exception), "reset_authorization_stale")
        self.assertEqual(self.gate.state, E_STOP)

    def test_authorization_is_bound_to_the_gate(self):
        other_gate = _gate(reset_verifier=self.verifier, gate_id="another-gate")
        other_gate.trip_watchdog("latch")
        auth = sign_reset_authorization(
            self.signer, "operator:salik", E_STOP, self.ts, gate_id=self.gate.gate_id,
        )
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            other_gate.human_reset("operator:salik", authorization=auth)
        self.assertEqual(str(ctx.exception), "reset_authorization_mismatch")
        self.assertEqual(other_gate.state, E_STOP)

    def test_replay_state_survives_restart_when_a_path_is_configured(self):
        path = os.path.join(self.tmp.name, "replay.json")
        gate = _gate(reset_verifier=self.verifier, gate_id="persist-gate", reset_replay_path=path)
        gate.trip_watchdog("latch")
        auth = sign_reset_authorization(
            self.signer, "operator:salik", E_STOP, self.ts, gate_id="persist-gate",
        )
        gate.human_reset("operator:salik", authorization=auth)
        reopened = _gate(reset_verifier=self.verifier, gate_id="persist-gate", reset_replay_path=path)
        reopened.trip_watchdog("latch")
        with self.assertRaises(VLAResetUnauthorized) as ctx:
            reopened.human_reset("operator:salik", authorization=auth)
        self.assertEqual(str(ctx.exception), "reset_authorization_replayed")

    def test_legacy_reset_without_a_verifier_still_works(self):
        gate = _gate()
        gate.trip_watchdog("test_latch")
        entry = gate.human_reset("operator:salik", self.ts)
        self.assertFalse(entry["authorization_verified"])
        self.assertEqual(gate.state, ARMED)


class TestExternalWatchdog(unittest.TestCase):
    def test_silence_trips_the_gate_once(self):
        gate = _gate()
        now_clock = [0]
        watchdog = ExternalWatchdog(
            gate, timeout_ms=100.0, clock_ns=lambda: now_clock[0],
            now_ns=lambda: 1_800_000_000_000_000_000, poll_interval_s=0.01,
        )
        watchdog.touch()
        now_clock[0] = 90 * 1_000_000
        self.assertFalse(watchdog.check_once())
        self.assertEqual(gate.state, ARMED)
        now_clock[0] = 140 * 1_000_000
        self.assertTrue(watchdog.check_once())
        self.assertEqual(gate.state, E_STOP)
        self.assertIn("external_silence", gate.latch_reason)
        self.assertFalse(watchdog.check_once())
        self.assertEqual(watchdog.status()["trips"], 1)

    def test_touch_postpones_the_trip(self):
        gate = _gate()
        now_clock = [0]
        watchdog = ExternalWatchdog(
            gate, timeout_ms=100.0, clock_ns=lambda: now_clock[0],
            poll_interval_s=0.01,
        )
        now_clock[0] = 80 * 1_000_000
        watchdog.touch()
        now_clock[0] = 120 * 1_000_000
        self.assertFalse(watchdog.check_once())
        self.assertEqual(gate.state, ARMED)

    def test_background_thread_latches_a_silent_gate(self):
        gate = _gate()
        watchdog = ExternalWatchdog(gate, timeout_ms=25.0, poll_interval_s=0.005)
        self.assertTrue(watchdog.start())
        try:
            deadline = time.time() + 2.0
            while gate.state != E_STOP and time.time() < deadline:
                time.sleep(0.01)
            self.assertEqual(gate.state, E_STOP)
            self.assertTrue(watchdog.status()["tripped"])
        finally:
            watchdog.stop()
        self.assertFalse(watchdog.running)

    def test_watchdog_trips_again_after_a_gate_reset(self):
        gate = _gate()
        now_clock = [0]
        watchdog = ExternalWatchdog(
            gate, timeout_ms=100.0, clock_ns=lambda: now_clock[0],
            now_ns=lambda: 1_800_000_000_000_000_000, poll_interval_s=0.01,
        )
        now_clock[0] = 200 * 1_000_000
        self.assertTrue(watchdog.check_once())
        self.assertEqual(gate.state, E_STOP)
        gate.human_reset("operator:salik", 1)
        now_clock[0] = 400 * 1_000_000
        self.assertFalse(watchdog.check_once())
        now_clock[0] = 600 * 1_000_000
        self.assertTrue(watchdog.check_once())
        self.assertEqual(watchdog.status()["trips"], 2)

    def test_invalid_configuration_is_refused(self):
        with self.assertRaises(ValueError):
            ExternalWatchdog(_gate(), timeout_ms=0)
        with self.assertRaises(ValueError):
            ExternalWatchdog(object(), timeout_ms=10)


if __name__ == "__main__":
    unittest.main()
