# -*- coding: utf-8 -*-
"""Reservation (reserve-before-forward) tests for WP-A2.

Real TemporalLedger instances over real signed manifests -- no mocked clock
inside the gate, no stubbed store: a hold that only exists in a comment would
not pass these.

Run: python3 -m pytest tests/test_temporal_reservation.py
"""
import os
import sys
import threading
import unittest
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_temporal import (  # noqa: E402
    ALLOW,
    FORBIDDEN,
    TemporalConfig,
    TemporalConfigError,
    TemporalLedger,
)
from test_temporal_principal import (  # noqa: E402
    KEY,
    NODE,
    NOW,
    Signer,
    call,
    gateway,
    make_manifest,
    reasons,
)

class TestReservation(unittest.TestCase):
    SEQUENCE = {
        "window_seconds": 86400,
        "tools": ["pay_invoice"],
        "amount_arg": "amount_usd",
        "amount_cap": 100,
        "on_exceed": "refuse",
        "reservation": {"per_call_cap": 30, "ttl_seconds": 60},
    }

    def test_reservation_config_is_signed_and_validated(self):
        manifest = make_manifest(self.SEQUENCE)
        config = TemporalConfig.from_manifest(manifest)
        self.assertEqual(config.reservation.per_call_cap, 30)
        self.assertEqual(config.reservation.ttl_seconds, 60)
        for bad in (
            {"per_call_cap": -1},
            {"per_call_cap": 0},
            {"per_call_cap": 5, "ttl_seconds": 0},
            {"per_call_cap": 5, "unknown": 1},
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(TemporalConfigError):
                    TemporalConfig.from_manifest(make_manifest({**self.SEQUENCE, "reservation": bad}))

    def test_in_flight_hold_blocks_the_next_call_until_settled(self):
        ledger = TemporalLedger.from_manifest(make_manifest(self.SEQUENCE))
        reservation = ledger.reserve("user:alice", 30, NOW)
        self.assertIsNotNone(reservation)
        held = ledger.admit([], "pay_invoice", {"amount_usd": 80}, NOW, NODE, principal="user:alice")
        self.assertEqual(held.verdict, FORBIDDEN)
        self.assertIn("sequence_cap_exceeded:amount_usd", held.reasons)

        settlement = ledger.settle(reservation, 20)
        self.assertEqual(settlement["charged"], 20.0)
        free = ledger.admit([], "pay_invoice", {"amount_usd": 80}, NOW, NODE, principal="user:alice")
        self.assertEqual(free.verdict, ALLOW, free.reasons)

    def test_abandoned_hold_keeps_counting_until_ttl(self):
        ledger = TemporalLedger.from_manifest(make_manifest(self.SEQUENCE))
        reservation = ledger.reserve("user:alice", 30, NOW)
        settlement = ledger.settle(reservation, None)
        self.assertTrue(settlement["pending_ttl"])
        self.assertFalse(settlement["charged"] == 0)
        amount, count = ledger.active_reservations(NOW + 1)
        self.assertEqual((amount, count), (30, 1))
        blocked = ledger.admit([], "pay_invoice", {"amount_usd": 80}, NOW + 1, NODE,
                               principal="user:alice")
        self.assertEqual(blocked.verdict, FORBIDDEN)
        expired = ledger.active_reservations(NOW + 61)
        self.assertEqual(expired, (0, 0))
        allowed = ledger.admit([], "pay_invoice", {"amount_usd": 80}, NOW + 61, NODE,
                               principal="user:alice")
        self.assertEqual(allowed.verdict, ALLOW, allowed.reasons)

    def test_concurrent_admit_and_reserve_cannot_overshoot(self):
        # Cap 100, a 30 hold per call and a 20 request: at most three calls can
        # be in flight (3 x 30 = 90 leaves 10 < 20). Before the hold moved into
        # the admission critical section every thread passed and overshot.
        ledger = TemporalLedger.from_manifest(make_manifest(self.SEQUENCE))
        barrier = threading.Barrier(12)
        results = []
        results_lock = threading.Lock()

        def worker():
            barrier.wait()
            verdict = ledger.admit(
                [], "pay_invoice", {"amount_usd": 20}, NOW, NODE,
                principal="user:alice", reserve_amount=30,
            )
            with results_lock:
                results.append(verdict)

        threads = [threading.Thread(target=worker) for _ in range(12)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        admitted = [verdict for verdict in results if verdict.allowed]
        self.assertGreaterEqual(len(admitted), 1)
        self.assertLessEqual(len(admitted), 3, [v.reasons for v in results if v.allowed])
        self.assertTrue(all(verdict.reservation for verdict in admitted))
        held, count = ledger.active_reservations(NOW)
        self.assertEqual((held, count), (Decimal(30) * len(admitted), len(admitted)))

    def test_gateway_ledgers_and_settles_the_hold(self):
        gw = gateway(self.SEQUENCE)
        first = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 1),
                             now=NOW, principal="user:alice")
        self.assertTrue(first["allowed"], first)
        reservation_id = first["lokahi_receipt"]["sequence"]["reservation"]
        self.assertTrue(reservation_id.startswith("res-"))
        entry = gw.ledger.entries[-1]
        self.assertEqual(entry["sequence"]["reservation"], reservation_id)
        # Settled with the ledgered actual: the next call sees 20 spent, not
        # 20 plus a stale 30 hold.
        second = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 80}, 2),
                              now=NOW, principal="user:alice")
        self.assertTrue(second["allowed"], second)
        self.assertEqual(second["lokahi_receipt"]["sequence"]["used_before"]["amount_usd"], 20.0)
        third = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 10}, 3),
                             now=NOW, principal="user:alice")
        self.assertFalse(third["allowed"], third)

    def test_denied_call_does_not_hold(self):
        gw = gateway(self.SEQUENCE)
        denied = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 120}, 1),
                              now=NOW, principal="user:alice")
        self.assertFalse(denied["allowed"], denied)
        # A refused call never reaches the forward seam, so it holds nothing.
        self.assertEqual(gw.temporal.active_reservations(NOW), (0, 0))


    def test_concurrent_request_larger_than_per_call_cap_never_overspends(self):
        ledger = TemporalLedger.from_manifest(make_manifest(self.SEQUENCE))
        barrier, results, lock = threading.Barrier(8), [], threading.Lock()
        def worker():
            barrier.wait()
            v = ledger.admit([], "pay_invoice", {"amount_usd": 60}, NOW, NODE, principal="user:alice", reserve_amount=30)
            with lock:
                results.append(v)
        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        admitted = [v for v in results if v.allowed]
        self.assertEqual(len(admitted), 1)
        self.assertEqual(ledger.active_reservations(NOW), (Decimal(60), 1))

    def test_unforwarded_refusal_does_not_exhaust_shared_window(self):
        m = make_manifest(self.SEQUENCE)
        m.tools["pay_invoice"]["class"] = "irreversible"
        m.sign(Signer(KEY))
        from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway
        gw = LokahiMCPGateway(m, Signer(KEY), approvers={}, approval_store=ApprovalStore())
        for i in range(4):
            self.assertFalse(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 1}, i), now=NOW, principal="user:alice")["allowed"])
        self.assertEqual(gw.temporal.active_reservations(NOW), (0, 0))
        bob = gw.temporal.admit(gw.ledger.entries, "pay_invoice", {"amount_usd": 20}, NOW, NODE, principal="user:bob")
        self.assertEqual(bob.verdict, ALLOW, bob.reasons)


if __name__ == "__main__":
    unittest.main()
