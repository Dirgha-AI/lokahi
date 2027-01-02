# -*- coding: utf-8 -*-
"""Per-principal windows, failure bursts and reservations (WP-A2).

These exercise the real gateway and the real hash-chained ledger -- no mocked
verifier, no injected clock inside the gate -- so a per-agent cap that only
exists in a dict would not pass them:

* one OAuth subject cannot spend another subject's window;
* the manifest-wide caps keep applying on top of the per-principal ones
  (defense in depth against account rotation);
* three sub-cap calls cannot split one over-cap action (anti-splitting);
* a principal that keeps getting refused is put in cooldown;
* an in-flight reservation is counted before it is ledgered and is never
  released to zero silently.

Run: python3 -m pytest tests/test_temporal_principal.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_temporal import (  # noqa: E402
    ALLOW,
    FORBIDDEN,
    TemporalConfig,
    TemporalConfigError,
    TemporalLedger,
)
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"temporal-principal-manifest-key0"
NOW = 1_800_000_000.0
NODE = "wp-a2-node"


def call(tool: str, args: dict, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def make_manifest(sequence: dict, **over) -> Manifest:
    manifest = Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:wp-a2.example/steward",
        approval_window_seconds=900,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
        },
        sequence=dict(sequence),
    )
    for key, value in over.items():
        setattr(manifest, key, value)
    return manifest.sign(Signer(KEY))


def gateway(sequence: dict) -> LokahiMCPGateway:
    return LokahiMCPGateway(
        make_manifest(sequence),
        Signer(KEY),
        approvers={},
        approval_store=ApprovalStore(),
    )


def reasons(response: dict) -> list[str]:
    if response.get("allowed"):
        return list(response["lokahi_receipt"].get("reasons", []))
    return list(response.get("error", {}).get("data", {}).get("reasons", []))


PER_AGENT = {
    "window_seconds": 86400,
    "tools": ["read_meter"],
    "max_calls": 6,
    "principal_scope": "per_agent",
    "principal_max_calls": 3,
}


class TestPrincipalScopedWindows(unittest.TestCase):
    def test_one_subject_cannot_spend_another_subjects_window(self):
        gw = gateway(PER_AGENT)
        for index in range(3):
            response = gw.intercept(call("read_meter", {"meter_id": "M-1"}, index), now=NOW,
                                    principal="user:alice")
            self.assertTrue(response["allowed"], response)
        fourth = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 4), now=NOW,
                              principal="user:alice")
        self.assertFalse(fourth["allowed"], fourth)
        self.assertIn("sequence_principal_calls_exceeded:3>=3", reasons(fourth))

        other = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 5), now=NOW,
                             principal="user:bob")
        self.assertTrue(other["allowed"], other)
        self.assertEqual(other["lokahi_receipt"]["sequence"]["principal"], "user:bob")
        entries = [e for e in gw.ledger.entries if e.get("principal") == "user:bob"]
        self.assertEqual(len(entries), 1)

    def test_manifest_aggregate_cap_still_applies(self):
        gw = gateway(PER_AGENT)
        for index in range(3):
            self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, index),
                                         now=NOW, principal="user:alice")["allowed"])
        for index in range(3):
            self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 10 + index),
                                         now=NOW, principal="user:bob")["allowed"])
        blocked = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 20), now=NOW,
                               principal="user:carol")
        self.assertFalse(blocked["allowed"], blocked)
        self.assertIn("sequence_calls_exceeded:6>=6", reasons(blocked))

    def test_unmeasurable_principal_is_refused_not_shared(self):
        gw = gateway(PER_AGENT)
        response = gw.intercept(call("read_meter", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(response["allowed"], response)
        self.assertIn("sequence_principal_unmeasurable", reasons(response))

    def test_manifest_scope_keeps_legacy_behaviour(self):
        gw = gateway({"window_seconds": 86400, "tools": ["read_meter"], "max_calls": 2})
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW,
                                     principal="user:alice")["allowed"])
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 2), now=NOW,
                                     principal="user:bob")["allowed"])
        third = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 3), now=NOW,
                             principal="user:carol")
        self.assertFalse(third["allowed"])
        self.assertIn("sequence_calls_exceeded:2>=2", reasons(third))

    def test_anti_splitting_across_a_subject(self):
        gw = gateway(
            {
                "window_seconds": 86400,
                "tools": ["pay_invoice"],
                "amount_arg": "amount_usd",
                "amount_cap": 100,
                "principal_scope": "per_agent",
                "principal_amount_cap": 40,
                "on_exceed": "refuse",
            }
        )
        first = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 1),
                             now=NOW, principal="user:alice")
        second = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 2),
                              now=NOW, principal="user:alice")
        third = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 3),
                             now=NOW, principal="user:alice")
        self.assertTrue(first["allowed"], first)
        self.assertTrue(second["allowed"], second)
        self.assertFalse(third["allowed"], third)
        self.assertIn("sequence_principal_cap_exceeded:amount_usd", reasons(third))
        # The manifest-wide cap is untouched by one subject's spending.
        other = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 4),
                             now=NOW, principal="user:bob")
        self.assertTrue(other["allowed"], other)


class TestFailureBurst(unittest.TestCase):
    # One allowed call per subject, then refusals: the refusals are ledgered
    # by the temporal gate itself, which is what the burst window counts.
    BURST = {
        "window_seconds": 3600,
        "tools": ["read_meter"],
        "max_calls": 100,
        "principal_scope": "per_agent",
        "principal_max_calls": 1,
        "denied_calls": {"max": 3, "cooldown_seconds": 60},
    }

    def _hammer(self, gw, principal, count, start=2):
        last = None
        for index in range(start, start + count):
            last = gw.intercept(call("read_meter", {"meter_id": "M-1"}, index), now=NOW,
                                principal=principal)
        return last

    def test_repeated_denials_trip_a_cooldown(self):
        gw = gateway(self.BURST)
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW,
                                     principal="user:mallory")["allowed"])
        for index in range(3):
            response = self._hammer(gw, "user:mallory", 1, start=2 + index)
            self.assertFalse(response["allowed"], response)
            self.assertIn("sequence_principal_calls_exceeded", " ".join(reasons(response)))
        blocked = self._hammer(gw, "user:mallory", 1, start=9)
        self.assertFalse(blocked["allowed"], blocked)
        self.assertTrue(
            any(reason.startswith("sequence_failure_burst:denied=3>=3")
                for reason in reasons(blocked)),
            reasons(blocked),
        )

    def test_successful_calls_do_not_trip_the_burst(self):
        gw = gateway(self.BURST)
        for index in range(30):
            response = gw.intercept(call("read_meter", {"meter_id": "M-1"}, index), now=NOW,
                                    principal=f"user:member-{index}")
            self.assertTrue(response["allowed"], response)
        after = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 99), now=NOW,
                             principal="user:fresh")
        self.assertTrue(after["allowed"], after)

    def test_cooldown_expires(self):
        gw = gateway(self.BURST)
        gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW, principal="user:mallory")
        self._hammer(gw, "user:mallory", 3)
        self.assertFalse(self._hammer(gw, "user:mallory", 1, start=10)["allowed"])
        # One cooldown later the burst no longer blocks (the per-principal cap
        # still may): the two windows are independent.
        just_after = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 11), now=NOW + 61,
                                  principal="user:mallory")
        self.assertNotIn("sequence_failure_burst", " ".join(reasons(just_after)))
        later = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 12), now=NOW + 3601,
                             principal="user:mallory")
        self.assertTrue(later["allowed"], later)

    def test_burst_is_principal_scoped(self):
        gw = gateway(self.BURST)
        gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW, principal="user:mallory")
        self._hammer(gw, "user:mallory", 3)
        other = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 20), now=NOW,
                             principal="user:alice")
        self.assertTrue(other["allowed"], other)


class TestReservation(unittest.TestCase):
    SEQUENCE = {
        "window_seconds": 86400,
        "tools": ["pay_invoice"],
        "amount_arg": "amount_usd",
        "amount_cap": 100,
        "on_exceed": "refuse",
        "reservation": {"amount_arg": "amount_usd", "per_call_cap": 30, "ttl_seconds": 60},
    }

    def test_reservation_config_is_signed_and_validated(self):
        manifest = make_manifest(self.SEQUENCE)
        config = TemporalConfig.from_manifest(manifest)
        self.assertEqual(config.reservation.per_call_cap, 30)
        self.assertEqual(config.reservation.ttl_seconds, 60)
        for bad in (
            {"amount_arg": "amount_usd", "per_call_cap": -1},
            {"amount_arg": "", "per_call_cap": 5},
            {"amount_arg": "amount_usd", "per_call_cap": 5, "ttl_seconds": 0},
            {"amount_arg": "amount_usd", "per_call_cap": 5, "unknown": 1},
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


if __name__ == "__main__":
    unittest.main()
