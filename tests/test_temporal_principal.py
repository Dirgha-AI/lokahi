"""Per-principal windows, failure bursts, and reservations (WP-A2)."""
import json
import os
import re
import sys
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_temporal
from lokahi import Manifest, Signer
from lokahi_temporal import ALLOW, TemporalConfig, TemporalLedger
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway

KEY = b"temporal-principal-manifest-key0"
NOW = 1_800_000_000.0
NODE = "wp-a2-node"

PER_AGENT = {
    "window_seconds": 86400, "tools": ["read_meter"], "max_calls": 6,
    "principal_scope": "per_agent", "principal_max_calls": 3,
}


def call(tool: str, args: dict, msg_id: int = 1) -> dict:
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": {"name": tool, "arguments": args}}


def make_manifest(sequence: dict, **over) -> Manifest:
    manifest = Manifest(
        node=NODE, informational=["meter_id"], forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL", residency=["IN"], exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z", steward="did:web:wp-a2.example/steward", approval_window_seconds=900,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {"class": "write", "args": {"meter_id": "meter_id", "amount_usd": ""}},
        },
        sequence=dict(sequence),
    )
    for k, v in over.items():
        setattr(manifest, k, v)
    return manifest.sign(Signer(KEY))


def gateway(sequence: dict) -> LokahiMCPGateway:
    return LokahiMCPGateway(make_manifest(sequence), Signer(KEY), approvers={}, approval_store=ApprovalStore())


def reasons(response: dict) -> list[str]:
    if response.get("allowed"):
        return list(response["lokahi_receipt"].get("reasons", []))
    return list(response.get("error", {}).get("data", {}).get("reasons", []))


class TestPrincipalScopedWindows(unittest.TestCase):
    def test_one_subject_cannot_spend_another_subjects_window(self):
        gw = gateway(PER_AGENT)
        for i in range(3):
            self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, i), now=NOW, principal="user:alice")["allowed"])
        fourth = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 4), now=NOW, principal="user:alice")
        self.assertFalse(fourth["allowed"])
        self.assertIn("sequence_principal_calls_exceeded:3>=3", reasons(fourth))
        other = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 5), now=NOW, principal="user:bob")
        self.assertTrue(other["allowed"])
        self.assertEqual(other["lokahi_receipt"]["sequence"]["principal"], "user:bob")
        self.assertEqual(len([e for e in gw.ledger.entries if e.get("principal") == "user:bob"]), 1)

    def test_manifest_aggregate_cap_still_applies(self):
        gw = gateway(PER_AGENT)
        for p, base in (("user:alice", 0), ("user:bob", 10)):
            for i in range(3):
                self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, base + i), now=NOW, principal=p)["allowed"])
        blocked = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 20), now=NOW, principal="user:carol")
        self.assertFalse(blocked["allowed"])
        self.assertIn("sequence_calls_exceeded:6>=6", reasons(blocked))

    def test_unmeasurable_principal_is_refused_not_shared(self):
        r = gateway(PER_AGENT).intercept(call("read_meter", {"meter_id": "M-1"}), now=NOW)
        self.assertFalse(r["allowed"])
        self.assertIn("sequence_principal_unmeasurable", reasons(r))

    def test_manifest_scope_keeps_legacy_behaviour(self):
        gw = gateway({"window_seconds": 86400, "tools": ["read_meter"], "max_calls": 2})
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW, principal="user:alice")["allowed"])
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 2), now=NOW, principal="user:bob")["allowed"])
        third = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 3), now=NOW, principal="user:carol")
        self.assertFalse(third["allowed"])
        self.assertIn("sequence_calls_exceeded:2>=2", reasons(third))

    def test_anti_splitting_across_a_subject(self):
        gw = gateway({"window_seconds": 86400, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
                      "amount_cap": 100, "principal_scope": "per_agent", "principal_amount_cap": 40, "on_exceed": "refuse"})
        self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 1), now=NOW, principal="user:alice")["allowed"])
        self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 2), now=NOW, principal="user:alice")["allowed"])
        third = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 3), now=NOW, principal="user:alice")
        self.assertFalse(third["allowed"])
        self.assertIn("sequence_principal_cap_exceeded:amount_usd", reasons(third))
        self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 4), now=NOW, principal="user:bob")["allowed"])


class TestFailureBurst(unittest.TestCase):
    BURST = {"window_seconds": 3600, "tools": ["read_meter"], "max_calls": 100,
             "principal_scope": "per_agent", "principal_max_calls": 1,
             "denied_calls": {"max": 3, "cooldown_seconds": 60}}

    def _hammer(self, gw, principal, count, start=2):
        last = None
        for i in range(start, start + count):
            last = gw.intercept(call("read_meter", {"meter_id": "M-1"}, i), now=NOW, principal=principal)
        return last

    def test_repeated_denials_trip_a_cooldown(self):
        gw = gateway(self.BURST)
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW, principal="user:mallory")["allowed"])
        for i in range(3):
            r = self._hammer(gw, "user:mallory", 1, start=2 + i)
            self.assertFalse(r["allowed"])
            self.assertIn("sequence_principal_calls_exceeded", " ".join(reasons(r)))
        blocked = self._hammer(gw, "user:mallory", 1, start=9)
        self.assertFalse(blocked["allowed"])
        self.assertTrue(any(r.startswith("sequence_failure_burst:denied=3>=3") for r in reasons(blocked)))

    def test_successful_calls_do_not_trip_the_burst(self):
        gw = gateway(self.BURST)
        for i in range(30):
            self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, i), now=NOW, principal=f"user:member-{i}")["allowed"])
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 99), now=NOW, principal="user:fresh")["allowed"])

    def test_cooldown_expires(self):
        gw = gateway(self.BURST)
        gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW, principal="user:mallory")
        self._hammer(gw, "user:mallory", 3)
        self.assertFalse(self._hammer(gw, "user:mallory", 1, start=10)["allowed"])
        just_after = gw.intercept(call("read_meter", {"meter_id": "M-1"}, 11), now=NOW + 61, principal="user:mallory")
        self.assertNotIn("sequence_failure_burst", " ".join(reasons(just_after)))
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 12), now=NOW + 3601, principal="user:mallory")["allowed"])

    def test_burst_is_principal_scoped(self):
        gw = gateway(self.BURST)
        gw.intercept(call("read_meter", {"meter_id": "M-1"}, 1), now=NOW, principal="user:mallory")
        self._hammer(gw, "user:mallory", 3)
        self.assertTrue(gw.intercept(call("read_meter", {"meter_id": "M-1"}, 20), now=NOW, principal="user:alice")["allowed"])


class TestReviewRegressions(unittest.TestCase):
    def test_docstring_example_loads_cleanly(self):
        m = re.search(r'"sequence":\s*(\{.*?\n    \})', lokahi_temporal.__doc__, re.DOTALL)
        self.assertIsNotNone(m)
        cfg = TemporalConfig.from_manifest(make_manifest(json.loads(m.group(1))))
        self.assertEqual(cfg.reservation.per_call_cap, 50)

    def test_concurrent_request_above_per_call_cap_cannot_overspend(self):
        seq = {"window_seconds": 86400, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
               "amount_cap": 100, "on_exceed": "refuse", "reservation": {"per_call_cap": 30, "ttl_seconds": 60}}
        tl = TemporalLedger.from_manifest(make_manifest(seq))
        barrier, verdicts, lock = threading.Barrier(8), [], threading.Lock()
        def worker():
            barrier.wait()
            v = tl.admit([], "pay_invoice", {"amount_usd": 60}, NOW, NODE, principal="user:a", reserve_amount=30)
            with lock:
                verdicts.append(v)
        threads = [threading.Thread(target=worker) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(len([v for v in verdicts if v.allowed]), 1)
        self.assertEqual(tl.active_reservations(NOW), (60, 1))

    def test_unforwarded_escalation_does_not_lock_out_other_principals(self):
        seq = {"window_seconds": 86400, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
               "amount_cap": 100, "on_exceed": "refuse", "reservation": {"per_call_cap": 30, "ttl_seconds": 60}}
        m = make_manifest(seq)
        m.tools["pay_invoice"]["class"] = "irreversible"
        m.sign(Signer(KEY))
        gw = LokahiMCPGateway(m, Signer(KEY), approvers={}, approval_store=ApprovalStore())
        for i in range(4):
            self.assertFalse(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 1}, i), now=NOW, principal="user:alice")["allowed"])
        self.assertEqual(gw.temporal.active_reservations(NOW), (0, 0))
        bob = gw.temporal.admit(gw.ledger.entries, "pay_invoice", {"amount_usd": 20}, NOW, NODE, principal="user:bob")
        self.assertEqual(bob.verdict, ALLOW, bob.reasons)

    def test_replay_accepts_combined_and_principal_only_clamps(self):
        for seq in (
            {"window_seconds": 86400, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
             "amount_cap": 100, "principal_scope": "per_agent", "principal_amount_cap": 40, "on_exceed": "clamp"},
            {"window_seconds": 86400, "tools": ["pay_invoice"], "amount_arg": "amount_usd",
             "principal_scope": "per_agent", "principal_amount_cap": 40, "on_exceed": "clamp"},
        ):
            gw = gateway(seq)
            self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 60}, 1), now=NOW, principal="user:alice")["allowed"])
            self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 50}, 2), now=NOW, principal="user:bob")["allowed"])
            rep = gw.temporal.replay(gw.ledger.entries, gw.manifest.node)
            self.assertTrue(rep.ok, f"{seq}: {rep.reason}")


if __name__ == "__main__":
    unittest.main()
