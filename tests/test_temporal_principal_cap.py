# -*- coding: utf-8 -*-
"""Principal-only amount cap: per-principal spend is remembered (WP-A2).

The per-principal cap must work on its own, without the aggregate
`amount_cap`: the window sums a subject's spent amount and `replay()`
re-derives it from the same ledger.

Run: python3 -m pytest tests/test_temporal_principal_cap.py
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, HERE)

from test_temporal_principal import call, gateway  # noqa: E402

PRINCIPAL_ONLY = {
    "window_seconds": 86400,
    "tools": ["pay_invoice"],
    "amount_arg": "amount_usd",
    "principal_scope": "per_agent",
    "principal_amount_cap": 40,
    "on_exceed": "refuse",
}


def reasons(response: dict) -> list[str]:
    return list(response["lokahi_receipt"].get("reasons", []))


class TestPrincipalOnlyAmountCap(unittest.TestCase):
    def test_per_principal_spend_survives_settlement(self):
        gw = gateway(PRINCIPAL_ONLY)
        for index in range(2):
            response = gw.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, index), principal="user:alice"
            )
            self.assertTrue(response["allowed"], response)
        third = gw.intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 3), principal="user:alice"
        )
        self.assertFalse(third["allowed"], third)
        self.assertIn("sequence_principal_cap_exceeded:amount_usd",
                      third["error"]["data"]["reasons"])

    def test_other_principal_still_spends(self):
        gw = gateway(PRINCIPAL_ONLY)
        for index in range(2):
            gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, index),
                         principal="user:alice")
        other = gw.intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, 9), principal="user:bob"
        )
        self.assertTrue(other["allowed"], other)

    def test_replay_rederives_the_principal_amount(self):
        gw = gateway(PRINCIPAL_ONLY)
        for index in range(2):
            gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 20}, index),
                         principal="user:alice")
        report = gw.temporal.replay(gw.ledger.entries, gw.manifest.node)
        self.assertTrue(report.ok, report.reason)
        self.assertEqual(report.checked, 2)
        self.assertEqual(report.total_executed, 40.0)


    def test_replay_accepts_combined_and_principal_only_clamps(self):
        for seq in (
            {**PRINCIPAL_ONLY, "amount_cap": 100, "on_exceed": "clamp"},
            {**PRINCIPAL_ONLY, "on_exceed": "clamp"},
        ):
            gw = gateway(seq)
            self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 60}, 1), principal="user:alice")["allowed"])
            self.assertTrue(gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 50}, 2), principal="user:bob")["allowed"])
            rep = gw.temporal.replay(gw.ledger.entries, gw.manifest.node)
            self.assertTrue(rep.ok, rep.reason)


if __name__ == "__main__":
    unittest.main()
