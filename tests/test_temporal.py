# -*- coding: utf-8 -*-
"""Conformance tests for the stateful sequence dimension (M2-temporal).

These exercise the published gateway surface, not internal helpers:

* three $2,000 calls cannot exceed a signed $5,000 window cap;
* a call that cannot be measured is refused, not allowed;
* an executed irreversible decision and a used approval cannot be replayed;
* the ledger's sequence decisions replay deterministically;
* manifests without a sequence section keep their canonical bytes.

Run: python3 -m pytest tests/test_temporal.py
"""
import json
import math
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import (  # noqa: E402
    Approval,
    Manifest,
    Signer,
)
from lokahi_temporal import (  # noqa: E402
    ALLOW,
    CLAMPED,
    FORBIDDEN,
    TemporalConfig,
    TemporalConfigError,
    TemporalLedger,
)
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"temporal-manifest-key-000000000"
APPROVER_KEYS = {
    "alice": b"temporal-approver-alice-0000000",
    "bob": b"temporal-approver-bob-000000000",
    "carol": b"temporal-approver-carol-0000000",
}
NOW = 1_800_000_000.0  # 2027-01-15
NODE = "temporal-node"

SEQUENCE = {
    "window_seconds": 86400,
    "tools": ["pay_invoice", "pay_contractor", "wire_transfer"],
    "amount_arg": "amount_usd",
    "amount_cap": 5000,
    "max_calls": 10,
    "on_exceed": "clamp",
    "approval_once": True,
}


def call(tool: str, args: dict, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def make_manifest(signer: Signer, sequence: dict | None = None, **over) -> Manifest:
    manifest = Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:temporal.example/steward",
        approval_window_seconds=900,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            "pay_contractor": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            "wire_transfer": {
                "class": "irreversible",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
        },
        sequence=dict(SEQUENCE) if sequence is None else sequence,
    )
    for key, value in over.items():
        setattr(manifest, key, value)
    return manifest.sign(signer)


def gateway(manifest: Manifest, signer: Signer, *, store=None, approvers=None):
    return LokahiMCPGateway(
        manifest,
        signer,
        approvers=approvers or {},
        approval_store=store or ApprovalStore(),
    )


def reasons(response: dict) -> list[str]:
    if response.get("allowed"):
        return list(response["lokahi_receipt"].get("reasons", []))
    return list(response.get("error", {}).get("data", {}).get("reasons", []))


def sequence_record(response: dict) -> dict:
    if response.get("allowed"):
        return response["lokahi_receipt"]["sequence"]
    return response["error"]["data"]["sequence"]


class TestSequenceConfig(unittest.TestCase):
    def test_sequence_is_signed_and_optional(self):
        signer = Signer(KEY)
        legacy = make_manifest(signer, sequence=None)
        # `sequence=None` in the fixture means "use SEQUENCE"; build a true
        # legacy manifest by clearing the field after construction.
        legacy.sequence = None
        legacy.sign(signer)
        self.assertNotIn("sequence", legacy.to_dict())
        self.assertTrue(legacy.verify(signer))

        signed = make_manifest(signer)
        self.assertIn("sequence", signed.to_dict())
        self.assertTrue(signed.verify(signer))
        signed.sequence["amount_cap"] = 50_000
        self.assertFalse(signed.verify(signer))

    def test_unknown_key_is_a_configuration_error(self):
        signer = Signer(KEY)
        bad = make_manifest(
            signer,
            sequence={
                "amount_arg": "amount_usd",
                "amount_cap": 5000,
                "amoutn_arg": "typo",
            },
        )
        with self.assertRaises(TemporalConfigError):
            TemporalConfig.from_manifest(bad)

    def test_invalid_gateway_config_refuses_every_call(self):
        signer = Signer(KEY)
        bad = make_manifest(
            signer,
            sequence={"amount_arg": "amount_usd", "amount_cap": "5000"},
        )
        response = gateway(bad, signer).intercept(
            call("read_meter", {"meter_id": "M-1"}), now=NOW
        )
        self.assertFalse(response["allowed"])
        self.assertTrue(
            any(reason.startswith("invalid_sequence_policy") for reason in reasons(response)),
            reasons(response),
        )

    def test_no_sequence_section_ignores_amounts(self):
        signer = Signer(KEY)
        manifest = make_manifest(signer)
        manifest.sequence = None
        manifest.sign(signer)
        response = gateway(manifest, signer).intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}), now=NOW
        )
        self.assertTrue(response["allowed"], response)
        self.assertNotIn("sequence_verdict", response["lokahi_receipt"])


class TestVelocity(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)
        self.gateway = gateway(self.manifest, self.signer)

    def test_three_two_thousand_calls_cannot_exceed_five_thousand(self):
        receipts = []
        for index in range(3):
            response = self.gateway.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, index + 1),
                now=NOW,
            )
            self.assertTrue(response["allowed"], response)
            receipts.append(response["lokahi_receipt"])

        self.assertEqual(receipts[0]["sequence_verdict"], ALLOW)
        self.assertEqual(receipts[0]["sequence"]["executed"]["amount_usd"], 2000.0)
        self.assertEqual(receipts[1]["sequence_verdict"], ALLOW)
        self.assertEqual(receipts[2]["sequence_verdict"], CLAMPED)
        self.assertEqual(receipts[2]["sequence"]["requested"]["amount_usd"], 2000.0)
        self.assertEqual(receipts[2]["sequence"]["executed"]["amount_usd"], 1000.0)

        ledger_total = sum(
            entry["sequence"]["executed"]["amount_usd"]
            for entry in self.gateway.ledger.entries
            if entry.get("verdict") == "compliant" and isinstance(entry.get("sequence"), dict)
        )
        self.assertEqual(ledger_total, 5000.0)

    def test_clamped_forwarded_request_is_the_executed_amount(self):
        response = None
        for index in range(3):
            response = self.gateway.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, index + 1),
                now=NOW,
            )
        self.assertEqual(response["lokahi_receipt"]["sequence_verdict"], CLAMPED)
        forwarded = response["forwarded_request"]
        self.assertEqual(forwarded["params"]["arguments"]["amount_usd"], 1000.0)

    def test_a_fourth_call_has_no_room(self):
        for index in range(3):
            self.gateway.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, index + 1),
                now=NOW,
            )
        response = self.gateway.intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 1}, 4), now=NOW
        )
        self.assertFalse(response["allowed"])
        self.assertIn("sequence_cap_exceeded:amount_usd", reasons(response))

    def test_refuse_mode_forbids_the_third_call(self):
        signer = Signer(KEY)
        manifest = make_manifest(
            signer,
            sequence={**SEQUENCE, "on_exceed": "refuse"},
        )
        gw = gateway(manifest, signer)
        first = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}), now=NOW)
        second = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, 2), now=NOW)
        third = gw.intercept(call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, 3), now=NOW)
        self.assertTrue(first["allowed"], first)
        self.assertTrue(second["allowed"], second)
        self.assertFalse(third["allowed"])
        self.assertIn("sequence_cap_exceeded:amount_usd", reasons(third))
        self.assertEqual(
            sum(
                entry["sequence"]["executed"]["amount_usd"]
                for entry in gw.ledger.entries
                if entry.get("verdict") == "compliant"
            ),
            4000.0,
        )

    def test_the_cap_is_shared_across_tools_in_scope(self):
        first = self.gateway.intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, 1), now=NOW
        )
        second = self.gateway.intercept(
            call("pay_contractor", {"meter_id": "M-1", "amount_usd": 2000}, 2), now=NOW
        )
        third = self.gateway.intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, 3), now=NOW
        )
        self.assertTrue(first["allowed"], first)
        self.assertTrue(second["allowed"], second)
        self.assertEqual(second["lokahi_receipt"]["sequence"]["used_before"]["amount_usd"], 2000.0)
        self.assertEqual(third["lokahi_receipt"]["sequence_verdict"], CLAMPED)
        self.assertEqual(third["lokahi_receipt"]["sequence"]["executed"]["amount_usd"], 1000.0)

    def test_window_rolls_over(self):
        for index, now in enumerate((NOW, NOW + 1, NOW + 86401)):
            response = self.gateway.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, index + 1),
                now=now,
            )
            self.assertTrue(response["allowed"], response)
            self.assertEqual(response["lokahi_receipt"]["sequence_verdict"], ALLOW)

    def test_unmeasurable_amounts_are_refused(self):
        cases = [
            {"meter_id": "M-1"},
            {"meter_id": "M-1", "amount_usd": "2000"},
            {"meter_id": "M-1", "amount_usd": None},
            {"meter_id": "M-1", "amount_usd": True},
            {"meter_id": "M-1", "amount_usd": -2000},
            {"meter_id": "M-1", "amount_usd": math.nan},
            {"meter_id": "M-1", "amount_usd": math.inf},
        ]
        for arguments in cases:
            response = self.gateway.intercept(call("pay_invoice", arguments), now=NOW)
            self.assertFalse(response["allowed"], arguments)
            self.assertIn(
                "sequence_amount_unmeasurable:amount_usd", reasons(response), arguments
            )

    def test_prior_in_scope_entry_without_a_measure_is_refused(self):
        # Simulate a ledger written by a gateway that allowed the call before
        # this dimension existed. The amount is unknowable, so the next call
        # must refuse rather than treat it as zero.
        from lokahi import Decision, Action

        action = Action(
            requester="agent:mcp-client",
            tool="pay_invoice",
            features=[],
            jurisdiction="IN-DL",
            requester_operator="org:local-operator",
            purpose="mcp:pay_invoice",
        )
        self.gateway.ledger.append(
            Decision("compliant", ["within_manifest"]), action, self.manifest, ts=NOW
        )
        response = self.gateway.intercept(
            call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}), now=NOW
        )
        self.assertFalse(response["allowed"])
        self.assertIn("sequence_history_unmeasurable:pay_invoice", reasons(response))


class TestReplay(unittest.TestCase):
    def test_executed_decision_and_used_approval_cannot_be_replayed(self):
        signer = Signer(KEY)
        manifest = make_manifest(signer)
        store = ApprovalStore()
        gw = gateway(
            manifest,
            signer,
            store=store,
            approvers={operator: Signer(key) for operator, key in APPROVER_KEYS.items()},
        )
        request = call("wire_transfer", {"meter_id": "M-1", "amount_usd": 2000}, 1)
        first = gw.intercept(request, now=NOW)
        self.assertFalse(first["allowed"])
        digest = first["error"]["data"]["_meta"]["action_digest"]

        for index, operator in enumerate(sorted(APPROVER_KEYS)):
            approval = Approval(
                operator,
                f"node-{index}",
                "yes",
                digest,
                "2030-01-01T00:00:00Z",
                f"nonce-{operator}",
            ).sign(Signer(APPROVER_KEYS[operator]))
            store.add(approval)

        allowed = gw.intercept(request, now=NOW + 1)
        self.assertTrue(allowed["allowed"], allowed)
        self.assertEqual(allowed["lokahi_receipt"]["verdict"], "compliant")

        replayed = gw.intercept(request, now=NOW + 2)
        self.assertFalse(replayed["allowed"])
        replay_reasons = reasons(replayed)
        self.assertTrue(
            any(reason.startswith("decision_replayed") for reason in replay_reasons)
            or any(reason.startswith("approval_replayed") for reason in replay_reasons),
            replay_reasons,
        )

    def test_sequence_replays_to_the_same_verdicts_and_total(self):
        signer = Signer(KEY)
        manifest = make_manifest(signer)
        gw = gateway(manifest, signer)
        for index in range(3):
            gw.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, index + 1),
                now=NOW + index,
            )

        ledger = TemporalLedger.from_manifest(manifest)
        report = ledger.replay(gw.ledger.entries, NODE)
        self.assertTrue(report.ok, report.reason)
        self.assertEqual(report.verdicts, [ALLOW, ALLOW, CLAMPED])
        self.assertEqual(report.total_executed, 5000.0)

    def test_a_tampered_sequence_amount_does_not_replay(self):
        signer = Signer(KEY)
        manifest = make_manifest(signer)
        gw = gateway(manifest, signer)
        for index in range(2):
            gw.intercept(
                call("pay_invoice", {"meter_id": "M-1", "amount_usd": 2000}, index + 1),
                now=NOW,
            )
        entries = json.loads(json.dumps(gw.ledger.entries))
        entries[1]["sequence"]["executed"]["amount_usd"] = 500.0
        report = TemporalLedger.from_manifest(manifest).replay(entries, NODE)
        self.assertFalse(report.ok)
        self.assertEqual(report.mismatch_seq, 1)


if __name__ == "__main__":
    unittest.main()
