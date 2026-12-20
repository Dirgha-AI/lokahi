# -*- coding: utf-8 -*-
"""L1 ledger handoff and 100% coverage tests across gateway paths."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi import COMPLIANT, FORBIDDEN, Action, Decision, Ledger, Manifest, Signer  # noqa: E402
from lokahi_decision_log import ChainedFileSink, DecisionLogger, RingSink  # noqa: E402
from lokahi_decision_log_handoff import DecisionLogHandoff  # noqa: E402
from lokahi_decision_log_schema import validate_log  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402
from verify_decision_log import verify_decision_log_file  # noqa: E402

KEY = b"decision-log-handoff-key-000000"
TS = 1735689600


def _manifest():
    m = Manifest(
        node="log-node", informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN-DL"], exceptions={},
        expires="2030-01-01T00:00:00Z", steward="steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    )
    m.sign(Signer(KEY))
    return m


def _call(i=1, arguments=None, tool="read_meter"):
    return {
        "jsonrpc": "2.0", "id": i, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments if arguments is not None else {"meter_id": "M-1"}},
    }


def test_handoff_populates_linkage_and_verified_state():
    ring = RingSink()
    logger = DecisionLogger(ring, clock=lambda: TS)
    ledger = Ledger()
    manifest = _manifest()
    entry = ledger.append(
        Decision(COMPLIANT, ["within_manifest"]),
        Action(requester="svc", tool="read_meter", features=[], jurisdiction="IN-DL"),
        manifest, ts=TS,
    )
    handoff = DecisionLogHandoff(logger, ledger)
    assert handoff.emit_entry(entry) is True
    (record,) = ring.records()
    assert record["ledger_seq"] == entry["seq"]
    assert record["receipt_id"] == entry["hash"]
    assert record["ledger_hash"] == entry["hash"]
    assert record["receipt_state"] == "verified"
    assert validate_log([record]) == []

    # Tampered ledger demotes receipt_state to recorded.
    ledger.entries[0]["verdict"] = "forbidden"
    ring2 = RingSink()
    handoff2 = DecisionLogHandoff(DecisionLogger(ring2, clock=lambda: TS), ledger)
    handoff2.emit_entry(entry)
    assert ring2.records()[0]["receipt_state"] == "recorded"


def test_handoff_is_fail_open_for_broken_logger():
    class Raising:
        def emit(self, entry, **kwargs):
            raise RuntimeError("logger exploded")

    ledger = Ledger()
    entry = ledger.append_event("x", ["y"], node="n", ts=TS)
    handoff = DecisionLogHandoff(Raising(), ledger)
    assert handoff.emit_entry(entry) is False
    assert handoff.failures == 1
    assert handoff.last_error and "logger exploded" in handoff.last_error


def test_gateway_emits_one_line_per_ledger_entry_and_offline_verifies():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path = Path(tmp) / "ledger.jsonl"
        log_path = Path(tmp) / "decisions.ndjson"
        gateway = LokahiMCPGateway(
            _manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore(),
            ledger_path=str(ledger_path), decision_log_path=str(log_path),
        )
        gateway.intercept(_call(1, {"meter_id": "M-1", "email": "alice@example.com"}), now=TS)
        gateway.intercept(_call(2, {"meter_id": "M-2", "api_key": "sk-secret-123"}), now=TS + 1)
        gateway.intercept(_call(3, {"meter_id": "M-3"}, tool="unknown_tool"), now=TS + 2)
        # Passthrough is not a decision.
        gateway.intercept({"jsonrpc": "2.0", "id": 4, "method": "initialize", "params": {}}, now=TS + 3)
        # Fail-secure lifecycle event uses append_event on the same ledger.
        gateway.failsecure.enter_secure_state("test_trigger", now=TS + 4)
        # A refused call after lock still emits.
        gateway.intercept(_call(5, {"meter_id": "M-5"}), now=TS + 5)

        # Fail-secure events append directly to the shared ledger; persist the
        # full chain before running the offline verifier.
        ledger_path.write_text(
            "\n".join(json.dumps(e, sort_keys=True) for e in gateway.ledger.entries) + "\n",
            encoding="utf-8",
        )
        log_lines = log_path.read_text(encoding="utf-8").splitlines()
        ledger_lines = ledger_path.read_text(encoding="utf-8").splitlines()
        assert len(log_lines) == len(ledger_lines) >= 5
        assert len(log_lines) == len(gateway.ledger.entries)
        raw_log = "\n".join(log_lines)
        assert "sk-secret-123" not in raw_log
        assert "alice@example.com" not in raw_log
        records = [json.loads(line) for line in log_lines]
        assert [r["log_seq"] for r in records] == list(range(len(records)))
        assert [r["ledger_seq"] for r in records] == list(range(len(records)))
        assert all(r["receipt_state"] == "verified" for r in records)
        assert validate_log(records) == []
        report = verify_decision_log_file(log_path, ledger_path)
        assert report["valid"], report
        assert report["log_entries"] == len(records)


def test_gateway_decision_log_disabled_or_opt_out():
    gateway = LokahiMCPGateway(
        _manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore(),
    )
    assert gateway.decision_logger is None
    response = gateway.intercept(_call(1), now=TS)
    assert response["allowed"] is True
    # Opt-out logger is a counted no-op and does not change the decision.
    ring = RingSink()
    logger = DecisionLogger(ring, enabled=False)
    gateway2 = LokahiMCPGateway(
        _manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore(),
        decision_logger=logger,
    )
    assert gateway2.intercept(_call(2), now=TS)["allowed"] is True
    assert len(ring) == 0
    assert logger.stats()["disabled"] == 1


if __name__ == "__main__":
    import unittest

    unittest.main()
