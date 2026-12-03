# -*- coding: utf-8 -*-
"""The operation layer is the single implementation every surface calls.

These tests exercise the functions directly and then prove the JSON-RPC stdio
surface reaches the same `lokahi_ops.decide` function rather than a copy.
"""
from __future__ import annotations

import copy
import io
import json
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_ops as ops  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
from lokahi import Approval, Manifest, Signer  # noqa: E402

KEY = b"operations-layer-test-manifest-key"
NOW = 1_800_000_000.0


def manifest() -> Manifest:
    return Manifest(
        node="operations-node",
        informational=["meter_id", "usage_liters"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:operations.example/steward",
        approval_window_seconds=900,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "cutoff_water_valve": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
        },
    )


def gateway():
    signer = Signer(KEY)
    signed = manifest().sign(signer)
    return mcp_stdio_proxy.LokahiMCPGateway(
        signed, signer, approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore()
    )


def signed_document() -> dict:
    return manifest().sign(Signer(KEY)).to_dict() | {"signature": manifest().sign(Signer(KEY)).signature}


def test_decide_allows_and_refuses_through_the_operation_layer():
    gw = gateway()
    allowed = ops.decide(
        gw,
        ops.DecideRequest(tool="read_meter", arguments={"meter_id": "M-1"}, now=NOW),
    )
    assert allowed.allowed is True
    assert allowed.verdict == "compliant"
    assert allowed.action_digest
    assert allowed.ledger_seq == 0

    refused = ops.decide(
        gw,
        ops.DecideRequest(tool="drop_all_records", arguments={}, now=NOW, request_id=2),
    )
    assert refused.allowed is False
    assert refused.verdict == "forbidden"
    assert "tool_not_in_manifest:drop_all_records" in refused.reasons
    assert refused.ledger_seq == 1


def test_receipt_and_verify_round_trip_and_detect_tampering():
    gw = gateway()
    refused = ops.decide(
        gw,
        ops.DecideRequest(tool="read_meter", arguments={"meter_id": "M-1", "protest_history": True}, now=NOW),
    )
    document = gw.manifest.to_dict()
    document["signature"] = gw.manifest.signature

    built = ops.receipt(
        ops.ReceiptRequest(
            entries=gw.ledger.entries,
            seq=int(refused.ledger_seq),
            manifest=document,
        )
    )
    assert built.bundle["format"] == "lokahi-evidence/1"
    assert built.bundle["decision"]["verdict"] == "forbidden"

    verified = ops.verify(ops.VerifyRequest(built.bundle, manifest_key=KEY.decode()))
    assert verified.ok is True
    assert verified.chain_valid is True
    assert verified.signature_valid is True
    assert verified.verdict == "forbidden"
    assert verified.tampered is False

    tampered = copy.deepcopy(built.bundle)
    tampered["decision"]["verdict"] = "compliant"
    result = ops.verify(ops.VerifyRequest(tampered, manifest_key=KEY.decode()))
    assert result.ok is False
    assert result.tampered is True
    assert result.chain_valid is False


def test_compile_returns_the_enforced_policy_and_a_digest():
    document = signed_document()
    result = ops.compile(ops.CompileRequest(document=document, manifest_key=KEY.decode()))
    assert result.ok is True
    assert result.tool_count == 2
    assert result.tools["read_meter"]["class"] == "read"
    assert result.signed is True
    assert result.signature_valid is True
    assert len(result.policy_digest) == 64

    broken = ops.compile(ops.CompileRequest(document={"node": "missing-fields"}))
    assert broken.ok is False
    assert broken.errors


def test_ratify_accepts_only_valid_approvals_for_this_digest():
    approver_key = b"operations-layer-approver-key"
    approval = Approval("op:alice", "laptop", "yes", "digest-1", "2030-01-01T00:00:00Z", "n-1")
    approval.sign(Signer(approver_key))

    result = ops.ratify(
        ops.RatifyRequest(
            approvals=[approval.to_dict()],
            action_digest="digest-1",
            approvers={"op:alice": approver_key.decode()},
            required=1,
            now=NOW,
        )
    )
    assert result.ratified is True
    assert result.accepted == ["op:alice"]
    assert result.yes == 1
    assert result.rejected == []

    other = ops.ratify(
        ops.RatifyRequest(
            approvals=[approval.to_dict()],
            action_digest="a-different-digest",
            approvers={"op:alice": approver_key.decode()},
            required=1,
            now=NOW,
        )
    )
    assert other.ratified is False
    assert other.rejected[0]["reason"] == "not_accepted"


def test_conformance_operation_runs_the_published_suite():
    result = ops.conformance(ops.ConformanceRequest())
    assert result.total > 0
    assert result.ok is True
    assert result.passed == result.total


def test_stdio_surface_calls_the_operation_function_not_a_copy(tmp_path, monkeypatch):
    signer = Signer(KEY)
    signed = manifest().sign(signer)
    manifest_path = tmp_path / "manifest.json"
    key_path = tmp_path / "manifest.key"
    manifest_path.write_text(json.dumps(signed.to_dict() | {"signature": signed.signature}), encoding="utf-8")
    key_path.write_text(KEY.decode("ascii"), encoding="ascii")

    calls = []
    real_decide = ops.decide

    def spy(gw, request):
        calls.append(request)
        return real_decide(gw, request)

    monkeypatch.setattr(ops, "decide", spy)

    rpc = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}},
    }
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(rpc) + "\n"))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)

    code = mcp_stdio_proxy.main(["--manifest", str(manifest_path), "--key-file", str(key_path)])

    assert code == 0
    assert len(calls) == 1
    assert calls[0].tool == "read_meter"
    response = json.loads(out.getvalue())
    assert response["result"]["structuredContent"]["verdict"] == "compliant"
    assert not response["result"].get("isError", False)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
