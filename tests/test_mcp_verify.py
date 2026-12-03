# -*- coding: utf-8 -*-
"""T-124: offline receipt verification is an MCP tool, not only a Python CLI.

The test calls the `verify` tool through a FastMCP client and asserts the four
answers a caller needs: chain-valid, signature-valid, the recorded verdict, and
whether the bundle shows tampering.
"""
from __future__ import annotations

import asyncio
import copy
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

pytest.importorskip("fastmcp")

from fastmcp import Client  # noqa: E402

import lokahi_ops as ops  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_mcp import build_server  # noqa: E402

KEY = b"mcp-verify-manifest-key"
NOW = 1_800_000_000.0


def _gateway():
    signer = Signer(KEY)
    manifest = Manifest(
        node="mcp-verify",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:verify.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer)
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, signer, approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore()
    )


def _bundle(gateway) -> dict:
    refused = ops.decide(
        gateway,
        ops.DecideRequest(
            tool="read_meter",
            arguments={"meter_id": "M-1", "protest_history": True},
            now=NOW,
        ),
    )
    document = gateway.manifest.to_dict()
    document["signature"] = gateway.manifest.signature
    return ops.receipt(
        ops.ReceiptRequest(
            entries=gateway.ledger.entries,
            seq=int(refused.ledger_seq),
            manifest=document,
        )
    ).bundle


def _call_verify(bundle: dict) -> dict:
    mcp = build_server(_gateway())

    async def run():
        async with Client(mcp) as client:
            result = await client.call_tool_mcp(
                "verify", {"bundle": bundle, "manifest_key": KEY.decode()}
            )
            assert result.is_error is False
            return result.structured_content

    return asyncio.run(run())


def test_verify_over_mcp_returns_chain_signature_verdict_and_tamper():
    answer = _call_verify(_bundle(_gateway()))

    assert answer["ok"] is True
    assert answer["chain_valid"] is True
    assert answer["signature_valid"] is True
    assert answer["verdict"] == "forbidden"
    assert answer["tampered"] is False


def test_verify_over_mcp_reports_a_tampered_bundle():
    bundle = _bundle(_gateway())
    tampered = copy.deepcopy(bundle)
    tampered["decision"]["verdict"] = "compliant"

    answer = _call_verify(tampered)

    assert answer["ok"] is False
    assert answer["chain_valid"] is False
    assert answer["tampered"] is True
