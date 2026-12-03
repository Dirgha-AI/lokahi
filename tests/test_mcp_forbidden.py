# -*- coding: utf-8 -*-
"""A FORBIDDEN is a tool-execution error, never a JSON-RPC protocol error.

The MCP client must see a normal tool result with `isError: true`, the refusal
reason in `content`, and no `structuredContent`. A protocol error would be read
by a model as a crashed server rather than as a policy refusal.
"""
from __future__ import annotations

import asyncio
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

pytest.importorskip("fastmcp")

from fastmcp import Client  # noqa: E402

import mcp_stdio_proxy  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_mcp import build_server  # noqa: E402

KEY = b"forbidden-convention-manifest-key"
NOW = 1_800_000_000.0


def _gateway():
    signer = Signer(KEY)
    manifest = Manifest(
        node="forbidden-convention",
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:forbidden.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer)
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, signer, approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore()
    )


_MISSING = object()


def _is_error(result) -> bool:
    value = getattr(result, "is_error", _MISSING)
    if value is _MISSING:
        value = getattr(result, "isError", False)
    return bool(value)


def _structured(result):
    value = getattr(result, "structured_content", _MISSING)
    if value is _MISSING:
        value = getattr(result, "structuredContent", None)
    return value


def _text(result) -> str:
    return " ".join(str(getattr(item, "text", "")) for item in result.content)


def test_forbidden_is_a_tool_error_with_no_structured_content():
    mcp = build_server(_gateway())

    async def run():
        async with Client(mcp) as client:
            return await client.call_tool_mcp(
                "decide", {"tool": "drop_all_records", "arguments": {}, "now": NOW}
            )

    result = asyncio.run(run())

    assert _is_error(result) is True
    assert _structured(result) is None
    text = _text(result)
    assert "LOKAHI_FORBIDDEN" in text
    assert "tool_not_in_manifest:drop_all_records" in text


def test_allowed_call_is_not_an_error_and_carries_structured_content():
    mcp = build_server(_gateway())

    async def run():
        async with Client(mcp) as client:
            return await client.call_tool_mcp(
                "decide", {"tool": "read_meter", "arguments": {"meter_id": "M-1"}, "now": NOW}
            )

    result = asyncio.run(run())

    assert _is_error(result) is False
    assert _structured(result)["verdict"] == "compliant"
