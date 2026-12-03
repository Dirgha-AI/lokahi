# -*- coding: utf-8 -*-
"""T-150: a refusal is a tool-execution error, never a protocol error.

Three separate surfaces must agree, because each is the only thing a model
sees:

* the FastMCP tool result (`isError`, `content`, no `structuredContent`);
* the legacy stdio proxy's **stdout bytes** for `tools/call`;
* the Streamable HTTP body for `tools/call` (covered in `test_r1_features`).

A JSON-RPC `error` object is a protocol failure. A model reads it as a crashed
server, not as "the policy said no". That is exactly the misread this test
pins against.
"""
from __future__ import annotations

import asyncio
import io
import json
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


def _manifest() -> Manifest:
    return Manifest(
        node="forbidden-convention",
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:forbidden.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(Signer(KEY))


def _gateway():
    signer = Signer(KEY)
    return mcp_stdio_proxy.LokahiMCPGateway(
        _manifest(), signer, approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore()
    )


def _sentinel_attr(result, modern: str, legacy: str, default=None):
    """Read the modern field without touching the deprecated alias."""
    sentinel = object()
    value = getattr(result, modern, sentinel)
    if value is sentinel:
        value = getattr(result, legacy, default)
    return value


def _is_error(result) -> bool:
    return bool(_sentinel_attr(result, "is_error", "isError", False))


def _structured(result):
    return _sentinel_attr(result, "structured_content", "structuredContent", None)


def _text(result) -> str:
    return " ".join(str(getattr(item, "text", "")) for item in result.content)


def _run_fastmcp(tool: str, arguments: dict):
    async def run():
        async with Client(build_server(_gateway())) as client:
            return await client.call_tool(tool, arguments, raise_on_error=False)

    return asyncio.run(run())


def test_fastmcp_forbidden_is_a_tool_error_with_no_structured_content():
    result = _run_fastmcp("decide", {"tool": "drop_all_records", "arguments": {}, "now": NOW})

    assert _is_error(result) is True
    assert _structured(result) is None
    text = _text(result)
    assert "LOKAHI_FORBIDDEN" in text
    assert "tool_not_in_manifest:drop_all_records" in text


def test_fastmcp_allowed_call_is_not_an_error_and_carries_structured_content():
    result = _run_fastmcp(
        "decide", {"tool": "read_meter", "arguments": {"meter_id": "M-1"}, "now": NOW}
    )

    assert _is_error(result) is False
    assert _structured(result)["verdict"] == "compliant"


def _run_stdio(messages: list[dict], tmp_path) -> list[dict]:
    signed = _manifest()
    manifest_path = tmp_path / "manifest.json"
    key_path = tmp_path / "manifest.key"
    manifest_path.write_text(
        json.dumps(signed.to_dict() | {"signature": signed.signature}), encoding="utf-8"
    )
    key_path.write_text(KEY.decode("ascii"), encoding="ascii")

    saved_stdin, saved_stdout = sys.stdin, sys.stdout
    sys.stdin = io.StringIO("".join(json.dumps(m) + "\n" for m in messages))
    sys.stdout = io.StringIO()
    try:
        code = mcp_stdio_proxy.main(
            ["--manifest", str(manifest_path), "--key-file", str(key_path)]
        )
        raw = sys.stdout.getvalue()
    finally:
        sys.stdin, sys.stdout = saved_stdin, saved_stdout
    assert code == 0
    return [json.loads(line) for line in raw.splitlines() if line.strip()]


def _call(name: str, arguments: dict, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def test_legacy_stdio_wire_returns_a_tool_result_for_a_refusal(tmp_path):
    """Pin the bytes, not `intercept()`'s dict: stdout is what the model reads."""
    payloads = _run_stdio([_call("drop_all_records", {}, msg_id=7)], tmp_path)

    assert len(payloads) == 1
    payload = payloads[0]
    assert "error" not in payload, payload
    result = payload["result"]
    assert result["isError"] is True
    assert "structuredContent" not in result
    assert "LOKAHI_FORBIDDEN" in result["content"][0]["text"]
    assert "tool_not_in_manifest:drop_all_records" in result["content"][0]["text"]


def test_legacy_stdio_wire_returns_structured_content_for_a_compliant_call(tmp_path):
    payloads = _run_stdio([_call("read_meter", {"meter_id": "M-1"})], tmp_path)

    payload = payloads[0]
    assert "error" not in payload
    result = payload["result"]
    assert not result.get("isError", False)
    assert result["structuredContent"]["verdict"] == "compliant"
    assert result["structuredContent"]["ledger_seq"] == 0
