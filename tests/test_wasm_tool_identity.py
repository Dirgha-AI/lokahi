# -*- coding: utf-8 -*-
"""WASM pre-flight tool identity check (gap G-32).

The Layer 1 WASM kernel must refuse a tool call whose tool is not declared in
the signed manifest (unknown tool, empty name, whitespace-padded name, or a
manifest without a ``tools`` object) instead of letting it ride the argument
checks. Skipped when the compiled module or Wasmtime is absent.

Run after building the module::

    cd tools/wasm_preflight && cargo build --target wasm32-unknown-unknown --release
    python3 -m pytest tests/test_wasm_tool_identity.py -q
"""
from __future__ import annotations

import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

WASM_PATH = os.path.join(
    ROOT, "tools", "wasm_preflight", "target", "wasm32-unknown-unknown",
    "release", "lokahi_wasm_preflight.wasm",
)

try:
    from wasm_bridge import PreflightVerdict, WasmtimePreflight  # noqa: E402
    _IMPORTABLE = True
except Exception:  # pragma: no cover - runtime not installed
    PreflightVerdict = WasmtimePreflight = None  # type: ignore
    _IMPORTABLE = False


def _available() -> bool:
    if not _IMPORTABLE or not os.path.exists(WASM_PATH):
        return False
    try:
        WasmtimePreflight(WASM_PATH)
    except Exception:
        return False
    return True


pytestmark = pytest.mark.skipif(
    not _available(),
    reason="compiled WASM pre-flight module not present; build tools/wasm_preflight first",
)

_BRIDGE = None


def bridge():
    global _BRIDGE
    if _BRIDGE is None:
        _BRIDGE = WasmtimePreflight(WASM_PATH)
    return _BRIDGE


def manifest(tools: dict | None = None) -> dict:
    doc = {
        "signature": "a" * 64,
        "expires": "2030-01-01T00:00:00Z",
        "tools": tools if tools is not None else {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
        },
    }
    return doc


def call(tool: str, arguments: dict | None = None) -> dict:
    return {"tool": tool, "arguments": arguments or {"meter_id": "M-101"}, "agent": "agent:test"}


def test_declared_tool_is_not_refused_for_identity():
    verdict = bridge().check(call("read_meter"), manifest(), manifest_verified=True)
    assert isinstance(verdict, PreflightVerdict)
    assert verdict.verdict in ("ALLOW", "ESCALATE"), verdict.reasons
    assert "unknown_tool" not in verdict.reasons
    assert "missing_tool" not in verdict.reasons
    assert "missing_tool_manifest" not in verdict.reasons


def test_unknown_tool_is_refused():
    verdict = bridge().check(call("delete_everything"), manifest())
    assert verdict.verdict == "REFUSE"
    assert "unknown_tool" in verdict.reasons


def test_empty_and_whitespace_tools_are_refused():
    for tool in ("", "   ", "\t"):
        verdict = bridge().check(call(tool), manifest())
        assert verdict.verdict == "REFUSE", tool
        assert "missing_tool" in verdict.reasons, (tool, verdict.reasons)
    verdict = bridge().check(call(" read_meter"), manifest())
    assert verdict.verdict == "REFUSE"
    assert "malformed_tool" in verdict.reasons


def test_manifest_without_tools_is_refused():
    for tools in ({}, None):
        doc = manifest()
        if tools is None:
            doc.pop("tools")
        else:
            doc["tools"] = tools
        verdict = bridge().check(call("read_meter"), doc)
        assert verdict.verdict == "REFUSE"
        assert "missing_tool_manifest" in verdict.reasons


def test_unknown_tool_reason_never_echoes_the_name():
    secret_name = "exfiltrate_secret_tool"
    verdict = bridge().check(call(secret_name), manifest())
    assert verdict.verdict == "REFUSE"
    assert all(secret_name not in reason for reason in verdict.reasons)
    payload = json.dumps({"verdict": verdict.verdict, "reasons": verdict.reasons})
    assert secret_name not in payload
