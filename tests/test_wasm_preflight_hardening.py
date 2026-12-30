# -*- coding: utf-8 -*-
"""WASM pre-flight fail-closed checks (SANC-609 F047/F049/F098/F109).

The kernel must refuse non-object arguments, expired or malformed expiries
(including timezone offsets), treat an unverified manifest signature as
non-ALLOW, and let no ESCALATE verdict pass the gateway as an allow.
"""
from __future__ import annotations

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
except Exception:  # pragma: no cover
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


needs_wasm = pytest.mark.skipif(
    not _available(),
    reason="compiled WASM pre-flight module not present; build tools/wasm_preflight first",
)

_BRIDGE = None


def bridge():
    global _BRIDGE
    if _BRIDGE is None:
        _BRIDGE = WasmtimePreflight(WASM_PATH)
    return _BRIDGE


def manifest(**overrides) -> dict:
    doc = {
        "signature": "a" * 64,
        "expires": "2030-01-01T00:00:00Z",
        "tools": {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
        },
    }
    doc.update(overrides)
    return doc


def call(arguments, tool="read_meter") -> dict:
    return {"tool": tool, "arguments": arguments, "agent": "agent:test"}


@needs_wasm
@pytest.mark.parametrize("arguments", [None, [], "x", 5, True])
def test_non_object_arguments_refused(arguments):
    verdict = bridge().check(call(arguments), manifest(), manifest_verified=True)
    assert verdict.verdict == "REFUSE"
    assert "arguments_not_object" in verdict.reasons


@needs_wasm
@pytest.mark.parametrize(
    "expires",
    [
        "2021-01-01T00:00:00Z",
        "2026-12-30T00:00:00Z",
        "2026-12-01T00:00:00+05:30",
    ],
)
def test_expired_manifest_refused(expires):
    verdict = bridge().check(call({"meter_id": "M-1"}), manifest(expires=expires), manifest_verified=True)
    assert verdict.verdict == "REFUSE"
    assert "expired_manifest" in verdict.reasons


@needs_wasm
@pytest.mark.parametrize(
    "expires",
    [
        "9999-99-99T99:99:99Z",
        "2030-02-30T00:00:00Z",
        "2030-01-01T00:00:00Zjunk",
        "2030-01-01T00:00:00+25:00",
    ],
)
def test_malformed_expiry_refused(expires):
    verdict = bridge().check(call({"meter_id": "M-1"}), manifest(expires=expires), manifest_verified=True)
    assert verdict.verdict == "REFUSE"
    assert "malformed_expires" in verdict.reasons


@needs_wasm
def test_timezone_offset_future_expiry_allowed():
    verdict = bridge().check(
        call({"meter_id": "M-1"}),
        manifest(expires="2030-01-01T00:00:00+05:30"),
        manifest_verified=True,
    )
    assert verdict.verdict == "ALLOW", verdict


@needs_wasm
def test_unverified_manifest_signature_is_not_allowed():
    verdict = bridge().check(call({"meter_id": "M-1"}), manifest())
    assert verdict.verdict != "ALLOW"
    assert "manifest_signature_unverified" in verdict.reasons


@needs_wasm
def test_verified_manifest_passes():
    verdict = bridge().check(call({"meter_id": "M-1"}), manifest(), manifest_verified=True)
    assert verdict.verdict == "ALLOW", verdict


@pytest.mark.parametrize("bad_verdict", ["ESCALATE", "UNKNOWN", "REFUSE"])
def test_gateway_refuses_any_non_allow_preflight_verdict(bad_verdict):
    from lokahi import Manifest, Signer
    from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway

    key = b"preflight-hardening-key-00000000"
    m = Manifest(
        node="node", informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN-DL"],
        exceptions={"safety_critical": 10, "window_hours": 24},
        expires="2030-01-01T00:00:00Z", steward="steward-1",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    )
    m.sign(Signer(key))

    class FakePreflight:
        def check(self, payload, manifest_dict, **_kwargs):
            return PreflightVerdict(bad_verdict, ["synthetic"], "layer1_wasm", 1)

    gw = LokahiMCPGateway(m, Signer(key), approvers={}, approval_store=ApprovalStore(), preflight=FakePreflight())
    response = gw.intercept(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}}},
        now=1_800_000_000.0,
    )
    assert response["allowed"] is False, response
    assert response["error"]["data"]["rule_id"] == "G.layer1_preflight"
    assert any("layer1_preflight:synthetic" in r for r in response["error"]["data"]["reasons"])


def test_gateway_passes_manifest_verified_through_to_the_bridge():
    from lokahi import Manifest, Signer
    from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway

    key = b"preflight-hardening-key-00000000"
    m = Manifest(
        node="node", informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN-DL"],
        exceptions={"safety_critical": 10, "window_hours": 24},
        expires="2030-01-01T00:00:00Z", steward="steward-1",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    )
    m.sign(Signer(key))
    seen = {}

    class CheckingPreflight:
        def check(self, payload, manifest_dict, *, manifest_verified=False):
            seen["payload"] = dict(payload)
            seen["manifest_verified"] = manifest_verified
            if manifest_verified:
                return PreflightVerdict("ALLOW", [], "layer1_wasm", 1)
            return PreflightVerdict("REFUSE", ["manifest_signature_unverified"], "layer1_wasm", 1)

    gw = LokahiMCPGateway(m, Signer(key), approvers={}, approval_store=ApprovalStore(),
                          preflight=CheckingPreflight())
    response = gw.intercept(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}}},
        now=1_800_000_000.0,
    )
    assert seen["manifest_verified"] is True
    assert seen["payload"]["manifest_verified"] is True
    assert response["allowed"] is True, response
