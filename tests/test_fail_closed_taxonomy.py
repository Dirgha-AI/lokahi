# -*- coding: utf-8 -*-
"""L6: fail-closed error taxonomy and MCP gateway fault-injection conformance.

Acceptance gate: injected faults (timeout, malformed call, unknown rule,
missing manifest/signature, unavailable policy, engine exception, expired
approval) must 100% deny with a finite code and a named reason. The legacy
verdict/reason strings stay unchanged; the taxonomy is additive.

Run: python -m pytest tests/test_fail_closed_taxonomy.py -q
"""
from __future__ import annotations

import io
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi  # noqa: E402
import lokahi_errors  # noqa: E402
import lokahi_ops  # noqa: E402
import mcp_stdio_proxy  # noqa: E402
from lokahi import Approval, Manifest, Signer, evaluate_rules  # noqa: E402

KEY = b"l6-fail-closed-manifest-key-0000"
APPROVER_KEY = b"l6-fail-closed-approver-key-0000"
NOW = 1_800_000_000.0


def make_manifest(**over) -> Manifest:
    fields = dict(
        node="l6-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:l6.example/steward",
        approval_window_seconds=900,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "cutoff_water_valve": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
        },
    )
    fields.update(over)
    return Manifest(**fields).sign(Signer(KEY))


def make_gateway(manifest: Manifest | None = None, **kw):
    signed = manifest if manifest is not None else make_manifest()
    return mcp_stdio_proxy.LokahiMCPGateway(
        signed,
        Signer(KEY),
        approvers=kw.pop("approvers", {}),
        approval_store=kw.pop("approval_store", mcp_stdio_proxy.ApprovalStore()),
        **kw,
    )


def rpc(tool: str, arguments: dict | None = None, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments or {}},
    }


def denied(response: dict) -> tuple[list[str], dict]:
    assert response.get("allowed") is False, response
    error = response["error"]
    assert error["data"]["verdict"] != "compliant"
    return list(error["data"]["reasons"]), error["data"]


# ---------------------------------------------------------------------------
# Finite taxonomy
# ---------------------------------------------------------------------------

def test_taxonomy_is_finite_unique_and_every_code_has_a_human_reason():
    assert len(lokahi_errors.CODES) == len(set(lokahi_errors.CODES))
    assert "allow" not in lokahi_errors.CODES
    for code in (
        "timeout", "malformed_call", "unknown_rule", "invalid_manifest",
        "signature_invalid", "policy_unavailable", "approval_expired",
        "internal_error",
    ):
        assert code in lokahi_errors.CODES
    for code in lokahi_errors.CODES:
        assert lokahi_errors.describe(code).endswith(".")
    assert lokahi_errors.code_for_reason("") == "internal_error"
    assert lokahi_errors.code_for_reason("totally_unknown_reason") == "policy_denied"
    assert lokahi_errors.code_for_reason("malformed_call:invalid_params") == "malformed_call"
    assert lokahi_errors.code_for_reason("indeterminate:evaluation_error:ValueError") == "internal_error"
    assert lokahi_errors.code_for_reason("non_response") == "timeout"
    assert lokahi_errors.code_for_reason("unknown_rule:ghost") == "unknown_rule"
    assert lokahi_errors.code_for_reason("unsigned_manifest") == "signature_invalid"
    assert lokahi_errors.code_for_reason("expired_manifest") == "invalid_manifest"
    assert lokahi_errors.code_for_reason("no_tool_policy") == "policy_unavailable"


def test_taxonomy_cli_json_outputs_the_closed_set():
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "lokahi_errors.py"), "--json"],
        capture_output=True, text=True, cwd=ROOT, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["version"] == 1
    codes = [item["code"] for item in document["codes"]]
    assert codes == list(lokahi_errors.CODES)
    assert all(item["reason"] for item in document["codes"])


# ---------------------------------------------------------------------------
# Fault-injection matrix (100% deny with code + reason)
# ---------------------------------------------------------------------------

def test_fault_timeout_denies_with_code_and_reason():
    gw = make_gateway()
    first = gw.intercept(rpc("cutoff_water_valve", {"meter_id": "M-1"}), now=NOW)
    reasons, data = denied(first)
    assert reasons == ["insufficient_disjoint_consent"]
    late = gw.intercept(rpc("cutoff_water_valve", {"meter_id": "M-1"}, 2), now=NOW + 900)
    reasons, data = denied(late)
    assert "non_response" in reasons
    assert data["error_code"] == "timeout"
    assert data["error_reason"]
    assert data["reason"] == "non_response"


@pytest.mark.parametrize(
    "message,detail",
    [
        (["not", "an", "object"], "not_object"),
        ({"jsonrpc": "1.0", "id": 1, "method": "tools/call",
          "params": {"name": "read_meter", "arguments": {}}}, "invalid_jsonrpc"),
        ({"jsonrpc": "2.0", "id": 1, "params": {}}, "missing_method"),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": "nope"}, "invalid_params"),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
          "params": {"arguments": {}}}, "missing_tool_name"),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
          "params": {"name": "read_meter", "arguments": ["not", "a", "dict"]}}, "malformed_arguments"),
    ],
)
def test_fault_malformed_calls_deny_with_malformed_call(message, detail):
    gw = make_gateway()
    response = gw.intercept(message, now=NOW)
    reasons, data = denied(response)
    assert any(detail in reason for reason in reasons), reasons
    assert data["error_code"] == "malformed_call"
    assert data["error_reason"]
    assert data["reason"] == reasons[0]


def test_fault_unknown_rule_id_and_unknown_effect_deny_with_unknown_rule():
    unknown_id = evaluate_rules(
        [{"id": "ghost-rule", "effect": "allow"}], {},
        known_rule_ids={"known-rule"},
    )
    assert unknown_id.verdict == "indeterminate"
    assert unknown_id.allowed is False
    assert unknown_id.reasons == ["unknown_rule:ghost-rule"]
    assert unknown_id.error_code == "unknown_rule"

    unknown_effect = evaluate_rules([{"id": "ghost-effect", "effect": "shrug"}], {})
    assert unknown_effect.verdict == "indeterminate"
    assert unknown_effect.allowed is False
    assert unknown_effect.error_code == "unknown_rule"


def test_fault_missing_signature_and_wrong_key_deny_with_signature_invalid():
    unsigned = make_manifest()
    unsigned.signature = ""
    gw = make_gateway(unsigned)
    reasons, data = denied(gw.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW))
    assert "unsigned_manifest" in reasons
    assert data["error_code"] == "signature_invalid"

    wrong_key = mcp_stdio_proxy.LokahiMCPGateway(
        make_manifest(), Signer(b"a-different-key-0000000000000"),
        approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore(),
    )
    reasons, data = denied(wrong_key.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW))
    assert "unverifiable_manifest" in reasons
    assert data["error_code"] == "signature_invalid"


def test_fault_missing_verifier_refuses_gateway_start_with_code():
    with pytest.raises(mcp_stdio_proxy.GatewayConfigError) as excinfo:
        mcp_stdio_proxy.LokahiMCPGateway(
            make_manifest(), None, approvers={},
            approval_store=mcp_stdio_proxy.ApprovalStore(),
        )
    assert excinfo.value.code == "signature_invalid"


def test_fault_unavailable_policy_and_invalid_manifest_deny_with_named_codes():
    no_policy = make_manifest(tools=None)
    gw = make_gateway(no_policy)
    reasons, data = denied(gw.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW))
    assert reasons == ["no_tool_policy"]
    assert data["error_code"] == "policy_unavailable"

    invalid_policy = make_manifest(tools={"read_meter": {"class": "bogus", "args": {}}})
    gw = make_gateway(invalid_policy)
    reasons, data = denied(gw.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW))
    assert reasons == ["invalid_tool_policy"]
    assert data["error_code"] == "policy_unavailable"

    expired = make_manifest(expires="2020-01-01T00:00:00Z")
    gw = make_gateway(expired)
    reasons, data = denied(gw.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW))
    assert reasons == ["expired_manifest"]
    assert data["error_code"] == "invalid_manifest"


def test_fault_engine_exception_denies_with_internal_error_with_and_without_failsecure():
    class RaisingPreflight:
        def check(self, _input, _manifest, **_kwargs):
            raise RuntimeError("synthetic engine fault")

    gw = make_gateway()
    gw.preflight = RaisingPreflight()
    response = gw.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW)
    reasons, data = denied(response)
    assert any("cascade_exception:RuntimeError" in r for r in reasons)
    assert data["error_code"] == "internal_error"
    assert data["error_reason"]
    assert gw.ledger.verify()[0]

    gw_no_fs = make_gateway()
    gw_no_fs.failsecure = None
    gw_no_fs.preflight = RaisingPreflight()
    response = gw_no_fs.intercept(rpc("read_meter", {"meter_id": "M-1"}), now=NOW)
    reasons, data = denied(response)
    assert reasons == ["internal_error:cascade_exception:RuntimeError"]
    assert data["error_code"] == "internal_error"
    assert gw_no_fs.ledger.verify()[0]


def test_fault_expired_approval_denies_with_named_reason_never_counts():
    store = mcp_stdio_proxy.ApprovalStore()
    gw = make_gateway(
        approvers={"approver:expired": Signer(APPROVER_KEY)},
        approval_store=store,
    )
    opened = gw.intercept(rpc("cutoff_water_valve", {"meter_id": "M-1"}), now=NOW)
    _, opened_data = denied(opened)
    digest = opened_data["action_digest"]
    store.add(Approval(
        "approver:expired", "device:1", "yes", digest,
        "2020-01-01T00:00:00Z", "expired-nonce",
    ).sign(Signer(APPROVER_KEY)))
    response = gw.intercept(rpc("cutoff_water_valve", {"meter_id": "M-1"}, 2), now=NOW + 1)
    reasons, data = denied(response)
    assert "approval_expired" in reasons
    assert data["error_code"] == "approval_expired"
    assert data["quorum_met"] == 0


# ---------------------------------------------------------------------------
# Gateway CLI / JSON output + conformance CLI JSON
# ---------------------------------------------------------------------------

def _write_fixture(tmp_path):
    manifest = make_manifest()
    manifest_path = tmp_path / "manifest.json"
    key_path = tmp_path / "manifest.key"
    manifest_path.write_text(
        json.dumps(manifest.to_dict() | {"signature": manifest.signature}),
        encoding="utf-8",
    )
    key_path.write_text(KEY.decode("ascii"), encoding="ascii")
    return manifest_path, key_path


def test_gateway_stdio_cli_emits_json_code_and_reason(tmp_path, monkeypatch):
    manifest_path, key_path = _write_fixture(tmp_path)
    lines = [
        "not json at all",
        json.dumps(["not", "a", "request"]),
        json.dumps(rpc("drop_all_records", {}, msg_id=2)),
        json.dumps(rpc("read_meter", {"meter_id": "M-1"}, msg_id=3)),
    ]
    monkeypatch.setattr(sys, "stdin", io.StringIO("\n".join(lines) + "\n"))
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    code = mcp_stdio_proxy.main([
        "--manifest", str(manifest_path), "--key-file", str(key_path),
    ])
    assert code == 0
    payloads = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
    assert len(payloads) == 4

    # Malformed JSON: explicit JSON-RPC parse error, denied, never forwarded.
    assert payloads[0]["allowed"] is False
    assert payloads[0]["error"] == {"code": -32700, "message": "parse error"}

    # Malformed JSON-RPC object: MCP tool error carrying taxonomy code+reason.
    malformed = payloads[1]["result"]
    assert malformed["isError"] is True
    meta = malformed["_meta"]["lokahi"]
    assert meta["error_code"] == "malformed_call"
    assert meta["error_reason"]
    assert meta["reason"].startswith("malformed_call:")

    # Policy denial carries its own code/reason; allowed call has no error code.
    denied_meta = payloads[2]["result"]["_meta"]["lokahi"]
    assert denied_meta["error_code"] == "policy_denied"
    assert "tool_not_in_manifest:drop_all_records" in denied_meta["reasons"]
    allowed = payloads[3]["result"]
    assert allowed.get("isError", False) is False
    assert allowed["structuredContent"]["verdict"] == "compliant"


def test_gateway_cli_startup_refusal_names_taxonomy_code(tmp_path):
    manifest_path, _key_path = _write_fixture(tmp_path)
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
         "--manifest", str(manifest_path)],
        capture_output=True, text=True, cwd=ROOT, timeout=60,
        env={k: v for k, v in os.environ.items() if k != "LOKAHI_MANIFEST_KEY"},
    )
    assert result.returncode == 2
    assert "refusing to start" in result.stderr
    assert "error_code=signature_invalid" in result.stderr

    missing = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
         "--manifest", str(tmp_path / "missing.json"), "--key-file", str(tmp_path / "missing.key")],
        capture_output=True, text=True, cwd=ROOT, timeout=60,
    )
    assert missing.returncode == 2
    assert "error_code=signature_invalid" in missing.stderr


def test_conformance_cli_json_reports_fault_matrix_and_passes():
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "tools", "conformance.py"), "--json"],
        capture_output=True, text=True, cwd=ROOT, timeout=120,
    )
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["passed"] == document["total"]
    names = [check["name"] for check in document["checks"]]
    for required in (
        "fault: approval timeout denies with timeout code",
        "fault: malformed calls all deny with malformed_call code",
        "fault: unknown rule id denies with unknown_rule code",
        "fault: missing or wrong manifest signature denies with signature_invalid code",
        "fault: missing tool policy denies with policy_unavailable code",
        "fault: expired manifest denies with invalid_manifest code",
        "fault: engine exception denies with internal_error code",
        "fault: expired approval denies with approval_expired code",
    ):
        assert required in names, required


def test_ops_result_surfaces_taxonomy_code_for_refusal():
    gw = make_gateway()
    result = lokahi_ops.decide(
        gw, lokahi_ops.DecideRequest(tool="drop_all_records", arguments={}, now=NOW)
    )
    assert result.allowed is False
    assert result.error_code == "policy_denied"
    assert result.error_reason
    assert result.to_dict()["error_code"] == "policy_denied"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
