# -*- coding: utf-8 -*-
"""Lokahi conformance suite v1 runner (T-160).

This runner executes the *versioned compatibility contract* in
``conformance/v1/cases/*.json``. Each case is data, not code::

    {"id": "LC-001", "description": "...", "kind": "evaluate",
     "input": {...}, "expected": {...}}

Run it from the repository root::

    python conformance/v1/runner.py            # human-readable, per-case PASS/FAIL
    python conformance/v1/runner.py --json     # machine-readable
    python conformance/v1/runner.py --filter LC-001

Exit code is 0 only if at least one case ran and every case passed.
A malformed case file, an unknown ``kind``, an unknown input key, or an
unknown ``expected`` key is a FAIL, never a skip: the suite fails closed
the same way the gate does.

``expected`` is a subset match against the actual output, with two
list-aware keys: ``reasons`` pins the exact list, ``reasons_contains``
(the XACML kind: ``advice_contains``) requires a subset. Every other
expected key must equal the actual value exactly.

The suite in ``tools/conformance.py`` (the ``lokahi-conformance``
console script) is the older in-process probe. This directory is the
published, versioned contract: see ``docs/CONFORMANCE.md``. A breaking
change to any behaviour pinned here requires a new suite version
(``conformance/v2/``); v1 cases are never edited to make a break pass.

Standard library only, plus the repo's own ``tools/`` modules.
"""
from __future__ import annotations

import argparse
import base64
import copy
import json
import os
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import lokahi  # noqa: E402
import lokahi_dak as dak  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
from lokahi import Action, Consent, Ledger, Manifest, Signer, bind_consents, evaluate  # noqa: E402
# The frontend's own operand resolution is reused for the cedar kind so the
# runner's missing-attribute detection cannot drift from evaluate_ir (T-167).
from lokahi_policy_frontends import (  # noqa: E402
    _MISSING,
    _resolve_operand,
    evaluate_ir,
    parse_cedar_to_ir,
)

SUITE_VERSION = "v1"
MANIFEST_KEY = b"conformance-v1-manifest-key-0123456"
OTHER_KEY = b"conformance-v1-other-key-0000000000"
HMAC_KEY = b"conformance-v1-hmac-key-0123456789"
NOW = 1_800_000_000.0
SCITT_NOW = 1_700_000_000.0

_ID_RE = re.compile(r"^LC-\d{3}$")


class CaseFailure(AssertionError):
    """One case ran and its actual output did not match its expected output."""


@dataclass
class Result:
    case_id: str
    kind: str
    description: str
    passed: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.case_id,
            "kind": self.kind,
            "description": self.description,
            "passed": self.passed,
            "detail": self.detail,
        }


# ---------------------------------------------------------------------------
# Fixture manifest (the policy every v1 case runs against)
# ---------------------------------------------------------------------------

def _base_manifest_kwargs() -> dict[str, Any]:
    return {
        "node": "conformance-v1-node",
        "informational": ["meter_id", "usage_liters"],
        "forbidden_targets": ["protest_history", "secret_field"],
        "jurisdiction": "IN-DL",
        "residency": ["IN", "IN-DL"],
        "exceptions": {"safety_critical": 2, "window_hours": 24},
        "expires": "2030-01-01T00:00:00Z",
        "steward": "did:web:conformance-v1.example/steward",
        "approval_window_seconds": 900,
        "physical_envelope": {
            "max_contact_force_n": 6.1,
            "max_cartesian_velocity_ms": 0.5,
            "workspace_bounds_m": [0.0, 2.0, -1.0, 1.0, 0.2, 2.4],
        },
        "tools": {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id", "usage_liters": "usage_liters"}},
            "cutoff_water_valve": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
            "send_to_cloud": {"class": "write", "stores_in": ["US"], "args": {"meter_id": "meter_id"}},
            "move_robot": {
                "class": "write",
                "physical": True,
                "args": {"contact_force_n": None, "cartesian_velocity_ms": None, "waypoint_m": None},
            },
        },
    }


def build_manifest(variant: str = "signed") -> tuple[Manifest, Optional[Signer]]:
    """Return (manifest, verifier signer) for a named variant.

    Variants: ``signed`` (default), ``unsigned``, ``expired``,
    ``wrong_key`` (signed by another key), ``no_tools``,
    ``no_envelope``, ``no_signer`` (the engine gets no verifier key;
    the gateway refuses to start at all).
    """
    kw = _base_manifest_kwargs()
    if variant == "expired":
        kw["expires"] = "2020-01-01T00:00:00Z"
    if variant == "no_tools":
        kw["tools"] = None
    if variant == "no_envelope":
        kw["physical_envelope"] = None
    manifest = Manifest(**kw)
    if variant == "no_signer":
        return manifest.sign(Signer(MANIFEST_KEY)), None
    if variant == "unsigned":
        return manifest, Signer(MANIFEST_KEY)
    if variant == "wrong_key":
        return manifest.sign(Signer(OTHER_KEY)), Signer(MANIFEST_KEY)
    if variant in ("signed", "expired", "no_tools", "no_envelope"):
        return manifest.sign(Signer(MANIFEST_KEY)), Signer(MANIFEST_KEY)
    raise CaseFailure(f"unknown manifest_variant {variant!r}")


def _reject_unknown(mapping: dict[str, Any], allowed: set[str], what: str) -> None:
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise CaseFailure(f"{what} has unknown key(s): {', '.join(unknown)}")


def _match(actual: dict[str, Any], expected: dict[str, Any], allowed: set[str]) -> None:
    _reject_unknown(expected, allowed, "expected")
    problems: list[str] = []
    for key, want in expected.items():
        if key == "reasons_contains":
            got = actual.get("reasons") or []
            missing = [r for r in want if r not in got]
            if missing:
                problems.append(f"reasons {got!r} missing {missing!r}")
        elif key == "advice_contains":
            got = actual.get("advice_values") or []
            missing = [v for v in want if v not in got]
            if missing:
                problems.append(f"advice values {got!r} missing {missing!r}")
        elif key == "status_code_contains":
            got = actual.get("status_code") or ""
            if want not in got:
                problems.append(f"status_code {got!r} does not contain {want!r}")
        elif key == "receipt_keys_contains":
            got = actual.get("receipt_keys") or []
            missing = [k for k in want if k not in got]
            if missing:
                problems.append(f"receipt keys {got!r} missing {missing!r}")
        elif actual.get(key) != want:
            problems.append(f"{key}: expected {want!r}, got {actual.get(key)!r}")
    if problems:
        raise CaseFailure("; ".join(problems))


# ---------------------------------------------------------------------------
# Case kinds
# ---------------------------------------------------------------------------

_ACTION_KEYS = {
    "requester", "tool", "features", "jurisdiction", "requester_operator",
    "purpose", "reversible", "population_affecting", "stores_in",
    "declared_by", "exceptions_used", "physical_params",
}


def _build_action(data: dict[str, Any]) -> Action:
    _reject_unknown(data, _ACTION_KEYS, "input")
    return Action(
        requester=data.get("requester", "agent:conformance"),
        tool=data.get("tool", "read_meter"),
        features=data.get("features", ["meter_id"]),
        jurisdiction=data.get("jurisdiction", "IN-DL"),
        requester_operator=data.get("requester_operator", "org:conformance"),
        purpose=data.get("purpose", "conformance"),
        reversible=data.get("reversible", True),
        population_affecting=data.get("population_affecting", False),
        stores_in=data.get("stores_in", ["IN-DL"]),
        declared_by=data.get("declared_by"),
        exceptions_used=data.get("exceptions_used", 0),
        physical_params=data.get("physical_params"),
    )


def _run_evaluate(case_input: dict[str, Any]) -> dict[str, Any]:
    _reject_unknown(case_input, _ACTION_KEYS | {
        "manifest_variant", "consents", "timed_out", "require_bound_consent",
    }, "input")
    manifest, signer = build_manifest(case_input.get("manifest_variant", "signed"))
    action = _build_action({k: v for k, v in case_input.items() if k in _ACTION_KEYS})
    consents = [
        Consent(
            operator=c["operator"], node=c["node"],
            agents=c.get("agents", 1), decision=c.get("decision", "yes"),
            bound_action_digest=c.get("bound_action_digest", ""),
        )
        for c in case_input.get("consents", [])
    ]
    require_bound = case_input.get("require_bound_consent", True)
    if require_bound:
        consents = bind_consents(consents, manifest, action)
    decision = evaluate(
        manifest, action, consents, signer=signer, now=NOW,
        timed_out=case_input.get("timed_out", False),
        require_bound_consent=require_bound,
    )
    return {
        "verdict": decision.verdict,
        "outcome": decision.outcome,
        "on_fail": decision.on_fail,
        "reasons": list(decision.reasons),
        "allowed": decision.allowed,
        "quorum_required": decision.quorum_required,
        "quorum_met": decision.quorum_met,
        "actuator_interlock": decision.actuator_interlock,
    }


def _run_outcome(case_input: dict[str, Any]) -> dict[str, Any]:
    _reject_unknown(case_input, {"verdict", "reasons"}, "input")
    verdict = case_input.get("verdict")
    reasons = case_input.get("reasons", [])
    return {
        "verdict": verdict,
        "outcome": lokahi.outcome_for_verdict(verdict, reasons),
        "on_fail": lokahi.on_fail_for_verdict(verdict, reasons),
    }


def _run_xacml(case_input: dict[str, Any]) -> dict[str, Any]:
    _reject_unknown(case_input, {"verdict", "reasons", "node"}, "input")
    source: dict[str, Any] = {"verdict": case_input.get("verdict")}
    if "reasons" in case_input:
        source["reasons"] = case_input["reasons"]
    if "node" in case_input:
        source["node"] = case_input["node"]
    out = xacml.decision_to_xacml(source)
    advice_values = [
        a.get("value")
        for adv in out.get("advice", [])
        for a in adv.get("attribute_assignments", [])
    ]
    return {
        "decision": out["decision"],
        "lokahi_outcome": out["lokahi_outcome"],
        "on_fail": out.get("on_fail"),
        "status_code": out["status"]["code"],
        "policy_version": out["policy_version"],
        "determining_policies_count": len(out["determining_policies"]),
        "determining_policy_ids": [p["policy_id"] for p in out["determining_policies"]],
        "obligations_count": len(out["obligations"]),
        "advice_values": advice_values,
        "keys": sorted(out),
    }


def _gateway_call(case_input: dict[str, Any]):
    """Run one gateway intercept; return (response, gateway)."""
    from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway

    _reject_unknown(case_input, {
        "tool", "arguments", "manifest_variant", "secure_state", "message_id",
    }, "input")
    manifest, signer = build_manifest(case_input.get("manifest_variant", "signed"))
    gateway = LokahiMCPGateway(
        manifest, signer, approvers={}, approval_store=ApprovalStore(),
    )
    if case_input.get("secure_state"):
        gateway.failsecure.enter_secure_state("conformance-v1", now=NOW)
    rpc = {
        "jsonrpc": "2.0",
        "id": case_input.get("message_id", 1),
        "method": "tools/call",
        "params": {
            "name": case_input["tool"],
            "arguments": case_input.get("arguments", {}),
        },
    }
    return gateway.intercept(rpc, now=NOW), gateway


def _reasons_and_verdict(response: dict[str, Any]) -> tuple[list[str], Optional[str]]:
    if response.get("allowed"):
        receipt = response.get("lokahi_receipt", {})
        return list(receipt.get("reasons", [])), receipt.get("verdict")
    data = response.get("error", {}).get("data", {})
    return list(data.get("reasons", [])), data.get("verdict")


def _run_gateway(case_input: dict[str, Any]) -> dict[str, Any]:
    variant = case_input.get("manifest_variant", "signed")
    if variant == "no_signer":
        try:
            _gateway_call(case_input)
        except Exception as exc:  # the gateway must refuse to start without a key
            return {
                "gateway_refuses_to_start": True,
                "allowed": False,
                "error_type": type(exc).__name__,
            }
        return {"gateway_refuses_to_start": False, "allowed": None}
    response, gateway = _gateway_call(case_input)
    reasons, verdict = _reasons_and_verdict(response)
    digest_value = None
    if response.get("allowed"):
        digest_value = response.get("lokahi_receipt", {}).get("action_digest")
    else:
        digest_value = response.get("error", {}).get("data", {}).get("action_digest")
    ledger_ok, _count = gateway.ledger.verify()
    return {
        "allowed": bool(response.get("allowed")),
        "verdict": verdict,
        "outcome": lokahi.outcome_for_verdict(verdict, reasons),
        "reasons": reasons,
        "action_digest_present": bool(digest_value),
        "ledger_verifies": bool(ledger_ok),
    }


def _run_receipt(case_input: dict[str, Any]) -> dict[str, Any]:
    response, gateway = _gateway_call(case_input)
    reasons, verdict = _reasons_and_verdict(response)
    receipt = response.get("lokahi_receipt", {})
    entry = gateway.ledger.entries[-1] if gateway.ledger.entries else {}
    ledger_ok, _count = gateway.ledger.verify()
    return {
        "allowed": bool(response.get("allowed")),
        "verdict": verdict,
        "outcome": lokahi.outcome_for_verdict(verdict, reasons),
        "reasons": reasons,
        "action_digest_present": bool(receipt.get("action_digest")),
        "action_digest_is_sha256_hex": bool(
            re.fullmatch(r"[0-9a-f]{64}", str(receipt.get("action_digest") or ""))
        ),
        "receipt_keys": sorted(receipt),
        "ledger_verifies": bool(ledger_ok),
        "ledger_entry_verdict": entry.get("verdict"),
        "ledger_entry_outcome": entry.get("outcome"),
        "ledger_entry_count": len(gateway.ledger.entries),
    }


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _run_scitt(case_input: dict[str, Any]) -> dict[str, Any]:
    _reject_unknown(case_input, {
        "tamper", "require_checkpoint", "build_checkpoint", "verify_checkpoint",
    }, "input")
    pack_path = ROOT / "policies" / "dak-coding-agent-mcp.json"
    pack = dak.load_pack(str(pack_path))
    issuer = dak.ReceiptIssuer(
        hmac_key=HMAC_KEY, key_id="conformance-v1-hmac-1",
        checkpoint_every=1, ttl_seconds=300,
    )
    evaluator = dak.DAKEvaluator(pack, issuer=issuer)
    evaluator.evaluate_tool_call(
        "read_file", {"path": "conformance-v1.txt"},
        principal_kind="agent", residency="allowed",
        provenance="capability_token", now=SCITT_NOW,
        nonce="conformance-v1-scitt-0",
    )
    receipt = issuer.receipts[0]
    checkpoint = next(c for c in issuer.checkpoints if c["seq"] == receipt["seq"])
    # ``require_checkpoint`` sets both sides; the split spellings pin the
    # case where a checkpoint-less statement meets a requiring verifier.
    require_checkpoint = case_input.get("require_checkpoint", True)
    build_checkpoint = case_input.get("build_checkpoint", require_checkpoint)
    verify_checkpoint = case_input.get("verify_checkpoint", require_checkpoint)
    statement = scitt.build_statement(
        receipt, signer=Signer(HMAC_KEY), key_id="conformance-v1-hmac-1",
        checkpoint=checkpoint if build_checkpoint else None,
    )
    tamper = case_input.get("tamper", "none")
    if tamper == "payload":
        raw = bytearray(_b64url_decode(statement["payload"]))
        raw[len(raw) // 2] ^= 0x01
        statement = copy.deepcopy(statement)
        statement["payload"] = _b64url_encode(bytes(raw))
    elif tamper == "signature":
        statement = copy.deepcopy(statement)
        first = statement["signature"][0]
        statement["signature"] = ("A" if first != "A" else "B") + statement["signature"][1:]
    elif tamper != "none":
        raise CaseFailure(f"unknown tamper {tamper!r}")
    keys = {"conformance-v1-hmac-1": HMAC_KEY}
    report = scitt.verify_statement(
        statement, keys=keys, now=SCITT_NOW, require_checkpoint=verify_checkpoint,
    )

    def _check_passed(name: str) -> Optional[bool]:
        try:
            check = report.check(name)
        except Exception:  # noqa: BLE001 - a missing check is a failed check here
            return None
        return bool(check["passed"]) if isinstance(check, dict) else None

    try:
        payload = scitt.statement_payload(statement)
        predicate_type = payload.get("predicateType")
        subject_digest = payload["subject"][0]["digest"]["sha256"]
    except Exception:  # noqa: BLE001 - a tampered payload may not decode
        predicate_type = None
        subject_digest = None
    return {
        "ok": bool(report.ok),
        "alg": statement["protected"]["alg"],
        "format": statement["format"],
        "predicate_type": predicate_type,
        "payload_digest_ok": _check_passed("payload digest"),
        "signature_ok": _check_passed("signature"),
        "checkpoint_anchor_ok": _check_passed("checkpoint anchor"),
        "subject_digest_matches_receipt": subject_digest == receipt["hash"],
        "receipt_decision": receipt.get("decision"),
    }


def _run_ledger_tamper(case_input: dict[str, Any]) -> dict[str, Any]:
    _reject_unknown(case_input, {"tamper_index"}, "input")
    manifest, signer = build_manifest("signed")
    ledger = Ledger()
    for features in (["meter_id"], ["protest_history"]):
        action = _build_action({"features": features})
        decision = evaluate(
            manifest, action, bind_consents([], manifest, action),
            signer=signer, now=NOW,
        )
        ledger.append(decision, action, manifest, ts=int(NOW))
    ok_before, _ = ledger.verify()
    index = case_input.get("tamper_index", 1)
    ledger.entries[index]["verdict"] = "compliant"
    ok_after, bad_index = ledger.verify()
    return {
        "verify_ok_before_tamper": bool(ok_before),
        "verify_ok_after_tamper": bool(ok_after),
        "bad_index": bad_index,
        "entry_count": len(ledger.entries),
    }


def _xacml_fields(verdict: Any, reasons: list[str]) -> dict[str, Any]:
    """XACML view of a verdict+reasons pair (REFUSED -> Indeterminate)."""
    doc = xacml.decision_to_xacml({"verdict": verdict, "reasons": reasons})
    return {
        "xacml_decision": doc["decision"],
        "lokahi_outcome": doc["lokahi_outcome"],
        "xacml_on_fail": doc.get("on_fail"),
        "status_code": doc["status"]["code"],
    }


def _cedar_values(case_input: dict[str, Any]) -> dict[str, Any]:
    """Request values for operand resolution, mirroring evaluate_ir's own
    construction (input/context flattening plus supplied principal/action/
    resource) so missing-operand detection matches evaluation exactly."""
    ctx = case_input.get("context", {})
    if ctx is None:
        ctx = {}
    if not isinstance(ctx, dict):
        raise CaseFailure("cedar input context must be an object")
    input_ctx: dict[str, Any] = {}
    if isinstance(ctx.get("input"), dict):
        input_ctx.update(ctx["input"])
    nested = ctx.get("context")
    context_values: dict[str, Any] = (
        dict(nested) if isinstance(nested, dict)
        else {k: v for k, v in ctx.items() if k not in ("input", "context")}
    )
    supplied = {
        "principal": case_input.get("principal")
        if case_input.get("principal") is not None
        else input_ctx.get("principal", context_values.get("principal")),
        "action": case_input.get("action")
        if case_input.get("action") is not None
        else input_ctx.get("action", context_values.get("action")),
        "resource": case_input.get("resource")
        if case_input.get("resource") is not None
        else input_ctx.get("resource", context_values.get("resource")),
    }
    for name, value in supplied.items():
        if value is not None:
            input_ctx.setdefault(name, value)
            context_values.setdefault(name, value)
    return {
        "principal": supplied["principal"],
        "action": supplied["action"],
        "resource": supplied["resource"],
        "input": input_ctx,
        "context": context_values,
    }


def _run_cedar(case_input: dict[str, Any]) -> dict[str, Any]:
    """Cedar subset frontend (T-167): compile with parse_cedar_to_ir and
    evaluate with evaluate_ir. A condition operand the request does not
    carry (missing attribute under the agent schema) is fail-closed
    INDETERMINATE -- never skipped in favour of another permit, and never
    ALLOW; the runner surfaces that as missing_attribute:<operand>
    reasons, which classify REFUSED / XACML Indeterminate
    (missing-attribute status) -- never a Deny earned by a matching
    forbid."""
    _reject_unknown(case_input, {
        "source", "profile", "principal", "action", "resource", "context",
    }, "input")
    profile = case_input.get("profile", "robot")
    ir = parse_cedar_to_ir(case_input.get("source"), profile=profile)
    ctx = case_input.get("context", {}) or {}
    verdict = evaluate_ir(
        ir,
        principal=case_input.get("principal"),
        action=case_input.get("action"),
        resource=case_input.get("resource"),
        context=ctx,
    )
    values = _cedar_values(case_input)
    missing: list[str] = []
    for rule in ir.get("rules", []):
        for condition in rule.get("conditions", []) or []:
            operand = condition.get("operand")
            if not isinstance(operand, str):
                continue
            if _resolve_operand(operand, values) is _MISSING and operand not in missing:
                missing.append(operand)
    reasons = (
        [f"missing_attribute:{operand}" for operand in missing]
        if verdict in ("REFUSE", "INDETERMINATE") and missing else []
    )
    return {
        "verdict": verdict,
        "allowed": verdict == "ALLOW",
        "profile": ir.get("profile"),
        "source_format": ir.get("source_format"),
        "fail_closed": bool(ir.get("fail_closed")),
        "errors_count": len(ir.get("errors", [])),
        "error_codes": [e.get("code") for e in ir.get("errors", [])],
        "missing_attributes": missing,
        "reasons": reasons,
        **_xacml_fields(verdict, reasons),
    }


def _run_evaluate_rules(case_input: dict[str, Any]) -> dict[str, Any]:
    """Generic ordered rule engine (lokahi.evaluate_rules), used for the
    AGT-shaped absent-field case (T-167): a rule gated on a field the
    request does not carry is indeterminate/REFUSED fail-closed and is
    never skipped in favour of a later allow. Conditions are the
    JSON-serialisable equality form only (no callables in case data)."""
    _reject_unknown(case_input, {"rules", "attributes"}, "input")
    rules = case_input.get("rules")
    if not isinstance(rules, list):
        raise CaseFailure("evaluate_rules input rules must be a list")
    attributes = case_input.get("attributes", {})
    if not isinstance(attributes, dict):
        raise CaseFailure("evaluate_rules input attributes must be an object")
    decision = lokahi.evaluate_rules(rules, attributes)
    reasons = list(decision.reasons)
    return {
        "verdict": decision.verdict,
        "outcome": decision.outcome,
        "on_fail": decision.on_fail,
        "allowed": bool(decision.allowed),
        "reasons": reasons,
        **_xacml_fields(decision.verdict, reasons),
    }


_KINDS: dict[str, tuple[Any, set[str]]] = {
    "evaluate": (_run_evaluate, {
        "verdict", "outcome", "on_fail", "reasons", "reasons_contains",
        "allowed", "quorum_required", "quorum_met", "actuator_interlock",
    }),
    "outcome": (_run_outcome, {"verdict", "outcome", "on_fail"}),
    "xacml": (_run_xacml, {
        "decision", "lokahi_outcome", "on_fail", "status_code",
        "status_code_contains", "policy_version", "determining_policies_count",
        "determining_policy_ids", "obligations_count", "advice_contains", "keys",
    }),
    "gateway": (_run_gateway, {
        "gateway_refuses_to_start", "error_type", "allowed", "verdict",
        "outcome", "reasons", "reasons_contains", "action_digest_present",
        "ledger_verifies",
    }),
    "receipt": (_run_receipt, {
        "allowed", "verdict", "outcome", "reasons", "reasons_contains",
        "action_digest_present", "action_digest_is_sha256_hex",
        "receipt_keys_contains", "ledger_verifies", "ledger_entry_verdict",
        "ledger_entry_outcome", "ledger_entry_count",
    }),
    "scitt": (_run_scitt, {
        "ok", "alg", "format", "predicate_type", "payload_digest_ok",
        "signature_ok", "checkpoint_anchor_ok",
        "subject_digest_matches_receipt", "receipt_decision",
    }),
    "ledger_tamper": (_run_ledger_tamper, {
        "verify_ok_before_tamper", "verify_ok_after_tamper", "bad_index",
        "entry_count",
    }),
    "cedar": (_run_cedar, {
        "verdict", "allowed", "profile", "source_format", "fail_closed",
        "errors_count", "error_codes", "missing_attributes", "reasons",
        "reasons_contains", "xacml_decision", "lokahi_outcome",
        "xacml_on_fail", "status_code", "status_code_contains",
    }),
    "evaluate_rules": (_run_evaluate_rules, {
        "verdict", "outcome", "on_fail", "allowed", "reasons",
        "reasons_contains", "xacml_decision", "lokahi_outcome",
        "xacml_on_fail", "status_code", "status_code_contains",
    }),
}


# ---------------------------------------------------------------------------
# Case loading and execution
# ---------------------------------------------------------------------------

def evaluate_case(case: dict[str, Any]) -> Result:
    case_id = str(case.get("id") or "<missing id>")
    kind = str(case.get("kind") or "")
    description = str(case.get("description") or "")
    try:
        missing = [k for k in ("id", "description", "kind", "input", "expected")
                   if k not in case]
        if missing:
            raise CaseFailure(f"case is missing field(s): {', '.join(missing)}")
        if not _ID_RE.match(case_id):
            raise CaseFailure(f"id {case_id!r} does not match LC-NNN")
        if kind not in _KINDS:
            raise CaseFailure(f"unknown kind {kind!r} (known: {', '.join(sorted(_KINDS))})")
        if not isinstance(case["input"], dict) or not isinstance(case["expected"], dict):
            raise CaseFailure("input and expected must be JSON objects")
        runner, allowed_expected = _KINDS[kind]
        actual = runner(case["input"])
        _match(actual, case["expected"], allowed_expected)
        return Result(case_id, kind, description, True)
    except CaseFailure as exc:
        return Result(case_id, kind, description, False, str(exc))
    except Exception as exc:  # noqa: BLE001 - a raising case is a failing case
        return Result(case_id, kind, description, False, f"{type(exc).__name__}: {exc}")


def load_cases(cases_dir: str | Path) -> tuple[list[dict[str, Any]], list[Result]]:
    """Load numbered case files; malformed files become failing results."""
    cases: list[dict[str, Any]] = []
    failures: list[Result] = []
    seen_ids: dict[str, str] = {}
    for path in sorted(Path(cases_dir).glob("*.json")):
        try:
            case = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            failures.append(Result(path.name, "", "", False, f"unreadable JSON: {exc}"))
            continue
        if not isinstance(case, dict):
            failures.append(Result(path.name, "", "", False, "case file is not a JSON object"))
            continue
        number_match = re.match(r"^(\d+)-.*\.json$", path.name)
        case_id = str(case.get("id") or "")
        if number_match and case_id:
            expected_prefix = f"LC-{int(number_match.group(1)):03d}"
            if case_id != expected_prefix:
                failures.append(Result(
                    case_id or path.name, str(case.get("kind") or ""), "",
                    False,
                    f"file {path.name} is numbered {expected_prefix} but id is {case_id!r}",
                ))
                continue
        if case_id in seen_ids:
            failures.append(Result(
                case_id, str(case.get("kind") or ""), "", False,
                f"duplicate id also in {seen_ids[case_id]}",
            ))
            continue
        seen_ids[case_id] = path.name
        cases.append(case)
    return cases, failures


def run_cases(cases: list[dict[str, Any]]) -> list[Result]:
    return [evaluate_case(case) for case in cases]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi conformance suite v1 runner")
    parser.add_argument("--cases", default=str(HERE / "cases"),
                        help="directory of numbered case JSON files (default: v1/cases)")
    parser.add_argument("--filter", default="",
                        help="only run cases whose id contains this substring")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)

    cases, load_failures = load_cases(args.cases)
    if args.filter:
        cases = [c for c in cases if args.filter in str(c.get("id", ""))]
    results = load_failures + run_cases(cases)
    passed = sum(1 for r in results if r.passed)

    if args.json:
        print(json.dumps({
            "suite": "lokahi-conformance",
            "suite_version": SUITE_VERSION,
            "passed": passed,
            "total": len(results),
            "cases": [r.to_dict() for r in results],
        }, indent=2))
    else:
        print(f"Lokahi CONFORMANCE SUITE {SUITE_VERSION}")
        print("=" * 60)
        for r in results:
            mark = "PASS" if r.passed else "FAIL"
            line = f"[{mark}] {r.case_id} ({r.kind}) {r.description}".rstrip()
            if r.detail:
                line += f"  ({r.detail})"
            print(line)
        print("")
        print(f"{passed}/{len(results)} cases passed")
    return 0 if results and passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
