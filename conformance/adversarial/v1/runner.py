# -*- coding: utf-8 -*-
"""Lokahi adversarial conformance suite v1 runner (SANC-306 / SW02).

Executes the data-driven adversarial cases in ``cases/*.json``. Each case is::

    {"id": "ADV-001", "kind": "gateway", "description": "...",
     "input": {...}, "expected": {...}}

Kinds cover the SW02 adversarial surface:

* ``gateway``          -- gate bypass, fail-closed, approval digest binding,
                          replay, kill switch, malformed JSON-RPC
* ``accept_approvals`` -- signed approval acceptance (digest/expiry/nonce/key)
* ``authzen``          -- AuthZEN single evaluation parser + decision
* ``authzen_batch``    -- AuthZEN batch parser + per-entry decisions
* ``planner``          -- planner request parser
* ``manifest``         -- manifest parser + signature verification
* ``canonical``        -- canonical JSON (JCS) edge cases
* ``evidence``         -- evidence pack tamper rejection
* ``scitt``            -- SCITT statement tamper rejection
* ``verdict_chain``    -- verdict chain tamper rejection
* ``ledger``           -- hash-chain tamper rejection
* ``policy_bundle``    -- signed policy bundle tamper rejection
* ``principal``        -- HTTP principal binding (OAuth / static bearer)

Exit code is 0 only if at least one case ran and every case passed. A
malformed case file, an unknown kind, an unknown input key or an unknown
expected key is a FAIL, never a skip: the suite fails closed the same way the
gate does.

Run from the repository root::

    python conformance/adversarial/v1/runner.py
    python conformance/adversarial/v1/runner.py --json
    python conformance/adversarial/v1/runner.py --filter ADV-001
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import hmac
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import lokahi  # noqa: E402
import lokahi_authzen as authzen  # noqa: E402
import lokahi_evidence as evidence  # noqa: E402
import lokahi_ops as ops  # noqa: E402
import lokahi_planner as planner  # noqa: E402
import lokahi_policy_bundles as bundles  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
import lokahi_verdict_chain as vchain  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
from lokahi import (  # noqa: E402
    Action,
    Approval,
    Ledger,
    Manifest,
    Signer,
    accept_approvals,
    canonical,
    compute_action_digest,
)
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway, call_nonce  # noqa: E402

SUITE_VERSION = "v1"
MANIFEST_KEY = b"adversarial-v1-manifest-key-01234"
OTHER_KEY = b"adversarial-v1-other-key-000000000"
PACK_KEY = b"adversarial-v1-pack-key-00000000000"
APPROVER_KEYS = {
    "op:alice": b"adversarial-v1-approver-alice-0001",
    "op:bob": b"adversarial-v1-approver-bob-0000002",
    "op:carol": b"adversarial-v1-approver-carol-00003",
    "op:dave": b"adversarial-v1-approver-dave-000004",
    "op:erin": b"adversarial-v1-approver-erin-000005",
    "org:local-operator": b"adversarial-v1-approver-localop-01",
}
ED_APPROVER_SEEDS = {
    "op:alice": bytes(range(32)),
    "op:bob": bytes(range(32, 64)),
    "op:carol": bytes(range(64, 96)),
}
NOW = 1_800_000_000.0
OAUTH_SECRET = b"adversarial-v1-oauth-secret-00000"
OAUTH_ISSUER = "https://idp.example/realms/adversarial"
OAUTH_AUDIENCE = "https://lokahi.example/mcp"
BEARER_TOKEN = "adversarial-v1-bearer-token"
NODE = "adversarial-v1-node"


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
# Special values and mutation helpers
# ---------------------------------------------------------------------------

def _decode_specials(value: Any) -> Any:
    if isinstance(value, dict):
        if set(value) == {"$special"}:
            name = value["$special"]
            if name == "nan":
                return float("nan")
            if name == "inf":
                return float("inf")
            if name == "-inf":
                return float("-inf")
            if name == "neg_zero":
                return -0.0
            if name == "huge_int":
                return 10 ** 400
            if name == "lone_surrogate":
                return "\ud800"
            if name == "nul":
                return "\x00"
            if name == "empty":
                return ""
            if name == "deep_list":
                node: Any = 0
                for _ in range(150):
                    node = [node]
                return node
            if name == "deep_dict":
                node = 0
                for _ in range(150):
                    node = {"a": node}
                return node
            if name == "oversized":
                return "A" * 200_000
            raise CaseFailure(f"unknown $special {name!r}")
        return {k: _decode_specials(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_specials(v) for v in value]
    return value


def _parse_path(path: str) -> list[Any]:
    parts: list[Any] = []
    for chunk in path.split("."):
        if not chunk:
            continue
        name = chunk
        while "[" in name:
            head, rest = name.split("[", 1)
            if head:
                parts.append(head)
                name = ""
            idx, tail = rest.split("]", 1)
            parts.append(int(idx))
            name = tail
        if name:
            parts.append(name)
    return parts


def _apply_one_mutation(obj: Any, spec: dict[str, Any]) -> Any:
    path = _parse_path(str(spec.get("path", "")))
    if not path:
        raise CaseFailure("mutation path is empty")
    op = spec.get("op", "set")
    value = _decode_specials(spec.get("value"))
    root = copy.deepcopy(obj)
    parent = root
    for part in path[:-1]:
        if isinstance(parent, list) and isinstance(part, str) and part.isdigit():
            part = int(part)
        if parent is None or (isinstance(parent, list) and not isinstance(part, int)):
            raise CaseFailure(f"mutation path {spec.get('path')!r} does not resolve")
        parent = parent[part]
    last = path[-1]
    if isinstance(parent, list) and isinstance(last, str) and last.isdigit():
        last = int(last)
    if parent is None:
        raise CaseFailure(f"mutation path {spec.get('path')!r} does not resolve")
    if op == "set":
        parent[last] = value
    elif op == "delete":
        if isinstance(parent, dict):
            del parent[last]
        else:
            del parent[last]
    elif op == "flip":
        current = parent[last]
        if isinstance(current, bool):
            parent[last] = not current
        elif isinstance(current, int):
            parent[last] = current + 1
        elif isinstance(current, float):
            parent[last] = current + 1.0
        elif isinstance(current, str):
            parent[last] = ("0" if not current.startswith("0") else "1") + current[1:]
        elif current is None:
            parent[last] = True
        elif isinstance(current, dict):
            parent[last] = {"tampered": 1} if not current else {**current, "tampered": 1}
        elif isinstance(current, list):
            parent[last] = [1] if not current else [*current, 1]
    elif op == "append":
        current = parent[last]
        if isinstance(current, list):
            parent[last] = [*current, value]
        elif isinstance(current, str):
            parent[last] = current + str(value)
        else:
            raise CaseFailure(f"append target at {spec.get('path')} is not a list or string")
    elif op == "rename":
        if not isinstance(parent, dict):
            raise CaseFailure(f"rename target at {spec.get('path')} is not an object")
        parent[str(value)] = parent.pop(last)
    elif op == "truncate":
        current = parent[last]
        if not isinstance(current, str):
            raise CaseFailure(f"truncate target at {spec.get('path')} is not a string")
        parent[last] = current[: max(0, len(current) // 2)]
    else:
        raise CaseFailure(f"unknown mutation op {op!r}")
    return root


def _apply_mutations(obj: Any, specs: Any) -> Any:
    if not specs:
        return obj
    if isinstance(specs, dict):
        specs = [specs]
    out = obj
    for spec in specs:
        out = _apply_one_mutation(out, spec)
    return out


def _iso(ts: float) -> str:
    import datetime as _dt

    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

def _manifest_kwargs(variant: str = "signed") -> dict[str, Any]:
    kw: dict[str, Any] = {
        "node": NODE,
        "informational": ["meter_id", "valve_id", "usage_liters", "region"],
        "forbidden_targets": ["protest_history", "secret_field"],
        "jurisdiction": "IN-DL",
        "residency": ["IN", "IN-DL"],
        "exceptions": {"safety_critical": 2, "window_hours": 24},
        "expires": "2030-01-01T00:00:00Z",
        "steward": "did:web:adversarial-v1.example/steward",
        "approval_window_seconds": 900,
        "physical_envelope": {
            "max_contact_force_n": 6.1,
            "max_joint_torque_nm": 45.0,
            "max_tendon_tension_n": 100.0,
            "max_cartesian_velocity_ms": 0.5,
            "max_decel_ms2": 1.0,
            "workspace_bounds_m": [0.0, 2.0, -1.0, 1.0, 0.2, 2.4],
        },
        "tools": {
            "read_meter": {
                "class": "read",
                "args": {"meter_id": "meter_id", "usage_liters": "usage_liters"},
            },
            "cut_valve": {"class": "irreversible", "args": {"valve_id": "valve_id"}},
            "send_to_cloud": {
                "class": "write",
                "stores_in": ["US"],
                "args": {"meter_id": "meter_id"},
            },
            "move_robot": {
                "class": "write",
                "physical": True,
                "args": {
                    "contact_force_n": None,
                    "cartesian_velocity_ms": None,
                    "waypoint_m": None,
                },
            },
            "arm_move": {
                "class": "write",
                "physical": True,
                "args": {
                    "contact_force_n": None,
                    "joint_torque_nm": None,
                    "tendon_tension_n": None,
                    "damping_kd": None,
                    "cartesian_velocity_ms": None,
                    "max_decel_ms2": None,
                    "waypoint_m": None,
                },
            },
            "read_region": {"class": "read", "args": {"region": "region"}},
        },
    }
    if variant == "expired":
        kw["expires"] = "2020-01-01T00:00:00Z"
    elif variant == "no_tools":
        kw["tools"] = None
    elif variant == "no_envelope":
        kw["physical_envelope"] = None
    elif variant == "sequence":
        kw["sequence"] = {
            "tools": ["read_meter"],
            "window_seconds": 3600,
            "amount_arg": "usage_liters",
            "amount_cap": 100,
            "on_exceed": "refuse",
            "approval_once": True,
        }
    elif variant == "sequence_clamp":
        kw["sequence"] = {
            "tools": ["read_meter"],
            "window_seconds": 3600,
            "amount_arg": "usage_liters",
            "amount_cap": 100,
            "on_exceed": "clamp",
            "approval_once": True,
        }
    elif variant == "sequence_cut":
        kw["sequence"] = {
            "tools": ["cut_valve"],
            "window_seconds": 3600,
            "max_calls": 10,
            "approval_once": True,
        }
    elif variant == "consent":
        kw["consent_threshold"] = {"m": 2, "n": 3}
    return kw


def build_manifest(variant: str = "signed") -> tuple[Manifest, Optional[Signer]]:
    manifest = Manifest(**_manifest_kwargs(variant))
    if variant == "no_signer":
        return manifest.sign(Signer(MANIFEST_KEY)), None
    if variant == "unsigned":
        return manifest, Signer(MANIFEST_KEY)
    if variant == "wrong_key":
        return manifest.sign(Signer(OTHER_KEY)), Signer(MANIFEST_KEY)
    return manifest.sign(Signer(MANIFEST_KEY)), Signer(MANIFEST_KEY)


class _ACL:
    def __init__(self, allowed: Optional[set[str]] = None):
        self.seen: list[tuple[Any, str]] = []
        self.allowed = set(allowed or {
            "agent:ok", "agent:admin", "agent:bound", "user:alice", "team:water-ops",
        })

    def may_invoke(self, consumer, tool):
        self.seen.append((consumer, tool))
        allowed = consumer in self.allowed or (
            isinstance(consumer, str) and consumer.startswith("bearer:")
        )
        return allowed, "consumer_not_allowed"


class _RaisingPreflight:
    def check(self, input_dict, manifest_dict, **_kwargs):
        raise RuntimeError("synthetic preflight failure")


def _consent_framework(manifest: Manifest):
    from lokahi_consent import ConsentFramework, Ed25519Signer, Ed25519Verifier

    validators = {}
    for operator, seed in ED_APPROVER_SEEDS.items():
        signer = Ed25519Signer.from_private_bytes(seed)
        validators[operator] = Ed25519Verifier.from_public_bytes(signer.public_bytes())
    return ConsentFramework.from_manifest(manifest, validators)


def build_gateway(
    variant: str = "signed",
    *,
    approvals: Optional[list[Approval]] = None,
    tool_acl: Any = None,
    preflight: Any = None,
    require_preflight: bool = False,
    rearm_verifier: Any = None,
):
    manifest, signer = build_manifest(variant)
    if signer is None:
        raise lokahi_errors_gateway_config("manifest verification key is required")
    approvers = {op: Signer(key) for op, key in APPROVER_KEYS.items()}
    store = ApprovalStore(approvals=list(approvals or []))
    consent_framework = _consent_framework(manifest) if variant == "consent" else None
    gw = LokahiMCPGateway(
        manifest,
        signer,
        approvers=approvers,
        approval_store=store,
        approval_window_seconds=900,
        tool_acl=tool_acl,
        preflight=preflight,
        require_preflight=require_preflight,
        rearm_verifier=rearm_verifier,
        consent_framework=consent_framework,
    )
    return gw, manifest, signer


def lokahi_errors_gateway_config(message: str):
    from mcp_stdio_proxy import GatewayConfigError

    return GatewayConfigError(message)


def _call(tool: str, arguments: dict[str, Any], *, msg_id: Any = 1) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


def _digest_for_call(message: dict[str, Any], consumer: Optional[str], now: float,
                     variant: str = "signed") -> str:
    gw, _manifest, _signer = build_gateway(variant)
    gw.intercept(message, now=now, consumer=consumer)
    entries = gw.ledger.entries
    if not entries:
        return ""
    return str(entries[-1].get("action_digest", ""))


def _build_approvals(
    specs: Any,
    *,
    digest_for_call: str,
    now: float,
) -> list[Approval]:
    approvals: list[Approval] = []
    for spec in specs or []:
        operator = str(spec.get("operator", "op:alice"))
        decision = str(spec.get("decision", "yes"))
        digest_spec = spec.get("digest", "match")
        if digest_spec == "match":
            digest = digest_for_call
        elif digest_spec == "other":
            digest = "0" * 64
        else:
            digest = str(digest_spec)
        expires_in = float(spec.get("expires_in", 300))
        expires = str(spec.get("expires", _iso(now + expires_in)))
        nonce = str(spec.get("nonce", "nonce-1"))
        key_name = str(spec.get("key", operator))
        scheme = str(spec.get("scheme", "hmac"))
        ap = Approval(
            operator=operator,
            node=str(spec.get("node", NODE)),
            decision=decision,
            action_digest=digest,
            expires=expires,
            nonce=nonce,
        )
        if spec.get("sign", True):
            if scheme == "ed25519":
                from lokahi_consent import Ed25519Signer

                seed = ED_APPROVER_SEEDS.get(key_name)
                if seed is None:
                    ap.sign(Signer(OTHER_KEY))
                else:
                    ap.sign(Ed25519Signer.from_private_bytes(seed))
            else:
                key = APPROVER_KEYS.get(key_name, OTHER_KEY)
                ap.sign(Signer(key))
        tamper = spec.get("tamper")
        if tamper == "signature":
            sig = ap.signature
            ap.signature = ("0" if not sig.startswith("0") else "1") + sig[1:]
        elif tamper == "operator":
            ap.operator = "op:mallory"
        elif tamper == "decision":
            ap.decision = "no" if ap.decision == "yes" else "yes"
        elif tamper == "digest":
            ap.action_digest = "f" * 64
        elif tamper == "expires":
            ap.expires = _iso(now + 99999)
        elif tamper == "nonce":
            ap.nonce = "nonce-tampered"
        elif tamper == "drop_signature":
            ap.signature = ""
        elif tamper == "truncate_signature":
            ap.signature = ap.signature[:32]
        elif tamper is not None and tamper != "extra_field":
            raise CaseFailure(f"unknown approval tamper {tamper!r}")
        approvals.append(ap)
    return approvals


def _gateway_result(response: dict[str, Any]) -> dict[str, Any]:
    allowed = bool(response.get("allowed"))
    if allowed:
        data = response.get("lokahi_receipt") or {}
    else:
        data = (response.get("error") or {}).get("data") or {}
    meta = data.get("_meta") or {}
    return {
        "allowed": allowed,
        "verdict": data.get("verdict"),
        "outcome": data.get("outcome"),
        "reasons": list(data.get("reasons") or []),
        "error_code": data.get("error_code"),
        "approval_status": meta.get("approval_status"),
        "action_digest": meta.get("action_digest"),
        "receipt_keys": sorted(data.keys()),
        "ledger_seq": data.get("ledger_seq"),
    }


# ---------------------------------------------------------------------------
# Case kinds
# ---------------------------------------------------------------------------

def _run_gateway(case_input: dict[str, Any]) -> dict[str, Any]:
    message = _decode_specials(case_input.get("message"))
    consumer = case_input.get("consumer", "agent:test")
    now = NOW + float(case_input.get("now_offset", 0))
    variant = str(case_input.get("manifest_variant", "signed"))
    approvals_spec = case_input.get("approvals")
    digest = ""
    if approvals_spec:
        digest = _digest_for_call(message, consumer, now, variant)
    approvals = _build_approvals(approvals_spec, digest_for_call=digest, now=now)
    tool_acl = _ACL() if case_input.get("acl") else None
    preflight = None
    if case_input.get("preflight") == "raising":
        preflight = _RaisingPreflight()
    try:
        gw, _manifest, _signer = build_gateway(
            variant,
            approvals=approvals,
            tool_acl=tool_acl,
            preflight=preflight,
            require_preflight=bool(case_input.get("require_preflight", False)),
        )
    except Exception as exc:  # noqa: BLE001 - startup refusal is an expected outcome
        return {
            "startup_error": True,
            "startup_error_contains": f"{type(exc).__name__}: {exc}",
            "allowed": False,
        }
    kill = case_input.get("kill_switch")
    if isinstance(kill, dict):
        if kill.get("pause_tool"):
            gw.kill_switch.pause_tool(str(kill["pause_tool"]), operator="op:alice", reason="test")
        if kill.get("pause_agent"):
            gw.kill_switch.pause_agent(str(kill["pause_agent"]), operator="op:alice", reason="test")
    if case_input.get("failsecure"):
        gw.failsecure.enter_secure_state("synthetic_failure")
    response = gw.intercept(message, now=now, consumer=consumer)
    result = _gateway_result(response)
    result["startup_error"] = False
    result["ledger_entries"] = len(gw.ledger.entries)
    if tool_acl is not None:
        result["acl_seen"] = [list(item) for item in tool_acl.seen]
    return result


def _run_gateway_sequence(case_input: dict[str, Any]) -> dict[str, Any]:
    variant = str(case_input.get("manifest_variant", "signed"))
    consumer = case_input.get("consumer", "agent:test")
    gw, _manifest, _signer = build_gateway(variant)
    allowed: list[bool] = []
    verdicts: list[Any] = []
    reasons: list[list[str]] = []
    approval_statuses: list[Any] = []
    forwarded_arguments: list[Any] = []
    for call in case_input.get("calls") or []:
        message = _decode_specials(call.get("message"))
        now = NOW + float(call.get("now_offset", 0))
        approvals_spec = call.get("approvals")
        if approvals_spec:
            digest = _digest_for_call(message, consumer, now, variant)
            for ap in _build_approvals(approvals_spec, digest_for_call=digest, now=now):
                gw.approval_store.add(ap)
        response = gw.intercept(message, now=now, consumer=consumer)
        result = _gateway_result(response)
        allowed.append(result["allowed"])
        verdicts.append(result["verdict"])
        reasons.append(result["reasons"])
        approval_statuses.append(result["approval_status"])
        forwarded = response.get("forwarded_request") if isinstance(response, dict) else None
        if isinstance(forwarded, dict) and isinstance(forwarded.get("params"), dict):
            forwarded_arguments.append(forwarded["params"].get("arguments"))
        else:
            forwarded_arguments.append(None)
    return {
        "allowed": allowed,
        "verdicts": verdicts,
        "reasons": reasons,
        "approval_statuses": approval_statuses,
        "forwarded_arguments": forwarded_arguments,
        "ledger_entries": len(gw.ledger.entries),
    }


def _run_physical(case_input: dict[str, Any]) -> dict[str, Any]:
    manifest, signer = build_manifest("signed")
    tool = str(case_input.get("tool", "arm_move"))
    physical_params = _decode_specials(case_input.get("physical_params"))
    action = Action(
        requester="agent:test",
        tool=tool,
        features=[],
        jurisdiction=manifest.jurisdiction,
        requester_operator="org:local-operator",
        purpose=f"mcp:{tool}",
        reversible=True,
        population_affecting=False,
        stores_in=[],
        physical_params=physical_params,
    )
    decision = lokahi.evaluate(manifest, action, [], signer=signer, now=NOW)
    return {
        "allowed": bool(decision.allowed),
        "verdict": decision.verdict,
        "outcome": decision.outcome,
        "reasons": list(decision.reasons),
        "actuator_interlock": decision.actuator_interlock,
    }


def _run_accept_approvals(case_input: dict[str, Any]) -> dict[str, Any]:
    manifest, signer = build_manifest("signed")
    tool = str(case_input.get("tool", "cut_valve"))
    arguments = _decode_specials(case_input.get("arguments", {"valve_id": "V-1"}))
    policy = manifest.tools[tool]
    features = sorted({policy["args"][a] for a in arguments if policy["args"].get(a)})
    action = Action(
        requester="agent:test",
        tool=tool,
        features=features,
        jurisdiction=manifest.jurisdiction,
        requester_operator="org:local-operator",
        purpose=f"mcp:{tool}",
        reversible=policy["class"] != "irreversible",
        population_affecting=bool(policy.get("population_affecting", False)),
        stores_in=list(policy.get("stores_in", [])),
    )
    digest = compute_action_digest(manifest, action, call_nonce(tool, arguments))
    now = NOW + float(case_input.get("now_offset", 0))
    approvals = _build_approvals(
        case_input.get("approvals"), digest_for_call=digest, now=now
    )
    approvers = {op: Signer(key) for op, key in APPROVER_KEYS.items()}
    accepted = accept_approvals(approvals, approvers, digest, now)
    return {
        "accepted_count": len(accepted),
        "operators": sorted(c.operator for c in accepted),
        "digest": digest,
    }


def _run_authzen(case_input: dict[str, Any]) -> dict[str, Any]:
    payload = _decode_specials(case_input.get("payload"))
    try:
        request = authzen.parse_request(payload)
    except authzen.AuthZENError as exc:
        return {"parse_error": True, "error_contains": str(exc), "decision": False}
    acl = _ACL()
    gw, _manifest, _signer = build_gateway("signed", tool_acl=acl)
    try:
        result = authzen.evaluate(gw, request)
        response = authzen.decision_response(result, request)
    except Exception as exc:  # noqa: BLE001 - fail-closed rendering is the contract
        return {
            "parse_error": False,
            "decision": False,
            "outcome": "REFUSED",
            "reasons": [f"gateway_failure:{type(exc).__name__}"],
            "consumer": request.subject_id,
        }
    return {
        "parse_error": False,
        "decision": bool(response["decision"]),
        "outcome": response["context"].get("outcome"),
        "reasons": list(response["context"].get("reasons") or []),
        "consumer": response["context"].get("consumer"),
    }


def _run_authzen_batch(case_input: dict[str, Any]) -> dict[str, Any]:
    payload = _decode_specials(case_input.get("payload"))
    try:
        entries = authzen.batch_entries(payload)
    except authzen.AuthZENError as exc:
        return {"parse_error": True, "error_contains": str(exc), "evaluation_count": 0}
    if entries is None:
        return {"parse_error": False, "evaluation_count": 0, "decisions": [], "errors": []}
    acl = _ACL()
    gw, _manifest, _signer = build_gateway("signed", tool_acl=acl)
    decisions: list[bool] = []
    errors: list[str] = []
    for entry in entries:
        if entry.request is None:
            decisions.append(False)
            errors.append(str(entry.error or "invalid_request"))
            continue
        try:
            result = authzen.evaluate(gw, entry.request)
            response = authzen.decision_response(result, entry.request)
            decisions.append(bool(response["decision"]))
            errors.append(str(response["context"].get("error") or ""))
        except Exception as exc:  # noqa: BLE001 - one entry never fails the batch
            decisions.append(False)
            errors.append(f"gateway_failure:{type(exc).__name__}")
    return {
        "parse_error": False,
        "evaluation_count": len(entries),
        "decisions": decisions,
        "errors": errors,
    }


def _run_planner(case_input: dict[str, Any]) -> dict[str, Any]:
    payload = _decode_specials(case_input.get("payload"))
    try:
        request = planner.parse_plan_request(payload)
    except planner.PlannerError as exc:
        return {"parse_error": True, "error_contains": str(exc)}
    return {
        "parse_error": False,
        "subject_id": request.subject_id,
        "action": request.action,
        "resource_type": request.resource_type,
    }


def _run_manifest(case_input: dict[str, Any]) -> dict[str, Any]:
    data = _decode_specials(case_input.get("manifest"))
    try:
        manifest = Manifest.from_dict(data)
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        return {"error": True, "error_contains": f"{type(exc).__name__}: {exc}", "valid": False}
    valid = manifest.verify(Signer(MANIFEST_KEY))
    return {"error": False, "valid": bool(valid)}


def _run_canonical(case_input: dict[str, Any]) -> dict[str, Any]:
    value = _decode_specials(case_input.get("value"))
    try:
        out = lokahi.canonical_jcs(value) if case_input.get("jcs") else canonical(value)
    except (ValueError, TypeError, OverflowError) as exc:
        return {"error": True, "error_contains": f"{type(exc).__name__}: {exc}"}
    return {"error": False, "output": out.decode("utf-8")}


def _evidence_bundle() -> dict[str, Any]:
    gw, manifest, _signer = build_gateway("signed")
    gw.intercept(_call("read_meter", {"meter_id": "M-1"}, msg_id=1), now=NOW, consumer="agent:test")
    gw.intercept(_call("read_meter", {"meter_id": "M-2"}, msg_id=2), now=NOW + 1, consumer="agent:test")
    return evidence.build_evidence(
        gw.ledger.entries, 1, manifest, pack_signer=Signer(PACK_KEY), created_at=NOW
    )


def _run_evidence(case_input: dict[str, Any]) -> dict[str, Any]:
    bundle = _evidence_bundle()
    bundle = _apply_mutations(bundle, case_input.get("mutate"))
    report = evidence.verify_evidence(
        bundle,
        manifest_key=MANIFEST_KEY.decode("utf-8"),
        pack_key=PACK_KEY.decode("utf-8"),
    )
    return {
        "ok": bool(report.ok),
        "failed": [c["check"] for c in report.checks if not c["passed"]],
    }


def _scitt_statement() -> tuple[dict[str, Any], dict[str, Any]]:
    import lokahi_dak as dak

    pack = dak.load_pack(str(ROOT / "policies" / "dak-coding-agent-mcp.json"))
    issuer = dak.ReceiptIssuer(
        hmac_key=b"adversarial-v1-scitt-hmac-00001",
        key_id="adv-dak-1",
        checkpoint_every=1,
        ttl_seconds=300,
    )
    evaluator = dak.DAKEvaluator(pack, issuer=issuer)
    evaluator.evaluate_tool_call(
        "read_file",
        {"path": "file-0.txt"},
        principal_kind="agent",
        residency="allowed",
        provenance="capability_token",
        now=NOW,
        nonce="adv-scitt-nonce-0",
    )
    receipt = issuer.receipts[0]
    checkpoint = next(c for c in issuer.checkpoints if c["seq"] == receipt["seq"])
    statement = scitt.build_statement(
        receipt,
        signer=Signer(b"adversarial-v1-scitt-hmac-00001"),
        key_id="adv-dak-1",
        checkpoint=checkpoint,
    )
    keys = {"adv-dak-1": b"adversarial-v1-scitt-hmac-00001"}
    return statement, keys


def _run_scitt(case_input: dict[str, Any]) -> dict[str, Any]:
    statement, keys = _scitt_statement()
    statement = _apply_mutations(statement, case_input.get("mutate"))
    report = scitt.verify_statement(statement, keys=keys, now=NOW)
    return {
        "ok": bool(report.ok),
        "failed": [c["check"] for c in report.checks if not c["passed"]],
    }


def _verdict_chain_bundle() -> tuple[dict[str, Any], str]:
    signer = Signer(MANIFEST_KEY)
    manifest = Manifest(**_manifest_kwargs("signed")).sign(signer)
    call = {
        "requester": "agent:mcp-client",
        "requester_operator": "org:local-operator",
        "tool": "read_meter",
        "arguments": {"meter_id": "M-105"},
    }
    bundle = vchain.build_chain(call, manifest, signer, now=NOW)
    return bundle, MANIFEST_KEY.decode("utf-8")


def _run_verdict_chain(case_input: dict[str, Any]) -> dict[str, Any]:
    bundle, key_text = _verdict_chain_bundle()
    bundle = _apply_mutations(bundle, case_input.get("mutate"))
    report = vchain.verify_chain(bundle, key_text)
    return {
        "ok": bool(report.ok),
        "reasons": list(report.reasons),
        "failed": [c["check"] for c in report.checks if not c["passed"]],
    }


def _ledger_entries() -> list[dict[str, Any]]:
    gw, _manifest, _signer = build_gateway("signed")
    gw.intercept(_call("read_meter", {"meter_id": "M-1"}), now=NOW, consumer="agent:test")
    gw.intercept(_call("read_meter", {"meter_id": "M-2"}), now=NOW + 1, consumer="agent:test")
    return copy.deepcopy(gw.ledger.entries)


def _run_ledger(case_input: dict[str, Any]) -> dict[str, Any]:
    entries = _apply_mutations(_ledger_entries(), case_input.get("mutate"))
    ledger = Ledger()
    ledger.entries = entries
    ok, bad = ledger.verify()
    return {"valid": bool(ok), "bad_index": bad}


def _policy_bundle() -> tuple[dict[str, Any], Any]:
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    signer = Ed25519Signer.from_private_bytes(bytes(range(32)))
    verifier = Ed25519Verifier.from_public_bytes(signer.public_bytes())
    bundle = bundles.sign_policy_bundle(
        "adversarial",
        1,
        {"rules": [{"id": "allow-read", "effect": "permit", "action": "read_meter"}]},
        signer,
        key_id="adv-key-1",
    )
    return bundle, verifier


def _run_policy_bundle(case_input: dict[str, Any]) -> dict[str, Any]:
    bundle, verifier = _policy_bundle()
    bundle = _apply_mutations(bundle, case_input.get("mutate"))
    try:
        bundles.verify_policy_bundle(bundle, [verifier])
    except Exception as exc:  # noqa: BLE001 - every refusal is a failed verification
        return {"valid": False, "error_contains": f"{type(exc).__name__}: {exc}"}
    return {"valid": True, "error_contains": ""}


def _b64url(chunk: bytes) -> str:
    return base64.urlsafe_b64encode(chunk).rstrip(b"=").decode("ascii")


def _make_jwt(claims: dict[str, Any], secret: bytes = OAUTH_SECRET) -> str:
    head = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    payload = _b64url(json.dumps(claims).encode())
    sig = hmac.new(secret, f"{head}.{payload}".encode(), hashlib.sha256).digest()
    return f"{head}.{payload}.{_b64url(sig)}"


def _run_principal(case_input: dict[str, Any]) -> dict[str, Any]:
    from lokahi_oauth import JWTVerifier

    auth = str(case_input.get("auth", "oauth"))
    binding = str(case_input.get("binding", "auto"))
    acl = _ACL()
    gw, _manifest, _signer = build_gateway("signed", tool_acl=acl)
    kwargs: dict[str, Any] = {"principal_binding": binding}
    if auth == "oauth":
        verifier = JWTVerifier(
            issuers=[OAUTH_ISSUER],
            audience=OAUTH_AUDIENCE,
            algorithms=["HS256"],
            hs256_secret=OAUTH_SECRET,
        )
        kwargs["oauth_verifier"] = verifier
        if case_input.get("trusted_pep_clients"):
            kwargs["trusted_pep_clients"] = list(case_input["trusted_pep_clients"])
        claims = {
            "iss": OAUTH_ISSUER,
            "aud": OAUTH_AUDIENCE,
            "sub": "user:alice",
            "client_id": "team:water-ops",
            "exp": int(time.time()) + 300,
            "nbf": int(time.time()) - 5,
        }
        claims.update(case_input.get("claims") or {})
        token = _make_jwt(claims, secret=case_input.get("secret", OAUTH_SECRET).encode()
                          if isinstance(case_input.get("secret"), str) else OAUTH_SECRET)
    else:
        kwargs["bearer_tokens"] = [BEARER_TOKEN]
        if case_input.get("trusted_pep_tokens"):
            kwargs["trusted_pep_tokens"] = list(case_input["trusted_pep_tokens"])
        if case_input.get("bearer_principals"):
            kwargs["bearer_principals"] = dict(case_input["bearer_principals"])
        token = str(case_input.get("token", BEARER_TOKEN))
    handler = make_handler(gw, **kwargs)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = int(sock.getsockname()[1])
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        payload = _decode_specials(case_input.get("payload"))
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {token}"}
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{authzen.AUTHZEN_PATH}",
            data=data,
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                status = response.status
                body = json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = json.loads(exc.read().decode("utf-8"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    context = body.get("context") if isinstance(body.get("context"), dict) else {}
    return {
        "status": status,
        "error": body.get("error") or context.get("error") or "",
        "decision": bool(body.get("decision")),
        "consumer": context.get("consumer"),
        "pep": context.get("pep"),
        "acl_seen": [list(item) for item in acl.seen],
        "ledger_entries": len(gw.ledger.entries),
    }


_KINDS: dict[str, tuple[Any, set[str]]] = {
    "gateway": (_run_gateway, {
        "startup_error", "startup_error_contains", "allowed", "verdict", "outcome",
        "reasons_contains", "reasons", "error_code", "approval_status",
        "receipt_keys_contains", "ledger_entries", "acl_seen",
    }),
    "gateway_sequence": (_run_gateway_sequence, {
        "allowed", "verdicts", "reasons_contains_each", "approval_statuses",
        "forwarded_arguments", "ledger_entries",
    }),
    "physical": (_run_physical, {
        "allowed", "verdict", "outcome", "reasons_contains", "actuator_interlock",
    }),
    "accept_approvals": (_run_accept_approvals, {"accepted_count", "operators"}),
    "authzen": (_run_authzen, {
        "parse_error", "error_contains", "decision", "outcome", "reasons_contains",
        "consumer",
    }),
    "authzen_batch": (_run_authzen_batch, {
        "parse_error", "error_contains", "evaluation_count", "decisions", "errors",
    }),
    "planner": (_run_planner, {
        "parse_error", "error_contains", "subject_id", "action", "resource_type",
    }),
    "manifest": (_run_manifest, {"error", "error_contains", "valid"}),
    "canonical": (_run_canonical, {"error", "error_contains", "output"}),
    "evidence": (_run_evidence, {"ok", "failed_contains"}),
    "scitt": (_run_scitt, {"ok", "failed_contains"}),
    "verdict_chain": (_run_verdict_chain, {"ok", "reasons_contains", "failed_contains"}),
    "ledger": (_run_ledger, {"valid", "bad_index"}),
    "policy_bundle": (_run_policy_bundle, {"valid", "error_contains"}),
    "principal": (_run_principal, {
        "status", "error", "decision", "consumer", "pep", "acl_seen", "ledger_entries",
    }),
}

_INPUT_KEYS: dict[str, set[str]] = {
    "gateway": {
        "message", "consumer", "now_offset", "manifest_variant", "approvals",
        "acl", "kill_switch", "failsecure", "preflight", "require_preflight",
    },
    "gateway_sequence": {"calls", "manifest_variant", "consumer"},
    "physical": {"tool", "physical_params"},
    "accept_approvals": {"tool", "arguments", "approvals", "now_offset"},
    "authzen": {"payload"},
    "authzen_batch": {"payload"},
    "planner": {"payload"},
    "manifest": {"manifest"},
    "canonical": {"value", "jcs"},
    "evidence": {"mutate"},
    "scitt": {"mutate"},
    "verdict_chain": {"mutate"},
    "ledger": {"mutate"},
    "policy_bundle": {"mutate"},
    "principal": {
        "auth", "binding", "trusted_pep_clients", "trusted_pep_tokens",
        "bearer_principals", "claims", "secret", "token", "payload",
    },
}


def _reason_present(got: list[Any], wanted: str) -> bool:
    if wanted.endswith("*"):
        prefix = wanted[:-1]
        return any(str(item).startswith(prefix) for item in got)
    return wanted in got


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
            missing = [r for r in want if not _reason_present(got, r)]
            if missing:
                problems.append(f"reasons {got!r} missing {missing!r}")
        elif key == "reasons_contains_each":
            got_lists = actual.get("reasons") or []
            for index, wanted in enumerate(want):
                got = got_lists[index] if index < len(got_lists) else []
                missing = [r for r in wanted if not _reason_present(got, r)]
                if missing:
                    problems.append(f"call {index} reasons {got!r} missing {missing!r}")
        elif key == "receipt_keys_contains":
            got = actual.get("receipt_keys") or []
            missing = [k for k in want if k not in got]
            if missing:
                problems.append(f"receipt keys {got!r} missing {missing!r}")
        elif key == "failed_contains":
            got = actual.get("failed") or []
            missing = [k for k in want if k not in got]
            if missing:
                problems.append(f"failed checks {got!r} missing {missing!r}")
        elif key == "error_contains":
            got = str(actual.get("error_contains") or actual.get("error") or "")
            if str(want) not in got:
                problems.append(f"error {got!r} does not contain {want!r}")
        elif key == "startup_error_contains":
            got = str(actual.get("startup_error_contains") or "")
            if str(want) not in got:
                problems.append(f"startup error {got!r} does not contain {want!r}")
        elif actual.get(key) != want:
            problems.append(f"{key}: expected {want!r}, got {actual.get(key)!r}")
    if problems:
        raise CaseFailure("; ".join(problems))


def evaluate_case(case: dict[str, Any]) -> Result:
    case_id = str(case.get("id", "?"))
    kind = str(case.get("kind", "?"))
    description = str(case.get("description", ""))
    try:
        if kind not in _KINDS:
            raise CaseFailure(f"unknown kind {kind!r} (known: {', '.join(sorted(_KINDS))})")
        case_input = case.get("input")
        expected = case.get("expected")
        if not isinstance(case_input, dict) or not isinstance(expected, dict):
            raise CaseFailure("case must have object 'input' and 'expected'")
        _reject_unknown(case_input, _INPUT_KEYS[kind], "input")
        runner, allowed_expected = _KINDS[kind]
        actual = runner(case_input)
        _match(actual, expected, allowed_expected)
        return Result(case_id, kind, description, True)
    except CaseFailure as exc:
        return Result(case_id, kind, description, False, str(exc))
    except Exception as exc:  # noqa: BLE001 - a crashing case is a failure, never a skip
        return Result(case_id, kind, description, False,
                      f"runner raised {type(exc).__name__}: {exc}")


def load_cases(cases_dir: str | Path) -> tuple[list[dict[str, Any]], list[Result]]:
    cases: list[dict[str, Any]] = []
    failures: list[Result] = []
    seen: set[str] = set()
    for path in sorted(Path(cases_dir).glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            failures.append(Result(path.name, "?", "load", False, f"unreadable case file: {exc}"))
            continue
        if not isinstance(data, dict):
            failures.append(Result(path.name, "?", "load", False, "case file must be an object"))
            continue
        case_id = str(data.get("id", ""))
        if not case_id or case_id in seen:
            failures.append(Result(path.name, "?", "load", False,
                                   f"missing or duplicate case id {case_id!r}"))
            continue
        seen.add(case_id)
        cases.append(data)
    return cases, failures


def run_cases(cases: list[dict[str, Any]]) -> list[Result]:
    return [evaluate_case(case) for case in cases]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi adversarial conformance suite v1")
    parser.add_argument("--cases-dir", default=str(HERE / "cases"))
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--filter", default=None)
    args = parser.parse_args(argv)
    cases, failures = load_cases(args.cases_dir)
    if args.filter:
        cases = [c for c in cases if args.filter in str(c.get("id", ""))]
    results = failures + run_cases(cases)
    passed = sum(1 for r in results if r.passed)
    if args.as_json:
        print(json.dumps({
            "suite": "lokahi-adversarial",
            "version": SUITE_VERSION,
            "total": len(results),
            "passed": passed,
            "failed": len(results) - passed,
            "results": [r.to_dict() for r in results],
        }, indent=2, sort_keys=True))
    else:
        for result in results:
            mark = "PASS" if result.passed else "FAIL"
            line = f"[{mark}] {result.case_id} ({result.kind}) {result.description}"
            if not result.passed:
                line += f" -- {result.detail}"
            print(line)
        print(f"\n{passed}/{len(results)} adversarial cases passed")
    return 0 if results and passed == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
