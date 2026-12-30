# -*- coding: utf-8 -*-
"""End-to-end decision -> receipt -> verdict -> epoch-anchor chain (L8).

Given one tool call and a signed manifest, :func:`build_chain` runs the
existing 15-rule policy engine, hashes the canonical decision record, binds
that hash into a receipt envelope (action, decision, rule ids, timestamp,
hash chain) and into a verdict record, and anchors the verdict in a Merkle
epoch checkpoint. :func:`verify_chain` verifies every link offline:

    tool call -> policy decision -> receipt -> verdict -> Merkle anchor

Tampering with any link fails closed with a named reason (for example
``tool_call:tampered``, ``decision:hash_mismatch``,
``receipt:decision_binding_mismatch``, ``verdict:hash_mismatch``,
``anchor:root_mismatch``, or ``missing_link:verdict``). Re-evaluation of
the policy decision from the tool call and manifest is part of
verification, so a decision that does not match what the engine returns is
rejected even when every stored hash was recomputed.

All canonicalisation uses RFC 8785 JSON (`lokahi.canonical_jcs`), hashes
use SHA-256 from the standard library, and signing reuses the existing
Lokahi signer interface (HMAC-SHA256 by default; Ed25519 when supplied).
The module is standard-library only and adds no dependency.

CLI::

    python3 tools/lokahi_verdict_chain.py verify-chain <bundle.json> \\
        --key-file <key.txt> [--json]

Exit codes: 0 = chain verified, 1 = verification failed (tamper or
mismatch), 2 = bundle unreadable/inconclusive, 3 = usage or bad key.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Sequence

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import (  # noqa: E402
    Action,
    Consent,
    Decision,
    Manifest,
    Signer,
    canonical,
    canonical_jcs,
    compute_action_digest,
    evaluate,
)

__all__ = [
    "CHAIN_FORMAT",
    "TOOL_CALL_FORMAT",
    "DECISION_FORMAT",
    "VERDICT_FORMAT",
    "ANCHOR_FORMAT",
    "RECEIPT_FORMAT_VERSION",
    "RECEIPT_KIND",
    "RECEIPT_GENESIS",
    "RECEIPT_DOMAIN",
    "ANCHOR_DOMAIN",
    "ChainError",
    "ChainReport",
    "normalize_tool_call",
    "action_from_call",
    "decision_summary",
    "decision_hash",
    "receipt_hash",
    "receipt_preimage",
    "verdict_hash",
    "merkle_leaf_hash",
    "merkle_root",
    "inclusion_proof",
    "verify_inclusion",
    "build_verdict_epoch",
    "build_chain",
    "replay_decision",
    "verify_chain",
    "main",
]

CHAIN_FORMAT = "lokahi-verdict-chain/1"
CHAIN_EPOCH_FORMAT = "lokahi-verdict-chain-epoch/1"
TOOL_CALL_FORMAT = "lokahi-tool-call/1"
DECISION_FORMAT = "lokahi-decision-record/1"
VERDICT_FORMAT = "lokahi-verdict-record/1"
ANCHOR_FORMAT = "lokahi-epoch-checkpoint/1"
RECEIPT_FORMAT_VERSION = 1
RECEIPT_KIND = "lokahi.decision"
RECEIPT_GENESIS = "GENESIS"
RECEIPT_DOMAIN = b"lokahi-receipt-v1\x00"
ANCHOR_DOMAIN = b"lokahi-epoch-checkpoint/1\x00"
EMPTY_MERKLE_ROOT = hashlib.sha256(b"").hexdigest()

# Argument names that carry physical-envelope measurements (mirrors the
# core dry-run/gateway vocabulary; kept local so this module has no gateway
# import).
_PHYSICAL_ARG_KEYS = frozenset({
    "contact_force_n",
    "damping_kd",
    "joint_torque_nm",
    "tendon_tension_n",
    "cartesian_velocity_ms",
    "max_decel_ms2",
    "waypoint_m",
})


class ChainError(ValueError):
    """The chain could not be built from the supplied inputs."""


@dataclass
class ChainReport:
    """Offline verification outcome with named failure reasons."""

    ok: bool = True
    checks: list[dict] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)

    def add(self, check: str, passed: bool, reason: str = "", detail: str = "") -> None:
        self.checks.append({
            "check": check,
            "passed": bool(passed),
            "reason": reason if not passed else "",
            "detail": detail,
        })
        if not passed:
            self.ok = False
            if reason and reason not in self.reasons:
                self.reasons.append(reason)

    def render(self) -> str:
        lines = []
        for entry in self.checks:
            mark = "PASS" if entry["passed"] else "FAIL"
            line = f"[{mark}] {entry['check']}"
            if entry.get("reason"):
                line += f" ({entry['reason']})"
            if entry.get("detail"):
                line += f" — {entry['detail']}"
            lines.append(line)
        lines.append("")
        lines.append("CHAIN VERIFIED" if self.ok else "CHAIN FAILED VERIFICATION")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Canonical helpers
# ---------------------------------------------------------------------------

def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _jcs_digest(obj: Any) -> str:
    return _sha256(canonical_jcs(obj))


def _alg_for(signer: Any) -> str:
    name = type(signer).__name__.lower()
    if "ed25519" in name:
        return "ed25519"
    return "hmac-sha256"


def _load_verifier(key: Any) -> Any:
    """Accept a verifier object or key text (HMAC secret / ed25519 forms)."""
    if key is None:
        raise ChainError("missing verification key")
    if not isinstance(key, (str, bytes, bytearray)):
        if callable(getattr(key, "verify", None)):
            return key
        raise ChainError("verification key must be key text or a verifier")
    text = bytes(key).decode("utf-8", errors="replace").strip() if isinstance(
        key, (bytes, bytearray)) else key.strip()
    if text.startswith("ed25519pub:") or text.startswith("ed25519:"):
        try:
            from lokahi_consent import Ed25519Signer  # optional extra
        except ImportError as exc:  # pragma: no cover
            raise ChainError("Ed25519 verification needs the 'cryptography' package") from exc
        hex_part = text.split(":", 1)[1]
        try:
            raw = bytes.fromhex(hex_part)
        except ValueError as exc:
            raise ChainError("Ed25519 key text is not hex") from exc
        if text.startswith("ed25519pub:"):
            return Ed25519Signer.from_public_bytes(raw)
        return Ed25519Signer.from_private_bytes(raw)
    return Signer(text.encode("utf-8"))


def _sign_preimage(domain: bytes, document: Mapping[str, Any]) -> bytes:
    return domain + canonical_jcs(document)


def _verify_signature(verifier: Any, domain: bytes, document: Mapping[str, Any],
                      sig: Any) -> bool:
    if not isinstance(sig, Mapping):
        return False
    if set(sig) - {"alg", "value"}:
        return False
    value = sig.get("value")
    if not isinstance(value, str) or not value:
        return False
    alg = sig.get("alg")
    if alg != _alg_for(verifier):
        return False
    try:
        return bool(verifier.verify(_sign_preimage(domain, document), value))
    except Exception:  # noqa: BLE001 - malformed signature is a failure, not a crash
        return False


def _sign(domain: bytes, document: Mapping[str, Any], signer: Any) -> dict:
    return {
        "alg": _alg_for(signer),
        "value": signer.sign(_sign_preimage(domain, document)),
    }


def _manifest_body(manifest: Manifest) -> dict:
    return manifest.to_dict()


def _manifest_document(manifest: Manifest) -> dict:
    body = manifest.to_dict()
    body["signature"] = manifest.signature
    return body


def _manifest_from_bundle(document: Any) -> Manifest:
    if not isinstance(document, Mapping):
        raise ChainError("manifest is not an object")
    data = dict(document)
    signature = data.get("signature", "")
    data.pop("signature", None)
    data.pop("signature_algorithm", None)
    manifest = Manifest.from_dict(data)
    manifest.signature = str(signature or "")
    return manifest


# ---------------------------------------------------------------------------
# Tool call normalisation and action construction
# ---------------------------------------------------------------------------

def _require_str(value: Any, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ChainError(f"{label} must be a non-empty string")
    return value


def _canonical_value(value: Any, label: str) -> Any:
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ChainError(f"{label} must be a finite number")
        return value
    if isinstance(value, Mapping):
        out = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise ChainError(f"{label} keys must be strings")
            out[key] = _canonical_value(item, f"{label}.{key}")
        return dict(sorted(out.items()))
    if isinstance(value, (list, tuple)):
        return [_canonical_value(item, f"{label}[]") for item in value]
    raise ChainError(f"{label} has unsupported type {type(value).__name__}")


def normalize_tool_call(call: Any, manifest: Manifest) -> dict:
    """Normalise a tool call against the manifest's tool policy.

    The returned document is canonical and deterministic; it is the first
    link in the chain. Declared arguments map to their policy features;
    an undeclared argument becomes a feature of its own name so the policy
    engine still sees it and refuses it unless the manifest permits it.
    """
    if not isinstance(call, Mapping):
        raise ChainError("tool call must be an object")
    tool = _require_str(call.get("tool"), "tool call tool")
    requester = _require_str(call.get("requester"), "tool call requester")
    arguments = call.get("arguments", {})
    if not isinstance(arguments, Mapping):
        raise ChainError("tool call arguments must be an object")
    arguments = _canonical_value(dict(arguments), "arguments")

    policy: Mapping[str, Any] = {}
    if isinstance(manifest.tools, Mapping):
        candidate = manifest.tools.get(tool)
        if isinstance(candidate, Mapping):
            policy = candidate
    allowed_args = policy.get("args") if isinstance(policy.get("args"), Mapping) else {}
    features: set[str] = set()
    for arg_name in arguments:
        if arg_name in allowed_args:
            feature = allowed_args.get(arg_name)
            if isinstance(feature, str) and feature:
                features.add(feature)
        else:
            features.add(str(arg_name))

    jurisdiction = call.get("jurisdiction", policy.get("jurisdiction", manifest.jurisdiction))
    if not isinstance(jurisdiction, str) or not jurisdiction:
        raise ChainError("tool call jurisdiction must be a non-empty string")
    reversible = call.get("reversible", policy.get("class") != "irreversible")
    population_affecting = call.get(
        "population_affecting", bool(policy.get("population_affecting", False))
    )
    stores_raw = call.get("stores_in", policy.get("stores_in", []))
    if isinstance(stores_raw, (str, bytes)) or not isinstance(stores_raw, Sequence):
        raise ChainError("tool call stores_in must be a list of strings")
    stores_in = sorted(str(item) for item in stores_raw)
    declared_by = call.get("declared_by")
    if declared_by is not None and not isinstance(declared_by, str):
        raise ChainError("tool call declared_by must be a string or null")
    exceptions_used = call.get("exceptions_used", 0)
    if isinstance(exceptions_used, bool) or not isinstance(exceptions_used, int) or exceptions_used < 0:
        raise ChainError("tool call exceptions_used must be a non-negative integer")
    requester_operator = call.get("requester_operator", "")
    if not isinstance(requester_operator, str):
        raise ChainError("tool call requester_operator must be a string")
    purpose = call.get("purpose", f"mcp:{tool}")
    if not isinstance(purpose, str):
        raise ChainError("tool call purpose must be a string")

    physical_params = call.get("physical_params")
    if physical_params is None and policy.get("physical"):
        collected = {
            key: arguments[key]
            for key in sorted(_PHYSICAL_ARG_KEYS)
            if key in arguments
        }
        physical_params = collected or None
    if physical_params is not None:
        if not isinstance(physical_params, Mapping):
            raise ChainError("tool call physical_params must be an object or null")
        physical_params = _canonical_value(dict(physical_params), "physical_params")

    return {
        "format": TOOL_CALL_FORMAT,
        "requester": requester,
        "requester_operator": requester_operator,
        "tool": tool,
        "arguments": arguments,
        "features": sorted(features),
        "jurisdiction": jurisdiction,
        "reversible": bool(reversible),
        "population_affecting": bool(population_affecting),
        "stores_in": stores_in,
        "declared_by": declared_by,
        "exceptions_used": exceptions_used,
        "purpose": purpose,
        "physical_params": physical_params,
    }


def action_from_call(normalized_call: Mapping[str, Any], manifest: Manifest) -> Action:
    """Build the engine's Action from a normalised tool call."""
    if not isinstance(normalized_call, Mapping):
        raise ChainError("normalised tool call must be an object")
    # Re-normalise defensively so a tampered document cannot smuggle fields
    # past the canonical action builder.
    normalized = normalize_tool_call(normalized_call, manifest)
    return Action(
        requester=normalized["requester"],
        tool=normalized["tool"],
        features=list(normalized["features"]),
        jurisdiction=normalized["jurisdiction"],
        requester_operator=normalized["requester_operator"],
        purpose=normalized["purpose"],
        reversible=normalized["reversible"],
        population_affecting=normalized["population_affecting"],
        stores_in=list(normalized["stores_in"]),
        declared_by=normalized["declared_by"],
        exceptions_used=normalized["exceptions_used"],
        physical_params=normalized["physical_params"],
    )


def _action_to_dict(action: Action) -> dict:
    return {
        "requester": action.requester,
        "tool": action.tool,
        "features": sorted(action.features),
        "jurisdiction": action.jurisdiction,
        "requester_operator": action.requester_operator,
        "purpose": action.purpose,
        "reversible": bool(action.reversible),
        "population_affecting": bool(action.population_affecting),
        "stores_in": sorted(action.stores_in),
        "declared_by": action.declared_by,
        "exceptions_used": int(action.exceptions_used),
        "physical_params": action.physical_params,
    }


def _action_from_dict(data: Mapping[str, Any]) -> Action:
    if not isinstance(data, Mapping):
        raise ChainError("decision action is not an object")
    return Action(
        requester=_require_str(data.get("requester"), "action requester"),
        tool=_require_str(data.get("tool"), "action tool"),
        features=[str(x) for x in data.get("features", [])],
        jurisdiction=_require_str(data.get("jurisdiction"), "action jurisdiction"),
        requester_operator=str(data.get("requester_operator", "")),
        purpose=str(data.get("purpose", "")),
        reversible=bool(data.get("reversible", True)),
        population_affecting=bool(data.get("population_affecting", False)),
        stores_in=[str(x) for x in data.get("stores_in", [])],
        declared_by=data.get("declared_by"),
        exceptions_used=int(data.get("exceptions_used", 0)),
        physical_params=data.get("physical_params"),
    )


def _consent_to_dict(consent: Any) -> dict:
    if isinstance(consent, Consent):
        return {
            "operator": consent.operator,
            "node": consent.node,
            "agents": int(consent.agents),
            "decision": consent.decision,
            "bound_action_digest": consent.bound_action_digest,
            "approval_nonce": consent.approval_nonce,
        }
    if isinstance(consent, Mapping):
        return {
            "operator": str(consent.get("operator", "")),
            "node": str(consent.get("node", "")),
            "agents": int(consent.get("agents", 1)),
            "decision": str(consent.get("decision", "pending")),
            "bound_action_digest": str(consent.get("bound_action_digest", "")),
            "approval_nonce": str(consent.get("approval_nonce", "")),
        }
    raise ChainError("consent must be a Consent or object")


def _normalize_consents(consents: Iterable[Any]) -> list[dict]:
    normalized = [_consent_to_dict(item) for item in (consents or ())]
    return sorted(
        normalized,
        key=lambda item: (
            item["operator"], item["node"], item["decision"],
            item["bound_action_digest"], item["approval_nonce"], item["agents"],
        ),
    )


def _consents_from_dicts(items: Any) -> list[Consent]:
    if items is None:
        return []
    if not isinstance(items, list):
        raise ChainError("decision consents must be a list")
    out = []
    for item in items:
        if not isinstance(item, Mapping):
            raise ChainError("decision consent entry must be an object")
        out.append(Consent(
            operator=str(item.get("operator", "")),
            node=str(item.get("node", "")),
            agents=int(item.get("agents", 1)),
            decision=str(item.get("decision", "pending")),
            bound_action_digest=str(item.get("bound_action_digest", "")),
            approval_nonce=str(item.get("approval_nonce", "")),
        ))
    return out


def decision_summary(decision: Decision) -> dict:
    """Canonical, JSON-safe view of a Decision returned by the engine."""
    reasons = [str(reason) for reason in decision.reasons]
    return {
        "verdict": str(decision.verdict),
        "outcome": str(decision.outcome),
        "on_fail": str(decision.on_fail),
        "reasons": reasons,
        "rule_ids": list(reasons),
        "quorum_required": int(decision.quorum_required),
        "quorum_met": int(decision.quorum_met),
        "actuator_interlock": str(decision.actuator_interlock),
        "obligations": [obligation.to_dict() for obligation in decision.obligations],
    }


# ---------------------------------------------------------------------------
# Merkle tree (RFC 6962-style leaf/node domain separation)
# ---------------------------------------------------------------------------

def merkle_leaf_hash(record: Mapping[str, Any]) -> str:
    return _sha256(b"\x00" + canonical_jcs(record))


def _merkle_node(left_hex: str, right_hex: str) -> str:
    return _sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise ValueError("tree must have at least two leaves")
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def merkle_root(leaf_hashes: Sequence[str]) -> str:
    if not leaf_hashes:
        return EMPTY_MERKLE_ROOT
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(len(leaf_hashes))
    return _merkle_node(
        merkle_root(leaf_hashes[:k]),
        merkle_root(leaf_hashes[k:]),
    )


def _audit_path(leaf_hashes: Sequence[str], index: int) -> list[str]:
    n = len(leaf_hashes)
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if index < k:
        return _audit_path(leaf_hashes[:k], index) + [merkle_root(leaf_hashes[k:])]
    return _audit_path(leaf_hashes[k:], index - k) + [merkle_root(leaf_hashes[:k])]


def inclusion_proof(verdict_records: Sequence[Mapping[str, Any]], index: int) -> dict:
    if isinstance(index, bool) or not isinstance(index, int) or index < 0 or index >= len(verdict_records):
        raise ChainError("inclusion proof index out of range")
    leaf_hashes = [merkle_leaf_hash(record) for record in verdict_records]
    return {
        "leaf_hash": leaf_hashes[index],
        "leaf_index": index,
        "tree_size": len(leaf_hashes),
        "audit_path": _audit_path(leaf_hashes, index),
    }


def verify_inclusion(leaf_hash: str, index: int, tree_size: int,
                     audit_path: Sequence[str], root: str) -> bool:
    """Recompute the root from one leaf and its audit path."""
    if (isinstance(index, bool) or not isinstance(index, int)
            or isinstance(tree_size, bool) or not isinstance(tree_size, int)
            or tree_size < 1 or index < 0 or index >= tree_size):
        return False
    if not isinstance(audit_path, Sequence):
        return False
    path = list(audit_path)
    position = 0

    def rebuild(node_hash: str, leaf_index: int, size: int) -> Optional[str]:
        nonlocal position
        if size == 1:
            return node_hash
        k = _largest_power_of_two_less_than(size)
        if leaf_index < k:
            left = rebuild(node_hash, leaf_index, k)
            if left is None or position >= len(path):
                return None
            sibling = path[position]
            position += 1
            try:
                return _merkle_node(left, sibling)
            except (ValueError, TypeError):
                return None
        right = rebuild(node_hash, leaf_index - k, size - k)
        if right is None or position >= len(path):
            return None
        sibling = path[position]
        position += 1
        try:
            return _merkle_node(sibling, right)
        except (ValueError, TypeError):
            return None

    try:
        computed = rebuild(leaf_hash, index, tree_size)
    except (ValueError, TypeError):
        return False
    return computed is not None and position == len(path) and computed == root


# ---------------------------------------------------------------------------
# Record hashes
# ---------------------------------------------------------------------------

def decision_hash(record: Mapping[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "decision_hash"}
    return _jcs_digest(body)


def receipt_hash(receipt: Mapping[str, Any]) -> str:
    body = {
        "v": receipt["v"],
        "seq": receipt["seq"],
        "prev": receipt["prev"],
        "kind": receipt["kind"],
        "payload": receipt["payload"],
    }
    return _jcs_digest(body)


def receipt_preimage(receipt: Mapping[str, Any]) -> bytes:
    covered = {
        "v": receipt["v"],
        "seq": receipt["seq"],
        "prev": receipt["prev"],
        "kind": receipt["kind"],
        "payload": receipt["payload"],
        "hash": receipt["hash"],
    }
    return RECEIPT_DOMAIN + canonical_jcs(covered)


def verdict_hash(record: Mapping[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "verdict_hash"}
    return _jcs_digest(body)


def _anchor_hash(anchor: Mapping[str, Any]) -> str:
    body = {
        key: value for key, value in anchor.items()
        if key not in ("checkpoint_hash", "signature")
    }
    return _jcs_digest(body)


# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------

def _build_decision_record(normalized_call: Mapping[str, Any], manifest: Manifest,
                           decision: Decision, *, ts: int,
                           consents: list[dict], round_nonce: str,
                           timed_out: bool, require_bound_consent: bool = True) -> dict:
    action = action_from_call(normalized_call, manifest)
    action_digest = compute_action_digest(manifest, action, round_nonce)
    body = {
        "format": DECISION_FORMAT,
        "tool_call_hash": _jcs_digest(normalized_call),
        "action": _action_to_dict(action),
        "action_digest": action_digest,
        "policy_digest": _jcs_digest(_manifest_body(manifest)),
        "timestamp": ts,
        "consents": consents,
        "round_nonce": round_nonce,
        "timed_out": bool(timed_out),
        "require_bound_consent": bool(require_bound_consent),
        "decision": decision_summary(decision),
    }
    body["decision_hash"] = _jcs_digest(body)
    return body


def _build_receipt(decision_record: Mapping[str, Any], signer: Any, *,
                   seq: int = 0, prev: str = RECEIPT_GENESIS) -> dict:
    summary = decision_record["decision"]
    payload = {
        "action": decision_record["action"],
        "decision": summary,
        "decision_hash": decision_record["decision_hash"],
        "rule_ids": list(summary["rule_ids"]),
        "timestamp": decision_record["timestamp"],
        "tool_call_hash": decision_record["tool_call_hash"],
        "action_digest": decision_record["action_digest"],
        "policy_digest": decision_record["policy_digest"],
    }
    body = {
        "v": RECEIPT_FORMAT_VERSION,
        "seq": int(seq),
        "prev": prev,
        "kind": RECEIPT_KIND,
        "payload": payload,
    }
    digest = _jcs_digest(body)
    signed_doc = dict(body, hash=digest)
    return {
        **signed_doc,
        "sig": _sign(RECEIPT_DOMAIN, signed_doc, signer),
    }


def _build_verdict(decision_record: Mapping[str, Any], receipt: Mapping[str, Any],
                   *, epoch: int, ts: int, seq: int = 0) -> dict:
    summary = decision_record["decision"]
    body = {
        "format": VERDICT_FORMAT,
        "epoch": int(epoch),
        "seq": int(seq),
        "receipt_hash": receipt["hash"],
        "decision_hash": decision_record["decision_hash"],
        "tool_call_hash": decision_record["tool_call_hash"],
        "action_digest": decision_record["action_digest"],
        "policy_digest": decision_record["policy_digest"],
        "verdict": summary["verdict"],
        "outcome": summary["outcome"],
        "on_fail": summary["on_fail"],
        "rule_ids": list(summary["rule_ids"]),
        "timestamp": ts,
    }
    body["verdict_hash"] = _jcs_digest(body)
    return body


def build_verdict_epoch(verdict_records: Sequence[Mapping[str, Any]], *,
                        epoch: int, issued_at: int, signer: Any,
                        prev_checkpoint: str = RECEIPT_GENESIS,
                        receipt_chain_head: Optional[str] = None) -> dict:
    """Build a signed Merkle epoch checkpoint over ordered verdict records."""
    if not verdict_records:
        raise ChainError("an epoch needs at least one verdict record")
    records = list(verdict_records)
    leaf_hashes = [merkle_leaf_hash(record) for record in records]
    body = {
        "format": ANCHOR_FORMAT,
        "epoch": int(epoch),
        "tree_size": len(records),
        "merkle_root": merkle_root(leaf_hashes),
        "verdicts_digest": _jcs_digest(records),
        "head_verdict_hash": records[-1]["verdict_hash"],
        "prev_checkpoint": prev_checkpoint,
        "issued_at": int(issued_at),
    }
    if receipt_chain_head is not None:
        body["receipt_chain_head"] = receipt_chain_head
    checkpoint_hash = _jcs_digest(body)
    signed_doc = dict(body, checkpoint_hash=checkpoint_hash)
    return {
        **signed_doc,
        "signature": _sign(ANCHOR_DOMAIN, signed_doc, signer),
    }


def build_chain(tool_call: Mapping[str, Any], manifest: Manifest, signer: Any, *,
                now: float, consents: Iterable[Any] = (),
                round_nonce: str = "", timed_out: bool = False,
                epoch: int = 0, prev_checkpoint: str = RECEIPT_GENESIS,
                require_bound_consent: bool = True) -> dict:
    """Run the policy engine and build the complete verifiable chain."""
    if manifest.signature and not manifest.verify(signer):
        raise ChainError("manifest signature does not verify under the supplied signer")
    if not manifest.signature:
        raise ChainError("manifest must be signed before building a chain")
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise ChainError("now must be a numeric Unix timestamp")
    ts = int(now)
    normalized_call = normalize_tool_call(tool_call, manifest)
    action = action_from_call(normalized_call, manifest)
    normalized_consents = _normalize_consents(consents)
    consent_objects = _consents_from_dicts(normalized_consents)
    decision = evaluate(
        manifest,
        action,
        consent_objects,
        signer=signer,
        now=ts,
        timed_out=bool(timed_out),
        round_nonce=round_nonce,
        require_bound_consent=require_bound_consent,
    )
    decision_record = _build_decision_record(
        normalized_call, manifest, decision, ts=ts,
        consents=normalized_consents, round_nonce=round_nonce,
        timed_out=timed_out, require_bound_consent=require_bound_consent,
    )
    receipt = _build_receipt(decision_record, signer)
    verdict = _build_verdict(decision_record, receipt, epoch=epoch, ts=ts)
    anchor = build_verdict_epoch(
        [verdict], epoch=epoch, issued_at=ts, signer=signer,
        prev_checkpoint=prev_checkpoint, receipt_chain_head=receipt["hash"],
    )
    proof = inclusion_proof([verdict], 0)
    return {
        "format": CHAIN_FORMAT,
        "tool_call": normalized_call,
        "manifest": _manifest_document(manifest),
        "decision": decision_record,
        "receipt": receipt,
        "verdict": verdict,
        "proof": proof,
        "anchor": anchor,
    }


def replay_decision(bundle: Mapping[str, Any], verifier: Any) -> dict:
    """Re-evaluate the policy decision from the tool call and manifest."""
    manifest = _manifest_from_bundle(bundle.get("manifest"))
    if not manifest.signature or not manifest.verify(verifier):
        raise ChainError("manifest signature does not verify")
    normalized_call = normalize_tool_call(bundle.get("tool_call"), manifest)
    action = action_from_call(normalized_call, manifest)
    decision_record = bundle.get("decision") or {}
    ts = decision_record.get("timestamp")
    if isinstance(ts, bool) or not isinstance(ts, int):
        raise ChainError("decision timestamp is not an integer")
    consents = _consents_from_dicts(decision_record.get("consents", []))
    round_nonce = decision_record.get("round_nonce", "")
    if not isinstance(round_nonce, str):
        raise ChainError("decision round_nonce is not a string")
    timed_out = bool(decision_record.get("timed_out", False))
    require_bound = bool(decision_record.get("require_bound_consent", True))
    decision = evaluate(
        manifest,
        action,
        consents,
        signer=verifier,
        now=ts,
        timed_out=timed_out,
        round_nonce=round_nonce,
        require_bound_consent=require_bound,
    )
    return _build_decision_record(
        normalized_call, manifest, decision, ts=ts,
        consents=_normalize_consents(consents), round_nonce=round_nonce,
        timed_out=timed_out, require_bound_consent=require_bound,
    )


# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------

def _check_required_links(bundle: Any, report: ChainReport) -> bool:
    if not isinstance(bundle, Mapping):
        report.add("format", False, "format_mismatch", "bundle is not a JSON object")
        return False
    if bundle.get("format") != CHAIN_FORMAT:
        report.add("format", False, "format_mismatch",
                   f"expected {CHAIN_FORMAT}, got {bundle.get('format')!r}")
        return False
    report.add("format", True, detail=CHAIN_FORMAT)
    complete = True
    for link in ("tool_call", "manifest", "decision", "receipt",
                 "verdict", "proof", "anchor"):
        value = bundle.get(link)
        if not isinstance(value, Mapping):
            report.add(f"link:{link}", False, f"missing_link:{link}",
                       f"bundle has no {link} object")
            complete = False
    if complete:
        report.add("links", True, detail="tool_call, manifest, decision, receipt, verdict, proof, anchor present")
    return complete


def verify_chain(bundle: Any, key: Any = None) -> ChainReport:
    """Verify tool call -> decision -> receipt -> verdict -> anchor offline."""
    if isinstance(bundle, Mapping) and bundle.get("format") == CHAIN_EPOCH_FORMAT:
        import lokahi_verdict_epoch

        return lokahi_verdict_epoch.verify_epoch_chain(bundle, key)
    report = ChainReport()
    if not _check_required_links(bundle, report):
        return report
    if key is None:
        report.add("verification key", False, "missing_verification_key",
                   "a verification key is required to verify signatures and replay the decision")
        return report
    try:
        verifier = _load_verifier(key)
    except ChainError as exc:
        report.add("verification key", False, "invalid_verification_key", str(exc))
        return report

    # ---- manifest -------------------------------------------------------
    try:
        manifest = _manifest_from_bundle(bundle["manifest"])
    except Exception as exc:  # noqa: malformed manifest fails closed
        report.add("manifest", False, "manifest:malformed", str(exc))
        return report
    try:
        manifest_sig_ok = bool(manifest.signature) and bool(
            verifier.verify(canonical(_manifest_body(manifest)), manifest.signature)
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        manifest_sig_ok = False
    report.add("manifest signature", manifest_sig_ok,
               "manifest:signature_invalid",
               "manifest signature verifies" if manifest_sig_ok else "manifest signature does not verify")
    if not manifest_sig_ok:
        return report
    if bundle["manifest"] != _manifest_document(manifest):
        report.add("manifest", False, "manifest:malformed",
                   "stored manifest does not match its normalised form")
        return report
    policy_digest = _jcs_digest(_manifest_body(manifest))

    # ---- tool call -> action -------------------------------------------
    try:
        normalized_call = normalize_tool_call(bundle["tool_call"], manifest)
        action = action_from_call(normalized_call, manifest)
        action_dict = _action_to_dict(action)
        tool_call_digest = _jcs_digest(normalized_call)
    except Exception as exc:  # noqa: malformed call fails closed
        report.add("tool call", False, "tool_call:malformed", str(exc))
        return report
    if bundle["tool_call"] != normalized_call:
        report.add("tool call", False, "tool_call:tampered",
                   "stored tool call does not match its normalised form")
        return report
    report.add("tool call", True, detail=tool_call_digest)

    decision = bundle["decision"]
    if decision.get("tool_call_hash") != tool_call_digest:
        report.add("decision inputs", False, "tool_call:tampered",
                   "decision.tool_call_hash does not match the tool call")
    else:
        report.add("decision inputs", True, detail="tool call hash matches")
    if decision.get("action") != action_dict:
        report.add("decision action", False, "decision:inputs_tampered",
                   "decision.action does not match the tool call and manifest")
    else:
        report.add("decision action", True, detail="action matches tool call")
    round_nonce = decision.get("round_nonce", "")
    try:
        expected_action_digest = compute_action_digest(
            manifest, action, round_nonce if isinstance(round_nonce, str) else ""
        )
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        report.add("action digest", False, "decision:malformed", str(exc))
        return report
    if decision.get("action_digest") != expected_action_digest:
        report.add("action digest", False, "decision:action_digest_mismatch",
                   "decision.action_digest does not recompute from manifest, action and nonce")
    else:
        report.add("action digest", True, detail=expected_action_digest[:12])
    if decision.get("policy_digest") != policy_digest:
        report.add("policy digest", False, "manifest:digest_mismatch",
                   "decision.policy_digest does not match the manifest")
    else:
        report.add("policy digest", True, detail=policy_digest[:12])

    # ---- decision integrity and replay ---------------------------------
    stored_decision_hash = decision.get("decision_hash")
    try:
        recomputed_decision_hash = decision_hash(decision)
    except Exception as exc:  # noqa
        report.add("decision hash", False, "decision:malformed", str(exc))
        return report
    if stored_decision_hash != recomputed_decision_hash:
        report.add("decision hash", False, "decision:hash_mismatch",
                   "decision hash does not recompute from the decision record")
    else:
        report.add("decision hash", True, detail=recomputed_decision_hash[:12])

    try:
        replayed = replay_decision(bundle, verifier)
    except Exception as exc:  # noqa: replay failure fails closed
        report.add("decision replay", False, "decision:replay_failed", str(exc))
        replayed = None
    if replayed is not None:
        if replayed.get("decision") != decision.get("decision") or replayed.get("decision_hash") != stored_decision_hash:
            report.add("decision replay", False, "decision:replay_mismatch",
                       "policy engine replay does not reproduce the stored decision")
        else:
            report.add("decision replay", True, detail="engine replay matches")
    if not isinstance(stored_decision_hash, str) or len(stored_decision_hash) != 64:
        report.add("decision hash format", False, "decision:hash_mismatch", "decision hash is not 64 hex chars")

    # ---- receipt --------------------------------------------------------
    receipt = bundle["receipt"]
    try:
        recomputed_receipt_hash = receipt_hash(receipt)
    except Exception as exc:  # noqa
        report.add("receipt hash", False, "receipt:malformed", str(exc))
        return report
    if receipt.get("hash") != recomputed_receipt_hash:
        report.add("receipt hash", False, "receipt:hash_mismatch",
                   "receipt hash does not recompute from its body")
    else:
        report.add("receipt hash", True, detail=recomputed_receipt_hash[:12])
    if receipt.get("v") != RECEIPT_FORMAT_VERSION or receipt.get("kind") != RECEIPT_KIND:
        report.add("receipt envelope", False, "receipt:malformed",
                   "receipt v/kind is not the expected receipt envelope")
    else:
        report.add("receipt envelope", True, detail=f"v{RECEIPT_FORMAT_VERSION}/{RECEIPT_KIND}")
    receipt_unknown = sorted(set(receipt) - {"v", "seq", "prev", "kind", "payload", "hash", "sig"})
    if receipt_unknown:
        report.add("receipt fields", False, "receipt:malformed",
                   "receipt carries unexpected field(s): " + ", ".join(receipt_unknown))
    else:
        report.add("receipt fields", True, detail="no unexpected receipt fields")
    if receipt.get("seq") != 0 or receipt.get("prev") != RECEIPT_GENESIS:
        report.add("receipt chain", False, "receipt:chain_broken",
                   "receipt is not the genesis link of its hash chain")
    else:
        report.add("receipt chain", True, detail="genesis link")

    payload = receipt.get("payload") if isinstance(receipt.get("payload"), Mapping) else {}
    summary = decision.get("decision") if isinstance(decision.get("decision"), Mapping) else {}
    binding_problems = []
    expected_payload = {
        "action": decision.get("action"),
        "decision": summary,
        "decision_hash": stored_decision_hash,
        "rule_ids": summary.get("rule_ids"),
        "timestamp": decision.get("timestamp"),
        "tool_call_hash": decision.get("tool_call_hash"),
        "action_digest": decision.get("action_digest"),
        "policy_digest": decision.get("policy_digest"),
    }
    for field_name, expected in expected_payload.items():
        if payload.get(field_name) != expected:
            binding_problems.append(field_name)
    if binding_problems:
        report.add("receipt decision binding", False, "receipt:decision_binding_mismatch",
                   "receipt payload disagrees on: " + ", ".join(sorted(binding_problems)))
    else:
        report.add("receipt decision binding", True, detail="action, decision, rule_ids, timestamp and hashes bind")

    sig_ok = _verify_signature(verifier, RECEIPT_DOMAIN,
                               {k: receipt.get(k) for k in ("v", "seq", "prev", "kind", "payload", "hash")},
                               receipt.get("sig"))
    report.add("receipt signature", sig_ok,
               "receipt:signature_invalid" if receipt.get("sig") else "receipt:signature_missing",
               "receipt signature verifies" if sig_ok else "receipt signature does not verify")

    # ---- verdict --------------------------------------------------------
    verdict = bundle["verdict"]
    try:
        recomputed_verdict_hash = verdict_hash(verdict)
    except Exception as exc:  # noqa
        report.add("verdict hash", False, "verdict:malformed", str(exc))
        return report
    if verdict.get("verdict_hash") != recomputed_verdict_hash:
        report.add("verdict hash", False, "verdict:hash_mismatch",
                   "verdict hash does not recompute from the verdict record")
    else:
        report.add("verdict hash", True, detail=recomputed_verdict_hash[:12])
    if verdict.get("format") != VERDICT_FORMAT:
        report.add("verdict format", False, "verdict:malformed", "unexpected verdict format")
    else:
        report.add("verdict format", True, detail=VERDICT_FORMAT)
    if verdict.get("receipt_hash") != receipt.get("hash") or verdict.get("seq") != 0:
        report.add("verdict receipt binding", False, "verdict:receipt_binding_mismatch",
                   "verdict does not bind the receipt hash and sequence")
    else:
        report.add("verdict receipt binding", True, detail="receipt hash bound")
    verdict_binding = {
        "decision_hash": stored_decision_hash,
        "tool_call_hash": decision.get("tool_call_hash"),
        "action_digest": decision.get("action_digest"),
        "policy_digest": decision.get("policy_digest"),
        "verdict": summary.get("verdict"),
        "outcome": summary.get("outcome"),
        "on_fail": summary.get("on_fail"),
        "rule_ids": summary.get("rule_ids"),
        "timestamp": decision.get("timestamp"),
    }
    verdict_problems = [
        field_name for field_name, expected in verdict_binding.items()
        if verdict.get(field_name) != expected
    ]
    if verdict_problems:
        report.add("verdict decision binding", False, "verdict:decision_binding_mismatch",
                   "verdict disagrees on: " + ", ".join(sorted(verdict_problems)))
    else:
        report.add("verdict decision binding", True, detail="decision hash and decision fields bound")

    proof = bundle["proof"]
    try:
        expected_leaf = merkle_leaf_hash(verdict)
    except Exception as exc:  # noqa
        report.add("verdict leaf", False, "verdict:leaf_mismatch", str(exc))
        expected_leaf = ""
    if proof.get("leaf_hash") != expected_leaf:
        report.add("verdict leaf", False, "verdict:leaf_mismatch",
                   "proof leaf hash does not match the verdict record")
    else:
        report.add("verdict leaf", True, detail=expected_leaf[:12])
    proof_unknown = sorted(set(proof) - {"leaf_hash", "leaf_index", "tree_size", "audit_path"})
    if proof_unknown:
        report.add("proof fields", False, "verdict:inclusion_invalid",
                   "proof carries unexpected field(s): " + ", ".join(proof_unknown))
    else:
        report.add("proof fields", True, detail="no unexpected proof fields")
    if not isinstance(proof.get("audit_path"), list):
        report.add("verdict inclusion", False, "verdict:inclusion_invalid",
                   "proof audit_path must be a list")
    else:
        leaf_index = proof.get("leaf_index", 0)
        tree_size = proof.get("tree_size", 1)
        if not isinstance(leaf_index, int) or leaf_index < 0:
            report.add("verdict inclusion", False, "verdict:inclusion_invalid",
                       "proof leaf_index must be a non-negative integer")
        elif not isinstance(tree_size, int) or tree_size < 1:
            report.add("verdict inclusion", False, "verdict:inclusion_invalid",
                       "proof tree_size must be a positive integer")
        elif not verify_inclusion(merkle_leaf_hash(verdict), leaf_index,
                                  tree_size, proof["audit_path"],
                                  bundle["anchor"].get("merkle_root", "")):
            report.add("verdict inclusion", False, "verdict:inclusion_invalid",
                       "verdict leaf does not reproduce the anchor Merkle root")
        else:
            report.add("verdict inclusion", True,
                       detail=f"leaf {leaf_index} of tree size {tree_size}")

    # ---- anchor ---------------------------------------------------------
    anchor = bundle["anchor"]
    if anchor.get("format") != ANCHOR_FORMAT:
        report.add("anchor format", False, "anchor:malformed", "unexpected anchor format")
    else:
        report.add("anchor format", True, detail=ANCHOR_FORMAT)
    try:
        recomputed_checkpoint_hash = _anchor_hash(anchor)
    except Exception as exc:  # noqa
        report.add("anchor hash", False, "anchor:malformed", str(exc))
        return report
    if anchor.get("checkpoint_hash") != recomputed_checkpoint_hash:
        report.add("anchor hash", False, "anchor:checkpoint_hash_mismatch",
                   "checkpoint hash does not recompute from the anchor body")
    else:
        report.add("anchor hash", True, detail=recomputed_checkpoint_hash[:12])
    if anchor.get("epoch") != verdict.get("epoch"):
        report.add("anchor epoch", False, "anchor:epoch_mismatch",
                   "anchor epoch does not match the verdict epoch")
    else:
        report.add("anchor epoch", True, detail=str(anchor.get("epoch")))
    if anchor.get("tree_size") != proof.get("tree_size"):
        report.add("anchor tree size", False, "anchor:tree_size_mismatch",
                   "anchor tree_size does not match proof tree_size")
    else:
        report.add("anchor tree size", True, detail=f"tree_size {anchor.get('tree_size')}")
    leaf_index = proof.get("leaf_index", 0)
    tree_size = proof.get("tree_size", 1)
    inclusion_ok = False
    try:
        inclusion_ok = verify_inclusion(
            merkle_leaf_hash(verdict), leaf_index, tree_size,
            proof["audit_path"], anchor.get("merkle_root", "")
        ) if merkle_leaf_hash(verdict) else False
    except Exception:  # noqa
        inclusion_ok = False
    if not inclusion_ok:
        report.add("anchor merkle root", False, "anchor:root_mismatch",
                   "verdict leaf does not reproduce the anchor Merkle root")
    else:
        report.add("anchor merkle root", True, detail=str(anchor.get("merkle_root"))[:12])
    if leaf_index == tree_size - 1:
        if anchor.get("head_verdict_hash") != verdict.get("verdict_hash"):
            report.add("anchor head", False, "anchor:head_mismatch",
                       "anchor head verdict hash does not match the verdict")
        else:
            report.add("anchor head", True, detail="head verdict bound")
    else:
        report.add("anchor head", True,
                   detail=f"non-head leaf {leaf_index} of tree_size {tree_size}")
    if anchor.get("tree_size") == 1:
        try:
            expected_verdicts_digest = _jcs_digest([verdict])
        except Exception:  # noqa
            expected_verdicts_digest = ""
        if anchor.get("verdicts_digest") != expected_verdicts_digest:
            report.add("anchor verdicts digest", False, "anchor:verdicts_digest_mismatch",
                       "anchor verdicts digest does not match the verdict array")
        else:
            report.add("anchor verdicts digest", True, detail=expected_verdicts_digest[:12])
    else:
        report.add("anchor verdicts digest", True, detail=f"tree_size {anchor.get('tree_size')} (multi-verdict epoch)")
    if "receipt_chain_head" in anchor and anchor.get("receipt_chain_head") != receipt.get("hash"):
        report.add("anchor receipt head", False, "anchor:receipt_head_mismatch",
                   "anchor receipt chain head does not match the receipt")
    elif "receipt_chain_head" in anchor:
        report.add("anchor receipt head", True, detail="receipt chain head bound")
    anchor_doc = {k: anchor.get(k) for k in anchor if k not in ("signature",)}
    anchor_sig_ok = _verify_signature(verifier, ANCHOR_DOMAIN, anchor_doc, anchor.get("signature"))
    report.add("anchor signature", anchor_sig_ok,
               "anchor:signature_invalid" if anchor.get("signature") else "anchor:signature_missing",
               "anchor signature verifies" if anchor_sig_ok else "anchor signature does not verify")
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lokahi-verdict-chain",
        description="Verify a Lokahi decision -> receipt -> verdict -> epoch-anchor chain offline.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify-chain", help="verify a chain bundle JSON file")
    verify.add_argument("bundle", help="chain bundle JSON file")
    verify.add_argument("--key", help="verification key text (HMAC secret or ed25519 key)")
    verify.add_argument("--key-file", help="file containing the verification key text")
    verify.add_argument("--json", dest="json_output", action="store_true",
                        help="print the verification report as one JSON object")
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    key: Any = None
    if args.key_file:
        try:
            with open(args.key_file, encoding="utf-8") as handle:
                key = handle.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 3
    elif args.key:
        key = args.key
    try:
        with open(args.bundle, encoding="utf-8") as handle:
            bundle = json.load(handle)
    except (OSError, ValueError) as exc:
        if args.json_output:
            print(json.dumps({"ok": False, "reasons": ["unreadable_bundle"],
                              "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    report = verify_chain(bundle, key=key)
    if args.json_output:
        print(json.dumps({
            "ok": report.ok,
            "reasons": list(report.reasons),
            "checks": report.checks,
        }, indent=2, sort_keys=True))
    else:
        print(report.render())
        if not report.ok:
            print("reasons: " + ", ".join(report.reasons))
    if report.ok:
        return 0
    if "missing_verification_key" in report.reasons or "invalid_verification_key" in report.reasons:
        return 3
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
