# -*- coding: utf-8 -*-
"""Deterministic explain traces for Lokahi decisions (L2).

A trace records the decisive rule id, a canonical masked view of the inputs,
and the ordered rule steps evaluated.  ``notes`` keeps a compact one-step-per-
rule summary, ``fails`` keeps only failing/decisive steps (the default carried
by every deny), and ``full`` keeps every evaluated step including pass and
skipped rules with observed values.

Everything is pure and deterministic for a fixed ``now``: keys are ordered by
RFC 8785 JCS, hashes use ``lokahi.canonical_jcs``/``digest``, and trace ids
reproduce byte-for-byte across processes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Mapping, Optional

from lokahi import CANON_JCS, digest

EXPLAIN_TRACE_VERSION = 1


class ExplainLevel(str, Enum):
    NONE = "none"
    NOTES = "notes"
    FAILS = "fails"
    FULL = "full"


LEVELS = tuple(level.value for level in ExplainLevel)

_MAX_DEPTH = 16
_MAX_ITEMS = 2000
_MAX_STRING = 4096


@dataclass(frozen=True)
class RuleStep:
    rule_id: str
    index: int
    status: str  # pass | fail | error | skipped
    reason: str = ""
    note: str = ""
    inputs: Optional[dict] = None
    observed: Optional[dict] = None

    def to_dict(self, *, include_details: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "index": self.index,
            "status": self.status,
            "reason": self.reason,
            "note": self.note,
        }
        if include_details:
            if self.inputs is not None:
                out["inputs"] = self.inputs
            if self.observed is not None:
                out["observed"] = self.observed
        return out


@dataclass(frozen=True)
class ExplainTrace:
    v: int
    level: str
    trace_id: str
    decision: dict
    rule_id: str
    inputs: dict
    steps: tuple[RuleStep, ...] = field(default_factory=tuple)
    trace_hash: str = ""
    inputs_masked: bool = False
    inputs_digest: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "v": self.v,
            "level": self.level,
            "trace_id": self.trace_id,
            "trace_hash": self.trace_hash,
            "decision": dict(self.decision),
            "rule_id": self.rule_id,
            "inputs": dict(self.inputs),
            "inputs_masked": bool(self.inputs_masked),
            "inputs_digest": self.inputs_digest,
            "steps": [step.to_dict(include_details=self.level == "full") for step in self.steps],
        }


def normalize_level(level: Any) -> str:
    if isinstance(level, ExplainLevel):
        return level.value
    if isinstance(level, str):
        word = level.strip().lower()
        if word in LEVELS:
            return word
    raise ValueError(f"unknown explain level: {level!r}")


def _json_safe(value: Any, *, depth: int = 0, budget: Optional[list[int]] = None) -> Any:
    """Bounded JSON-safe copy (depth/items/string caps, fail-closed)."""
    if budget is None:
        budget = [_MAX_ITEMS]
    if depth > _MAX_DEPTH:
        return "[TRUNCATED]"
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for key in sorted(value, key=lambda k: str(k)):
            if budget[0] <= 0:
                out["_truncated"] = True
                break
            budget[0] -= 1
            out[str(key)] = _json_safe(value[key], depth=depth + 1, budget=budget)
        return out
    if isinstance(value, (list, tuple)):
        out_list: list[Any] = []
        for item in value:
            if budget[0] <= 0:
                out_list.append("[TRUNCATED]")
                break
            budget[0] -= 1
            out_list.append(_json_safe(item, depth=depth + 1, budget=budget))
        return out_list
    if isinstance(value, (set, frozenset)):
        try:
            items = sorted(value, key=repr)
        except Exception:  # noqa: BLE001
            items = list(value)
        return _json_safe(items, depth=depth + 1, budget=budget)
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("utf-8", errors="replace")
    if isinstance(value, str):
        return value if len(value) <= _MAX_STRING else value[:_MAX_STRING] + "...[TRUNCATED]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return str(value)
        return value
    try:
        return _json_safe(str(value), depth=depth + 1, budget=budget)
    except Exception:  # noqa: BLE001
        return "[UNSERIALISABLE]"


def _mask_inputs(value: Any) -> Any:
    """Pass inputs through L1 masking (key patterns + PII/secret values)."""
    try:
        from lokahi_decision_log import mask_value
        return mask_value(value)
    except Exception:  # noqa: BLE001 - masking import must never fail open
        return "[MASKED]"


def _field(obj: Any, name: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        return obj.get(name, default)
    return getattr(obj, name, default)


def decision_to_dict(decision: Any) -> dict[str, Any]:
    """Stable JSON view of a Decision (or mapping)."""
    obligations = _field(decision, "obligations", ()) or ()
    obligation_dicts = []
    for item in obligations:
        if hasattr(item, "to_dict"):
            obligation_dicts.append(_json_safe(item.to_dict()))
        elif isinstance(item, Mapping):
            obligation_dicts.append(_json_safe(dict(item)))
    out = {
        "verdict": str(_field(decision, "verdict", "")),
        "reasons": [str(r) for r in (_field(decision, "reasons", []) or [])],
        "outcome": str(_field(decision, "outcome", "")),
        "on_fail": str(_field(decision, "on_fail", "")),
        "quorum_required": int(_field(decision, "quorum_required", 0) or 0),
        "quorum_met": int(_field(decision, "quorum_met", 0) or 0),
        "actuator_interlock": str(_field(decision, "actuator_interlock", "pass") or "pass"),
        "obligations": obligation_dicts,
    }
    return out


def build_inputs(
    manifest: Any,
    action: Any,
    consents: Iterable[Any] = (),
    *,
    now: Optional[float] = None,
    timed_out: bool = False,
    round_nonce: str = "",
    ledger_exceptions_used: Optional[int] = None,
    extra: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Canonical masked input object for one manifest evaluation."""
    try:
        tools = _field(manifest, "tools", None)
        tools_digest = digest(CANON_JCS, _json_safe(tools)) if isinstance(tools, Mapping) else ""
    except Exception:  # noqa: BLE001
        tools_digest = ""
    action_doc = {
        "requester": _field(action, "requester", ""),
        "tool": _field(action, "tool", ""),
        "features": sorted(str(x) for x in (_field(action, "features", []) or [])),
        "jurisdiction": _field(action, "jurisdiction", ""),
        "requester_operator": _field(action, "requester_operator", ""),
        "purpose": _field(action, "purpose", ""),
        "reversible": bool(_field(action, "reversible", True)),
        "population_affecting": bool(_field(action, "population_affecting", False)),
        "stores_in": sorted(str(x) for x in (_field(action, "stores_in", []) or [])),
        "declared_by": _field(action, "declared_by", None),
        "exceptions_used": int(_field(action, "exceptions_used", 0) or 0),
        "physical_params": _field(action, "physical_params", None),
    }
    action_principal = _field(action, "principal", None)
    if action_principal is not None:
        action_doc["principal"] = action_principal
    manifest_doc = {
        "node": _field(manifest, "node", ""),
        "informational": sorted(str(x) for x in (_field(manifest, "informational", []) or [])),
        "forbidden_targets": sorted(str(x) for x in (_field(manifest, "forbidden_targets", []) or [])),
        "jurisdiction": _field(manifest, "jurisdiction", ""),
        "residency": sorted(str(x) for x in (_field(manifest, "residency", []) or [])),
        "exceptions": dict(sorted((_field(manifest, "exceptions", {}) or {}).items())),
        "expires": _field(manifest, "expires", ""),
        "consent_threshold": _field(manifest, "consent_threshold", None),
        "physical_envelope": _field(manifest, "physical_envelope", None),
        "sequence": _field(manifest, "sequence", None),
        "tools_digest": tools_digest,
    }
    consent_docs = []
    for consent in consents or ():
        consent_docs.append({
            "operator": _field(consent, "operator", ""),
            "node": _field(consent, "node", ""),
            "decision": _field(consent, "decision", ""),
            "bound_action_digest": _field(consent, "bound_action_digest", ""),
        })
    consent_docs.sort(key=lambda c: (c["operator"], c["node"], c["decision"], c["bound_action_digest"]))
    raw: dict[str, Any] = {
        "action": action_doc,
        "manifest": manifest_doc,
        "consents": consent_docs,
        "now": now,
        "timed_out": bool(timed_out),
        "round_nonce": round_nonce,
        "ledger_exceptions_used": ledger_exceptions_used,
    }
    if extra:
        for key, value in extra.items():
            raw.setdefault(str(key), value)
    return _mask_inputs(_json_safe(raw))


def build_generic_inputs(attributes: Any) -> dict[str, Any]:
    """Canonical masked input object for generic ordered-rule evaluation."""
    return _mask_inputs(_json_safe({"attributes": attributes}))


_MASK_MARKERS = ("[MASKED]", "[EMAIL]", "[PHONE]", "[CARD]", "[AADHAAR]",
                 "[PAN]", "[OTP]", "[SECRET]")


def _contains_mask_marker(value: Any) -> bool:
    if isinstance(value, str):
        return any(marker in value for marker in _MASK_MARKERS)
    if isinstance(value, Mapping):
        return any(_contains_mask_marker(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_contains_mask_marker(v) for v in value)
    return False


def _inputs_meta(inputs: Any) -> tuple[dict[str, Any], bool, str]:
    safe = _json_safe(inputs if isinstance(inputs, Mapping) else {})
    masked = _mask_inputs(safe)
    if not isinstance(masked, Mapping):
        masked = {"value": masked}
    digest_value = digest(CANON_JCS, masked)
    masked_flag = masked != safe or _contains_mask_marker(masked)
    return masked, masked_flag, digest_value


def _steps_from_any(steps: Iterable[Any]) -> list[RuleStep]:
    out: list[RuleStep] = []
    for index, step in enumerate(steps or ()):
        if isinstance(step, RuleStep):
            if step.index != index:
                step = RuleStep(
                    rule_id=step.rule_id, index=index, status=step.status,
                    reason=step.reason, note=step.note,
                    inputs=step.inputs, observed=step.observed,
                )
            out.append(step)
        elif isinstance(step, Mapping):
            out.append(RuleStep(
                rule_id=str(step.get("rule_id", "")),
                index=index,
                status=str(step.get("status", "skipped")),
                reason=str(step.get("reason", "")),
                note=str(step.get("note", "")),
                inputs=step.get("inputs") if isinstance(step.get("inputs"), Mapping) else None,
                observed=step.get("observed") if isinstance(step.get("observed"), Mapping) else None,
            ))
    return out


def _filter_steps(steps: list[RuleStep], level: str, is_deny: bool) -> list[RuleStep]:
    if level == "none":
        return []
    if level == "full":
        return steps
    if level == "notes":
        return [s for s in steps if s.status != "skipped"]
    # fails: failing/error steps, with the decisive step for a deny as fallback
    failing = [s for s in steps if s.status in ("fail", "error")]
    if failing:
        return failing
    if is_deny:
        evaluated = [s for s in steps if s.status != "skipped"]
        if evaluated:
            return [evaluated[-1]]
    return []


def _decision_is_deny(decision_doc: Mapping[str, Any]) -> bool:
    verdict = str(decision_doc.get("verdict", "")).lower()
    outcome = str(decision_doc.get("outcome", "")).upper()
    if verdict in ("compliant", "allow", "allowed", "not_applicable", "passthrough"):
        return False
    if outcome in ("ALLOW", "NOT_APPLICABLE"):
        return False
    return True


def build_trace(
    decision: Any,
    *,
    level: Any = "fails",
    steps: Iterable[Any] = (),
    inputs: Any = None,
    now: Optional[float] = None,
    rule_id: Optional[str] = None,
) -> dict[str, Any]:
    """Build one deterministic trace dict (with trace_hash and trace_id)."""
    level_value = normalize_level(level)
    decision_doc = decision_to_dict(decision)
    all_steps = _steps_from_any(steps)
    is_deny = _decision_is_deny(decision_doc)
    filtered = _filter_steps(all_steps, level_value, is_deny)
    if level_value != "full":
        # notes/fails carry compact steps only; full carries observed/inputs.
        filtered = [
            RuleStep(
                rule_id=s.rule_id, index=s.index, status=s.status,
                reason=s.reason, note=s.note,
                inputs=None if level_value != "full" else s.inputs,
                observed=None if level_value != "full" else s.observed,
            )
            for s in filtered
        ]
    masked_inputs, inputs_masked, inputs_digest = _inputs_meta(inputs)
    if now is not None and "now" not in masked_inputs:
        masked_inputs = {**masked_inputs, "now": now}
    resolved_rule_id = str(
        rule_id
        or _field(decision, "rule_id", "")
        or (all_steps[0].rule_id if all_steps else "")
        or "rule:unspecified"
    )
    body: dict[str, Any] = {
        "v": EXPLAIN_TRACE_VERSION,
        "level": level_value,
        "decision": decision_doc,
        "rule_id": resolved_rule_id,
        "inputs": masked_inputs,
        "inputs_masked": bool(inputs_masked),
        "inputs_digest": inputs_digest,
        "steps": [s.to_dict(include_details=(level_value == "full")) for s in filtered],
    }
    trace_hash = digest(CANON_JCS, body)
    trace_id = "sha256:" + digest(CANON_JCS, {**body, "trace_hash": trace_hash})
    return {
        **body,
        "trace_hash": trace_hash,
        "trace_id": trace_id,
    }


def trace_id_for(trace_without_id: Mapping[str, Any]) -> str:
    """Reproducible ``sha256:...`` id for a trace dict (excluding its own id)."""
    body = {k: v for k, v in trace_without_id.items() if k not in ("trace_id", "trace_hash")}
    trace_hash = digest(CANON_JCS, body)
    return "sha256:" + digest(CANON_JCS, {**body, "trace_hash": trace_hash})


def validate_trace(trace: Any) -> list[str]:
    """Return schema/hash problems for one trace dict (empty when valid)."""
    if not isinstance(trace, Mapping):
        return ["trace is not an object"]
    problems: list[str] = []
    required = ("v", "level", "trace_id", "trace_hash", "decision", "rule_id",
                "inputs", "inputs_masked", "inputs_digest", "steps")
    for field_name in required:
        if field_name not in trace:
            problems.append(f"missing field: {field_name}")
    if trace.get("v") != EXPLAIN_TRACE_VERSION:
        problems.append("v must be 1")
    if trace.get("level") not in LEVELS:
        problems.append("level must be none, notes, fails or full")
    if not isinstance(trace.get("decision"), Mapping):
        problems.append("decision must be an object")
    if not isinstance(trace.get("inputs"), Mapping):
        problems.append("inputs must be an object")
    if not isinstance(trace.get("steps"), list):
        problems.append("steps must be an array")
    if not isinstance(trace.get("rule_id"), str) or not trace.get("rule_id"):
        problems.append("rule_id must be a non-empty string")
    if not isinstance(trace.get("trace_hash"), str) or len(trace.get("trace_hash", "")) != 64:
        problems.append("trace_hash must be 64 hex characters")
    if not isinstance(trace.get("trace_id"), str) or not trace.get("trace_id", "").startswith("sha256:"):
        problems.append("trace_id must start with sha256:")
    if problems:
        return problems
    body = {k: v for k, v in trace.items() if k not in ("trace_id", "trace_hash")}
    try:
        recomputed_hash = digest(CANON_JCS, body)
        recomputed_id = "sha256:" + digest(CANON_JCS, {**body, "trace_hash": recomputed_hash})
    except (TypeError, ValueError) as exc:
        return [f"trace cannot be re-hashed: {exc}"]
    if recomputed_hash != trace["trace_hash"]:
        problems.append("trace_hash does not match trace contents")
    if recomputed_id != trace["trace_id"]:
        problems.append("trace_id does not match trace contents")
    for index, step in enumerate(trace.get("steps") or []):
        if not isinstance(step, Mapping):
            problems.append(f"step {index} is not an object")
            continue
        if step.get("status") not in ("pass", "fail", "error", "skipped"):
            problems.append(f"step {index} has invalid status")
        if not isinstance(step.get("rule_id"), str) or not step.get("rule_id"):
            problems.append(f"step {index} missing rule_id")
    return problems


def trace_for_decision(decision: Any, level: Any = "fails") -> Optional[dict[str, Any]]:
    """Build a trace from a Decision-like object's rule_id/inputs/steps."""
    level_value = normalize_level(level)
    if level_value == "none":
        return None
    steps = _field(decision, "steps", ()) or ()
    if not steps:
        rule_id = str(_field(decision, "rule_id", "") or "rule:unspecified")
        reasons = _field(decision, "reasons", []) or []
        status = "pass" if str(_field(decision, "verdict", "")) in ("compliant", "allow", "allowed", "not_applicable") else "fail"
        steps = (RuleStep(
            rule_id=rule_id, index=0, status=status,
            reason=",".join(str(r) for r in reasons),
            note="decisive rule",
        ),)
    inputs = _field(decision, "inputs", None)
    if not isinstance(inputs, Mapping):
        inputs = {}
    return build_trace(
        decision, level=level_value, steps=steps, inputs=inputs,
        rule_id=_field(decision, "rule_id", "") or None,
    )


__all__ = [
    "EXPLAIN_TRACE_VERSION", "ExplainLevel", "LEVELS", "RuleStep",
    "ExplainTrace", "normalize_level", "decision_to_dict", "build_inputs",
    "build_generic_inputs", "build_trace", "trace_id_for", "validate_trace",
    "trace_for_decision",
]
