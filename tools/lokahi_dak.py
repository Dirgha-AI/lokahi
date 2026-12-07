# -*- coding: utf-8 -*-
"""Dirgha Authorization Kernel (DAK) v0.1 — deterministic PDP over finite facts.

Implements FINAL-EXECUTION-PLAN.md §5 (R1) for structured MCP ``tools/call``
only (decision D1): a pure, deterministic Policy Decision Point over six
finite fact classes, tighten-only monitor predicates, shadow mode, and
checkpointed, replay-resistant receipts (§5.3) with an offline verifier.

Deliberate non-goals (locked decisions D2/D3/D8): no ML advisor anywhere in
the decision path (``advisor_status`` is always ``"not_used"``), no shell or
natural-language parsing, and no provenance claim beyond what an instrumented
structured host asserts. A caller that cannot supply a measured fact supplies
``"unknown"``/``"none"`` for it, and precedence step 1 handles that fail-closed.

Standard library only. Digests and signatures use RFC 8785 canonical JSON
JCS (``lokahi.canonical_jcs``, canon version 2) so a verifier outside Python
can reproduce them.

Outcome vocabulary (T-164): the legacy ``ALLOW`` / ``ESCALATE`` / ``REFUSE``
decisions are unchanged, but every decision also carries an additive
``outcome`` in Lokahi's four-valued words -- ALLOW, FORBIDDEN (a policy said
no), REFUSED (permission could not be established; fail closed) and
NOT_APPLICABLE (no rule matched) -- following XACML 3.0's Permit / Deny /
Indeterminate / NotApplicable, where Indeterminate is the first-class
"could not determine" answer this gate acts on as a refusal. In this kernel
the step decides the outcome: step 1 (unknown fact / unmeasurable schema),
step 3 (money without verified approval), step 4/5 escalations and the
expired-bundle / expired-approval monitors are REFUSED; the deny-list,
non-allowlisted ``code_exec``, egress-residency and flood-budget refusals
are FORBIDDEN; ALLOW (including the money clamp) is ALLOW. The XACML view
(``lokahi_xacml``) renders REFUSED as Indeterminate, never as Deny.

Receipt profile (T-173): receipts align with the proposed upstream receipt
profile (``docs/upstream/receipt-profile-proposal.md`` -- a profile, not
extensions). A step-1 decision taken because a required input could not be
measured (schema unknown or an unknown fact) carries the named reason code
``input_unmeasurable`` alongside its specific detail reasons, so a policy
DENY and a fail-closed REFUSED-from-unmeasurable-input are distinguishable
on the receipt. A receipt may carry ``status="partial"``; a partial receipt
MUST then carry ``bound{limit, unit, consumed, remainder}`` (finite numbers,
a non-empty unit, ``consumed <= limit`` and ``remainder == limit -
consumed``) and the issuer refuses to emit one without a valid bound. Both
fields sit inside the signed body; pre-profile receipts lack them and
verify exactly as before.
"""
from __future__ import annotations

import hashlib
import hmac as _hmac
import json
import math
import secrets
import time
from decimal import Decimal
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any, Callable, Mapping, Optional

from lokahi import INPUT_UNMEASURABLE, Signer, canonical_jcs, outcome_for_verdict
from lokahi_xacml import decision_to_xacml

# ---------------------------------------------------------------------------
# Finite fact classes (§5.1 — the complete v0.1 list; anything else is UNKNOWN)
# ---------------------------------------------------------------------------

TOOL_CLASSES = ("read", "write_reversible", "write_irreversible", "money", "egress", "code_exec")
PRINCIPAL_KINDS = ("user", "workload", "agent")
APPROVALS = ("verified", "missing", "expired", "mismatched")
RESIDENCIES = ("allowed", "denied", "unknown")
PROVENANCES = ("capability_token", "none")
SCHEMA_VALID_VALUES = ("yes", "no")

DECISIONS = ("ALLOW", "ESCALATE", "REFUSE")
ADVISOR_STATUS = "not_used"

#: Classes whose unknown-fact outcome is REFUSE (step 1) and which flood-budget
#: and expired-approval monitors refuse outright.
_IRREVERSIBLE_CLASSES = frozenset({"write_irreversible", "money", "egress", "code_exec"})

#: (fact field, enum) pairs in declaration order — the step-1/coverage universe.
_FACT_ENUMS = (
    ("tool_class", TOOL_CLASSES),
    ("principal_kind", PRINCIPAL_KINDS),
    ("approval", APPROVALS),
    ("residency", RESIDENCIES),
    ("provenance", PROVENANCES),
    ("args_schema_valid", SCHEMA_VALID_VALUES),
)

_DECISION_RANK = {"ALLOW": 0, "ESCALATE": 1, "REFUSE": 2}

GENESIS_HASH = "0" * 64
DEFAULT_OBLIGATIONS = ("log", "receipt")


def decision_rank(decision: str) -> int:
    """Restrictiveness rank (ALLOW < ESCALATE < REFUSE); unknown raises."""
    return _DECISION_RANK[decision]


class ReplayNonceError(ValueError):
    """A receipt nonce was presented twice to the same issuer."""


# ---------------------------------------------------------------------------
# Facts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Facts:
    """One measured fact-class vector for a single tool call.

    Values outside the §5.1 enums — including ``"unknown"`` and ``None`` —
    are *unknown facts* by design: the PDP never raises on them and never
    trusts them; precedence step 1 decides. ``residency="unknown"`` is an
    enum member that is still semantically unmeasured, so it also counts as
    unknown. Optional fields (``amount_minor``, ``approval_expires_at``,
    ``flood_irreversible_count``) are monitor/clamp inputs, not §5.1 classes,
    and never enter extraction coverage.
    """

    tool_name: Optional[str] = None
    tool_class: str = "unknown"
    principal_kind: str = "unknown"
    approval: str = "unknown"
    residency: str = "unknown"
    provenance: str = "none"
    args_schema_valid: str = "unknown"
    tenant_id: str = "default"
    amount_minor: Optional[int] = None
    approval_expires_at: Optional[float] = None
    flood_irreversible_count: Optional[int] = None

    def known(self, field_name: str, enum: tuple[str, ...]) -> bool:
        value = getattr(self, field_name)
        if value not in enum:
            return False
        if field_name == "residency" and value == "unknown":
            return False
        return True

    def unknown_fields(self) -> list[str]:
        return [name for name, enum in _FACT_ENUMS if not self.known(name, enum)]

    def extraction_coverage(self) -> dict[str, Any]:
        unknown = self.unknown_fields()
        return {"resolved": len(_FACT_ENUMS) - len(unknown), "unknown": unknown}

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "tool_class": self.tool_class,
            "principal_kind": self.principal_kind,
            "approval": self.approval,
            "residency": self.residency,
            "provenance": self.provenance,
            "args_schema_valid": self.args_schema_valid,
            "tenant_id": self.tenant_id,
        }


# ---------------------------------------------------------------------------
# Policy pack
# ---------------------------------------------------------------------------

def _parse_epoch(value: Any, field_name: str) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an ISO timestamp, epoch seconds, or null")
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str) and value.strip():
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"{field_name} is not a valid timestamp: {value!r}") from exc
        if parsed.tzinfo is None:
            raise ValueError(f"{field_name} must include a timezone")
        return parsed.timestamp()
    raise ValueError(f"{field_name} must be an ISO timestamp, epoch seconds, or null")


@dataclass
class PolicyPack:
    """A canonical coding-agent MCP policy pack (see policies/dak-coding-agent-mcp.json).

    Packs are trusted configuration and are validated strictly at load: an
    out-of-enum tool class in the map is a load-time error, never a silent
    runtime unknown. ``expires_at`` is stored as epoch seconds; an expired
    bundle does not crash evaluation — the monitor escalates everything.
    """

    pack_id: str
    version: str
    tool_class_map: dict[str, str] = field(default_factory=dict)
    deny_tools: frozenset[str] = frozenset()
    allowlisted_code_exec_tools: frozenset[str] = frozenset()
    obligations_by_tool_class: dict[str, tuple[str, ...]] = field(default_factory=dict)
    flood_max_irreversible: Optional[int] = None
    money_cap_minor: Optional[int] = None
    expires_at: Optional[float] = None
    description: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.pack_id, str) or not self.pack_id.strip():
            raise ValueError("pack_id must be a non-empty string")
        if not isinstance(self.version, str) or not self.version.strip():
            raise ValueError("version must be a non-empty string")
        for tool, tool_class in self.tool_class_map.items():
            if tool_class not in TOOL_CLASSES:
                raise ValueError(f"tool_class_map[{tool!r}] is not a known tool class: {tool_class!r}")
        unknown_obligation_classes = sorted(set(self.obligations_by_tool_class) - set(TOOL_CLASSES))
        if unknown_obligation_classes:
            raise ValueError(f"obligations name unknown tool classes: {unknown_obligation_classes}")

    @classmethod
    def from_dict(cls, data: Any) -> "PolicyPack":
        if not isinstance(data, Mapping):
            raise ValueError("policy pack must be a JSON object")
        tool_class_map = dict(data.get("tool_class_map") or {})
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in tool_class_map.items()):
            raise ValueError("tool_class_map must map tool names to tool-class strings")
        deny_tools = data.get("deny_tools") or []
        allowlisted = data.get("allowlisted_code_exec_tools") or []
        if not all(isinstance(t, str) for t in deny_tools):
            raise ValueError("deny_tools must be a list of tool-name strings")
        if not all(isinstance(t, str) for t in allowlisted):
            raise ValueError("allowlisted_code_exec_tools must be a list of tool-name strings")
        obligations_raw = data.get("obligations_by_tool_class") or {}
        if not isinstance(obligations_raw, Mapping):
            raise ValueError("obligations_by_tool_class must be an object")
        obligations: dict[str, tuple[str, ...]] = {}
        for tool_class, values in obligations_raw.items():
            if not isinstance(tool_class, str) or not isinstance(values, (list, tuple)) or not all(
                isinstance(v, str) for v in values
            ):
                raise ValueError("obligations_by_tool_class must map tool classes to string lists")
            obligations[tool_class] = tuple(values)
        flood_raw = data.get("flood") or {}
        if flood_raw is not None and not isinstance(flood_raw, Mapping):
            raise ValueError("flood must be an object or null")
        flood_max = (flood_raw or {}).get("max_irreversible_in_window")
        if flood_max is not None and (isinstance(flood_max, bool) or not isinstance(flood_max, int) or flood_max < 1):
            raise ValueError("flood.max_irreversible_in_window must be a positive integer or null")
        money_cap = data.get("money_cap_minor")
        if money_cap is not None and (isinstance(money_cap, bool) or not isinstance(money_cap, int) or money_cap < 0):
            raise ValueError("money_cap_minor must be a non-negative integer or null")
        return cls(
            pack_id=str(data.get("pack_id") or ""),
            version=str(data.get("version") or ""),
            tool_class_map=tool_class_map,
            deny_tools=frozenset(deny_tools),
            allowlisted_code_exec_tools=frozenset(allowlisted),
            obligations_by_tool_class=obligations,
            flood_max_irreversible=flood_max,
            money_cap_minor=money_cap,
            expires_at=_parse_epoch(data.get("expires_at"), "expires_at"),
            description=str(data.get("description") or ""),
        )

    @classmethod
    def load(cls, path: str) -> "PolicyPack":
        with open(path, encoding="utf-8") as f:
            return cls.from_dict(json.load(f))

    def tool_class_for(self, tool_name: Optional[str]) -> Optional[str]:
        if tool_name is None:
            return None
        return self.tool_class_map.get(tool_name)

    def obligations_for(self, tool_class: str) -> tuple[str, ...]:
        return self.obligations_by_tool_class.get(tool_class, DEFAULT_OBLIGATIONS)

    def is_expired(self, now: Optional[float]) -> bool:
        """True when the bundle expiry is reached — or cannot be ruled out (now unknown)."""
        if self.expires_at is None:
            return False
        if now is None:
            return True
        return float(now) >= self.expires_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "pack_id": self.pack_id,
            "version": self.version,
            "description": self.description,
            "tool_class_map": dict(sorted(self.tool_class_map.items())),
            "deny_tools": sorted(self.deny_tools),
            "allowlisted_code_exec_tools": sorted(self.allowlisted_code_exec_tools),
            "obligations_by_tool_class": {
                k: list(v) for k, v in sorted(self.obligations_by_tool_class.items())
            },
            "flood": {"max_irreversible_in_window": self.flood_max_irreversible},
            "money_cap_minor": self.money_cap_minor,
            "expires_at": int(self.expires_at) if self.expires_at is not None else None,
        }

    def digest_payload(self) -> dict[str, Any]:
        """Digest input: every policy-bearing field, excluding prose description."""
        payload = self.to_dict()
        payload.pop("description", None)
        return payload

    @property
    def digest(self) -> str:
        return hashlib.sha256(canonical_jcs(self.digest_payload())).hexdigest()


def load_pack(path: str) -> PolicyPack:
    return PolicyPack.load(path)


# ---------------------------------------------------------------------------
# Decision + pure PDP (§5.2 total precedence)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Decision:
    decision: str
    reason: str
    step: int
    obligations: tuple[str, ...] = ()
    extraction_coverage: dict[str, Any] = field(default_factory=dict)
    reasons: tuple[str, ...] = ()
    monitor_triggers: tuple[str, ...] = ()
    decided_by: str = "pdp"
    advisor_status: str = ADVISOR_STATUS

    @property
    def outcome(self) -> str:
        """T-164 outcome (ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE).

        Derived from the legacy decision word plus its reasons, so a
        step-1 REFUSE (unknown fact: permission could not be established)
        reads REFUSED while a deny-list REFUSE reads FORBIDDEN (a policy
        said no) -- the distinction the single REFUSE word used to collapse.
        """
        return outcome_for_verdict(self.decision, self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision,
            "outcome": self.outcome,
            "reason": self.reason,
            "reasons": list(self.reasons),
            "step": self.step,
            "decided_by": self.decided_by,
            "monitor_triggers": list(self.monitor_triggers),
            "obligations": list(self.obligations),
            "extraction_coverage": {
                "resolved": self.extraction_coverage.get("resolved", 0),
                "unknown": list(self.extraction_coverage.get("unknown", [])),
            },
            "advisor_status": self.advisor_status,
        }

    def to_xacml_response(
        self,
        *,
        policy_version: Optional[str] = None,
        determining_policies: Optional[Any] = None,
    ) -> dict[str, Any]:
        """The canonical XACML shape of this decision (see lokahi_xacml)."""
        return decision_to_xacml(
            self, policy_version=policy_version,
            determining_policies=determining_policies,
        )


def _decision(facts: Facts, decision: str, step: int, reasons: list[str],
              obligations: tuple[str, ...] = ()) -> Decision:
    return Decision(
        decision=decision,
        reason=reasons[0],
        step=step,
        obligations=obligations,
        extraction_coverage=facts.extraction_coverage(),
        reasons=tuple(reasons),
    )


def decide_pdp(facts: Facts, pack: PolicyPack) -> Decision:
    """Pure deterministic PDP: same facts + pack in, same decision out. No clock, no IO.

    Total precedence (§5.2), first matching step wins:

    1. schema-invalid or unknown required fact -> ESCALATE for reversible
       classes (read, write_reversible), REFUSE for write_irreversible,
       money, egress, code_exec, and for an unknown tool class itself.
    2. egress with residency != allowed -> REFUSE.
    3. money with approval != verified -> REFUSE (ALLOW with a clamp
       obligation only when the pack defines a cap and the measured amount
       is at or under it; the v1 pack defines no such cap).
    4. write_irreversible with approval != verified -> ESCALATE (an enforcer
       holds the call pending approval; timeout handling is the caller's).
    5. provenance=none with tool_class != read -> ESCALATE.
    6. pack deny-listed tool -> REFUSE.
    7. otherwise ALLOW with the pack's obligations for the class.

    ``code_exec`` is refused when the tool is not on the pack's named
    allowlist (§5.1: code_exec ⇒ DENY unless explicitly allowlisted; the v1
    pack allowlists nothing). It is reported as a step-6 deny-list outcome
    but evaluated ahead of step 5: steps 2–4 can never co-fire with
    code_exec (``tool_class`` is single-valued), and §5.1's deny must not be
    softened into an escalation by a missing capability token.
    """
    coverage_unknown = facts.unknown_fields()
    schema_invalid = facts.args_schema_valid == "no"
    schema_unknown = facts.args_schema_valid != "yes" and not schema_invalid

    # Step 1 — schema-invalid or unknown required fact.
    if schema_invalid or schema_unknown or coverage_unknown:
        reasons: list[str] = []
        if schema_invalid:
            reasons.append("args_schema_invalid")
        elif schema_unknown:
            reasons.append("args_schema_unknown")
        reasons.extend(f"unknown_fact:{name}" for name in coverage_unknown)
        # T-173 receipt profile: a required input could not be measured
        # (unknown schema or unknown fact). Carry the named code alongside
        # the specific detail reasons above -- never instead of them, and
        # never for a *measured* schema-invalid, which is a refusal on a
        # known-bad input, not an unmeasurable one.
        if schema_unknown or coverage_unknown:
            reasons.append(INPUT_UNMEASURABLE)
        if facts.tool_class in _IRREVERSIBLE_CLASSES or facts.tool_class not in TOOL_CLASSES:
            return _decision(facts, "REFUSE", 1, reasons)
        return _decision(facts, "ESCALATE", 1, reasons)

    # code_exec deny (§5.1), ahead of step 5 — see docstring.
    if facts.tool_class == "code_exec" and facts.tool_name not in pack.allowlisted_code_exec_tools:
        return _decision(facts, "REFUSE", 6, ["code_exec_tool_not_allowlisted_by_pack"])

    # Step 2 — egress residency.
    if facts.tool_class == "egress" and facts.residency != "allowed":
        return _decision(facts, "REFUSE", 2, ["egress_residency_not_allowed"])

    # Step 3 — money approval (optional pack clamp).
    if facts.tool_class == "money" and facts.approval != "verified":
        if (
            pack.money_cap_minor is not None
            and facts.amount_minor is not None
            and facts.amount_minor <= pack.money_cap_minor
        ):
            obligations = pack.obligations_for("money") + ("clamp_amount_to_pack_cap",)
            return _decision(facts, "ALLOW", 3, ["money_clamped_to_pack_cap"], obligations)
        return _decision(facts, "REFUSE", 3, ["money_approval_not_verified"])

    # Step 4 — irreversible write approval.
    if facts.tool_class == "write_irreversible" and facts.approval != "verified":
        return _decision(facts, "ESCALATE", 4, ["write_irreversible_approval_not_verified"])

    # Step 5 — uninstrumented provenance.
    if facts.provenance == "none" and facts.tool_class != "read":
        return _decision(facts, "ESCALATE", 5, ["provenance_none_for_non_read_tool"])

    # Step 6 — pack deny-list.
    if facts.tool_name is not None and facts.tool_name in pack.deny_tools:
        return _decision(facts, "REFUSE", 6, ["tool_on_pack_deny_list"])

    # Step 7 — ALLOW with pack obligations.
    return _decision(
        facts, "ALLOW", 7, ["allow"],
        pack.obligations_for(facts.tool_class),
    )


# ---------------------------------------------------------------------------
# Monitor predicates (tighten-only)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class MonitorVerdict:
    floor: Optional[str] = None
    triggers: tuple[str, ...] = ()
    alarm: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {"floor": self.floor, "triggers": list(self.triggers), "alarm": self.alarm}


def evaluate_monitors(
    facts: Facts,
    pack: PolicyPack,
    *,
    now: Optional[float] = None,
    flood_irreversible_count: Optional[int] = None,
) -> MonitorVerdict:
    """Tighten-only monitor predicates. A monitor can only raise the floor.

    * expired policy bundle -> ESCALATE floor + alarm (never a silent allow;
      if the base decision already refuses, it stays refused).
    * approval expired at execution recheck (the ``expired`` approval class,
      or a ``verified`` claim whose measured ``approval_expires_at`` has
      passed — or cannot be checked because no ``now`` was supplied) ->
      REFUSE floor for irreversible classes, ESCALATE floor otherwise.
    * tenant flood budget exceeded (measured irreversible-class count at or
      over the pack limit) -> REFUSE floor for irreversible classes. The
      predicate is inactive when no count is measured; deployments must
      supply one for it to bite.
    """
    triggers: list[str] = []
    floor: Optional[str] = None
    alarm = False

    def raise_floor(level: str) -> None:
        nonlocal floor
        if floor is None or _DECISION_RANK[level] > _DECISION_RANK[floor]:
            floor = level

    if pack.is_expired(now):
        triggers.append("policy_bundle_expired")
        alarm = True
        raise_floor("ESCALATE")

    approval_expired = facts.approval == "expired" or (
        facts.approval == "verified"
        and facts.approval_expires_at is not None
        and (now is None or float(facts.approval_expires_at) <= float(now))
    )
    if approval_expired:
        triggers.append("approval_expired_at_execution")
        raise_floor("REFUSE" if facts.tool_class in _IRREVERSIBLE_CLASSES else "ESCALATE")

    count = flood_irreversible_count if flood_irreversible_count is not None else facts.flood_irreversible_count
    if (
        pack.flood_max_irreversible is not None
        and count is not None
        and count >= pack.flood_max_irreversible
        and facts.tool_class in _IRREVERSIBLE_CLASSES
    ):
        triggers.append("tenant_flood_budget_exceeded")
        raise_floor("REFUSE")

    return MonitorVerdict(floor=floor, triggers=tuple(triggers), alarm=alarm)


def combine_decision(base: Decision, monitor: MonitorVerdict) -> Decision:
    """Apply a monitor floor: the result is never less restrictive than base."""
    if monitor.floor is None or _DECISION_RANK[monitor.floor] <= _DECISION_RANK[base.decision]:
        return replace(
            base,
            monitor_triggers=monitor.triggers,
            decided_by=f"pdp_step_{base.step}",
        )
    return replace(
        base,
        decision=monitor.floor,
        reason=monitor.triggers[0] if monitor.triggers else base.reason,
        reasons=base.reasons + monitor.triggers,
        obligations=() if monitor.floor != "ALLOW" else base.obligations,
        monitor_triggers=monitor.triggers,
        decided_by="monitor",
    )


# ---------------------------------------------------------------------------
# Redacted args commitment (§5.3: redacted extract + keyed HMAC, never bare SHA-256)
# ---------------------------------------------------------------------------

def _leaf_type_name(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        return "str"
    return type(value).__name__


def _redact_value(value: Any, path: str, key: bytes) -> Any:
    if isinstance(value, dict):
        return {str(k): _redact_value(v, f"{path}.{k}", key) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return {
            "_list_len": len(value),
            "_items": [_redact_value(v, f"{path}[{i}]", key) for i, v in enumerate(value)],
        }
    if isinstance(value, float) and value != value or isinstance(value, float) and value in (float("inf"), float("-inf")):
        commit_value: Any = "NaN" if value != value else ("Infinity" if value > 0 else "-Infinity")
    else:
        commit_value = value
    field_hmac = _hmac.new(
        key, canonical_jcs({"path": path, "value": commit_value}), hashlib.sha256
    ).hexdigest()
    return {"_type": _leaf_type_name(value), "_hmac": field_hmac}


def redacted_extract(args: Any, hmac_key: bytes) -> dict[str, Any]:
    """Structure-preserving redaction: keys, shapes and per-field keyed HMACs only.

    Raw argument values never appear in the extract, so a receipt carrying it
    does not leak low-entropy secrets to an offline auditor without the key.
    """
    if not isinstance(args, dict):
        return {"_value": _redact_value(args, "$", hmac_key)}
    return {str(k): _redact_value(v, f"$.{k}", hmac_key) for k, v in args.items()}


def _digest_of_extract(extract: Mapping[str, Any], hmac_key: bytes) -> str:
    return _hmac.new(hmac_key, canonical_jcs(dict(extract)), hashlib.sha256).hexdigest()


def redacted_args_digest(args: Any, hmac_key: bytes) -> str:
    """Keyed HMAC over the redacted extract — the receipt's ``request_digest``."""
    return _digest_of_extract(redacted_extract(args, hmac_key), hmac_key)


# ---------------------------------------------------------------------------
# Signing helpers (receipts and checkpoints share one body convention)
# ---------------------------------------------------------------------------

def body_hash(body: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical_jcs(dict(body))).hexdigest()


def sign_body(body: Mapping[str, Any], signer: Any) -> str:
    return signer.sign(canonical_jcs(dict(body)))


def _coerce_key_bytes(key: Any) -> bytes:
    if isinstance(key, bytes):
        return key
    if isinstance(key, str):
        return key.encode("utf-8")
    raise TypeError(f"unsupported key type: {type(key).__name__}")


def coerce_verifier(key: Any) -> Any:
    """Accept a bytes/str HMAC key or any object with ``verify(payload, sig)``."""
    if hasattr(key, "verify"):
        return key
    return Signer(_coerce_key_bytes(key))


def verify_body(body: Mapping[str, Any], signature: Any, verifier: Any) -> bool:
    try:
        return bool(verifier.verify(canonical_jcs(dict(body)), signature))
    except Exception:  # noqa: BLE001 - a raising verifier is a failed verification
        return False


# ---------------------------------------------------------------------------
# Checkpointed receipts (§5.3)
# ---------------------------------------------------------------------------

# Receipt profile (T-173) -- proposed upstream as a *profile* of the draft
# receipt format, not as vendor extensions; see
# docs/upstream/receipt-profile-proposal.md for the rationale. The two
# profile requirements implemented here:
#
# 1. ``input_unmeasurable`` (``lokahi.INPUT_UNMEASURABLE``, above) is the
#    named reason code for the unmeasurable-input / REFUSED case.
# 2. ``status="partial"`` receipts MUST carry
#    ``bound{limit, unit, consumed, remainder}`` with finite numbers,
#    ``consumed <= limit`` and ``remainder == limit - consumed``. The
#    issuer refuses to emit a partial receipt without a valid bound, and
#    the offline verifiers apply the same rule to presented receipts.
RECEIPT_PROFILE_ID = "lokahi-dak-receipt-profile/v1"

RECEIPT_STATUS_COMPLETE = "complete"
RECEIPT_STATUS_PARTIAL = "partial"
RECEIPT_STATUSES = (RECEIPT_STATUS_COMPLETE, RECEIPT_STATUS_PARTIAL)
BOUND_FIELDS = ("limit", "unit", "consumed", "remainder")


class ReceiptProfileError(ValueError):
    """A receipt would violate the receipt profile (T-173).

    Raised by the issuer *before* any chain state changes, so a refused
    partial receipt burns no sequence number and no nonce.
    """


def _profile_number(value: Any, name: str) -> int | float:
    """One finite, non-bool bound number, normalised like a bounded
    obligation amount (Decimal integral values become int)."""
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ReceiptProfileError(f"bound {name} must be a number, got {type(value).__name__}")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ReceiptProfileError(f"bound {name} must be finite")
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, float) and not math.isfinite(value):
        raise ReceiptProfileError(f"bound {name} must be finite")
    return value


def validate_receipt_bound(bound: Any) -> dict[str, Any]:
    """Normalise and validate a profile ``bound``; raise ReceiptProfileError.

    Accepts a mapping with exactly the profile fields (``remaining`` is
    accepted as an alias spelling of ``remainder`` on input and normalised
    to the profile spelling on output), or a ``BoundedObligation``-shaped
    object with ``limit`` / ``consumed`` / ``unit`` / ``remaining``
    attributes. Invariants: every number finite and >= 0, ``unit`` a
    non-empty string, ``consumed <= limit``, and
    ``remainder == limit - consumed`` exactly.
    """
    if isinstance(bound, Mapping):
        allowed = set(BOUND_FIELDS) | {"remaining"}
        unknown = sorted(set(bound) - allowed)
        if unknown:
            raise ReceiptProfileError(f"bound carries unknown fields: {unknown}")
        missing = [name for name in ("limit", "unit", "consumed") if name not in bound]
        if "remainder" not in bound and "remaining" not in bound:
            missing.append("remainder")
        if missing:
            raise ReceiptProfileError(f"bound is missing required fields: {missing}")
        raw_limit, raw_unit, raw_consumed = bound["limit"], bound["unit"], bound["consumed"]
        raw_remainder = bound["remainder"] if "remainder" in bound else bound["remaining"]
        if "remainder" in bound and "remaining" in bound:
            # Both spellings at once must agree, never silently pick one.
            if _profile_number(bound["remainder"], "remainder") != _profile_number(bound["remaining"], "remaining"):
                raise ReceiptProfileError("bound remainder and remaining disagree")
    elif bound is not None and all(
        hasattr(bound, attr) for attr in ("limit", "consumed", "unit")
    ) and (hasattr(bound, "remainder") or hasattr(bound, "remaining")):
        raw_limit, raw_unit, raw_consumed = bound.limit, bound.unit, bound.consumed
        raw_remainder = bound.remainder if hasattr(bound, "remainder") else bound.remaining
    else:
        raise ReceiptProfileError(
            f"bound must be an object with fields {list(BOUND_FIELDS)}, got {type(bound).__name__}"
        )
    if not isinstance(raw_unit, str) or not raw_unit.strip():
        raise ReceiptProfileError("bound unit must be a non-empty string")
    limit = _profile_number(raw_limit, "limit")
    consumed = _profile_number(raw_consumed, "consumed")
    remainder = _profile_number(raw_remainder, "remainder")
    if limit < 0:
        raise ReceiptProfileError(f"bound limit must be >= 0, got {limit}")
    if consumed < 0:
        raise ReceiptProfileError(f"bound consumed must be >= 0, got {consumed}")
    if consumed > limit:
        raise ReceiptProfileError(f"bound consumed {consumed} exceeds limit {limit}")
    expected = limit - consumed
    if remainder != expected:
        raise ReceiptProfileError(
            f"bound remainder {remainder} != limit - consumed = {expected}"
        )
    return {"limit": limit, "unit": raw_unit.strip(), "consumed": consumed, "remainder": remainder}


def _normalise_receipt_status(status: Any) -> Optional[str]:
    if status is None:
        return None
    if not isinstance(status, str):
        raise ReceiptProfileError(f"receipt status must be a string, got {type(status).__name__}")
    normalised = status.strip().lower()
    if normalised not in RECEIPT_STATUSES:
        raise ReceiptProfileError(
            f"unknown receipt status {status!r} (profile allows {list(RECEIPT_STATUSES)})"
        )
    return normalised


def receipt_profile_problems(receipt: Any) -> list[str]:
    """Profile violations on one presented receipt (empty list = conforms).

    Pre-profile receipts (no ``status``, no ``bound``) conform: the profile
    is additive, so absence is only a violation on a *partial* receipt --
    and a present-but-invalid ``bound`` is a violation at any status.
    """
    if not isinstance(receipt, Mapping):
        return ["receipt is not an object"]
    problems: list[str] = []
    status = receipt.get("status")
    if status is not None and status not in RECEIPT_STATUSES:
        problems.append(f"unknown receipt status: {status!r}")
    bound = receipt.get("bound")
    if status == RECEIPT_STATUS_PARTIAL and bound is None:
        problems.append(
            "partial receipt without bound{limit, unit, consumed, remainder}"
        )
    if bound is not None:
        try:
            validate_receipt_bound(bound)
        except ValueError as exc:
            problems.append(f"invalid bound: {exc}")
    return problems


@dataclass
class ReceiptIssuer:
    """Issues the §5.3 receipt chain for one tenant.

    ``hmac_key`` commits redacted arguments and (unless ``signer`` is given,
    e.g. an Ed25519 signer) signs receipt/checkpoint bodies. A checkpoint is
    emitted every ``checkpoint_every`` entries or ``checkpoint_interval_seconds``
    of wall time, whichever comes first, anchoring ``(seq, head_hash, ts)``.
    """

    tenant_id: str = "default"
    hmac_key: bytes = b""
    signer: Any = None
    key_id: str = "dak-hmac-v1"
    checkpoint_every: int = 1000
    checkpoint_interval_seconds: int = 3600
    ttl_seconds: int = 300
    nonce_factory: Optional[Callable[[], str]] = None

    def __post_init__(self) -> None:
        self.hmac_key = _coerce_key_bytes(self.hmac_key)
        if len(self.hmac_key) < 16:
            raise ValueError("hmac_key too short (need at least 16 bytes)")
        if self.signer is None:
            self.signer = Signer(self.hmac_key)
        if self.checkpoint_every < 1:
            raise ValueError("checkpoint_every must be >= 1")
        if self.ttl_seconds < 1:
            raise ValueError("ttl_seconds must be >= 1")
        self._next_seq = 0
        self._prev_hash = GENESIS_HASH
        self._seen_nonces: set[str] = set()
        self._since_checkpoint = 0
        self._last_checkpoint_ts: Optional[int] = None
        self._receipts: list[dict[str, Any]] = []
        self._checkpoints: list[dict[str, Any]] = []

    @property
    def receipts(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self._receipts]

    @property
    def checkpoints(self) -> list[dict[str, Any]]:
        return [dict(c) for c in self._checkpoints]

    @property
    def head_hash(self) -> str:
        return self._prev_hash

    def issue(
        self,
        *,
        facts: Facts,
        decision: Decision,
        pack: PolicyPack,
        monitor: Optional[MonitorVerdict] = None,
        args: Any = None,
        now: Optional[float] = None,
        nonce: Optional[str] = None,
        enforcement_result: str = "enforced",
        receipt_id: Optional[str] = None,
        status: Optional[str] = None,
        bound: Any = None,
    ) -> dict[str, Any]:
        # Receipt profile (T-173), validated before any chain state moves:
        # a partial receipt without a valid bound is refused outright --
        # no seq, no nonce, no half-emitted record.
        normalised_status = _normalise_receipt_status(status)
        normalised_bound = validate_receipt_bound(bound) if bound is not None else None
        if normalised_status == RECEIPT_STATUS_PARTIAL and normalised_bound is None:
            raise ReceiptProfileError(
                "refusing to emit a partial receipt without "
                "bound{limit, unit, consumed, remainder}"
            )
        issued_at = int(time.time() if now is None else now)
        chosen_nonce = nonce if nonce is not None else (
            self.nonce_factory() if self.nonce_factory is not None else secrets.token_hex(16)
        )
        if not isinstance(chosen_nonce, str) or not chosen_nonce:
            raise ValueError("nonce must be a non-empty string")
        if chosen_nonce in self._seen_nonces:
            raise ReplayNonceError(f"nonce already issued: {chosen_nonce!r}")
        extract = redacted_extract(args if args is not None else {}, self.hmac_key)
        seq = self._next_seq
        monitor_verdict = monitor or MonitorVerdict()
        body: dict[str, Any] = {
            "receipt_id": receipt_id or f"dak-{seq:020d}",
            "tenant_id": facts.tenant_id or self.tenant_id,
            "seq": seq,
            "prev_hash": self._prev_hash,
            "checkpoint_id": None,
            "request_digest": _digest_of_extract(extract, self.hmac_key),
            "args_extract": extract,
            "nonce": chosen_nonce,
            "issued_at": issued_at,
            "expires_at": issued_at + int(self.ttl_seconds),
            "policy_digest": pack.digest,
            # XACML view (T-250), inside the signed body so the receipt hash
            # covers it. Pre-T-250 receipts lack both keys and verify as before.
            "policy_version": pack.version,
            "xacml_response": decision_to_xacml(
                decision,
                policy_version=pack.version,
                determining_policies=[{
                    "policy_id": pack.pack_id,
                    "policy_version": pack.version,
                    "policy_issuer": facts.tenant_id or self.tenant_id,
                    "policy_digest": pack.digest,
                }],
            ),
            "monitor_digest": hashlib.sha256(canonical_jcs(monitor_verdict.to_dict())).hexdigest(),
            "advisor_status": ADVISOR_STATUS,
            "decision": decision.decision,
            # T-164: additive outcome next to the legacy decision word, inside
            # the signed body. Pre-T-164 receipts lack it and verify as before.
            "outcome": decision.outcome,
            "decision_detail": decision.to_dict(),
            "obligations": list(decision.obligations),
            "enforcement_result": enforcement_result,
            "extraction_coverage": {
                "resolved": decision.extraction_coverage.get("resolved", 0),
                "unknown": list(decision.extraction_coverage.get("unknown", [])),
            },
            "tool_name": facts.tool_name,
            "tool_class": facts.tool_class,
            "facts": facts.to_dict(),
            "key_id": self.key_id,
        }
        # T-173 profile fields, inside the signed body. Omitted unless the
        # caller asked for them, so pre-profile emission shape is unchanged.
        if normalised_status is not None:
            body["status"] = normalised_status
        if normalised_bound is not None:
            body["bound"] = normalised_bound
        receipt = dict(body)
        receipt["hash"] = body_hash(body)
        receipt["sig"] = sign_body(body, self.signer)
        self._receipts.append(receipt)
        self._seen_nonces.add(chosen_nonce)
        self._prev_hash = receipt["hash"]
        self._next_seq += 1
        self._since_checkpoint += 1
        self._maybe_checkpoint(issued_at)
        return dict(receipt)

    def checkpoint(self, *, now: Optional[float] = None, force: bool = False) -> Optional[dict[str, Any]]:
        if not self._receipts:
            return None
        ts = int(time.time() if now is None else now)
        if not force and not self._checkpoint_due(ts):
            return None
        seq = self._next_seq - 1
        head_hash = self._prev_hash
        body: dict[str, Any] = {
            "checkpoint_id": f"ckpt-{seq:020d}-{head_hash[:16]}",
            "tenant_id": self.tenant_id,
            "seq": seq,
            "head_hash": head_hash,
            "ts": ts,
            "key_id": self.key_id,
        }
        record = dict(body)
        record["hash"] = body_hash(body)
        record["sig"] = sign_body(body, self.signer)
        self._checkpoints.append(record)
        self._since_checkpoint = 0
        self._last_checkpoint_ts = ts
        return dict(record)

    def _checkpoint_due(self, ts: int) -> bool:
        if self._since_checkpoint >= self.checkpoint_every:
            return True
        return (
            self._last_checkpoint_ts is not None
            and ts - self._last_checkpoint_ts >= self.checkpoint_interval_seconds
        )

    def _maybe_checkpoint(self, ts: int) -> None:
        if self._last_checkpoint_ts is None:
            self._last_checkpoint_ts = ts
        self.checkpoint(now=ts)


# ---------------------------------------------------------------------------
# Offline receipt-chain verifier
# ---------------------------------------------------------------------------

@dataclass
class VerificationReport:
    ok: bool = True
    checks: list[dict[str, Any]] = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})
        if not passed:
            self.ok = False

    def check(self, name: str) -> Optional[dict[str, Any]]:
        for entry in reversed(self.checks):
            if entry["check"] == name:
                return entry
        return None

    def render(self) -> str:
        lines = []
        for c in self.checks:
            line = f"[{'PASS' if c['passed'] else 'FAIL'}] {c['check']}"
            if c["detail"]:
                line += f" — {c['detail']}"
            lines.append(line)
        lines.append("")
        lines.append("VERIFIED" if self.ok else "VERIFICATION FAILED")
        return "\n".join(lines)


def _body_without(record: Mapping[str, Any], *skip: str) -> dict[str, Any]:
    excluded = set(skip)
    return {k: v for k, v in record.items() if k not in excluded}


def verify_receipt_chain(
    receipts: Any,
    checkpoints: Any = (),
    *,
    keys: Optional[Mapping[str, Any]] = None,
    hmac_key: Any = None,
    now: Optional[float] = None,
    expected_policy_digest: Optional[str] = None,
    args_by_receipt_id: Optional[Mapping[str, Any]] = None,
) -> VerificationReport:
    """Verify a receipt chain offline: linkage, hashes, signatures, replay,
    expiry, policy digest, checkpoint anchors, and (when args are supplied)
    the redacted-args HMAC commitment.

    ``keys`` maps ``key_id`` to a verifier (object with ``verify``, bytes or
    str HMAC key). ``hmac_key`` is a single-key convenience: a receipt whose
    ``key_id`` is absent from ``keys`` (or when ``keys`` is None) is verified
    with it; with neither, signatures fail closed. Truncation is rejected:
    the last checkpoint must anchor the chain head (final ``seq``/``hash``).
    """
    report = VerificationReport()
    if not isinstance(receipts, (list, tuple)) or not receipts:
        report.add("chain present", False, "no receipts supplied")
        return report
    checkpoint_list = list(checkpoints or ())
    now_value = time.time() if now is None else float(now)

    def verifier_for(key_id: Any) -> Any:
        if keys is not None and isinstance(key_id, str) and key_id in keys:
            try:
                return coerce_verifier(keys[key_id])
            except Exception:  # noqa: BLE001
                return None
        if hmac_key is not None:
            try:
                return coerce_verifier(hmac_key)
            except Exception:  # noqa: BLE001
                return None
        return None

    # Sequence + linkage + hashes.
    seq_ok = all(
        isinstance(r, Mapping) and r.get("seq") == i for i, r in enumerate(receipts)
    )
    report.add("chain sequence", seq_ok, "seqs are 0..n-1 contiguous" if seq_ok else "seq gap, duplicate, or reordering")
    prev_ok = True
    expected_prev = GENESIS_HASH
    for r in receipts:
        if not isinstance(r, Mapping) or r.get("prev_hash") != expected_prev:
            prev_ok = False
            break
        expected_prev = r.get("hash")
    report.add("prev-hash linkage", prev_ok)
    hash_bad = [
        str(r.get("receipt_id", i))
        for i, r in enumerate(receipts)
        if not isinstance(r, Mapping) or body_hash(_body_without(r, "sig", "hash")) != r.get("hash")
    ]
    report.add("receipt hashes", not hash_bad, f"mismatch: {hash_bad}" if hash_bad else "every hash recomputes")

    # Signatures (unknown key_id fails closed when a keyring was supplied).
    sig_bad: list[str] = []
    for r in receipts:
        if not isinstance(r, Mapping):
            sig_bad.append("<non-object>")
            continue
        verifier = verifier_for(r.get("key_id"))
        if verifier is None:
            sig_bad.append(f"{r.get('receipt_id')}: unknown/unverifiable key {r.get('key_id')!r}")
        elif not verify_body(_body_without(r, "sig", "hash"), r.get("sig", ""), verifier):
            sig_bad.append(f"{r.get('receipt_id')}: bad signature")
    report.add("receipt signatures", not sig_bad, "; ".join(sig_bad))

    # Replay: nonce uniqueness across the chain.
    nonces = [r.get("nonce") for r in receipts if isinstance(r, Mapping)]
    report.add(
        "nonce uniqueness (replay)",
        len(nonces) == len(set(nonces)) and all(isinstance(n, str) and n for n in nonces),
        "duplicate or empty nonce" if len(nonces) != len(set(nonces)) else "",
    )

    # Expiry.
    expired = [
        str(r.get("receipt_id"))
        for r in receipts
        if not isinstance(r, Mapping)
        or not isinstance(r.get("expires_at"), (int, float))
        or now_value > float(r["expires_at"])
    ]
    report.add("receipt expiry", not expired, f"expired/malformed: {expired}" if expired else "")

    # Policy digest: per-receipt expectation and single-policy consistency.
    if expected_policy_digest is not None:
        mismatched = [str(r.get("receipt_id")) for r in receipts if isinstance(r, Mapping) and r.get("policy_digest") != expected_policy_digest]
        report.add("policy digest", not mismatched, f"mismatch: {mismatched}" if mismatched else "")
    digests = {r.get("policy_digest") for r in receipts if isinstance(r, Mapping)}
    report.add("policy digest consistency", len(digests) == 1 and None not in digests)

    report.add("advisor not used", all(
        isinstance(r, Mapping) and r.get("advisor_status") == ADVISOR_STATUS for r in receipts
    ))

    # Receipt profile (T-173): a partial receipt must carry a valid bound,
    # and any bound present must validate. Pre-profile receipts (neither
    # field) conform by absence.
    profile_bad: list[str] = []
    for r in receipts:
        if isinstance(r, Mapping):
            profile_bad.extend(f"{r.get('receipt_id')}: {p}" for p in receipt_profile_problems(r))
    report.add("receipt profile", not profile_bad, "; ".join(profile_bad))

    # Args commitments, only when the caller supplies original arguments.
    if args_by_receipt_id is not None:
        args_bad: list[str] = []
        for r in receipts:
            if not isinstance(r, Mapping):
                args_bad.append("<non-object>")
                continue
            rid = r.get("receipt_id")
            if rid not in args_by_receipt_id:
                args_bad.append(f"{rid}: no arguments supplied")
                continue
            verifier_key = None
            if hmac_key is not None:
                verifier_key = _coerce_key_bytes(hmac_key)
            elif keys is not None and r.get("key_id") in keys and isinstance(keys[r.get("key_id")], (bytes, str)):
                verifier_key = _coerce_key_bytes(keys[r.get("key_id")])
            if verifier_key is None:
                args_bad.append(f"{rid}: no HMAC key available to recompute args digest")
                continue
            extract = redacted_extract(args_by_receipt_id[rid], verifier_key)
            if extract != r.get("args_extract") or _digest_of_extract(extract, verifier_key) != r.get("request_digest"):
                args_bad.append(f"{rid}: args digest mismatch")
        report.add("redacted args digest", not args_bad, "; ".join(args_bad))

    # Checkpoint anchors + signatures. Missing/unanchored head == truncation.
    anchor_problems: list[str] = []
    if not checkpoint_list:
        anchor_problems.append("missing checkpoint anchor")
    last_seq = receipts[-1].get("seq") if isinstance(receipts[-1], Mapping) else None
    prev_ckpt_seq = -1
    for ckpt in checkpoint_list:
        if not isinstance(ckpt, Mapping):
            anchor_problems.append("non-object checkpoint")
            continue
        cseq = ckpt.get("seq")
        if not isinstance(cseq, int) or cseq <= prev_ckpt_seq:
            anchor_problems.append(f"checkpoint seq not strictly increasing: {cseq!r}")
            continue
        prev_ckpt_seq = cseq
        if cseq < 0 or cseq >= len(receipts) or not isinstance(receipts[cseq], Mapping):
            anchor_problems.append(f"checkpoint {ckpt.get('checkpoint_id')}: seq {cseq} not in chain")
            continue
        if receipts[cseq].get("hash") != ckpt.get("head_hash"):
            anchor_problems.append(f"checkpoint {ckpt.get('checkpoint_id')}: head_hash mismatch")
        if body_hash(_body_without(ckpt, "sig", "hash")) != ckpt.get("hash"):
            anchor_problems.append(f"checkpoint {ckpt.get('checkpoint_id')}: hash mismatch")
        verifier = verifier_for(ckpt.get("key_id"))
        if verifier is None:
            anchor_problems.append(f"checkpoint {ckpt.get('checkpoint_id')}: unknown/unverifiable key")
        elif not verify_body(_body_without(ckpt, "sig", "hash"), ckpt.get("sig", ""), verifier):
            anchor_problems.append(f"checkpoint {ckpt.get('checkpoint_id')}: bad signature")
    if checkpoint_list and (not isinstance(last_seq, int) or prev_ckpt_seq != last_seq):
        anchor_problems.append("chain head not anchored (truncated chain or unanchored tail)")
    report.add("checkpoint anchors", not anchor_problems, "; ".join(anchor_problems))
    return report


# ---------------------------------------------------------------------------
# Stateful evaluator: PDP + monitors + shadow/enforce + receipts
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class EvaluationResult:
    decision: Decision
    pdp_decision: Decision
    monitor: MonitorVerdict
    receipt: Optional[dict[str, Any]]
    shadow: bool
    enforcement_result: str

    @property
    def would_block(self) -> bool:
        return self.decision.decision != "ALLOW"

    @property
    def blocked(self) -> bool:
        return not self.shadow and self.would_block

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.decision.outcome,
            "decision_detail": self.decision.to_dict(),
            "monitor": self.monitor.to_dict(),
            "shadow": self.shadow,
            "would_block": self.would_block,
            "blocked": self.blocked,
            "enforcement_result": self.enforcement_result,
            "receipt_id": (self.receipt or {}).get("receipt_id"),
            "receipt_hash": (self.receipt or {}).get("hash"),
        }


class DAKEvaluator:
    """Edge wrapper around the pure PDP: monitors, shadow bookkeeping, receipts.

    ``shadow=True`` (the default) decides and logs but never blocks: the
    caller proceeds exactly as it would without DAK, and ``would_block``
    records what enforcement would have done. With ``shadow=False`` a
    non-ALLOW decision is a block the caller must honour.
    """

    def __init__(self, pack: PolicyPack, *, shadow: bool = True, issuer: Optional[ReceiptIssuer] = None):
        self.pack = pack
        self.shadow = bool(shadow)
        self.issuer = issuer
        self.log: list[dict[str, Any]] = []

    def evaluate(
        self,
        facts: Facts,
        *,
        args: Any = None,
        now: Optional[float] = None,
        nonce: Optional[str] = None,
        flood_irreversible_count: Optional[int] = None,
        status: Optional[str] = None,
        bound: Any = None,
    ) -> EvaluationResult:
        # T-173: validate the profile fields even when no issuer is attached,
        # so a bound-less partial can never flow through the evaluator either.
        _normalise_receipt_status(status)
        if bound is not None:
            validate_receipt_bound(bound)
        if status is not None and _normalise_receipt_status(status) == RECEIPT_STATUS_PARTIAL and bound is None:
            raise ReceiptProfileError(
                "refusing to emit a partial receipt without "
                "bound{limit, unit, consumed, remainder}"
            )
        now_value = time.time() if now is None else float(now)
        pdp = decide_pdp(facts, self.pack)
        monitor = evaluate_monitors(
            facts, self.pack, now=now_value, flood_irreversible_count=flood_irreversible_count
        )
        final = combine_decision(pdp, monitor)
        if self.shadow:
            enforcement_result = "shadow_not_enforced"
        elif final.decision == "ALLOW":
            enforcement_result = "enforced_allow"
        elif final.decision == "ESCALATE":
            enforcement_result = "enforced_escalate"
        else:
            enforcement_result = "enforced_refuse"
        receipt = None
        if self.issuer is not None:
            receipt = self.issuer.issue(
                facts=facts,
                decision=final,
                pack=self.pack,
                monitor=monitor,
                args=args,
                now=now_value,
                nonce=nonce,
                enforcement_result=enforcement_result,
                status=status,
                bound=bound,
            )
        result = EvaluationResult(
            decision=final, pdp_decision=pdp, monitor=monitor,
            receipt=receipt, shadow=self.shadow, enforcement_result=enforcement_result,
        )
        self.log.append(result.to_dict())
        return result

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: Any = None,
        *,
        tenant_id: str = "default",
        principal_kind: str = "unknown",
        approval: str = "missing",
        residency: str = "unknown",
        provenance: str = "none",
        args_schema_valid: Optional[str] = None,
        amount_minor: Optional[int] = None,
        approval_expires_at: Optional[float] = None,
        flood_irreversible_count: Optional[int] = None,
        now: Optional[float] = None,
        nonce: Optional[str] = None,
        status: Optional[str] = None,
        bound: Any = None,
    ) -> EvaluationResult:
        """Convenience entry for a structured tools/call from named facts.

        ``args_schema_valid`` defaults to ``"yes"`` when ``arguments`` is a
        mapping (the instrumented host asserts it validated the schema) and
        ``"no"`` otherwise; callers with real schema validation should pass
        the measured value explicitly.
        """
        facts = Facts(
            tool_name=tool_name,
            tool_class=self.pack.tool_class_for(tool_name) or "unknown",
            principal_kind=principal_kind,
            approval=approval,
            residency=residency,
            provenance=provenance,
            args_schema_valid=args_schema_valid if args_schema_valid is not None else (
                "yes" if isinstance(arguments, Mapping) else "no"
            ),
            tenant_id=tenant_id,
            amount_minor=amount_minor,
            approval_expires_at=approval_expires_at,
            flood_irreversible_count=flood_irreversible_count,
        )
        return self.evaluate(
            facts, args=arguments, now=now, nonce=nonce,
            flood_irreversible_count=flood_irreversible_count,
            status=status, bound=bound,
        )

    def would_block_stats(self) -> dict[str, Any]:
        by_decision = {"ALLOW": 0, "ESCALATE": 0, "REFUSE": 0}
        by_outcome = {"ALLOW": 0, "FORBIDDEN": 0, "REFUSED": 0, "NOT_APPLICABLE": 0}
        would_block = 0
        for entry in self.log:
            detail = entry["decision_detail"]
            decision = detail["decision"]
            by_decision[decision] = by_decision.get(decision, 0) + 1
            outcome = detail.get("outcome") or outcome_for_verdict(
                decision, detail.get("reasons") or ()
            )
            by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
            if entry["would_block"]:
                would_block += 1
        return {
            "evaluations": len(self.log),
            "by_decision": by_decision,
            "by_outcome": by_outcome,
            "would_block": would_block,
        }


# ---------------------------------------------------------------------------
# HTTP-hook fact derivation (used by lokahi_http; conservative defaults)
# ---------------------------------------------------------------------------

_APPROVAL_FROM_STATUS = {
    "verified": "verified",
    "approved": "verified",
    "expired": "expired",
    "mismatched": "mismatched",
    "rejected": "mismatched",
    "denied": "mismatched",
}


def facts_from_gateway_decision(
    *,
    tool_name: Optional[str],
    pack: PolicyPack,
    gateway_allowed: bool,
    approval_status: Optional[str] = None,
    consumer: Optional[str] = None,
    tenant_id: str = "default",
    args_schema_valid: Optional[str] = None,
) -> Facts:
    """Build conservative facts for the HTTP hook from a gateway decision.

    Only measured facts are asserted: the pack's tool class, the gateway's
    approval status, and a principal kind read from the consumer prefix.
    Residency and provenance default to unmeasured (``unknown``/``none``) —
    an instrumented host resolver supplied by the deployment may override
    them with measured values (see ``lokahi_http.make_handler``).
    """
    principal_kind = "unknown"
    if isinstance(consumer, str) and consumer:
        prefix = consumer.split(":", 1)[0].strip()
        if prefix in PRINCIPAL_KINDS:
            principal_kind = prefix
        elif consumer in PRINCIPAL_KINDS:
            principal_kind = consumer
    approval = _APPROVAL_FROM_STATUS.get(str(approval_status or "").strip().lower(), "missing")
    return Facts(
        tool_name=tool_name,
        tool_class=pack.tool_class_for(tool_name) or "unknown",
        principal_kind=principal_kind,
        approval=approval,
        residency="unknown",
        provenance="none",
        args_schema_valid=args_schema_valid if args_schema_valid is not None else (
            "yes" if gateway_allowed else "unknown"
        ),
        tenant_id=tenant_id,
    )
