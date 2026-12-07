# -*- coding: utf-8 -*-
"""Canonical XACML-shaped serialisation of a Lokahi decision (T-250).

A Cedar or OPA integrator should be able to read a Lokahi decision without
translating Lokahi's verdict vocabulary first. This module is that one
translation: pure, deterministic, standard-library only, and idempotent --
feeding its own output back in returns the same document.

The canonical shape is the XACML 3.0 response model in the snake_case JSON
profile the rest of the Lokahi wire surfaces use::

    {
      "decision": "Permit" | "Deny" | "Indeterminate" | "NotApplicable",
      "lokahi_outcome": "ALLOW" | "FORBIDDEN" | "REFUSED" | "NOT_APPLICABLE",
      "on_fail": "noop" | "fix" | "filter" | "exception",
      "determining_policies": [
        {"policy_id": str, "policy_version": str,
         "policy_issuer": str, "policy_digest": str}
      ],
      "obligations": [
        {"id": str, "fulfill_on": "Permit" | "Deny",
         "attribute_assignments": [{"attribute_id": str, "value": ...}]}
      ],
      "advice": [
        {"id": str,
         "attribute_assignments": [{"attribute_id": str, "value": ...}]}
      ],
      "status": {"code": <status urn>, "message": str,
                 "detail": [{"attribute_id": str, "value": ...}]},
      "policy_version": str
    }

Verdict mapping (fail-closed; anything unrecognised is Indeterminate, never
Permit). The mapping is reason-aware: the legacy verdict word alone cannot
tell "a policy said no" from "permission could not be established", so the
decision's reasons refine it (see ``lokahi.outcome_for_verdict``):

    compliant / allow / allowed / permit / pass        -> Permit   (status ok)
    clamped / clamped_allowed / compliant_clamped      -> Permit   (status ok,
                                      advice notes the clamp; a DAK clamp
                                      already carries its obligation)
    forbidden / forbid / deny / denied / block /
      blocked / reject / rejected, and refuse-shaped
      verdicts carrying a concrete deny reason (a
      deny-list hit, a cap exceeded, egress residency
      denied)                                          -> Deny     (status ok)
    escalate / escalated / pending                     -> Indeterminate
                                      (status missing-attribute: the decision
                                      is held pending approval/consent)
    passthrough / not_applicable / no_policy_matched /
      EFFECT_NO_MATCH (Cerbos) / no_match / no_rule_matched
                                      -> NotApplicable
                                      (status ok, no determining policies:
                                      the gateway made no policy decision --
                                      no rule matched, distinct from Deny)
    indeterminate / unmeasurable / unknown / error,
      bare refuse/refused with no deny reason,
      deny-shaped verdicts whose reasons say permission
      could not be established (unsigned/unverifiable
      manifest, unmeasurable amount -- including the
      receipt-profile code ``input_unmeasurable`` (T-173) --
      unknown fact, unverified approval), missing or
      unrecognised verdicts                         -> Indeterminate
                                      (status processing-error)

Prior art (T-164): the four-valued result is XACML 3.0's own -- Permit,
Deny, Indeterminate, NotApplicable -- where Indeterminate is a first-class
answer meaning the PDP could not determine a decision (an error occurred
determining it, or a required attribute was missing), explicitly distinct
from Deny. Lokahi's refusal vocabulary revives that distinction in its own
words: ``lokahi_outcome`` rides next to ``decision`` on every document --
ALLOW for Permit, FORBIDDEN for Deny (a policy said no), REFUSED for
Indeterminate (we could not establish permission and failed closed), and
NOT_APPLICABLE for NotApplicable (no rule matched; Cerbos calls the same
outcome ``EFFECT_NO_MATCH``). AuthzForce, the
surviving open-source XACML implementation (GPL-3.0, interop only), keeps
the XACML side of that vocabulary alive; this module cites the words for
interop and implements the mapping itself. Documents issued before T-164
lack ``lokahi_outcome`` and re-serialise with it derived from ``decision``.

On-failure action (T-165): every document also carries Guardrails AI's
``on_fail`` word for what a caller/PEP does instead of executing the action
as proposed, derived from the outcome so the two can never disagree --
ALLOW (plain) ``noop``, ALLOW (clamped) ``fix``, FORBIDDEN ``filter``,
REFUSED ``exception``, NOT_APPLICABLE ``noop``. Prior art is Guardrails
AI's ``OnFail`` enum (guardrails/types/on_fail.py; documented at
guardrailsai.com/docs/concepts/validator_on_fail_actions): ``reask``,
``fix``, ``filter``, ``refrain``, ``noop``, ``exception``, ``fix_reask``,
``custom``. Lokahi recognises all eight words and emits only the four
above: ``refrain`` (withhold and continue) is the wrong shape for a gate
whose REFUSED must abort the caller's path, ``reask``/``fix_reask`` would
retry a security refusal through the model, and ``custom`` would put
callables inside a deterministic decision. Anything unrecognised on the
way in lands on ``exception`` -- the most restrictive action, never
``noop``. ``noop`` on a NOT_APPLICABLE document means "no corrective
action", not permission: ``decision``/``lokahi_outcome`` remain the
permission words. Documents issued before T-165 lack ``on_fail`` and
re-serialise with it derived, exactly like ``lokahi_outcome``.

Accepted sources are duck-typed, mirroring the shapes the codebase already
serialises: ``lokahi.Decision``, ``lokahi_ops.DecideResult`` (or its
``to_dict()``), ``lokahi_dak.Decision`` / ``EvaluationResult``, a DAK receipt
dict, a ledger entry, the UI decision-log row, an evidence bundle, a bare
verdict string, an AuthZEN ``{"decision": bool}``, or an already-XACML
document in either this snake_case profile or the capitalised XACML 3.0
spelling (``Decision`` / ``Status.StatusCode.Value`` / ``Obligations`` /
``AssociatedAdvice`` / ``PolicyIdentifierList``).

Obligations follow XACML: they are only emitted on Permit/Deny, with
``fulfill_on`` naming that decision. Lokahi reasons are *advice*, not
obligations -- a PEP may display them but nothing must be fulfilled to make
the decision valid -- so reasons travel in ``advice``, never in
``obligations``. Obligations a source carries on an Indeterminate decision
are demoted to advice rather than emitted where XACML forbids them.

Compatibility: this module only *adds* derived views. Embedding points
(AuthZEN ``context.xacml``, the signed DAK receipt body) never rename or
remove an existing field, and the DAK embedding sits inside the signed body
so the receipt hash still covers it; receipts issued before this change
simply lack the field and verify exactly as before.
"""
from __future__ import annotations

import math
from typing import Any, Iterable, Mapping, Optional

from lokahi import (
    ON_FAIL_ACTIONS,
    ON_FAIL_EMITTED,
    ON_FAIL_EXCEPTION,
    ON_FAIL_FILTER,
    ON_FAIL_FIX,
    ON_FAIL_NOOP,
    OUTCOME_ALLOW,
    OUTCOME_FORBIDDEN,
    OUTCOME_NOT_APPLICABLE,
    OUTCOME_REFUSED,
    on_fail_for_outcome,
    on_fail_for_verdict,
    outcome_for_verdict,
)

__all__ = [
    "PERMIT", "DENY", "INDETERMINATE", "NOT_APPLICABLE",
    "XACML_DECISIONS",
    "STATUS_OK", "STATUS_SYNTAX_ERROR", "STATUS_PROCESSING_ERROR",
    "STATUS_MISSING_ATTRIBUTE",
    "LOKAHI_OUTCOMES",
    "ON_FAIL_ACTIONS", "ON_FAIL_EMITTED",
    "ON_FAIL_FIX", "ON_FAIL_FILTER", "ON_FAIL_NOOP", "ON_FAIL_EXCEPTION",
    "decision_to_xacml", "to_xacml_response", "receipt_to_xacml",
    "xacml_decision_for_verdict", "lokahi_outcome_for_verdict",
    "on_fail_for_outcome", "on_fail_for_verdict",
]

PERMIT = "Permit"
DENY = "Deny"
INDETERMINATE = "Indeterminate"
NOT_APPLICABLE = "NotApplicable"
XACML_DECISIONS = (PERMIT, DENY, INDETERMINATE, NOT_APPLICABLE)

LOKAHI_OUTCOMES = (OUTCOME_ALLOW, OUTCOME_FORBIDDEN, OUTCOME_REFUSED, OUTCOME_NOT_APPLICABLE)

_OUTCOME_TO_XACML = {
    OUTCOME_ALLOW: PERMIT,
    OUTCOME_FORBIDDEN: DENY,
    OUTCOME_REFUSED: INDETERMINATE,
    OUTCOME_NOT_APPLICABLE: NOT_APPLICABLE,
}
_XACML_TO_OUTCOME = {decision: outcome for outcome, decision in _OUTCOME_TO_XACML.items()}

STATUS_OK = "urn:oasis:names:tc:xacml:1.0:status:ok"
STATUS_SYNTAX_ERROR = "urn:oasis:names:tc:xacml:1.0:status:syntax-error"
STATUS_PROCESSING_ERROR = "urn:oasis:names:tc:xacml:1.0:status:processing-error"
STATUS_MISSING_ATTRIBUTE = "urn:oasis:names:tc:xacml:1.0:status:missing-attribute"

_PERMIT_WORDS = frozenset({
    "permit", "permitted", "allow", "allowed", "compliant", "pass",
})
_CLAMPED_WORDS = frozenset({
    "clamped", "clamp", "clamped_allowed", "compliant_clamped", "clamped_permit",
})
_DENY_WORDS = frozenset({
    "deny", "denied", "forbidden", "forbid", "refuse", "refused",
    "block", "blocked", "reject", "rejected",
})
_ESCALATE_WORDS = frozenset({"escalate", "escalated", "pending"})
_NOT_APPLICABLE_WORDS = frozenset({
    "notapplicable", "not_applicable", "no_policy_matched",
    "passthrough", "pass_through", "na",
    # Cerbos's EFFECT_NO_MATCH and its shorter spellings -- kept identical
    # to lokahi._NOT_APPLICABLE_WORDS so classifier, UI and serialiser agree.
    "effect_no_match", "no_match", "no_rule_matched",
})
_INDETERMINATE_WORDS = frozenset({
    "indeterminate", "unmeasurable", "unknown", "error",
})

# (container, key) search order for the source verdict, mirroring
# lokahi_decision_log_ui._source_verdict plus the DAK receipt/EvaluationResult
# nesting and the evidence-bundle "decision" entry.
_VERDICT_SPECS = (
    (None, "verdict"),
    (None, "decision"),
    ("decision_detail", "decision"),
    ("decision", "decision"),
    ("decision", "verdict"),
    ("dak_decision", "decision"),
    ("receipt", "decision"),
    ("receipt", "verdict"),
    ("extra", "verdict"),
    ("sequence", "verdict"),
)

_REASON_SPECS = (
    (None, "reasons"),
    ("decision_detail", "reasons"),
    ("decision", "reasons"),
    ("extra", "reasons"),
    (None, "reason"),
    ("decision_detail", "reason"),
    ("decision", "reason"),
    (None, "error"),
)

_OBLIGATION_SPECS = (
    (None, "obligations"),
    ("decision_detail", "obligations"),
    ("receipt", "obligations"),
)

# Nested containers searched for monitor triggers / approval status.
def _is_mapping(value: Any) -> bool:
    return isinstance(value, Mapping)


def _get(source: Any, container: Optional[str], key: str) -> Any:
    if container is None:
        target = source
    elif _is_mapping(source):
        target = source.get(container)
    else:
        target = getattr(source, container, None)
    if _is_mapping(target):
        return target.get(key)
    if target is not None and not isinstance(target, (str, bytes, list, tuple)):
        return getattr(target, key, None)
    return None


def _first(source: Any, specs: Iterable[tuple[Optional[str], str]]) -> Any:
    for container, key in specs:
        value = _get(source, container, key)
        if value is not None and value != "":
            return value
    return None


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (Mapping, list, tuple, set)):
        return ""
    return str(value).strip()


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, Mapping):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return str(value)


def _word(value: Any) -> str:
    """Normalise a verdict word the way the decision-log UI does."""
    if not isinstance(value, str):
        return ""
    return value.strip().lower().replace("-", "_").replace(" ", "_")


def _classify(verdict: Any, reasons: Any = ()) -> tuple[str, str, bool, str]:
    """Return (xacml decision, category, recognised, lokahi outcome).

    The outcome comes from ``lokahi.outcome_for_verdict`` so the XACML
    decision and the Lokahi word on the same document can never disagree:
    ALLOW -> Permit, FORBIDDEN -> Deny, REFUSED -> Indeterminate,
    NOT_APPLICABLE -> NotApplicable. ``_DENY_WORDS`` above keeps
    ``refuse``/``refused`` in the recognised set; whether such a verdict is
    a Deny or an Indeterminate is settled by its reasons, not the word.
    """
    outcome = outcome_for_verdict(verdict, reasons)
    decision = _OUTCOME_TO_XACML[outcome]
    if isinstance(verdict, bool):
        category = "processing-error" if outcome == OUTCOME_REFUSED else "ok"
        return decision, category, True, outcome
    word = _word(verdict)
    recognised = bool(word) and (
        word in _PERMIT_WORDS or word in _CLAMPED_WORDS or word in _DENY_WORDS
        or word in _ESCALATE_WORDS or word in _NOT_APPLICABLE_WORDS
        or word in _INDETERMINATE_WORDS
    )
    if outcome == OUTCOME_ALLOW:
        category = "clamped" if word in _CLAMPED_WORDS else "ok"
    elif outcome == OUTCOME_REFUSED:
        # T-252: an indeterminate for a missing attribute carries the
        # missing-attribute status, distinct from a processing error.
        reason_list = [reasons] if isinstance(reasons, str) else list(reasons or ())
        missing = any(
            isinstance(r, str) and r.strip().lower().startswith("missing_attribute")
            for r in reason_list
        )
        category = (
            "missing-attribute"
            if word in _ESCALATE_WORDS or missing
            else "processing-error"
        )
    else:
        category = "ok"
    return decision, category, recognised, outcome


def xacml_decision_for_verdict(verdict: Any, reasons: Any = ()) -> str:
    """Map one raw Lokahi verdict word/value onto an XACML Decision.

    Pass ``reasons`` (the decision's reason list) whenever they are known:
    a bare ``refuse``/``forbidden`` word cannot distinguish a policy denial
    from a fail-closed refusal, and guessing wrong would report a REFUSED
    as a Deny. ``decision_to_xacml`` always classifies reason-aware.
    """
    return _classify(verdict, reasons)[0]


def lokahi_outcome_for_verdict(verdict: Any, reasons: Any = ()) -> str:
    """Lokahi's own outcome word (ALLOW / FORBIDDEN / REFUSED /
    NOT_APPLICABLE) for one raw verdict -- T-164's vocabulary, re-exported
    here so a consumer serialising to XACML reads one module."""
    return outcome_for_verdict(verdict, reasons)


def _status_for(category: str, reasons: list[str], original: str) -> dict[str, Any]:
    if category == "ok" or category == "clamped":
        return {"code": STATUS_OK, "message": "", "detail": []}
    code = STATUS_MISSING_ATTRIBUTE if category == "missing-attribute" else STATUS_PROCESSING_ERROR
    message = "; ".join(reasons) or original or "indeterminate"
    detail = [{"attribute_id": "reason", "value": r} for r in reasons]
    return {"code": code, "message": message, "detail": detail}


def _assignments(raw: Any) -> list[dict[str, Any]]:
    """Normalise attribute assignments from snake/capitalised/dict forms."""
    out: list[dict[str, Any]] = []
    if raw is None:
        return out
    if _is_mapping(raw):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return out
    for item in raw:
        if _is_mapping(item):
            attr_id = _first(item, [(None, "attribute_id"), (None, "AttributeId"),
                                    (None, "id"), (None, "Id"), (None, "key")])
            value = item.get("value", item.get("Value"))
            if attr_id is None and value is None:
                continue
            out.append({"attribute_id": _text(attr_id), "value": _json_safe(value)})
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            out.append({"attribute_id": _text(item[0]), "value": _json_safe(item[1])})
        elif isinstance(item, str) and item:
            out.append({"attribute_id": item, "value": item})
    return out


def _normalise_obligations(raw: Any, decision: str) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    if raw is None:
        return out
    if isinstance(raw, (str, Mapping)):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return out
    for item in raw:
        # T-252: core BoundedObligation objects (Decision.obligations) carry
        # their bounds via to_dict(); serialise them like any mapping.
        if not isinstance(item, (str, Mapping)) and callable(getattr(item, "to_dict", None)):
            try:
                item = item.to_dict()
            except Exception:  # noqa: BLE001 - an unserialisable obligation is dropped, never guessed
                continue
        if isinstance(item, str):
            obligation_id, fulfill_on, assignments = item, "", []
        elif _is_mapping(item):
            obligation_id = _text(_first(item, [(None, "id"), (None, "ObligationId"),
                                                (None, "obligation_id"), (None, "name"),
                                                (None, "kind")]))
            fulfill_on = _text(_first(item, [(None, "fulfill_on"), (None, "FulfillOn"),
                                             (None, "fulfill")]))
            assignments = _assignments(_first(item, [
                (None, "attribute_assignments"), (None, "AttributeAssignment"),
                (None, "assignments"), (None, "attributes"),
            ]))
            if not assignments:
                # A bounded clamp dict (kind/limit/consumed/remaining) has no
                # explicit assignments: carry its bounds as assignments so
                # the bound survives this translation instead of vanishing.
                consumed_keys = {
                    "id", "ObligationId", "obligation_id", "name", "fulfill_on",
                    "FulfillOn", "fulfill", "attribute_assignments",
                    "AttributeAssignment", "assignments", "attributes",
                }
                assignments = [
                    {"attribute_id": str(k), "value": _json_safe(v)}
                    for k, v in item.items() if k not in consumed_keys
                ]
        else:
            continue
        if not obligation_id:
            continue
        normalised_fulfill = fulfill_on.lower()
        if normalised_fulfill in ("permit", "permitted"):
            fulfill_on = PERMIT
        elif normalised_fulfill in ("deny", "denied"):
            fulfill_on = DENY
        elif decision in (PERMIT, DENY):
            fulfill_on = decision
        else:
            fulfill_on = PERMIT
        key = (obligation_id, fulfill_on)
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "id": obligation_id,
            "fulfill_on": fulfill_on,
            "attribute_assignments": assignments,
        })
    return out


def _normalise_advice(raw: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if raw is None:
        return out
    if isinstance(raw, (str, Mapping)):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return out
    for item in raw:
        if isinstance(item, str):
            if item:
                out.append({"id": item, "attribute_assignments": []})
        elif _is_mapping(item):
            advice_id = _text(_first(item, [(None, "id"), (None, "Id"),
                                            (None, "advice_id"), (None, "name")]))
            assignments = _assignments(_first(item, [
                (None, "attribute_assignments"), (None, "AttributeAssignment"),
                (None, "assignments"), (None, "attributes"),
            ]))
            out.append({"id": advice_id, "attribute_assignments": assignments})
    return out


def _normalise_determining(raw: Any, fallback_version: str = "") -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    if raw is None:
        return out
    if isinstance(raw, (str, Mapping)):
        raw = [raw]
    if not isinstance(raw, (list, tuple)):
        return out
    for item in raw:
        if isinstance(item, str):
            if item:
                out.append({
                    "policy_id": item, "policy_version": fallback_version,
                    "policy_issuer": "", "policy_digest": "",
                })
        elif _is_mapping(item):
            out.append({
                "policy_id": _text(_first(item, [(None, "policy_id"), (None, "PolicyIdentifier"),
                                                  (None, "id"), (None, "pack_id")])),
                "policy_version": _text(_first(item, [(None, "policy_version"),
                                                      (None, "PolicyVersion"), (None, "version")])),
                "policy_issuer": _text(_first(item, [(None, "policy_issuer"),
                                                     (None, "PolicyIssuer"), (None, "issuer")])),
                "policy_digest": _text(_first(item, [(None, "policy_digest"),
                                                     (None, "digest"), (None, "policy_sha256")])),
            })
    return out


def _normalise_status(raw: Any, fallback: dict[str, Any]) -> dict[str, Any]:
    if not _is_mapping(raw):
        return fallback
    code = _text(_first(raw, [(None, "code"), (None, "status_code"), (None, "Value")]))
    if not code:
        nested = raw.get("StatusCode")
        if _is_mapping(nested):
            code = _text(nested.get("Value"))
    if code not in (STATUS_OK, STATUS_SYNTAX_ERROR, STATUS_PROCESSING_ERROR,
                    STATUS_MISSING_ATTRIBUTE):
        # An unknown status urn from a foreign producer: keep the decision,
        # but report our own code rather than propagating a nonsense urn.
        # (Our own output only ever carries the four codes above.)
        code = fallback["code"]
    message = _text(_first(raw, [(None, "message"), (None, "StatusMessage")]))
    detail_raw = raw.get("detail", raw.get("StatusDetail"))
    detail = _assignments(detail_raw) if detail_raw is not None else fallback["detail"]
    if not isinstance(detail_raw, list) and detail_raw is not None and _is_mapping(detail_raw):
        detail = _assignments([detail_raw])
    return {"code": code, "message": message, "detail": detail}


def _canonical_candidate(source: Any) -> Optional[Mapping[str, Any]]:
    """The already-XACML document carried by `source`, if any."""
    if isinstance(source, str) or isinstance(source, bool):
        return None
    if _is_mapping(source):
        for key in ("xacml_response", "xacml"):
            nested = source.get(key)
            if _is_mapping(nested):
                return nested
        context = source.get("context")
        if _is_mapping(context) and _is_mapping(context.get("xacml")):
            return context["xacml"]
        decision = source.get("decision", source.get("Decision"))
        if isinstance(decision, str) and _word(decision) in (
            "permit", "deny", "indeterminate", "notapplicable", "not_applicable",
            "effect_no_match", "no_match", "no_rule_matched",
        ) and ("status" in source or "Status" in source):
            return source
        return None
    # Object sources (e.g. a DAK EvaluationResult) may carry a receipt dict.
    receipt = getattr(source, "receipt", None)
    if _is_mapping(receipt) and _is_mapping(receipt.get("xacml_response")):
        return receipt["xacml_response"]
    return None


def _canonical_clamped(obligations: list[dict[str, Any]],
                       advice: list[dict[str, Any]]) -> bool:
    """Whether an already-canonical document records a clamp: the
    ``lokahi_clamped`` advice assignment ``decision_to_xacml`` writes for a
    clamped Permit, or a bounded-clamp obligation carrying its limit/
    remaining bounds as assignments (T-252). Either marker makes the
    re-derived ``on_fail`` ``fix`` again, keeping re-serialisation a no-op.
    """
    for entry in advice:
        for assignment in entry.get("attribute_assignments", []):
            if (assignment.get("attribute_id") == "lokahi_clamped"
                    and assignment.get("value") is True):
                return True
    for obligation in obligations:
        for assignment in obligation.get("attribute_assignments", []):
            if assignment.get("attribute_id") in ("limit", "remaining"):
                return True
    return False


def _from_canonical(
    doc: Mapping[str, Any],
    *,
    policy_version: Optional[str],
    determining_policies: Optional[Any],
) -> dict[str, Any]:
    capitalised = "Decision" in doc and "decision" not in doc
    raw_decision = doc.get("Decision") if capitalised else doc.get("decision")
    decision, _category, _recognised, _outcome = _classify(raw_decision)
    # _classify title-cases via the word sets; preserve exact XACML spelling.
    word = _word(raw_decision)
    decision = {
        "permit": PERMIT, "deny": DENY, "indeterminate": INDETERMINATE,
        "notapplicable": NOT_APPLICABLE, "not_applicable": NOT_APPLICABLE,
        "effect_no_match": NOT_APPLICABLE, "no_match": NOT_APPLICABLE,
        "no_rule_matched": NOT_APPLICABLE,
    }.get(word, decision)
    fallback_status = {"code": STATUS_OK, "message": "", "detail": []}
    status = _normalise_status(
        doc.get("Status") if capitalised else doc.get("status"), fallback_status
    )
    if determining_policies is not None:
        determining = _normalise_determining(determining_policies)
        version = _text(policy_version) if policy_version is not None else (
            determining[0]["policy_version"] if determining else ""
        )
    else:
        determining = _normalise_determining(
            doc.get("PolicyIdentifierList") if capitalised else doc.get("determining_policies")
        )
        if policy_version is not None:
            version = _text(policy_version)
        else:
            version = _text(doc.get("policy_version")) or (
                determining[0]["policy_version"] if determining else ""
            )
    obligations = _normalise_obligations(
        doc.get("Obligations") if capitalised else doc.get("obligations"), decision
    )
    advice = _normalise_advice(
        doc.get("AssociatedAdvice") if capitalised else doc.get("advice")
    )
    return {
        "decision": decision,
        # Derived from the (preserved) XACML decision so the two words can
        # never disagree; pre-T-164 documents gain the field here.
        "lokahi_outcome": _XACML_TO_OUTCOME[decision],
        # T-165: derived from that outcome (clamp markers included), so a
        # pre-T-165 document gains the field on re-serialisation exactly
        # like lokahi_outcome, and a clamped Permit stays ``fix``.
        "on_fail": on_fail_for_outcome(
            _XACML_TO_OUTCOME[decision],
            clamped=_canonical_clamped(obligations, advice),
        ),
        "determining_policies": determining,
        "obligations": obligations,
        "advice": advice,
        "status": status,
        "policy_version": version,
    }


def _reasons_from(source: Any) -> list[str]:
    raw = _first(source, _REASON_SPECS)
    reasons: list[str] = []
    if isinstance(raw, (list, tuple)):
        candidates = [_text(r) for r in raw]
    elif _text(raw):
        candidates = [_text(raw)]
    else:
        candidates = []
    for candidate in candidates:
        if candidate and candidate not in reasons:
            reasons.append(candidate)
    return reasons


def _policy_version_from(source: Any, explicit: Optional[str]) -> str:
    if explicit is not None:
        return _text(explicit)
    for key in ("policy_version", "policyVersion"):
        value = _get(source, None, key)
        if _text(value):
            return _text(value)
    # Nested containers (decision_detail / decision entry) may carry it.
    for container in ("decision_detail", "decision", "receipt"):
        value = _get(source, container, "policy_version")
        if _text(value):
            return _text(value)
    if not _is_mapping(source):
        # A DAK PolicyPack-shaped object.
        if _text(getattr(source, "pack_id", "")) and _text(getattr(source, "version", "")):
            return _text(getattr(source, "version"))
    value = _get(source, None, "version")
    return _text(value)


def _synth_determining(source: Any, version: str) -> list[dict[str, Any]]:
    policy_id = _text(_first(source, [
        (None, "policy_id"), (None, "pack_id"),
        ("decision_detail", "policy_id"), ("facts", "pack_id"),
    ]))
    issuer = _text(_first(source, [
        (None, "policy_issuer"), (None, "issuer"), (None, "tenant_id"),
    ]))
    digest = _text(_first(source, [
        (None, "policy_digest"), (None, "policy_sha256"),
    ]))
    node = _text(_get(source, None, "node"))
    if not policy_id:
        if digest and _get(source, None, "decision_detail") is not None:
            policy_id = "lokahi-dak"
        elif _get(source, None, "policy_digest") is not None:
            policy_id = "lokahi-dak"
        elif node:
            policy_id = f"lokahi-manifest:{node}"
        else:
            policy_id = "lokahi"
    if not issuer and node:
        issuer = node
    return [{
        "policy_id": policy_id,
        "policy_version": version,
        "policy_issuer": issuer,
        "policy_digest": digest,
    }]


def decision_to_xacml(
    source: Any,
    *,
    policy_version: Optional[str] = None,
    determining_policies: Optional[Any] = None,
    obligations: Optional[Any] = None,
    advice: Optional[Any] = None,
) -> dict[str, Any]:
    """Serialise one Lokahi decision source into the canonical XACML shape.

    `source` may be any shape listed in the module docstring. The keyword
    arguments override the corresponding derived fields (``None`` means
    derive from the source). The result always carries exactly the keys
    ``decision``, ``lokahi_outcome``, ``on_fail``, ``determining_policies``,
    ``obligations``, ``advice``, ``status`` and ``policy_version``, and
    re-serialising it is a no-op.
    """
    canonical = _canonical_candidate(source)
    if canonical is not None:
        result = _from_canonical(
            canonical, policy_version=policy_version,
            determining_policies=determining_policies,
        )
        if obligations is not None:
            result["obligations"] = _normalise_obligations(obligations, result["decision"])
        if advice is not None:
            result["advice"] = _normalise_advice(advice)
        return result

    if isinstance(source, (str, bool)):
        raw_verdict: Any = source
    else:
        # A verdict value is a word or a bool; container hits that are
        # mappings/objects (an evidence bundle's "decision" entry, an
        # EvaluationResult's "decision" object) are not verdicts -- the
        # search continues into them and into later specs.
        raw_verdict = None
        for container, key in _VERDICT_SPECS:
            candidate = _get(source, container, key)
            if isinstance(candidate, (str, bool)) and candidate != "":
                raw_verdict = candidate
                break
        if raw_verdict is None:
            # Cerbos-style result: {"effect": "EFFECT_NO_MATCH"}. Only a
            # no-match word is accepted from ``effect`` -- an allow/deny
            # rule's effect field is not a decision verdict and must not be
            # promoted into one here.
            effect_candidate = _get(source, None, "effect")
            if isinstance(effect_candidate, str) and _word(effect_candidate) in _NOT_APPLICABLE_WORDS:
                raw_verdict = effect_candidate
        if raw_verdict is None and not _is_mapping(source):
            # Bare allowed-flag objects with no verdict word: a True is a
            # permit, a False without a verdict is indeterminate (we cannot
            # tell a deny from an escalation), never a guess.
            allowed = getattr(source, "allowed", None)
            if allowed is True:
                raw_verdict = PERMIT
    # Reasons first: they refine a deny-shaped verdict into FORBIDDEN
    # (a rule said no) vs REFUSED/Indeterminate (permission could not be
    # established) -- the T-164 separation this module exists to preserve.
    reasons = _reasons_from(source)
    decision, category, recognised, outcome = _classify(raw_verdict, reasons)
    clamped = category == "clamped"
    original = raw_verdict if isinstance(raw_verdict, str) and raw_verdict.strip() else ""
    version = _policy_version_from(source, policy_version)

    if determining_policies is not None:
        determining = _normalise_determining(determining_policies, fallback_version=version)
    else:
        carried = _first(source, [
            (None, "determining_policies"), (None, "PolicyIdentifierList"),
            (None, "policy_identifiers"),
        ])
        if carried is not None:
            determining = _normalise_determining(carried, fallback_version=version)
        elif decision == NOT_APPLICABLE:
            determining = []
        elif decision == INDETERMINATE and not recognised:
            determining = []
        else:
            determining = _synth_determining(source, version)

    raw_obligations = obligations if obligations is not None else _first(source, _OBLIGATION_SPECS)
    normalised_obligations = _normalise_obligations(raw_obligations, decision)
    # T-165: derived from the outcome by the one classifier, so this word
    # can never disagree with lokahi_outcome above; a clamp carried only as
    # a bounded obligation (no clamped verdict word) is ``fix`` too, and
    # earns the same lokahi_clamped advice marker a clamped verdict gets.
    on_fail_action = on_fail_for_verdict(
        raw_verdict, reasons, obligations=raw_obligations)
    clamped = clamped or on_fail_action == ON_FAIL_FIX
    suppressed: list[dict[str, Any]] = []
    if decision in (PERMIT, DENY):
        final_obligations = normalised_obligations
    else:
        # XACML carries obligations only on Permit/Deny; demote, never drop.
        final_obligations = []
        suppressed = normalised_obligations

    if advice is not None:
        final_advice = _normalise_advice(advice)
    else:
        assignments: list[dict[str, Any]] = []
        if original:
            assignments.append({"attribute_id": "lokahi_verdict", "value": original})
        assignments.extend({"attribute_id": "reason", "value": r} for r in reasons)
        if clamped:
            assignments.append({"attribute_id": "lokahi_clamped", "value": True})
        triggers_raw = _first(source, [
            (None, "monitor_triggers"), ("decision_detail", "monitor_triggers"),
        ])
        if isinstance(triggers_raw, (list, tuple)):
            assignments.extend(
                {"attribute_id": "monitor_trigger", "value": _text(t)}
                for t in triggers_raw if _text(t)
            )
        approval_status = _text(_first(source, [
            (None, "approval_status"), ("decision_detail", "approval_status"),
        ]))
        if approval_status and approval_status != "not_requested":
            assignments.append({"attribute_id": "approval_status", "value": approval_status})
        final_advice = (
            [{"id": "lokahi:decision-reasons", "attribute_assignments": assignments}]
            if assignments else []
        )
    if suppressed:
        final_advice = list(final_advice) + [{
            "id": "lokahi:suppressed-obligations",
            "attribute_assignments": [
                {"attribute_id": "obligation", "value": o["id"]} for o in suppressed
            ],
        }]

    return {
        "decision": decision,
        "lokahi_outcome": outcome,
        "on_fail": on_fail_action,
        "determining_policies": determining,
        "obligations": final_obligations,
        "advice": final_advice,
        "status": _status_for(category, reasons, original),
        "policy_version": version,
    }


# Friendly aliases: the receipt-facing and response-facing spellings.
to_xacml_response = decision_to_xacml
receipt_to_xacml = decision_to_xacml
