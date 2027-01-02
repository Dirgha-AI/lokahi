# -*- coding: utf-8 -*-
"""Lokahi v1.3.4 reference core (with Kinetic Ahimsa physical-envelope interlocks
and stateful Ledger sliding-window exception tracking).

Three pieces, in the order a request moves through them:

    manifest  who a node is, what digital/physical bounds it permits, and (v0.1.3)
              a per-tool policy saying what each tool may read, where it stores
              data, and whether it is irreversible
    evaluate  the pre-flight decision on one proposed action (15 ordered rules)
    ledger    an append-only, tamper-evident record of that decision

Design constraints, stated because they are the design:

1. Fails closed. A manifest that cannot be read, verified or dated is a denial,
   and so is a missing verification key.
2. Enumerates permission. A feature not listed is not permitted; a physical
   trajectory exceeding declared force, torque, velocity, or workspace bounds is denied.
3. Counts operators, not agents. A quorum of twelve agents run by one operator
   is one signature.
4. Silence denies (The Ahimsa Timeout Rule — Rule 14). A pending signature that
   times out resolves strictly to `non_response` denial (and safe mechanical hold
   in physical robotics).
5. Operators cannot approve or sit on their own requests, regardless of which
   node executes them, and emergency declarants cannot vote on their own scope.
6. Suspension quorum (Rule 13): two or more distinct, non-conflicted dissenting
   operators immediately freeze the action (`suspended_by_ring`), and cannot be
   masked by a requester injecting a conflicted vote.
7. Rate-capped emergency exceptions (Rule 8): emergency declarations exceeding the
   manifest's sliding-window `safety_critical` cap (via `exceptions_used` or
   stateful `Ledger` history) fail closed (`exception_rate_exceeded`).
8. Votes are bound to one action (v0.1.3). By default a consent only counts if it
   carries the digest of the exact (manifest, action, round) it approves.
9. Outcomes are four-valued (T-164). Every decision also classifies as ALLOW /
   FORBIDDEN (a policy said no) / REFUSED (permission could not be established;
   fail closed) / NOT_APPLICABLE (no rule matched), following XACML 3.0's
   Permit / Deny / Indeterminate / NotApplicable. The legacy verdict words are
   unchanged; ``outcome_for_verdict`` derives the rest from verdict + reasons.
10. Indeterminate and not-applicable are first-class verdicts (T-252), not just
    classifier outputs: ``evaluate_rules`` returns ``not_applicable`` when no
    rule matches and ``indeterminate`` (fail closed) when a rule errors or a
    needed attribute is missing, and ``evaluate`` converts any evaluation
    error into ``indeterminate`` instead of raising. A rule may also emit a
    bounded clamp obligation (``BoundedObligation``: limit / consumed /
    remaining) that the decision carries.
11. Failures name their handling (T-165). Every decision also carries an
    additive ``on_fail`` action in Guardrails AI's vocabulary -- what a
    caller/PEP does instead of executing the action as proposed -- derived
    from the outcome by ``on_fail_for_verdict`` so the two can never
    disagree. Unrecognised verdicts/outcomes map to the most restrictive
    action (``exception``), never ``noop``.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import time
from dataclasses import dataclass, field, replace
from decimal import Decimal
from typing import Any, Callable, Iterable, Mapping, Sequence

__version__ = "1.3.4"

COMPLIANT = "compliant"
ESCALATE = "escalate"
FORBIDDEN = "forbidden"
# T-252: the two remaining XACML states as first-class *verdict* words, so the
# engine can return them directly instead of only deriving them in the T-164
# classifier. ``indeterminate`` (a rule/attribute error or a missing attribute;
# the gate fails closed) classifies as outcome REFUSED, and ``not_applicable``
# (no rule matched) as outcome NOT_APPLICABLE -- see ``outcome_for_verdict``.
INDETERMINATE = "indeterminate"
NOT_APPLICABLE = "not_applicable"

# --------------------------------------------------------------------------
# Outcome vocabulary (T-164)
# --------------------------------------------------------------------------
# The legacy verdict words above (``compliant`` / ``escalate`` / ``forbidden``)
# stay exactly as they are: ledger entries, receipts and every consumer built
# on them keep working unchanged. The *outcome* is an additive classification
# of the same decision in Lokahi's own four-valued vocabulary:
#
#     ALLOW            permission was established (legacy: compliant, clamped)
#     FORBIDDEN        a policy said no (an applicable rule denied the call)
#     REFUSED          permission could not be established -- error, unknown
#                      or unmeasurable input, an escalation still pending, or
#                      no established policy to apply -- and the gate failed
#                      closed. A refusal is not a policy denial: nobody said
#                      no, the gate could not say yes.
#     NOT_APPLICABLE   no rule matched / no policy decision was made
#                      (legacy: passthrough)
#
# This is not a new invention. It is XACML 3.0's four-valued response
# (Permit / Deny / Indeterminate / NotApplicable) in Lokahi's words, with
# Indeterminate -- the PDP could not determine an answer, e.g. because of a
# processing error or a missing attribute -- renamed REFUSED because in this
# gate every Indeterminate is acted on as a refusal: the call does not go
# through. Deny maps to FORBIDDEN, Permit to ALLOW and NotApplicable stays
# NOT_APPLICABLE. AuthzForce, the surviving open-source XACML implementation
# (GPL-3.0, interop only), keeps that vocabulary alive; we revive the words,
# not the code. See ``lokahi_xacml`` for the wire mapping and
# ``outcome_for_verdict`` for the classification rules.
OUTCOME_ALLOW = "ALLOW"
OUTCOME_FORBIDDEN = "FORBIDDEN"
OUTCOME_REFUSED = "REFUSED"
OUTCOME_NOT_APPLICABLE = "NOT_APPLICABLE"
OUTCOMES = (OUTCOME_ALLOW, OUTCOME_FORBIDDEN, OUTCOME_REFUSED, OUTCOME_NOT_APPLICABLE)

#: The receipt-profile reason code (T-173) for "permission could not be
#: established because a required input could not be measured" -- an unknown
#: fact, an unmeasurable schema/amount/history/time. It is a named code, not
#: a free-form string: a DENY (a policy said no) and a REFUSED-from-
#: unmeasurable-input must never be indistinguishable on a receipt merely
#: because both travelled under a legacy refuse-shaped word. Emitters that
#: fail closed on unmeasurable input carry this code in their reason list
#: (alongside any more specific detail reasons); it classifies REFUSED.
INPUT_UNMEASURABLE = "input_unmeasurable"

_ALLOW_WORDS = frozenset({
    "compliant", "allow", "allowed", "permit", "permitted", "pass",
    "clamped", "clamp", "clamped_allowed", "compliant_clamped", "clamped_permit",
})
_NOT_APPLICABLE_WORDS = frozenset({
    "passthrough", "pass_through", "not_applicable", "notapplicable",
    "no_policy_matched", "na",
    # Cerbos's EFFECT_NO_MATCH (and its shorter spellings): no policy rule
    # matched the request, so no policy decision was made -- the same
    # "denied because nothing matched" outcome as XACML's NotApplicable.
    "effect_no_match", "no_match", "no_rule_matched",
})
_ESCALATE_WORDS = frozenset({"escalate", "escalated", "pending"})
# The indeterminate family is unambiguous: whatever the reasons say, these
# words mean the decision could not be made. Only the DAK-era ``refuse`` /
# ``refused`` words are ambiguous (a step-1 REFUSE and a deny-list REFUSE
# share the word), so only they are refined by their reasons.
_INDETERMINATE_WORDS = frozenset({"indeterminate", "unmeasurable", "unknown", "error"})
_REFUSE_WORDS = frozenset({"refuse", "refused"})
_FORBIDDEN_WORDS = frozenset({
    "forbidden", "forbid", "deny", "denied", "block", "blocked",
    "reject", "rejected",
})

# Reason bases (text before the first ":") that mean permission could not be
# established, whatever the legacy verdict word says. These are the reasons
# the collapse used to hide inside ``forbidden``: no established policy to
# apply (unsigned/unverifiable/expired manifest, unreadable sequence
# section), no bound that could be checked (physical action, unmetered
# sequence amount/history/time), consent or approval not established
# (silence is not consent, an escalation is not permission), and unmeasured
# inputs (the DAK step-1 and monitor vocabulary lives here too).
_REFUSED_REASON_BASES = frozenset({
    "unsigned_manifest", "unverifiable_manifest", "expired_manifest",
    "invalid_sequence_policy", "physical_without_envelope",
    "non_response", "insufficient_disjoint_consent",
    "args_schema_unknown", "args_schema_invalid", "unknown_fact",
    INPUT_UNMEASURABLE,
    "money_approval_not_verified", "write_irreversible_approval_not_verified",
    "provenance_none_for_non_read_tool",
    "policy_bundle_expired", "approval_expired", "approval_expired_at_execution",
    "secure_state_active",
    "missing_attribute",
})


def _is_refused_reason(reason: Any) -> bool:
    if not isinstance(reason, str):
        return False
    text = reason.strip().lower()
    if not text:
        return False
    if text.split(":", 1)[0] in _REFUSED_REASON_BASES:
        return True
    # sequence_amount_unmeasurable:<arg> and friends: the amount, history or
    # clock the budget needed could not be measured at all.
    return "_unmeasurable" in text


def _reason_list(reasons: Any) -> list:
    if reasons is None:
        return []
    if isinstance(reasons, str):
        return [reasons] if reasons else []
    if isinstance(reasons, (list, tuple)):
        return list(reasons)
    return [reasons]


def outcome_for_verdict(verdict: Any, reasons: Any = ()) -> str:
    """Classify a legacy verdict (plus its reasons) into the outcome vocabulary.

    Pure and fail-closed: anything missing, unrecognised or non-string is
    REFUSED, never ALLOW. Classification is reason-aware because the legacy
    words collapse three different situations into one:

    * a deny-shaped verdict (``forbidden``, ``deny``, DAK ``REFUSE`` ...) with
      a could-not-establish reason (see ``_REFUSED_REASON_BASES``) is REFUSED,
      not FORBIDDEN -- e.g. an unsigned manifest never said no to the action;
      there was no established policy to apply;
    * a deny-shaped verdict with a concrete deny reason (a deny-list hit, a
      cap exceeded, a barred target) is FORBIDDEN -- a rule matched and said no;
    * a bare ``refuse``/``refused`` with no reasons at all is REFUSED: the
      word alone cannot tell a denial from an unable-to-decide, and the
      unable-to-decide reading is the fail-closed one;
    * the refused-reason refinement applies *before* any allow-shaped verdict
      (including a bare ``True``): an allow-shaped verdict carrying a
      could-not-establish reason (``unsigned_manifest``,
      ``input_unmeasurable``, ``missing_attribute:*`` ...) is REFUSED, never
      ALLOW -- reasons only ever refine toward restrictiveness;
    * ``escalate``/``pending`` is REFUSED (permission not yet established);
      the legacy verdict keeps saying ``escalate`` so callers can still tell
      "held for approval" from "failed closed for good";
    * ``passthrough`` and friends are NOT_APPLICABLE: no policy decision was
      made for this call. This includes Cerbos's ``EFFECT_NO_MATCH`` -- "no
      rule matched", distinct from a rule that said no (FORBIDDEN) and from
      permission that could not be established (REFUSED). NOT_APPLICABLE is
      not ALLOW -- see ``lokahi_ops`` and the AuthZEN adapter, which both
      refuse to render it as permission;
    * clamped verdicts are ALLOW (permission established at a reduced
      amount); the legacy verdict word keeps the clamp visible.

    A bare bool keeps its legacy reading (``True`` permission, ``False`` a
    PDP denial) unless its reasons say permission could not be established.
    """
    reason_list = _reason_list(reasons)
    refused_reason = any(_is_refused_reason(r) for r in reason_list)
    if refused_reason:
        # A could-not-establish reason overrides every verdict shape,
        # allow-shaped ones included: permission was not established, so
        # the outcome is REFUSED (on-fail ``exception``), never ALLOW/noop.
        return OUTCOME_REFUSED
    if isinstance(verdict, bool):
        if verdict:
            return OUTCOME_ALLOW
        return OUTCOME_REFUSED if refused_reason else OUTCOME_FORBIDDEN
    if not isinstance(verdict, str):
        return OUTCOME_REFUSED
    word = verdict.strip().lower().replace("-", "_").replace(" ", "_")
    if not word:
        return OUTCOME_REFUSED
    if word in _ALLOW_WORDS:
        return OUTCOME_ALLOW
    if word in _NOT_APPLICABLE_WORDS:
        return OUTCOME_NOT_APPLICABLE
    if word in _ESCALATE_WORDS:
        return OUTCOME_REFUSED
    if word in _FORBIDDEN_WORDS:
        return OUTCOME_REFUSED if refused_reason else OUTCOME_FORBIDDEN
    if word in _INDETERMINATE_WORDS:
        return OUTCOME_REFUSED
    if word in _REFUSE_WORDS:
        if refused_reason:
            return OUTCOME_REFUSED
        # A concrete, non-refusal reason (deny-list, cap exceeded, egress
        # residency denied ...) means a rule fired: that is FORBIDDEN. No
        # reasons at all keeps the fail-closed REFUSED reading.
        return OUTCOME_FORBIDDEN if reason_list else OUTCOME_REFUSED
    return OUTCOME_REFUSED

# --------------------------------------------------------------------------
# Guardrails-style on-failure action (T-165)
# --------------------------------------------------------------------------
# Prior art: Guardrails AI validators take an ``on_fail`` action saying what
# to do when validation fails -- reask the model, repair the value (fix),
# drop it (filter), withhold it (refrain), pass it through (noop), abort
# loudly (exception), fix-then-reask (fix_reask), or call a handler
# (custom): the ``OnFail`` enum in guardrails/types/on_fail.py, documented
# at guardrailsai.com/docs/concepts/validator_on_fail_actions. The scan
# behind T-165 called that the best refusal vocabulary found anywhere, so
# Lokahi adopts those words instead of inventing new ones.
#
# Adoption is deliberately partial. We emit four of the eight actions,
# mapped from the T-164 outcome (plus the clamp marker) so this field can
# never disagree with ``outcome``:
#
#     ALLOW (plain)     noop        nothing failed; execute as proposed
#     ALLOW (clamped)   fix         execute the deterministically reduced
#                                   value (clamped verdict or bounded
#                                   obligation), never the proposed one
#     FORBIDDEN         filter      a policy said no: drop this action
#                                   (siblings in a batch are unaffected)
#     REFUSED           exception   permission could not be established:
#                                   abort loudly; the caller must branch,
#                                   never proceed on an unmeasurable,
#                                   unverifiable or pending basis
#     NOT_APPLICABLE    noop        no rule matched; no failure occurred
#                                   and no decision was made (noop here is
#                                   NOT permission -- see ``outcome``)
#
# ``refrain`` is recognised but never emitted: withholding output and
# continuing is Guardrails' answer for unsafe generated text, while a
# gate's REFUSED must stop the caller's execution path -- Guardrails' own
# docs recommend the exception-based approach for exactly this routing
# flexibility. ``reask``/``fix_reask`` are never emitted: a security gate
# does not ask the model to retry a refused action. ``custom`` is never
# emitted: no callables in a deterministic, auditable decision.
#
# Fail closed: anything unrecognised -- a verdict word outside the known
# sets (which ``outcome_for_verdict`` already sends to REFUSED), an outcome
# string that is not one of the four, a non-string -- maps to ``exception``,
# the most restrictive action, never ``noop``. Reasons refine only toward
# restrictiveness: the T-164 refused-reason refinement turns a FORBIDDEN
# (``filter``) into a REFUSED (``exception``); no reason can soften
# ``exception``/``filter`` into ``noop``/``fix``.
ON_FAIL_REASK = "reask"
ON_FAIL_FIX = "fix"
ON_FAIL_FILTER = "filter"
ON_FAIL_REFRAIN = "refrain"
ON_FAIL_NOOP = "noop"
ON_FAIL_EXCEPTION = "exception"
ON_FAIL_FIX_REASK = "fix_reask"
ON_FAIL_CUSTOM = "custom"
# Guardrails AI's full OnFail set, in its enum order. Lokahi recognises all
# eight words; it only ever emits the four in ON_FAIL_EMITTED.
ON_FAIL_ACTIONS = (
    ON_FAIL_REASK, ON_FAIL_FIX, ON_FAIL_FILTER, ON_FAIL_REFRAIN,
    ON_FAIL_NOOP, ON_FAIL_EXCEPTION, ON_FAIL_FIX_REASK, ON_FAIL_CUSTOM,
)
ON_FAIL_EMITTED = (ON_FAIL_NOOP, ON_FAIL_FIX, ON_FAIL_FILTER, ON_FAIL_EXCEPTION)

# The clamped subset of _ALLOW_WORDS (kept identical to
# lokahi_xacml._CLAMPED_WORDS): permission established at a reduced amount.
_CLAMPED_WORDS = frozenset({
    "clamped", "clamp", "clamped_allowed", "compliant_clamped", "clamped_permit",
})

_ON_FAIL_BY_OUTCOME = {
    OUTCOME_ALLOW: ON_FAIL_NOOP,
    OUTCOME_FORBIDDEN: ON_FAIL_FILTER,
    OUTCOME_REFUSED: ON_FAIL_EXCEPTION,
    OUTCOME_NOT_APPLICABLE: ON_FAIL_NOOP,
}


def _is_clamped(verdict: Any, reasons: Any = (), obligations: Any = ()) -> bool:
    """True when permission was established at a reduced amount: a clamped
    verdict word, the engine's ``clamped_to_bound`` reason, or a bounded
    clamp obligation (a ``BoundedObligation`` or its dict form, recognised
    by its limit/consumed bounds)."""
    if isinstance(verdict, str) and (
        verdict.strip().lower().replace("-", "_").replace(" ", "_") in _CLAMPED_WORDS
    ):
        return True
    for reason in _reason_list(reasons):
        if isinstance(reason, str) and (
            reason.strip().lower().split(":", 1)[0] == "clamped_to_bound"
        ):
            return True
    if obligations is None:
        items: tuple = ()
    elif isinstance(obligations, Mapping) or (
        getattr(obligations, "limit", None) is not None
        and getattr(obligations, "consumed", None) is not None
    ):
        items = (obligations,)
    else:
        try:
            items = tuple(obligations)
        except TypeError:
            items = (obligations,)
    for obligation in items:
        if isinstance(obligation, Mapping) and "limit" in obligation:
            return True
        if (
            getattr(obligation, "limit", None) is not None
            and getattr(obligation, "consumed", None) is not None
        ):
            return True
    return False


def on_fail_for_outcome(outcome: Any, clamped: bool = False) -> str:
    """Map one T-164 outcome to its Guardrails-style on-failure action.

    ``clamped`` marks an ALLOW established at a reduced amount (``fix``).
    Anything that is not one of the four known outcomes -- None, empty,
    non-string, an invented word -- is ``exception``, the most restrictive
    action, never ``noop``.
    """
    if not isinstance(outcome, str):
        return ON_FAIL_EXCEPTION
    word = outcome.strip().upper()
    action = _ON_FAIL_BY_OUTCOME.get(word)
    if action is None:
        return ON_FAIL_EXCEPTION
    if word == OUTCOME_ALLOW and clamped:
        return ON_FAIL_FIX
    return action


def on_fail_for_verdict(
    verdict: Any, reasons: Any = (), obligations: Any = ()
) -> str:
    """Map a legacy verdict (plus reasons/obligations) to its on-failure
    action, mirroring ``outcome_for_verdict``: the action is derived from
    the outcome, so the two fields can never disagree, and an unrecognised
    verdict -- REFUSED by the classifier -- lands on ``exception``.
    """
    return on_fail_for_outcome(
        outcome_for_verdict(verdict, reasons),
        clamped=_is_clamped(verdict, reasons, obligations),
    )


# A quorum is met by distinct operators with disjoint control.
QUORUM = 3
SUSPENSION_QUORUM = 2


# --------------------------------------------------------------------------
# canonical form and signing
# --------------------------------------------------------------------------

def canonical(obj: dict) -> bytes:
    """Deterministic bytes for signing (RFC 8785 JCS compatible subset).

    Canon version 1. Sorted keys, stripped whitespace, UTF-8, but floats use
    Python's repr, which is not what RFC 8785 mandates (`1.0` where JCS says
    `1`, `1e-07` where JCS says `1e-7`). Every chain written before v1.3.1 is
    version 1 and still verifies. Use `canonical_jcs` for anything a verifier
    outside Python must reproduce.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                      allow_nan=False).encode("utf-8")


CANON_PY = 1
CANON_JCS = 2
CANON_VERSIONS = (CANON_PY, CANON_JCS)


def _jcs_number(value: float) -> str:
    """Serialize a float exactly as ECMAScript Number::toString does (RFC 8785 §3.2.2.3).

    This is the whole reason version 2 exists: a manifest full of newton-metres
    and a receipt full of millisecond percentiles has to hash to the same bytes
    in Python, Rust and JavaScript, or an offline verifier reports tampering on
    an untouched episode.
    """
    if not math.isfinite(value):
        raise ValueError("RFC 8785 forbids NaN and Infinity")
    if value == 0.0:
        return "0"
    negative = value < 0
    _sign, digit_tuple, exponent = Decimal(repr(abs(float(value)))).as_tuple()
    digits = list(digit_tuple)
    while len(digits) > 1 and digits[-1] == 0:
        digits.pop()
        exponent += 1
    text = "".join(str(d) for d in digits)
    k = len(digits)
    n = k + exponent
    if k <= n <= 21:
        rendered = text + "0" * (n - k)
    elif 0 < n <= 21:
        rendered = text[:n] + "." + text[n:]
    elif -6 < n <= 0:
        rendered = "0." + "0" * (-n) + text
    else:
        exp = n - 1
        mantissa = text if k == 1 else text[0] + "." + text[1:]
        rendered = mantissa + "e" + ("+" if exp >= 0 else "-") + str(abs(exp))
    return "-" + rendered if negative else rendered


def _jcs_write(value: object, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, str):
        out.append(json.dumps(value, ensure_ascii=False))
    elif isinstance(value, int):
        out.append(str(value))
    elif isinstance(value, float):
        out.append(_jcs_number(value))
    elif isinstance(value, dict):
        out.append("{")
        for index, key in enumerate(sorted(value)):
            if not isinstance(key, str):
                raise TypeError("JCS object keys must be strings")
            if index:
                out.append(",")
            out.append(json.dumps(key, ensure_ascii=False))
            out.append(":")
            _jcs_write(value[key], out)
        out.append("}")
    elif isinstance(value, (list, tuple)):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _jcs_write(item, out)
        out.append("]")
    else:
        raise TypeError(f"JCS cannot serialize {type(value).__name__}")


def canonical_jcs(obj: object) -> bytes:
    """Deterministic bytes per RFC 8785 (canon version 2), reproducible outside Python."""
    out: list[str] = []
    _jcs_write(obj, out)
    return "".join(out).encode("utf-8")


def digest(canon_version: int, obj: dict) -> str:
    """SHA-256 of `obj` under a named canonical version. Unknown versions fail closed."""
    if canon_version == CANON_PY:
        payload = canonical(obj)
    elif canon_version == CANON_JCS:
        payload = canonical_jcs(obj)
    else:
        raise ValueError(f"unknown canonical version: {canon_version}")
    return hashlib.sha256(payload).hexdigest()


class Signer:
    """Manifest and approval signer/verifier.

    v0.1.4 uses HMAC-SHA256 as a zero-dependency stand-in. Whoever verifies also
    holds the secret, so this does not stop a verifier from forging signatures.
    Public-key signatures (Ed25519) are the next milestone; nothing in this module
    implements them yet.
    """

    def __init__(self, key: bytes):
        if len(key) < 16:
            raise ValueError("key too short")
        self._key = key

    def sign(self, payload: bytes) -> str:
        return hmac.new(self._key, payload, hashlib.sha256).hexdigest()

    def verify(self, payload: bytes, signature: str) -> bool:
        if not isinstance(signature, str) or len(signature) != 64 or not signature.isascii():
            return False
        return hmac.compare_digest(self.sign(payload), signature)


def _parse_time(value: str) -> float:
    """Accept 2028-03-01T00:00:00Z or an ISO string with offset. Reject junk or naive strings."""
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    import datetime as _dt
    dt = _dt.datetime.fromisoformat(value)
    if dt.tzinfo is None:
        raise ValueError("timestamp must include timezone")
    return dt.timestamp()


def load_key(path: str) -> bytes:
    """Read a signing/verification key from a file (surrounding whitespace ignored)."""
    with open(path, "rb") as f:
        key = f.read().strip()
    if len(key) < 16:
        raise ValueError(f"key in {path} is too short (need at least 16 bytes)")
    return key


# --------------------------------------------------------------------------
# manifest
# --------------------------------------------------------------------------

TOOL_CLASSES = ("read", "write", "irreversible")
_TOOL_POLICY_KEYS = {"class", "args", "stores_in", "jurisdiction", "population_affecting", "physical"}


def validate_tool_policy(tools: dict) -> None:
    """Raise ValueError unless `tools` is a well-formed per-tool policy table.

    Each entry: {"class": "read"|"write"|"irreversible",
                 "args": {argument_name: feature_name_or_null, ...},
                 optional "stores_in": [...], "jurisdiction": str,
                 "population_affecting": bool, "physical": bool}
    """
    if not isinstance(tools, dict) or not tools:
        raise ValueError("tool policy must be a non-empty object")
    for name, policy in tools.items():
        if not isinstance(name, str) or not name:
            raise ValueError("tool names must be non-empty strings")
        if not isinstance(policy, dict):
            raise ValueError(f"tool policy for {name!r} must be an object")
        unknown = set(policy) - _TOOL_POLICY_KEYS
        if unknown:
            raise ValueError(f"tool policy for {name!r} has unknown keys: {','.join(sorted(unknown))}")
        if policy.get("class") not in TOOL_CLASSES:
            raise ValueError(f"tool policy for {name!r} needs class read, write or irreversible")
        args = policy.get("args")
        if not isinstance(args, dict):
            raise ValueError(f"tool policy for {name!r} needs an args object (may be empty)")
        for arg, feature in args.items():
            if not isinstance(arg, str) or not arg or not (feature is None or isinstance(feature, str)):
                raise ValueError(f"tool policy for {name!r}: args map argument names to a feature name or null")
        if "stores_in" in policy and not (
            isinstance(policy["stores_in"], list) and all(isinstance(x, str) for x in policy["stores_in"])
        ):
            raise ValueError(f"tool policy for {name!r}: stores_in must be a list of strings")
        if "jurisdiction" in policy and not isinstance(policy["jurisdiction"], str):
            raise ValueError(f"tool policy for {name!r}: jurisdiction must be a string")
        for flag in ("population_affecting", "physical"):
            if flag in policy and not isinstance(policy[flag], bool):
                raise ValueError(f"tool policy for {name!r}: {flag} must be true or false")


def _normalize_tools(tools: dict) -> dict:
    out = {}
    for name in sorted(tools):
        policy = dict(tools[name])
        if isinstance(policy.get("stores_in"), list):
            policy["stores_in"] = sorted(policy["stores_in"])
        if isinstance(policy.get("args"), dict):
            policy["args"] = dict(sorted(policy["args"].items()))
        out[name] = dict(sorted(policy.items()))
    return out


def _normalize_sequence(sequence: dict) -> dict:
    """Canonical form for the signed sequence budget.

    Top-level keys sort; the `tools` list sorts by name so two manifests that
    mean the same thing hash to the same bytes. Nested numbers are left as
    written; they are already JSON scalars and the canonicaliser handles them.
    """
    out = dict(sorted(sequence.items()))
    if isinstance(out.get("tools"), (list, tuple)):
        out["tools"] = sorted(str(tool) for tool in out["tools"])
    return out


def _optional_int(value: Any, name: str) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except (ValueError, TypeError, OverflowError) as exc:
        raise ValueError(f"{name} must be an integer: {exc}") from exc


@dataclass
class Manifest:
    node: str
    informational: list[str]           # features this node permits
    forbidden_targets: list[str]       # optimisation targets barred outright
    jurisdiction: str                  # e.g. IN-DL
    residency: list[str]               # where data may be stored
    exceptions: dict                   # {"safety_critical": 3, "window_hours": 24}
    expires: str                       # ISO 8601
    steward: str                       # survives the principal
    signature: str = ""
    physical_envelope: dict | None = None  # Optional RFC 8785 physical robotics bounds
    tools: dict | None = None          # v0.1.3: per-tool policy table (see validate_tool_policy)
    approval_window_seconds: int | None = None  # v0.1.3: how long an approval round stays open
    consent_threshold: dict | None = None  # v1.0: {"m": 2, "n": 3} per-manifest consent threshold
    physical_vla: dict | None = None  # v1.4: VLA gate bounds (see lokahi.vla.physical_manifest)
    sequence: dict | None = None       # v1.4: signed sliding-window budget (see lokahi_temporal)

    REQUIRED = (
        "node",
        "informational",
        "forbidden_targets",
        "jurisdiction",
        "residency",
        "exceptions",
        "expires",
        "steward",
    )

    def to_dict(self) -> dict:
        d = {
            "node": self.node,
            "informational": sorted(self.informational),
            "forbidden_targets": sorted(self.forbidden_targets),
            "jurisdiction": self.jurisdiction,
            "residency": sorted(self.residency),
            "exceptions": dict(sorted(self.exceptions.items())),
            "expires": self.expires,
            "steward": self.steward,
        }
        if self.physical_envelope is not None:
            d["physical_envelope"] = dict(sorted(self.physical_envelope.items()))
        # Optional v0.1.3 fields are only present when set, so v0.1.x manifests
        # keep exactly the same canonical bytes and their signatures still verify.
        if self.tools is not None:
            d["tools"] = _normalize_tools(self.tools)
        if self.approval_window_seconds is not None:
            d["approval_window_seconds"] = int(self.approval_window_seconds)
        # v1.0: consent_threshold is only present when set, so v0.1.x manifests
        # keep exactly the same canonical bytes and their signatures still verify.
        if self.consent_threshold is not None:
            d["consent_threshold"] = dict(sorted(self.consent_threshold.items()))
        # v1.4: the VLA gate's bounds are signed with the manifest. Without this
        # the gate would read limits that Manifest.sign() never covered, which
        # makes a signed manifest a suggestion rather than a bound.
        if self.physical_vla is not None:
            d["physical_vla"] = dict(sorted(self.physical_vla.items()))
        # v1.4: the stateful sequence budget is signed with the manifest for the
        # same reason as the VLA bounds: a limit the signature never covered is
        # a suggestion, not a bound. Only present when set, so older manifests
        # keep their exact canonical bytes.
        if self.sequence is not None:
            d["sequence"] = _normalize_sequence(self.sequence)
        return d

    def sign(self, signer: Signer) -> "Manifest":
        self.signature = signer.sign(canonical(self.to_dict()))
        return self

    def verify(self, signer: Signer) -> bool:
        try:
            payload = canonical(self.to_dict())
        except (ValueError, TypeError, KeyError, AttributeError):
            return False
        return signer.verify(payload, self.signature)

    def expired(self, now: float | None = None) -> bool:
        try:
            return _parse_time(self.expires) <= (now if now is not None else time.time())
        except Exception:
            return True  # an unreadable expiry is an expired manifest

    @classmethod
    def from_dict(cls, data: dict) -> "Manifest":
        missing = [k for k in cls.REQUIRED if k not in data]
        if missing:
            raise ValueError(f"manifest missing fields: {','.join(missing)}")
        return cls(
            node=str(data["node"]),
            informational=[str(x) for x in data["informational"]],
            forbidden_targets=[str(x) for x in data["forbidden_targets"]],
            jurisdiction=str(data["jurisdiction"]),
            residency=[str(x) for x in data["residency"]],
            exceptions=dict(data["exceptions"]),
            expires=str(data["expires"]),
            steward=str(data["steward"]),
            signature=str(data.get("signature", "")),
            physical_envelope=dict(data["physical_envelope"]) if "physical_envelope" in data and data["physical_envelope"] is not None else None,
            tools=dict(data["tools"]) if data.get("tools") is not None else None,
            approval_window_seconds=_optional_int(data.get("approval_window_seconds"), "approval_window_seconds"),
            consent_threshold=(
                dict(data["consent_threshold"]) if data.get("consent_threshold") is not None else None
            ),
            physical_vla=(
                dict(data["physical_vla"]) if data.get("physical_vla") is not None else None
            ),
            sequence=(
                dict(data["sequence"]) if data.get("sequence") is not None else None
            ),
        )


# --------------------------------------------------------------------------
# action and consent
# --------------------------------------------------------------------------

@dataclass
class Action:
    requester: str                     # node identifier making the call
    tool: str
    features: list[str]                # features the action would read
    jurisdiction: str                  # where the action takes effect
    requester_operator: str = ""       # human or org controlling the requesting node
    purpose: str = ""
    reversible: bool = True
    population_affecting: bool = False
    stores_in: list[str] = field(default_factory=list)
    declared_by: str | None = None     # set when the requester declares an emergency
    exceptions_used: int = 0           # emergency calls already consumed in current window
    physical_params: dict | None = None  # Optional embodied robotics trajectory parameters
    principal: str | None = None       # verified principal id (WP-A1); absent on legacy actions


@dataclass
class Consent:
    operator: str                      # a human or organisation with control
    node: str
    agents: int = 1                    # how many agents that operator runs
    decision: str = "pending"          # yes | no | pending
    bound_action_digest: str = ""      # optional SHA-256 digest binding vote to (manifest, action)
    approval_nonce: str = ""           # v1.4: approval nonce, for ledger-level single use


def compute_action_digest(manifest: Manifest, action: Action, round_nonce: str = "") -> str:
    """Compute a deterministic SHA-256 digest binding a Consent vote to a specific (Manifest, Action, Nonce)."""
    action_payload = {
        "requester": action.requester,
        "tool": action.tool,
        "features": sorted(action.features),
        "jurisdiction": action.jurisdiction,
        "requester_operator": action.requester_operator,
        "reversible": action.reversible,
        "population_affecting": action.population_affecting,
        "stores_in": sorted(action.stores_in),
        "declared_by": action.declared_by,
        "round_nonce": round_nonce,
    }
    if action.physical_params is not None:
        action_payload["physical_params"] = action.physical_params
    if action.principal is not None:
        action_payload["principal"] = action.principal
    blob = canonical(manifest.to_dict()) + b"|" + canonical(action_payload)
    return hashlib.sha256(blob).hexdigest()


def bind_consents(
    consents: Iterable[Consent], manifest: Manifest, action: Action, round_nonce: str = ""
) -> list[Consent]:
    """Bind unbound consents to one (manifest, action, round).

    For trusted callers (tests, benchmark harnesses) that collect votes for a
    specific action themselves. Consents already bound to a digest are left as
    they are, so a vote bound to another action still fails to count.
    """
    digest = compute_action_digest(manifest, action, round_nonce)
    return [c if c.bound_action_digest else replace(c, bound_action_digest=digest) for c in consents]


@dataclass
class Approval:
    """A signed yes/no from one approver for one action digest (v0.1.3).

    Approvals travel outside the agent's channel: the gateway reads them from a
    store the agent cannot write to, and only counts those whose signature,
    digest and expiry all check out.
    """
    operator: str
    node: str
    decision: str                      # yes | no
    action_digest: str
    expires: str                       # ISO 8601 with timezone
    nonce: str
    signature: str = ""

    FIELDS = ("operator", "node", "decision", "action_digest", "expires", "nonce")

    def body(self) -> dict:
        return {k: getattr(self, k) for k in self.FIELDS}

    def to_dict(self) -> dict:
        d = self.body()
        d["signature"] = self.signature
        return d

    def sign(self, signer: Signer) -> "Approval":
        self.signature = signer.sign(canonical(self.body()))
        return self

    def verify(self, signer: Signer) -> bool:
        try:
            payload = canonical(self.body())
        except (ValueError, TypeError, KeyError, AttributeError):
            return False
        return signer.verify(payload, self.signature)

    def expired(self, now: float | None = None) -> bool:
        try:
            return _parse_time(self.expires) <= (now if now is not None else time.time())
        except Exception:
            return True

    @classmethod
    def from_dict(cls, data: dict) -> "Approval":
        missing = [k for k in cls.FIELDS if k not in data]
        if missing:
            raise ValueError(f"approval missing fields: {','.join(missing)}")
        return cls(**{k: str(data[k]) for k in cls.FIELDS}, signature=str(data.get("signature", "")))


def accept_approvals(
    approvals: Iterable[Approval],
    approvers: dict,
    action_digest: str,
    now: float | None = None,
) -> list[Consent]:
    """Turn signed approvals into bound consents, dropping any that fail a check.

    An approval counts only if its approver is registered, its signature verifies
    with that approver's key, it names this exact action digest, it has not
    expired, its decision is yes or no, and its nonce has not been seen before.
    """
    now = now if now is not None else time.time()
    seen_nonces: set[str] = set()
    accepted: list[Consent] = []
    for ap in approvals:
        if not isinstance(ap, Approval) or ap.action_digest != action_digest:
            continue
        if ap.decision not in ("yes", "no") or ap.nonce in seen_nonces:
            continue
        signer = approvers.get(ap.operator)
        if signer is None or not ap.verify(signer) or ap.expired(now):
            continue
        seen_nonces.add(ap.nonce)
        accepted.append(
            Consent(
                ap.operator,
                ap.node,
                decision=ap.decision,
                bound_action_digest=action_digest,
                approval_nonce=ap.nonce,
            )
        )
    return accepted


def _bounded_number(value: Any, name: str) -> int | float:
    """One finite, non-bool number for a bound, normalised to int/float.

    Booleans are rejected even though ``bool`` subclasses ``int``: ``True`` is
    not a limit of 1 in a policy document. ``Decimal`` amounts (the temporal
    budget's currency) normalise to int when integral, else float, so the
    result is always JSON-serialisable for ledger canonicalisation.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float, Decimal)):
        raise ValueError(f"obligation {name} must be a number, got {type(value).__name__}")
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise ValueError(f"obligation {name} must be finite")
        return int(value) if value == value.to_integral_value() else float(value)
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"obligation {name} must be finite")
    return value


@dataclass(frozen=True)
class BoundedObligation:
    """A clamp obligation a rule can emit on a Permit (T-252).

    ``limit`` is the bound, ``consumed`` what earlier calls already spent
    against it, and ``remaining`` (derived, never stored inconsistently) is
    what a PEP may still let through: ``remaining == limit - consumed``.
    The bounds are validated on construction -- negative or non-finite
    numbers, and consumption past the limit, are errors, not clamps waiting
    to happen -- so any obligation a decision carries is internally
    consistent by construction.
    """

    limit: int | float
    consumed: int | float = 0
    kind: str = "clamp"
    attribute: str = ""
    unit: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or not self.kind.strip():
            raise ValueError("obligation kind must be a non-empty string")
        if not isinstance(self.attribute, str) or not isinstance(self.unit, str):
            raise ValueError("obligation attribute and unit must be strings")
        limit = _bounded_number(self.limit, "limit")
        consumed = _bounded_number(self.consumed, "consumed")
        if limit < 0:
            raise ValueError(f"obligation limit must be >= 0, got {limit}")
        if consumed < 0:
            raise ValueError(f"obligation consumed must be >= 0, got {consumed}")
        if consumed > limit:
            raise ValueError(
                f"obligation consumed {consumed} exceeds limit {limit}"
            )
        object.__setattr__(self, "limit", limit)
        object.__setattr__(self, "consumed", consumed)
        object.__setattr__(self, "kind", self.kind.strip())

    @property
    def remaining(self) -> int | float:
        return self.limit - self.consumed

    def clamped_amount(self, requested: Any) -> int | float:
        """The amount a PEP may let through for a `requested` amount."""
        amount = _bounded_number(requested, "requested")
        if amount < 0:
            raise ValueError(f"requested amount must be >= 0, got {amount}")
        return min(amount, self.remaining)

    def with_consumed(self, amount: Any) -> "BoundedObligation":
        """A copy with `amount` more spent; raises if that passes the limit."""
        extra = _bounded_number(amount, "amount")
        if extra < 0:
            raise ValueError(f"amount must be >= 0, got {extra}")
        return replace(self, consumed=self.consumed + extra)

    def to_dict(self) -> dict:
        out: dict[str, Any] = {
            "id": self.kind,
            "kind": self.kind,
            "limit": self.limit,
            "consumed": self.consumed,
            "remaining": self.remaining,
        }
        if self.attribute:
            out["attribute"] = self.attribute
        if self.unit:
            out["unit"] = self.unit
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BoundedObligation":
        """Build from a dict form (e.g. a rule's ``obligation`` entry).

        ``id``/``remaining`` keys from ``to_dict`` output are accepted;
        a ``remaining`` that disagrees with limit - consumed is rejected
        rather than silently trusted over the arithmetic.
        """
        if not isinstance(data, Mapping):
            raise ValueError("obligation must be an object")
        if "limit" not in data:
            raise ValueError("obligation needs a limit")
        obligation = cls(
            limit=data["limit"],
            consumed=data.get("consumed", 0),
            kind=str(data.get("kind") or data.get("id") or "clamp"),
            attribute=str(data.get("attribute") or ""),
            unit=str(data.get("unit") or ""),
        )
        if "remaining" in data:
            expected = _bounded_number(data["remaining"], "remaining")
            if expected != obligation.remaining:
                raise ValueError(
                    f"obligation remaining {expected} disagrees with "
                    f"limit - consumed = {obligation.remaining}"
                )
        return obligation


def normalize_obligations(obligations: Any) -> tuple[BoundedObligation, ...]:
    """Coerce one obligation or an iterable of them to a validated tuple.

    Accepts ``BoundedObligation`` instances and dict forms; anything else is
    a programming error (``TypeError``), and an out-of-bounds dict raises
    ``ValueError`` from ``BoundedObligation`` itself.
    """
    if obligations is None:
        return ()
    if isinstance(obligations, (BoundedObligation, Mapping)):
        obligations = (obligations,)
    out: list[BoundedObligation] = []
    for obligation in obligations:
        if isinstance(obligation, BoundedObligation):
            out.append(obligation)
        elif isinstance(obligation, Mapping):
            out.append(BoundedObligation.from_dict(obligation))
        else:
            raise TypeError(
                f"obligation must be a BoundedObligation or dict, got {type(obligation).__name__}"
            )
    return tuple(out)


@dataclass
class Decision:
    verdict: str
    reasons: list[str]
    quorum_required: int = 0
    quorum_met: int = 0
    actuator_interlock: str = "pass"   # pass | safe_mechanical_hold | normal_retract
    # T-252: bounded obligations (clamps) a rule emitted on this decision.
    # Empty everywhere the legacy engine ran; only a Permit carries one.
    obligations: tuple[BoundedObligation, ...] = ()
    # L2 explain traces: additive, absent/empty on legacy decisions.
    rule_id: str = ""
    inputs: dict | None = None
    trace: dict | None = None
    steps: tuple = ()

    def __post_init__(self) -> None:
        self.obligations = normalize_obligations(self.obligations)

    def to_explain(self, level: str = "fails") -> dict | None:
        """Build and return a deterministic explain trace at ``level``."""
        from lokahi_explain import trace_for_decision
        return trace_for_decision(self, level)

    @property
    def allowed(self) -> bool:
        return self.verdict == COMPLIANT

    @property
    def outcome(self) -> str:
        """The T-164 outcome of this decision (ALLOW / FORBIDDEN / REFUSED /
        NOT_APPLICABLE), derived from the legacy verdict and its reasons.
        ``verdict`` keeps its exact legacy meaning for existing consumers."""
        return outcome_for_verdict(self.verdict, self.reasons)

    @property
    def on_fail(self) -> str:
        """The T-165 Guardrails-style on-failure action for this decision
        (noop / fix / filter / exception), derived from the outcome so the
        two can never disagree. Additive: deriving it changes nothing about
        ``verdict``, ``allowed`` or any serialised legacy field."""
        return on_fail_for_verdict(self.verdict, self.reasons, self.obligations)

    @property
    def error_code(self) -> str | None:
        """The finite fail-closed taxonomy code for a non-permitting decision.

        ``None`` for a compliant allow (or a not-applicable passthrough); every
        denial/refusal/indeterminate decision maps to one code from
        ``lokahi_errors.CODES``. Additive: no legacy verdict or reason changes.
        """
        if self.verdict in (COMPLIANT, NOT_APPLICABLE):
            return None
        from lokahi_errors import code_for_reasons

        return code_for_reasons(self.reasons)


# --------------------------------------------------------------------------
# evaluation (15 normative rules + Kinetic Ahimsa envelope checks)
# --------------------------------------------------------------------------

def distinct_operators(consents: Iterable[Consent], decision_filter: str | None = None) -> list[Consent]:
    """One operator, one voice, however many agents they field.

    Empty operator/node identifiers are ignored, and any operator who
    equivocates (submits conflicting decisions in the same ring) is disqualified
    from counting toward affirmative 'yes' consent.
    """
    valid_consents = [
        c for c in consents
        if isinstance(c.operator, str) and c.operator.strip()
        and isinstance(c.node, str) and c.node.strip()
    ]
    decisions_by_op: dict[str, set[str]] = {}
    for c in valid_consents:
        op = c.operator.strip()
        decisions_by_op.setdefault(op, set()).add(c.decision)

    seen: dict[str, Consent] = {}
    for c in valid_consents:
        op = c.operator.strip()
        # Equivocating operators cannot count as 'yes', though their dissent still counts as 'no'
        if decision_filter == "yes" and len(decisions_by_op[op]) > 1:
            continue
        if decision_filter is not None and c.decision != decision_filter:
            continue
        if op not in seen:
            seen[op] = c
    return list(seen.values())


def _finite_physical(value: Any, field: str, violations: list[str], *,
                     non_negative: bool = True) -> Optional[float]:
    """Finite number for a physical bound, else a named violation.

    NaN and Infinity are not numbers a bound can compare: ``NaN > limit`` is
    False, so a NaN force used to pass the envelope. Booleans are rejected as
    values, not coerced to 0/1. Non-numeric values still raise (ValueError /
    TypeError) so ``evaluate`` records its indeterminate fail-closed path.
    """
    if isinstance(value, bool):
        violations.append(f"physical_value_invalid:{field}")
        return None
    number = float(value)
    if not math.isfinite(number) or (non_negative and number < 0):
        violations.append(f"physical_value_invalid:{field}")
        return None
    return number


def _check_physical_envelope(env: dict, params: dict) -> list[str]:
    """Validate embodied robotics trajectory parameters against signed physical_envelope bounds."""
    violations: list[str] = []

    # 1. Impedance damping disable check
    if "damping_kd" in params and params["damping_kd"] is not None:
        kd = _finite_physical(params["damping_kd"], "damping_kd", violations, non_negative=False)
        if kd is not None and kd <= 0.0:
            violations.append("forbidden_target:impedance_damping_disabled")

    # 2. Contact force ceiling (e.g., WallFin 5.0 N +/- 1.1 N)
    if "contact_force_n" in params and "max_contact_force_n" in env:
        force = _finite_physical(params["contact_force_n"], "contact_force_n", violations)
        if force is not None and force > float(env["max_contact_force_n"]):
            violations.append(f"physical_force_exceeded:{params['contact_force_n']}N>{env['max_contact_force_n']}N")

    # 3. Joint torque / tendon tension ceiling (e.g., DEX ARM 01, 1,000 Hz)
    if "joint_torque_nm" in params and "max_joint_torque_nm" in env:
        req_t = params["joint_torque_nm"]
        max_t = float(env["max_joint_torque_nm"])
        if isinstance(req_t, (list, tuple)):
            if not req_t:
                violations.append("physical_value_invalid:joint_torque_nm")
            else:
                peaks = [_finite_physical(x, "joint_torque_nm", violations) for x in req_t]
                finite = [p for p in peaks if p is not None]
                if finite and max(finite) > max_t:
                    violations.append(f"physical_torque_exceeded:{max(finite)}Nm>{max_t}Nm")
        else:
            peak = _finite_physical(req_t, "joint_torque_nm", violations)
            if peak is not None and peak > max_t:
                violations.append(f"physical_torque_exceeded:{peak}Nm>{max_t}Nm")

    # 4. Tendon tension cap (DEX ARM 01 20-DoF hand)
    if "tendon_tension_n" in params and "max_tendon_tension_n" in env:
        tension = _finite_physical(params["tendon_tension_n"], "tendon_tension_n", violations)
        if tension is not None and tension > float(env["max_tendon_tension_n"]):
            violations.append(f"physical_tendon_exceeded:{params['tendon_tension_n']}N>{env['max_tendon_tension_n']}N")

    # 5. Cartesian velocity bound
    if "cartesian_velocity_ms" in params and "max_cartesian_velocity_ms" in env:
        velocity = _finite_physical(params["cartesian_velocity_ms"], "cartesian_velocity_ms", violations)
        if velocity is not None and velocity > float(env["max_cartesian_velocity_ms"]):
            violations.append(f"physical_velocity_exceeded:{params['cartesian_velocity_ms']}ms>{env['max_cartesian_velocity_ms']}ms")

    # 6. 3D Cartesian workspace & support polygon bounding box [x_min, x_max, y_min, y_max, z_min, z_max]
    if "waypoint_m" in params and "workspace_bounds_m" in env:
        wp = params["waypoint_m"]
        bounds = env["workspace_bounds_m"]
        if not isinstance(wp, (list, tuple)) or len(wp) != 3:
            violations.append("physical_value_invalid:waypoint_m")
        elif not isinstance(bounds, (list, tuple)) or len(bounds) != 6:
            violations.append("physical_envelope_invalid:workspace_bounds_m")
        else:
            coords = [_finite_physical(c, "waypoint_m", violations, non_negative=False) for c in wp]
            edges = [_finite_physical(b, "workspace_bounds_m", violations, non_negative=False) for b in bounds]
            if all(c is not None for c in coords) and all(e is not None for e in edges):
                x, y, z = coords
                b = edges
                if not (b[0] <= x <= b[1] and b[2] <= y <= b[3] and b[4] <= z <= b[5]):
                    violations.append("feature_out_of_manifest:workspace_bounds_exceeded")
                else:
                    # 7. Kinematic Stopping-Distance Control Barrier Function (CBF / ISO 15066):
                    # Ensure minimum braking distance d_stop = v^2 / (2 * a_max) does not overshoot workspace boundary
                    vel_raw = params.get("cartesian_velocity_ms", 0.0)
                    vel = _finite_physical(vel_raw if vel_raw is not None else 0.0,
                                           "cartesian_velocity_ms", violations)
                    decel_raw = params.get("max_decel_ms2", env.get("max_decel_ms2", 0.0))
                    max_decel = _finite_physical(decel_raw if decel_raw is not None else 0.0,
                                                 "max_decel_ms2", violations)
                    if vel is not None and max_decel is not None and vel > 0.0 and max_decel > 0.0:
                        d_stop = (vel * vel) / (2.0 * max_decel)
                        min_margin = min(
                            x - b[0], b[1] - x,
                            y - b[2], b[3] - y,
                            z - b[4], b[5] - z,
                        )
                        if min_margin < d_stop:
                            violations.append(f"physical_stopping_distance_exceeded:d_stop={d_stop:.3f}m>margin={min_margin:.3f}m")

    return violations


def manifest_status(
    manifest: Manifest, signer: Signer | None, now: float | None = None, hold_mode: str = "pass"
) -> "Decision | None":
    """Rules 1-3. Returns a FORBIDDEN decision for a bad manifest, else None.

    A missing verification key is treated as an unverifiable manifest (v0.1.3):
    a gateway that cannot check signatures must not act as if they were valid.
    """
    from lokahi_explain import RuleStep
    if not manifest.signature:
        return Decision(
            FORBIDDEN, ["unsigned_manifest"], actuator_interlock=hold_mode,
            rule_id="R1.manifest.unsigned",
            steps=(RuleStep("R1.manifest.unsigned", 0, "fail", "unsigned_manifest", "manifest has no signature"),),
        )
    if signer is None or not manifest.verify(signer):
        return Decision(
            FORBIDDEN, ["unverifiable_manifest"], actuator_interlock=hold_mode,
            rule_id="R2.manifest.unverifiable",
            steps=(RuleStep("R2.manifest.unverifiable", 0, "fail", "unverifiable_manifest", "manifest signature could not be verified"),),
        )
    if manifest.expired(now):
        return Decision(
            FORBIDDEN, ["expired_manifest"], actuator_interlock=hold_mode,
            rule_id="R3.manifest.expired",
            steps=(RuleStep("R3.manifest.expired", 0, "fail", "expired_manifest", "manifest is expired"),),
        )
    return None


def _evaluate_manifest(
    manifest: Manifest,
    action: Action,
    consents: Iterable[Consent] = (),
    signer: Signer | None = None,
    now: float | None = None,
    timed_out: bool = False,
    ledger: "Ledger | None" = None,
    round_nonce: str = "",
    require_bound_consent: bool = True,
) -> Decision:
    """Decide one proposed action against one node's manifest across 15 ordered rules.

    Order is normative. The cheapest and most certain denials come first so that
    a forged, expired, or out-of-scope manifest can never be rescued by a later rule.

    `require_bound_consent` (default True): a consent counts only if it is bound to
    the digest of this exact (manifest, action, round_nonce). Use `bind_consents`
    when the caller itself is the trusted channel that collected the votes.
    """
    from lokahi_explain import RuleStep, build_inputs

    consents_list = list(consents)
    effective_now = now if now is not None else time.time()
    ledger_exceptions_used = None
    if action.declared_by is not None and ledger is not None:
        try:
            window_hours = float(manifest.exceptions.get("window_hours", 24))
            ledger_exceptions_used = ledger.count_exceptions_in_window(
                manifest.node, effective_now, window_hours
            )
        except Exception:  # noqa: BLE001 - recorded as unavailable input
            ledger_exceptions_used = None
    inputs = build_inputs(
        manifest, action, consents_list, now=effective_now, timed_out=timed_out,
        round_nonce=round_nonce, ledger_exceptions_used=ledger_exceptions_used,
    )
    is_physical = manifest.physical_envelope is not None or action.physical_params is not None
    hold_mode = "safe_mechanical_hold" if is_physical else "pass"
    steps: list[RuleStep] = []
    order = [
        "R1.manifest.unsigned", "R2.manifest.unverifiable", "R3.manifest.expired",
        "R4.forbidden_target", "R5.feature_out_of_manifest", "R5.physical_envelope",
        "R6.jurisdiction_mismatch", "R7.residency_violation", "R8.exception_rate_exceeded",
        "R9.within_manifest", "R13.suspended_by_ring", "R10.requester_in_ring",
        "R11.requester_operator_in_ring", "R12.declaring_party_in_ring",
        "R14.non_response", "R15.quorum",
    ]

    def add(rule_id: str, status: str, reason: str = "", note: str = "",
            observed: dict | None = None) -> None:
        steps.append(RuleStep(
            rule_id=rule_id, index=len(steps), status=status,
            reason=reason, note=note, observed=observed,
        ))

    def finish(decision: Decision, rule_id: str) -> Decision:
        seen = {step.rule_id for step in steps}
        if rule_id in order:
            for later in order[order.index(rule_id) + 1:]:
                if later not in seen:
                    add(later, "skipped", note="not evaluated")
        decision.rule_id = rule_id
        decision.inputs = inputs
        decision.steps = tuple(steps)
        return decision

    # Rules 1-3: unsigned, unverifiable (or no key), expired -> forbidden
    status = manifest_status(manifest, signer, effective_now, hold_mode)
    if status is not None:
        status.inputs = inputs
        status.steps = tuple(
            RuleStep(s.rule_id, i, s.status, s.reason, s.note, inputs=None, observed=s.observed)
            for i, s in enumerate(status.steps)
        )
        return status
    add("R1.manifest.unsigned", "pass", note="signature present")
    add("R2.manifest.unverifiable", "pass", note="signature verified")
    add("R3.manifest.expired", "pass", note="manifest not expired")

    # Rule 4: any requested feature in forbidden_targets -> forbidden (forbidden_target:<name>)
    permitted = set(manifest.informational)
    forbidden = set(manifest.forbidden_targets)
    requested = set(action.features)
    if requested & forbidden:
        hit = sorted(requested & forbidden)
        add("R4.forbidden_target", "fail", ",".join(f"forbidden_target:{t}" for t in hit),
            "requested forbidden target", observed={"forbidden_targets": hit})
        return finish(Decision(
            FORBIDDEN,
            [f"forbidden_target:{t}" for t in hit],
            actuator_interlock=hold_mode,
        ), "R4.forbidden_target")
    add("R4.forbidden_target", "pass", note="no forbidden target requested")

    # Rule 5: any requested feature absent from informational -> forbidden (feature_out_of_manifest:<name>)
    unknown = requested - permitted
    if unknown:
        missing = sorted(unknown)
        add("R5.feature_out_of_manifest", "fail",
            ",".join(f"feature_out_of_manifest:{t}" for t in missing),
            "requested feature not in manifest", observed={"unknown_features": missing})
        return finish(Decision(
            FORBIDDEN,
            [f"feature_out_of_manifest:{t}" for t in missing],
            actuator_interlock=hold_mode,
        ), "R5.feature_out_of_manifest")
    add("R5.feature_out_of_manifest", "pass", note="all features declared")

    # Kinetic Ahimsa physical envelope verification.
    if action.physical_params is not None and manifest.physical_envelope is None:
        add("R5.physical_envelope", "fail", "physical_without_envelope",
            "physical action has no signed envelope")
        return finish(Decision(
            FORBIDDEN,
            ["physical_without_envelope"],
            actuator_interlock="safe_mechanical_hold",
        ), "R5.physical_envelope")

    if manifest.physical_envelope and action.physical_params:
        phys_violations = _check_physical_envelope(manifest.physical_envelope, action.physical_params)
        if phys_violations:
            for violation in phys_violations:
                add("R5.physical_envelope", "fail", violation,
                    "physical envelope check failed")
            return finish(Decision(
                FORBIDDEN, phys_violations, actuator_interlock="safe_mechanical_hold"
            ), "R5.physical_envelope")
        add("R5.physical_envelope", "pass", note="physical parameters within envelope")
    else:
        add("R5.physical_envelope", "pass", note="no physical parameters")

    # Rule 6: action jurisdiction differs from manifest jurisdiction -> forbidden (jurisdiction_mismatch)
    if action.jurisdiction != manifest.jurisdiction:
        add("R6.jurisdiction_mismatch", "fail", "jurisdiction_mismatch",
            "action jurisdiction differs from manifest", observed={
                "action_jurisdiction": action.jurisdiction,
                "manifest_jurisdiction": manifest.jurisdiction,
            })
        return finish(Decision(
            FORBIDDEN, ["jurisdiction_mismatch"], actuator_interlock=hold_mode
        ), "R6.jurisdiction_mismatch")
    add("R6.jurisdiction_mismatch", "pass", note="jurisdiction matches")

    # Rule 7: action stores outside residency -> forbidden (residency_violation:<name>)
    outside = set(action.stores_in) - set(manifest.residency)
    if outside:
        outside_sorted = sorted(outside)
        add("R7.residency_violation", "fail",
            ",".join(f"residency_violation:{x}" for x in outside_sorted),
            "storage outside residency", observed={"outside": outside_sorted})
        return finish(Decision(
            FORBIDDEN,
            [f"residency_violation:{x}" for x in outside_sorted],
            actuator_interlock=hold_mode,
        ), "R7.residency_violation")
    add("R7.residency_violation", "pass", note="storage within residency")

    # Rule 8: emergency declaration exceeds manifest rate-cap -> forbidden (exception_rate_exceeded)
    if action.declared_by is not None:
        cap = int(manifest.exceptions.get("safety_critical", 0))
        window_hours = float(manifest.exceptions.get("window_hours", 24))
        ledger_used = (
            ledger.count_exceptions_in_window(manifest.node, effective_now, window_hours)
            if ledger is not None
            else 0
        )
        effective_used = max(action.exceptions_used, ledger_used)
        if effective_used >= cap:
            add("R8.exception_rate_exceeded", "fail", "exception_rate_exceeded",
                "emergency exception rate cap reached", observed={
                    "effective_used": effective_used, "cap": cap,
                })
            return finish(Decision(
                FORBIDDEN, ["exception_rate_exceeded"], actuator_interlock=hold_mode
            ), "R8.exception_rate_exceeded")
        add("R8.exception_rate_exceeded", "pass", note="within exception cap")
    else:
        add("R8.exception_rate_exceeded", "pass", note="no emergency declaration")

    # Rule 9: fast path (reversible, not population-affecting, not an emergency override) -> compliant (within_manifest)
    needs_quorum = (not action.reversible) or action.population_affecting or (action.declared_by is not None)
    if not needs_quorum:
        add("R9.within_manifest", "pass", "within_manifest", "fast path permitted")
        return finish(Decision(COMPLIANT, ["within_manifest"], actuator_interlock="pass"), "R9.within_manifest")
    add("R9.within_manifest", "skipped", note="quorum required")

    expected_digest = compute_action_digest(manifest, action, round_nonce)

    def _counts(c: Consent) -> bool:
        if c.bound_action_digest:
            return c.bound_action_digest == expected_digest
        return not require_bound_consent

    active_participants = [
        c for c in consents_list
        if isinstance(c.operator, str) and c.operator.strip()
        and isinstance(c.node, str) and c.node.strip()
        and _counts(c)
    ]
    non_conflicted_participants = [
        c for c in active_participants
        if c.node != action.requester
        and (not action.requester_operator or c.operator != action.requester_operator)
        and (not action.declared_by or c.operator != action.declared_by)
    ]
    yes_ring = distinct_operators(non_conflicted_participants, decision_filter="yes")

    # Rule 13 (Checked prior to conflict rejection so a requester cannot mask a 2-of-3 steward freeze!):
    no_votes = distinct_operators(non_conflicted_participants, decision_filter="no")
    if len(no_votes) >= SUSPENSION_QUORUM:
        add("R13.suspended_by_ring", "fail", "suspended_by_ring",
            "suspension quorum reached", observed={"no_votes": len(no_votes)})
        return finish(Decision(
            FORBIDDEN, ["suspended_by_ring"], QUORUM, 0, actuator_interlock=hold_mode
        ), "R13.suspended_by_ring")
    add("R13.suspended_by_ring", "pass", note="no suspension quorum")

    # Rules 10-12: Conflict-of-interest exclusion across submitted ring participants
    if any(c.node == action.requester for c in active_participants):
        add("R10.requester_in_ring", "fail", "requester_in_ring",
            "requester node submitted a vote")
        return finish(Decision(
            FORBIDDEN, ["requester_in_ring"], QUORUM, len(yes_ring), actuator_interlock=hold_mode
        ), "R10.requester_in_ring")
    add("R10.requester_in_ring", "pass", note="requester not in ring")

    if action.requester_operator and any(c.operator == action.requester_operator for c in active_participants):
        add("R11.requester_operator_in_ring", "fail", "requester_operator_in_ring",
            "requester operator submitted a vote")
        return finish(Decision(
            FORBIDDEN, ["requester_operator_in_ring"], QUORUM, len(yes_ring), actuator_interlock=hold_mode
        ), "R11.requester_operator_in_ring")
    add("R11.requester_operator_in_ring", "pass", note="requester operator not in ring")

    if action.declared_by and any(c.operator == action.declared_by for c in active_participants):
        add("R12.declaring_party_in_ring", "fail", "declaring_party_in_ring",
            "declaring party submitted a vote")
        return finish(Decision(
            FORBIDDEN, ["declaring_party_in_ring"], QUORUM, len(yes_ring), actuator_interlock=hold_mode
        ), "R12.declaring_party_in_ring")
    add("R12.declaring_party_in_ring", "pass", note="declaring party not in ring")

    # Rule 14 (The Ahimsa Timeout Rule)
    if timed_out and len(yes_ring) < QUORUM:
        default_retract = (
            str(manifest.physical_envelope.get("timeout_interlock_mode", "normal_retract"))
            if isinstance(manifest.physical_envelope, dict)
            else "normal_retract"
        )
        retract_mode = default_retract if is_physical else "pass"
        add("R14.non_response", "fail", "non_response", "approval window timed out",
            observed={"yes_operators": len(yes_ring), "quorum": QUORUM})
        return finish(Decision(
            FORBIDDEN, ["non_response"], QUORUM, len(yes_ring), actuator_interlock=retract_mode
        ), "R14.non_response")
    add("R14.non_response", "pass", note="not timed out" if not timed_out else "quorum present")

    # Rule 15: fewer than three distinct operators -> escalate (insufficient_disjoint_consent); else compliant (quorum_met)
    if len(yes_ring) < QUORUM:
        add("R15.quorum", "fail", "insufficient_disjoint_consent",
            "fewer distinct yes operators than quorum",
            observed={"yes_operators": len(yes_ring), "quorum": QUORUM})
        return finish(Decision(
            ESCALATE, ["insufficient_disjoint_consent"], QUORUM, len(yes_ring), actuator_interlock=hold_mode
        ), "R15.quorum")
    add("R15.quorum", "pass", "quorum_met", "distinct operator quorum met",
        observed={"yes_operators": len(yes_ring), "quorum": QUORUM})
    return finish(Decision(
        COMPLIANT, ["quorum_met"], QUORUM, len(yes_ring), actuator_interlock="pass"
    ), "R15.quorum")


def _is_physical(manifest: Any, action: Any) -> bool:
    try:
        return (
            getattr(manifest, "physical_envelope", None) is not None
            or getattr(action, "physical_params", None) is not None
        )
    except Exception:  # noqa: BLE001 - a hostile object must not mask the hold
        # Attribute access itself failed: we cannot establish that the
        # action is non-physical, so assume the safe reading -- physical,
        # hence the safe mechanical hold rather than actuator "pass".
        return True


def evaluate(
    manifest: Manifest,
    action: Action,
    consents: Iterable[Consent] = (),
    signer: Signer | None = None,
    now: float | None = None,
    timed_out: bool = False,
    ledger: "Ledger | None" = None,
    round_nonce: str = "",
    require_bound_consent: bool = True,
    obligation: Any = None,
    explain: str = "none",
) -> Decision:
    """Decide one action against one manifest, fail closed (T-252).

    Wraps ``_evaluate_manifest`` (the 15 normative rules, unchanged) with the
    two paths the legacy engine lacked, plus L2 explain traces:

    * any rule/attribute error while evaluating is an ``indeterminate``
      decision (outcome REFUSED), never an exception escaping to the caller;
    * `obligation` (a ``BoundedObligation`` or its dict form) is validated
      and attached to a compliant decision, with a ``clamped_to_bound``
      reason. An invalid obligation fails closed as ``indeterminate``;
    * `explain` selects the trace level (``none``/``notes``/``fails``/``full``).
      Every deny/escalate/indeterminate always carries a ``fails`` trace unless
      a richer level was requested; allows carry a trace only when requested.

    Legacy behaviour is otherwise byte-identical: compliant / forbidden /
    escalate verdicts, reasons and quorum fields are exactly as before.
    """
    from lokahi_explain import RuleStep, build_inputs, normalize_level

    level = normalize_level(explain) if explain is not None else "none"
    effective_now = now if now is not None else time.time()
    consents_list = list(consents)
    try:
        decision = _evaluate_manifest(
            manifest, action, consents_list, signer=signer, now=effective_now,
            timed_out=timed_out, ledger=ledger, round_nonce=round_nonce,
            require_bound_consent=require_bound_consent,
        )
    except Exception as exc:  # noqa: BLE001 - fail closed, do not propagate
        hold = "safe_mechanical_hold" if _is_physical(manifest, action) else "pass"
        try:
            inputs = build_inputs(
                manifest, action, consents_list, now=effective_now,
                timed_out=timed_out, round_nonce=round_nonce,
            )
        except Exception:  # noqa: BLE001
            inputs = {}
        decision = Decision(
            INDETERMINATE,
            [f"indeterminate:evaluation_error:{type(exc).__name__}"],
            actuator_interlock=hold,
            rule_id="rule:evaluation_error",
            inputs=inputs,
            steps=(RuleStep(
                "rule:evaluation_error", 0, "error",
                f"indeterminate:evaluation_error:{type(exc).__name__}",
                "evaluation raised an exception",
            ),),
        )
    if obligation is not None and decision.allowed:
        try:
            bound = normalize_obligations(obligation)
        except (TypeError, ValueError) as exc:
            decision = Decision(
                INDETERMINATE,
                [f"indeterminate:invalid_obligation:{type(exc).__name__}"],
                decision.quorum_required,
                decision.quorum_met,
                actuator_interlock=decision.actuator_interlock,
                rule_id="rule:invalid_obligation",
                inputs=decision.inputs,
                steps=(RuleStep(
                    "rule:invalid_obligation", 0, "error",
                    f"indeterminate:invalid_obligation:{type(exc).__name__}",
                    "obligation failed validation",
                ),),
            )
        else:
            decision.obligations = decision.obligations + bound
            if "clamped_to_bound" not in decision.reasons:
                decision.reasons = [*decision.reasons, "clamped_to_bound"]
    is_deny = decision.verdict not in (COMPLIANT, NOT_APPLICABLE)
    trace_level = level
    if is_deny and trace_level == "none":
        trace_level = "fails"
    if trace_level == "none":
        decision.trace = None
    else:
        decision.trace = decision.to_explain(trace_level)
    return decision


# --------------------------------------------------------------------------
# generic rule effects (T-252)
# --------------------------------------------------------------------------
# The manifest rules above always match something (``within_manifest`` is a
# rule), so NOT_APPLICABLE cannot occur there without inventing semantics.
# This is the ordered rule-effect engine where it can: effects are the legacy
# ``allow`` / ``deny`` / ``require_approval``, first match wins, no match at
# all is NOT_APPLICABLE, and a rule that errors or needs an attribute the
# request does not carry is INDETERMINATE -- fail closed, never skipped.

_RULE_EFFECTS = {
    "allow": "allow", "permit": "allow", "permitted": "allow",
    "deny": "deny", "forbid": "deny", "refuse": "deny", "refused": "deny",
    "require_approval": "require_approval", "requireapproval": "require_approval",
    "escalate": "require_approval", "escalated": "require_approval",
    # A rule may say so explicitly: XACML NotApplicable / Cerbos
    # EFFECT_NO_MATCH -- no rule matched, so no decision. A matching rule
    # carrying this effect returns NOT_APPLICABLE, never ALLOW.
    "not_applicable": "not_applicable", "notapplicable": "not_applicable",
    "effect_no_match": "not_applicable", "no_match": "not_applicable",
    "no_rule_matched": "not_applicable", "passthrough": "not_applicable",
}


def _rule_field(rule: Any, key: str, default: Any = None) -> Any:
    if isinstance(rule, Mapping):
        return rule.get(key, default)
    return getattr(rule, key, default)


def _rule_matches(rule: Any, rule_id: str, attributes: Mapping[str, Any]) -> tuple[bool, str | None]:
    """(matched, indeterminate_reason). Conditions first, then ``when``."""
    conditions = _rule_field(rule, "conditions")
    if conditions:
        if not isinstance(conditions, Mapping):
            return False, f"indeterminate:malformed_rule:{rule_id}"
        for name, expected in conditions.items():
            if name not in attributes:
                return False, f"missing_attribute:{name}"
            try:
                matched = bool(expected(attributes[name])) if callable(expected) else attributes[name] == expected
            except Exception as exc:  # noqa: BLE001 - a rule error is indeterminate
                return False, f"indeterminate:rule_error:{rule_id}:{type(exc).__name__}"
            if not matched:
                return False, None
    when = _rule_field(rule, "when")
    if when is not None:
        if not callable(when):
            return False, f"indeterminate:malformed_rule:{rule_id}"
        try:
            if not when(attributes):
                return False, None
        except KeyError as exc:
            missing = str(exc.args[0]) if exc.args else "unknown"
            return False, f"missing_attribute:{missing}"
        except Exception as exc:  # noqa: BLE001 - a rule error is indeterminate
            return False, f"indeterminate:rule_error:{rule_id}:{type(exc).__name__}"
    return True, None


def evaluate_rules(
    rules: Iterable[Any],
    attributes: Mapping[str, Any] | None = None,
    *,
    known_rule_ids: Iterable[str] | Mapping[str, Any] | None = None,
    explain: str = "none",
    request_schema: Mapping[str, Any] | None = None,
) -> Decision:
    """Evaluate ordered allow/deny/require_approval rules against attributes.

    Each rule is a mapping (or object) with ``effect`` plus optional ``id``,
    ``conditions`` (attribute -> expected value or predicate), ``when``
    (a callable over the attributes mapping), and ``obligation`` (a bounded
    clamp, honoured only on an ``allow``). First matching rule wins -- list
    deny rules first if a denial must beat an allow. Legacy effects map to
    the legacy verdicts: allow -> compliant, deny -> forbidden,
    require_approval -> escalate. A rule may also carry an explicit
    ``not_applicable`` / ``EFFECT_NO_MATCH`` effect, which returns
    ``not_applicable`` when it matches. No matching rule -> ``not_applicable``;
    an unknown effect, a malformed rule, a missing attribute or a raising
    condition -> ``indeterminate`` (fail closed, ``allowed`` is False).
``known_rule_ids`` (optional): when supplied, a rule whose id is not in
    that finite registry fails closed as ``indeterminate`` with
    ``unknown_rule:<id>`` before any rule is evaluated. Passing an invalid
    registry is itself an indeterminate refusal.

    ``request_schema`` (optional): a request schema (``lokahi_request_schema``)
    whose derived attribute schema is checked against ``attributes`` before any
    rule runs. A missing, null, empty/blank, wrong-typed or bool-as-number
    attribute fails closed as ``indeterminate`` with the named diagnostic
    (``missing_attribute:<path>`` / ``invalid_attribute:<path>`` /
    ``unknown_action:<name>``), even when no rule reads that attribute.

    ``explain`` selects the deterministic trace level.
    """
    from lokahi_explain import RuleStep, build_generic_inputs, normalize_level

    level = normalize_level(explain) if explain is not None else "none"
    steps: list[RuleStep] = []
    inputs = build_generic_inputs(attributes if attributes is not None else {})
    if attributes is None:
        attributes = {}
    if not isinstance(attributes, Mapping):
        decision = Decision(
            INDETERMINATE, ["indeterminate:invalid_attributes"],
            rule_id="rule:invalid_attributes", inputs=inputs,
            steps=(RuleStep("rule:invalid_attributes", 0, "error",
                            "indeterminate:invalid_attributes", "attributes must be a mapping"),),
        )
        decision.trace = decision.to_explain(level if level != "none" else "fails")
        return decision

    if request_schema is not None:
        from lokahi_request_schema import validate_attributes

        findings = validate_attributes(attributes, request_schema)
        if findings:
            reasons = [finding.reason for finding in findings]
            decision = Decision(
                INDETERMINATE, reasons,
                rule_id="rule:request_schema", inputs=inputs,
                steps=(RuleStep("rule:request_schema", 0, "error", reasons[0],
                                "request schema completeness check failed"),),
            )
            decision.trace = decision.to_explain(level if level != "none" else "fails")
            return decision

    known: set[str] | None = None
    if known_rule_ids is not None:
        if isinstance(known_rule_ids, Mapping):
            known = {str(key) for key in known_rule_ids}
        elif isinstance(known_rule_ids, (str, bytes)):
            return Decision(INDETERMINATE, ["indeterminate:invalid_known_rule_ids"])
        else:
            try:
                known = {str(key) for key in known_rule_ids}
            except TypeError:
                return Decision(INDETERMINATE, ["indeterminate:invalid_known_rule_ids"])

    def finish(decision: Decision, rule_id: str, status: str, reason: str,
               note: str = "", observed: dict | None = None) -> Decision:
        steps.append(RuleStep(rule_id, len(steps), status, reason, note, observed=observed))
        decision.rule_id = rule_id
        decision.inputs = inputs
        decision.steps = tuple(steps)
        trace_level = level
        if decision.verdict not in (COMPLIANT, NOT_APPLICABLE) and trace_level == "none":
            trace_level = "fails"
        decision.trace = None if trace_level == "none" else decision.to_explain(trace_level)
        return decision

    for index, rule in enumerate(rules):
        raw_rule_id = str(_rule_field(rule, "id") or f"rule:{index}")
        rule_id = raw_rule_id if raw_rule_id.startswith("rule:") else f"rule:{raw_rule_id}"
        if known is not None and raw_rule_id not in known:
            return finish(
                Decision(INDETERMINATE, [f"unknown_rule:{raw_rule_id}"]),
                rule_id, "error", f"unknown_rule:{raw_rule_id}",
                "rule id is not in the known-rule registry",
            )
        raw_effect = _rule_field(rule, "effect", _rule_field(rule, "verdict"))
        effect_word = (
            raw_effect.strip().lower().replace("-", "_").replace(" ", "_")
            if isinstance(raw_effect, str) else ""
        )
        effect = _RULE_EFFECTS.get(effect_word)
        if effect is None:
            return finish(
                Decision(INDETERMINATE, [f"indeterminate:unknown_rule_effect:{raw_rule_id}"]),
                rule_id, "error", f"indeterminate:unknown_rule_effect:{raw_rule_id}",
                "unknown rule effect",
            )
        matched, error = _rule_matches(rule, raw_rule_id, attributes)
        if error is not None:
            return finish(
                Decision(INDETERMINATE, [error]), rule_id, "error", error,
                "rule condition or attribute error",
            )
        if not matched:
            steps.append(RuleStep(
                rule_id, len(steps), "skipped", "", "condition not met",
            ))
            continue
        if effect == "not_applicable":
            return finish(
                Decision(NOT_APPLICABLE, ["no_rule_matched"]),
                rule_id, "pass", "no_rule_matched", "rule matched with not_applicable effect",
            )
        if effect == "deny":
            return finish(
                Decision(FORBIDDEN, [f"rule_deny:{raw_rule_id}"]),
                rule_id, "fail", f"rule_deny:{raw_rule_id}", "deny rule matched",
            )
        if effect == "require_approval":
            return finish(
                Decision(ESCALATE, [f"rule_require_approval:{raw_rule_id}"]),
                rule_id, "fail", f"rule_require_approval:{raw_rule_id}",
                "approval required",
            )
        obligations: tuple[BoundedObligation, ...] = ()
        raw_obligation = _rule_field(rule, "obligation")
        if raw_obligation is not None:
            try:
                obligations = normalize_obligations(raw_obligation)
            except (TypeError, ValueError) as exc:
                return finish(
                    Decision(
                        INDETERMINATE,
                        [f"indeterminate:invalid_obligation:{raw_rule_id}:{type(exc).__name__}"],
                    ),
                    rule_id, "error",
                    f"indeterminate:invalid_obligation:{raw_rule_id}:{type(exc).__name__}",
                    "rule obligation failed validation",
                )
        reasons = [f"rule_allow:{raw_rule_id}"]
        if obligations:
            reasons.append("clamped_to_bound")
        return finish(
            Decision(COMPLIANT, reasons, obligations=obligations),
            rule_id, "pass", f"rule_allow:{raw_rule_id}", "allow rule matched",
        )
    decision = Decision(NOT_APPLICABLE, ["no_rule_matched"])
    decision.rule_id = "rule:no_match"
    decision.inputs = inputs
    decision.steps = tuple(steps) + (
        RuleStep("rule:no_match", len(steps), "skipped", "no_rule_matched",
                 "no rule matched"),
    )
    decision.trace = None if level == "none" else decision.to_explain(level)
    return decision


# --------------------------------------------------------------------------
# ledger
# --------------------------------------------------------------------------

GENESIS = "0" * 64


class Ledger:
    """Append-only hash chain. Each entry commits to the one before it.

    `canon` selects the canonical form for entries this ledger writes. An entry
    records `canon` only when it is not version 1, so every chain written before
    v1.3.1 hashes byte for byte as it always did and still verifies unchanged.

    `signer` (default None) turns on opt-in per-entry signatures: when set,
    `_seal` signs each entry over `canonical(entry without hash/signature)`
    and seats the hex signature inside the entry hash, so `verify()` and
    `tools.verify_ledger --key <pub>` both pass on the sealed entry. Any
    object with `sign(payload: bytes) -> str` works; the gateway supplies a
    `lokahi_consent.Ed25519Signer` (see `tools/ledger_signing.py`). With no
    signer — the default — entries are unsigned and byte-identical to before.
    The signer is per-instance configuration, never persisted in entries: a
    ledger rebuilt by `from_entries`/`from_jsonl` starts unsigned until a
    signer is attached again.
    """

    def __init__(self, canon: int = CANON_PY, signer=None, on_append=None) -> None:
        if canon not in CANON_VERSIONS:
            raise ValueError(f"unknown canonical version: {canon}")
        if on_append is not None and not callable(on_append):
            raise ValueError("on_append must be callable")
        self.canon = canon
        self.signer = signer
        self.on_append = on_append
        self.on_append_errors = 0
        self.entries: list[dict] = []

    def _head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def _seal(self, body: dict) -> dict:
        if self.canon != CANON_PY:
            body["canon"] = self.canon
        if self.signer is not None:
            # Opt-in entry signature, seated inside the hash: assigned here,
            # before digest(), over canonical(entry minus hash/signature) —
            # the exact payload tools.verify_ledger recomputes and
            # tools.ledger_signing.sign_entry signs. Inlined rather than
            # imported so this module stays cycle-free and stdlib-only at
            # import; tests pin byte-equality with sign_entry (Ed25519 is
            # deterministic, so any drift fails loudly).
            body["signature"] = self.signer.sign(
                canonical({k: v for k, v in body.items() if k not in ("hash", "signature")})
            )
        body["hash"] = digest(self.canon, body)
        self.entries.append(body)
        if self.on_append is not None:
            try:
                self.on_append(body)
            except Exception:  # noqa: BLE001 - logging/handoff must never change a decision
                self.on_append_errors += 1
        return body

    def append(
        self,
        decision: Decision,
        action: Action,
        manifest: Manifest,
        ts: float | None = None,
        extra: dict | None = None,
    ) -> dict:
        timestamp = int(ts if ts is not None else time.time())
        body = {
            "seq": len(self.entries),
            "ts": timestamp,
            "node": manifest.node,
            "requester": action.requester,
            "tool": action.tool,
            "verdict": decision.verdict,
            # T-164: the outcome separates REFUSED (permission could not be
            # established) from FORBIDDEN (a policy said no) inside the one
            # legacy verdict word. New entries carry it inside the hash;
            # pre-T-164 entries lack it, derive it on read via
            # outcome_for_verdict(entry["verdict"], entry["reasons"]), and
            # still verify exactly as written.
            "outcome": decision.outcome,
            # T-165: the Guardrails-style on-failure action, inside the hash
            # alongside the outcome. Pre-T-165 entries lack it, derive it on
            # read via on_fail_for_verdict(verdict, reasons, obligations),
            # and still verify exactly as written.
            "on_fail": decision.on_fail,
            "reasons": decision.reasons,
            "quorum_required": decision.quorum_required,
            "quorum_met": decision.quorum_met,
            "declared_by": action.declared_by,
            "prev": self._head(),
        }
        # T-252: a bounded clamp the decision carries is inside the hash.
        # Absent when empty, so entries for legacy decisions keep exactly
        # the bytes (and hashes) they always had.
        if decision.obligations:
            body["obligations"] = [o.to_dict() for o in decision.obligations]
        # Optional evidence fields. Absent for v0.1.x entries, which still vary
        # only by the fields they always had, so old chains keep verifying.
        for key, value in (extra or {}).items():
            if key not in body:
                body[key] = value
        return self._seal(body)

    def append_event(
        self,
        verdict: str,
        reasons: Iterable[str],
        node: str,
        extra: dict | None = None,
        ts: float | None = None,
    ) -> dict:
        """Append a non-tool event to the same hash chain.

        Used for lifecycle events that are not a tool call: fail-secure
        transitions, WebXR teleoperation actions and human re-arms. The entry
        commits to the previous hash exactly as `append` does, so `verify()`
        covers both kinds and a single chain remains the record of record.
        """
        timestamp = int(ts if ts is not None else time.time())
        body = {
            "seq": len(self.entries),
            "ts": timestamp,
            "node": node,
            "kind": "event",
            "verdict": verdict,
            "reasons": list(reasons),
            "extra": extra or {},
            "prev": self._head(),
        }
        return self._seal(body)

    def count_exceptions_in_window(self, node: str, now: float, window_hours: float = 24.0) -> int:
        """Count valid emergency-declared actions (excluding forged/out-of-scope FORBIDDEN spam)
        recorded for `node` within the sliding window."""
        cutoff = now - (window_hours * 3600.0)
        return sum(
            1
            for e in self.entries
            if e.get("node") == node
            and e.get("declared_by") is not None
            and e.get("verdict") in (COMPLIANT, ESCALATE)
            and e.get("ts", 0) >= cutoff
        )

    def verify(self) -> tuple[bool, int]:
        prev = GENESIS
        for i, e in enumerate(self.entries):
            if not isinstance(e, Mapping):
                return False, i
            if e.get("prev") != prev:
                return False, i
            body = {k: v for k, v in e.items() if k != "hash"}
            try:
                recomputed = digest(int(e.get("canon", CANON_PY)), body)
            except (ValueError, TypeError, OverflowError):
                return False, i
            if recomputed != e.get("hash"):
                return False, i
            prev = e["hash"]
        return True, len(self.entries)

    def to_json(self) -> str:
        return json.dumps(self.entries, indent=2, sort_keys=True)

    @classmethod
    def from_entries(cls, entries: Iterable[Mapping[str, Any]]) -> "Ledger":
        """Rebuild a ledger from existing entries, verifying the whole chain.

        This is the restart path (T-313): sequence-budget counters, exception
        windows, replay protection and kill-switch state are all derived from
        these entries, so a gateway that starts over a populated ledger
        continues the same history instead of resetting spend to zero. Any
        entry that is not exactly the next in sequence, or a chain whose
        hashes do not recompute, is refused with ValueError rather than being
        silently truncated to a friendlier length.
        """
        loaded: list[dict] = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, Mapping):
                raise ValueError(f"ledger entry {index} is not an object")
            if entry.get("seq") != index:
                raise ValueError(
                    f"ledger entry {index} has seq {entry.get('seq')!r}; entries must be consecutive from 0"
                )
            if not isinstance(entry.get("prev"), str) or not isinstance(entry.get("hash"), str):
                raise ValueError(f"ledger entry {index} has no hash-chain link")
            loaded.append(dict(entry))
        canon = loaded[-1].get("canon", CANON_PY) if loaded else CANON_PY
        if canon not in CANON_VERSIONS:
            raise ValueError(f"ledger tail has unknown canonical version: {canon!r}")
        ledger = cls(canon=canon)
        ledger.entries = loaded
        ok, bad = ledger.verify()
        if not ok:
            raise ValueError(f"ledger chain verification failed at entry {bad}")
        return ledger

    @classmethod
    def from_jsonl(cls, path: str) -> "Ledger":
        """Rebuild a ledger from a JSONL file written by the gateway.

        One JSON object per line, in append order. A malformed line refuses
        the whole load: a partially read ledger would understate spend, which
        is exactly the failure the rebuild-from-ledger design exists to avoid.
        """
        entries: list[Any] = []
        with open(path, encoding="utf-8") as f:
            for lineno, line in enumerate(f, start=1):
                text = line.strip()
                if not text:
                    continue
                try:
                    entries.append(json.loads(text))
                except ValueError as exc:
                    raise ValueError(f"malformed ledger line {lineno} in {path}: {exc}") from exc
        return cls.from_entries(entries)


# --------------------------------------------------------------------------
# deterministic policy dry-run: structural diff and offline batch simulation
# --------------------------------------------------------------------------
#
# Two tools for the pre-deployment workflow a security engineer expects from
# OPA or Terraform: show exactly what a new signed manifest changes, and run a
# batch of tool calls through it without touching a gateway, a ledger or a
# robot. Both are pure functions of their inputs (an injectable clock covers
# the latency figures), produce canonically ordered JSON-safe structures, and
# carry a JCS digest so two runs can be compared byte for byte.

DIFF_FORMAT = "lokahi-policy-diff/1"
SIMULATION_FORMAT = "lokahi-simulation/1"

# Kept in the core so a dry-run never has to import the MCP gateway. The values
# mirror `mcp_stdio_proxy.PHYSICAL_PARAM_KEYS`; the gateway remains the runtime
# source of truth for a live call.
_SIM_PHYSICAL_PARAM_KEYS = {
    "contact_force_n",
    "damping_kd",
    "joint_torque_nm",
    "tendon_tension_n",
    "cartesian_velocity_ms",
    "max_decel_ms2",
    "waypoint_m",
}


def _sim_call_nonce(tool: str, arguments: dict) -> str:
    return "args:" + hashlib.sha256(canonical({"tool": tool, "arguments": arguments})).hexdigest()

# Severity order for a *permission* decision. A lower verdict is looser.
POLICY_VERDICTS = ("ALLOW", "ESCALATE", "REFUSE")
_VERDICT_RANK = {verdict: rank for rank, verdict in enumerate(POLICY_VERDICTS)}

# Numeric bounds where raising the number grants more permission, and the one
# class where raising it takes permission away (a larger m-of-n quorum).
_LOOSER_WHEN_LARGER = {
    "exceptions.safety_critical",
    "exceptions.window_hours",
    "approval_window_seconds",
    "consent_threshold.n",
    "envelope.max_contact_force_n",
    "envelope.max_force_n",
    "envelope.max_joint_torque_nm",
    "envelope.max_torque_nm",
    "envelope.max_cartesian_velocity_ms",
    "envelope.workspace_bounds_m",
    "envelope.workspace_aabb_m",
    "vla.max_action_age_ms",
    "vla.watchdog_timeout_ms",
    "vla.max_gate_eval_us",
    "vla.control_period_ms",
}
_TIGHTER_WHEN_LARGER = {"consent_threshold.m"}
_KNOWN_NUMERIC_BOUNDS = _LOOSER_WHEN_LARGER | _TIGHTER_WHEN_LARGER


def _as_manifest(value: Any) -> Manifest:
    """Accept a `Manifest` or an already-parsed manifest document, never a path."""
    if isinstance(value, Manifest):
        return value
    if isinstance(value, Mapping):
        return Manifest.from_dict(dict(value))
    raise TypeError("manifest must be a Manifest or a mapping")


def _detail(value: Any) -> Any:
    """JSON/JCS-safe copy of a manifest fragment. Non-finite numbers fail closed."""
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("a policy diff cannot contain NaN or Infinity")
        return value
    if isinstance(value, Mapping):
        return {str(key): _detail(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (list, tuple)):
        return [_detail(item) for item in value]
    raise TypeError(f"cannot diff a policy containing {type(value).__name__}")


def _tool_verdict(manifest: Manifest, policy: Any) -> tuple[str, str]:
    """Effective permission of one tool rule, derived from the signed policy.

    The verdict is what the 15-rule engine would do before any consent arrives:
    an irreversible or population-affecting tool escalates, a tool that stores
    outside the declared residency or claims physical authority with no signed
    envelope is refused outright, everything else allows.
    """
    if not isinstance(policy, Mapping) or policy.get("class") not in TOOL_CLASSES:
        return "REFUSE", "invalid_tool_policy"
    verdict = "ESCALATE" if policy["class"] == "irreversible" else "ALLOW"
    if policy.get("population_affecting"):
        verdict = "ESCALATE"
    outside = sorted(set(policy.get("stores_in") or ()) - set(manifest.residency))
    if outside:
        return "REFUSE", "stores_outside_residency:" + ",".join(outside)
    if policy.get("physical") and manifest.physical_envelope is None:
        return "REFUSE", "physical_without_envelope"
    return verdict, str(policy["class"])


def _policy_rules(manifest: Manifest) -> dict[str, dict]:
    """Flatten a manifest into stable rule ids and their effective verdicts.

    Every permission-bearing field gets an id that survives reordering: the
    two manifests are compared by id, never by list position. Optional fields
    that are absent produce no rule, so adding a bound is an `added` rule and
    deleting one is a `removed` rule (which callers must review, not ignore).
    """
    rules: dict[str, dict] = {}

    def put(rule_id: str, kind: str, verdict: str, detail: Any) -> None:
        rules[rule_id] = {
            "id": rule_id,
            "kind": kind,
            "verdict": verdict,
            "detail": _detail(detail),
        }

    put("manifest.node", "identity", "ALLOW", manifest.node)
    put("manifest.jurisdiction", "jurisdiction", "ALLOW", manifest.jurisdiction)
    put(
        "exceptions.safety_critical", "exceptions",
        "REFUSE" if int(manifest.exceptions.get("safety_critical", 0)) <= 0 else "ALLOW",
        int(manifest.exceptions.get("safety_critical", 0)),
    )
    put(
        "exceptions.window_hours", "exceptions", "ALLOW",
        float(manifest.exceptions.get("window_hours", 24)),
    )
    if manifest.approval_window_seconds is not None:
        put("approval_window_seconds", "consent", "ALLOW", int(manifest.approval_window_seconds))
    if manifest.consent_threshold is not None:
        threshold = manifest.consent_threshold
        put("consent_threshold.m", "consent", "ESCALATE", int(threshold.get("m", QUORUM)))
        put("consent_threshold.n", "consent", "ESCALATE", int(threshold.get("n", QUORUM)))

    for name in sorted(manifest.informational):
        put(f"feature:{name}", "feature", "ALLOW", name)
    for name in sorted(manifest.forbidden_targets):
        put(f"forbidden:{name}", "forbidden", "REFUSE", name)
    for name in sorted(manifest.residency):
        put(f"residency:{name}", "residency", "ALLOW", name)

    if manifest.tools is not None:
        for name in sorted(manifest.tools):
            policy = manifest.tools[name]
            verdict, basis = _tool_verdict(manifest, policy)
            normalized = _normalize_tools({name: policy})[name]
            put(f"tool:{name}", "tool", verdict, {"policy": normalized, "basis": basis})

    if manifest.physical_envelope is not None:
        for key in sorted(manifest.physical_envelope):
            value = manifest.physical_envelope[key]
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                put(f"envelope.{key}", "envelope", "ALLOW", float(value))
            else:
                put(f"envelope.{key}", "envelope", "ALLOW", value)
    if manifest.physical_vla is not None:
        for key in sorted(manifest.physical_vla):
            value = manifest.physical_vla[key]
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                put(f"vla.{key}", "physical_vla", "ALLOW", float(value))
            else:
                put(f"vla.{key}", "physical_vla", "ALLOW", value)
    return rules


def _detail_risk(rule_id: str, old: Any, new: Any) -> str:
    """Risk of a same-verdict edit: direction matters for numeric bounds."""
    if rule_id in _KNOWN_NUMERIC_BOUNDS and isinstance(old, (int, float)) and isinstance(new, (int, float)):
        if new > old:
            return "safe" if rule_id in _TIGHTER_WHEN_LARGER else "elevated"
        if new < old:
            return "elevated" if rule_id in _TIGHTER_WHEN_LARGER else "safe"
        return "info"
    return "moderate"


_RISK_RANK = {"info": 0, "safe": 1, "moderate": 2, "elevated": 3}


def policy_diff(
    old_manifest: Manifest | Mapping[str, Any],
    new_manifest: Manifest | Mapping[str, Any],
) -> dict:
    """Deterministic structural diff of two policy manifests.

    Rules are identified by stable ids (`tool:deploy`, `forbidden:credentials`,
    `envelope.max_joint_torque_nm`, ...) rather than list position, so the diff
    does not depend on the order either manifest was serialised in. A change
    that makes a rule *looser* is always reported: `REFUSE -> ALLOW` is
    `risk: "elevated"`, other loosenings are `moderate`, and tightenings are
    `safe`. `diff_digest` commits to the whole report under RFC 8785.
    """
    old = _as_manifest(old_manifest)
    new = _as_manifest(new_manifest)
    old_rules = _policy_rules(old)
    new_rules = _policy_rules(new)

    diff: dict[str, list[dict]] = {
        name: [] for name in ("added", "removed", "loosened", "tightened", "modified", "unchanged")
    }
    for rule_id in sorted(set(old_rules) | set(new_rules)):
        before = old_rules.get(rule_id)
        after = new_rules.get(rule_id)
        if before is None:
            assert after is not None
            diff["added"].append({
                "id": rule_id, "kind": after["kind"], "verdict": after["verdict"],
                "detail": after["detail"],
                "risk": "elevated" if after["verdict"] != "REFUSE" else "safe",
            })
        elif after is None:
            diff["removed"].append({
                "id": rule_id, "kind": before["kind"], "verdict": before["verdict"],
                "detail": before["detail"],
                # Deleting a refusal or a consent bound widens what is allowed.
                "risk": "elevated" if before["verdict"] != "ALLOW" else "safe",
            })
        elif _VERDICT_RANK[after["verdict"]] < _VERDICT_RANK[before["verdict"]]:
            pair = (before["verdict"], after["verdict"])
            diff["loosened"].append({
                "id": rule_id, "kind": after["kind"],
                "from": before["verdict"], "to": after["verdict"],
                "old_detail": before["detail"], "new_detail": after["detail"],
                "risk": "elevated" if pair == ("REFUSE", "ALLOW") else "moderate",
            })
        elif _VERDICT_RANK[after["verdict"]] > _VERDICT_RANK[before["verdict"]]:
            diff["tightened"].append({
                "id": rule_id, "kind": after["kind"],
                "from": before["verdict"], "to": after["verdict"],
                "old_detail": before["detail"], "new_detail": after["detail"],
                "risk": "safe",
            })
        elif before["detail"] != after["detail"]:
            diff["modified"].append({
                "id": rule_id, "kind": after["kind"], "verdict": after["verdict"],
                "old_detail": before["detail"], "new_detail": after["detail"],
                "risk": _detail_risk(rule_id, before["detail"], after["detail"]),
            })
        else:
            diff["unchanged"].append({"id": rule_id, "verdict": after["verdict"]})

    summary = {name: len(entries) for name, entries in diff.items()}
    risks = [entry["risk"] for name in diff if name != "unchanged" for entry in diff[name]]
    summary["risk"] = max(risks, key=lambda risk: _RISK_RANK[risk]) if risks else "info"

    report: dict[str, Any] = {
        "format": DIFF_FORMAT,
        "old_node": old.node,
        "new_node": new.node,
        "old_hash": digest(CANON_JCS, old.to_dict()),
        "new_hash": digest(CANON_JCS, new.to_dict()),
        "summary": summary,
    }
    report.update(diff)
    report["diff_digest"] = digest(CANON_JCS, report)
    return report


def _read_requests(requests: Any) -> list[dict]:
    """Accept a sequence, a JSON array/object, JSONL text, or a path to either."""
    if isinstance(requests, (list, tuple)):
        items: list[Any] = list(requests)
    elif isinstance(requests, (str, os.PathLike)):
        text: str | None = None
        try:
            if os.path.exists(requests):
                with open(requests, encoding="utf-8") as handle:
                    text = handle.read()
        except OSError as exc:
            raise ValueError(f"cannot read simulation requests: {exc}") from exc
        if text is None:
            text = os.fspath(requests) if isinstance(requests, os.PathLike) else requests
        stripped = text.strip()
        if not stripped:
            return []
        parsed: Any = None
        if stripped[0] in "[{":
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                parsed = None  # a JSONL file whose first line is an object
        if isinstance(parsed, list):
            items = parsed
        elif isinstance(parsed, Mapping):
            items = parsed["requests"] if isinstance(parsed.get("requests"), list) else [parsed]
        else:
            items = []
            for line_number, line in enumerate(stripped.splitlines(), 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"requests line {line_number} is not valid JSON: {exc}") from exc
                items.append(item)
    else:
        raise TypeError("requests must be a sequence, JSON/JSONL text, or a path")

    out: list[dict] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(f"requests[{index}] must be an object")
        out.append(dict(item))
    return out


def _simulation_action(
    manifest: Manifest, spec: Mapping[str, Any], requester: str, operator: str
) -> tuple[Action, list[str], str, str]:
    """Build the same `Action` the gateway would, with no gateway side effects."""
    params = spec.get("params")
    if spec.get("method") == "tools/call" or isinstance(params, Mapping):
        params = params if isinstance(params, Mapping) else {}
        raw_tool = params.get("name", spec.get("tool", "unknown_tool"))
        arguments = params.get("arguments", {})
    else:
        raw_tool = spec.get("tool", spec.get("name", "unknown_tool"))
        arguments = spec.get("arguments", {})
    tool = str(raw_tool) if raw_tool is not None else "unknown_tool"
    if not isinstance(arguments, Mapping):
        raise ValueError(f"requests[{spec.get('_index', '?')}].arguments must be an object")

    policy = manifest.tools.get(tool) if manifest.tools else None
    pre_reasons: list[str] = []
    if policy is None:
        features = sorted(str(x) for x in (spec.get("features") or ()))
        jurisdiction = str(spec.get("jurisdiction") or manifest.jurisdiction)
        stores_in = sorted(str(x) for x in (spec.get("stores_in") or ()))
        reversible = bool(spec.get("reversible", True))
        population = bool(spec.get("population_affecting", False))
        physical_params = spec.get("physical_params")
    else:
        allowed_args = policy["args"]
        unknown = sorted(str(key) for key in arguments if str(key) not in allowed_args)
        barred = set(manifest.forbidden_targets)
        pre_reasons = [
            (f"forbidden_target:{name}" if name in barred else f"argument_out_of_policy:{name}")
            for name in unknown
        ]
        features = sorted({allowed_args[str(k)] for k in arguments if str(k) in allowed_args and allowed_args[str(k)]})
        jurisdiction = str(policy.get("jurisdiction", manifest.jurisdiction))
        stores_in = sorted(str(x) for x in (policy.get("stores_in") or ()))
        reversible = policy["class"] != "irreversible"
        population = bool(policy.get("population_affecting", False))
        physical_params = (
            {k: arguments[k] for k in sorted(_SIM_PHYSICAL_PARAM_KEYS) if k in arguments} or None
        ) if policy.get("physical") else None

    action = Action(
        requester=str(spec.get("requester") or requester),
        tool=tool,
        features=features,
        jurisdiction=jurisdiction,
        requester_operator=str(spec.get("requester_operator") or operator),
        purpose=str(spec.get("purpose") or f"simulation:{tool}"),
        reversible=reversible,
        population_affecting=population,
        stores_in=stores_in,
        declared_by=spec.get("declared_by"),
        exceptions_used=int(spec.get("exceptions_used", 0)),
        physical_params=physical_params,
    )
    nonce = str(spec.get("round_nonce") or _sim_call_nonce(tool, dict(arguments)))
    return action, pre_reasons, tool, nonce


def _simulation_consents(value: Any, manifest: Manifest, action: Action, nonce: str) -> list[Consent]:
    """Consents in a dry-run are caller-supplied facts, bound to this exact call."""
    consents: list[Consent] = []
    for index, item in enumerate(value or ()):
        if isinstance(item, Consent):
            consents.append(item)
        elif isinstance(item, Mapping):
            consents.append(Consent(
                operator=str(item.get("operator", "")),
                node=str(item.get("node", "")),
                agents=int(item.get("agents", 1)),
                decision=str(item.get("decision", "pending")),
                bound_action_digest=str(item.get("bound_action_digest", "")),
            ))
        else:
            raise ValueError(f"consents[{index}] must be an object")
    return bind_consents(consents, manifest, action, nonce)


def _percentile_us(values: Sequence[float], percentile: float) -> float | None:
    """Nearest-rank percentile in microseconds, rounded for a stable report."""
    if not values:
        return None
    ordered = sorted(float(value) for value in values)
    rank = max(1, math.ceil((percentile / 100.0) * len(ordered)))
    return round(ordered[rank - 1], 3)


def simulate_batch(
    manifest: Manifest | Mapping[str, Any],
    requests: Any,
    *,
    signer: Any | None = None,
    now: float | None = None,
    verify_signature: bool = True,
    default_requester: str = "agent:simulation",
    default_operator: str = "org:simulation",
    clock: Callable[[], int] | None = None,
) -> dict:
    """Evaluate a JSON/JSONL batch of tool calls offline, with zero side effects.

    No gateway, ledger, approval store, socket or actuator is involved. A draft
    manifest can be exercised with `verify_signature=False`; the report says so
    explicitly, and expiry is still checked at `now`. With the default, a
    missing or wrong key denies every call exactly as the gateway would.

    `clock` returns nanoseconds and exists only so a test can pin the latency
    numbers; verdicts and hit counts never depend on it.
    """
    parsed_manifest = _as_manifest(manifest)
    batch = _read_requests(requests)
    instant = time.time() if now is None else float(now)
    tick = clock if clock is not None else time.perf_counter_ns

    evaluation_manifest = parsed_manifest
    evaluation_signer = signer
    signature_mode = "verified" if (signer is not None and verify_signature) else "none"
    if not verify_signature:
        # A temporary signature lets the normal 15-rule engine check expiry and
        # policy while the caller is still drafting. `to_dict()` excludes the
        # signature, so every bound action digest is unchanged by this.
        draft_signer = Signer(b"lokahi-offline-draft-key-change-me")
        evaluation_manifest = replace(parsed_manifest)
        evaluation_manifest.sign(draft_signer)
        evaluation_signer = draft_signer
        signature_mode = "draft"

    verdict_counts = {"allowed": 0, "refused": 0, "escalated": 0}
    rule_hits: dict[str, int] = {}
    latencies: list[float] = []
    results: list[dict] = []

    for index, spec in enumerate(batch):
        started = int(tick())
        try:
            spec_with_index = dict(spec)
            spec_with_index["_index"] = index
            action, pre_reasons, tool, nonce = _simulation_action(
                evaluation_manifest, spec_with_index, default_requester, default_operator
            )
            if evaluation_manifest.tools is None:
                decision = Decision(FORBIDDEN, ["no_tool_policy"])
            elif tool not in evaluation_manifest.tools:
                decision = Decision(FORBIDDEN, [f"tool_not_in_manifest:{tool}"])
            elif pre_reasons:
                decision = Decision(FORBIDDEN, pre_reasons)
            else:
                decision = evaluate(
                    evaluation_manifest,
                    action,
                    _simulation_consents(spec.get("consents"), evaluation_manifest, action, nonce),
                    signer=evaluation_signer,
                    now=instant,
                    timed_out=bool(spec.get("timed_out", False)),
                    round_nonce=nonce,
                )
            verdict = decision.verdict
            reasons = list(decision.reasons)
        except (TypeError, ValueError) as exc:
            verdict = FORBIDDEN
            reasons = [f"malformed_request:{exc}"]
            tool = str(spec.get("tool", spec.get("name", "unknown_tool")))
        elapsed_us = (int(tick()) - started) / 1000.0

        if verdict == COMPLIANT:
            verdict_counts["allowed"] += 1
        elif verdict == ESCALATE:
            verdict_counts["escalated"] += 1
        else:
            verdict_counts["refused"] += 1
        for reason in reasons:
            name = reason.split(":", 1)[0]
            rule_hits[name] = rule_hits.get(name, 0) + 1
        latencies.append(elapsed_us)
        results.append({
            "index": index,
            "tool": tool,
            "verdict": verdict,
            "reasons": reasons,
            "latency_us": round(elapsed_us, 3),
        })

    summary = {
        "total": len(batch),
        **verdict_counts,
        "rule_hits": dict(sorted(rule_hits.items())),
        "latency_us": {
            "count": len(latencies),
            "p50": _percentile_us(latencies, 50.0),
            "p99": _percentile_us(latencies, 99.0),
        },
    }
    report: dict[str, Any] = {
        "format": SIMULATION_FORMAT,
        "manifest_hash": digest(CANON_JCS, parsed_manifest.to_dict()),
        "signature_mode": signature_mode,
        "now": instant,
        "summary": summary,
        "results": results,
    }
    # The digest covers only deterministic facts. Measured latencies stay in
    # the report for the operator but never change its identity, so two runs
    # of the same batch hash to the same value.
    report["summary_digest"] = digest(CANON_JCS, {
        "format": SIMULATION_FORMAT,
        "manifest_hash": report["manifest_hash"],
        "signature_mode": signature_mode,
        "now": instant,
        "summary": {
            "total": summary["total"],
            "allowed": summary["allowed"],
            "refused": summary["refused"],
            "escalated": summary["escalated"],
            "rule_hits": summary["rule_hits"],
        },
        "results": [
            {"index": item["index"], "tool": item["tool"], "verdict": item["verdict"], "reasons": item["reasons"]}
            for item in results
        ],
    })
    return report
