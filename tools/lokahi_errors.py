# -*- coding: utf-8 -*-
"""Finite fail-closed error taxonomy for Lokahi.

Every refusal the gate emits has two things: a stable machine code from the
finite set below, and a human-readable reason. The legacy ``reasons`` list on
decisions and receipts keeps its exact strings (no existing reason is renamed);
the taxonomy adds an explicit ``error_code`` and ``error_reason`` beside them
so a caller never has to parse free-form reason text to know what happened.

Invariants:

* The code set is finite and closed. Unknown or unreadable reason text maps to
  ``internal_error`` (for missing reasons) or ``policy_denied`` (for a normal
  policy refusal), never to an allow.
* Classification only ever chooses a denial code; there is no "allow" code.
* The gateway, engine, CLI refusals and conformance suite all import this
  module so the taxonomy cannot drift between surfaces.

Standard library only.
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from typing import Any, Iterable


@dataclass(frozen=True)
class ErrorSpec:
    code: str
    message: str


# Finite taxonomy. Keep this list closed: new failure classes are added here
# with a documented human reason, never invented inline at a call site.
TIMEOUT = "timeout"
MALFORMED_CALL = "malformed_call"
UNKNOWN_RULE = "unknown_rule"
INVALID_MANIFEST = "invalid_manifest"
SIGNATURE_INVALID = "signature_invalid"
POLICY_UNAVAILABLE = "policy_unavailable"
APPROVAL_EXPIRED = "approval_expired"
APPROVAL_REQUIRED = "approval_required"
EXECUTION_FAILED = "execution_failed"
POLICY_DENIED = "policy_denied"
INTERNAL_ERROR = "internal_error"

_SPECS: tuple[ErrorSpec, ...] = (
    ErrorSpec(
        TIMEOUT,
        "A deadline or approval window elapsed before permission was established.",
    ),
    ErrorSpec(
        MALFORMED_CALL,
        "The request was not a well-formed JSON-RPC tools/call message.",
    ),
    ErrorSpec(
        UNKNOWN_RULE,
        "A policy rule id, effect, or shape is not in the finite rule set.",
    ),
    ErrorSpec(
        INVALID_MANIFEST,
        "The policy manifest is missing, malformed, or expired.",
    ),
    ErrorSpec(
        SIGNATURE_INVALID,
        "A required manifest, approval, or re-arm signature is missing or does not verify.",
    ),
    ErrorSpec(
        POLICY_UNAVAILABLE,
        "No usable tool policy is loaded, so permission cannot be established.",
    ),
    ErrorSpec(
        APPROVAL_EXPIRED,
        "An approval for this call has expired and cannot count.",
    ),
    ErrorSpec(
        APPROVAL_REQUIRED,
        "The call requires signed approval that has not been granted.",
    ),
    ErrorSpec(
        EXECUTION_FAILED,
        "A policy-allowed call could not be executed safely.",
    ),
    ErrorSpec(
        POLICY_DENIED,
        "The signed policy refused this call.",
    ),
    ErrorSpec(
        INTERNAL_ERROR,
        "The gate hit an internal error and failed closed.",
    ),
)

ERRORS: dict[str, ErrorSpec] = {spec.code: spec for spec in _SPECS}
CODES: tuple[str, ...] = tuple(spec.code for spec in _SPECS)

# Priority when a decision carries several reasons: the most specific failure
# class wins. Approval expiry outranks the generic approval-required reason.
_PRIORITY: tuple[str, ...] = (
    MALFORMED_CALL,
    UNKNOWN_RULE,
    SIGNATURE_INVALID,
    INVALID_MANIFEST,
    POLICY_UNAVAILABLE,
    TIMEOUT,
    APPROVAL_EXPIRED,
    EXECUTION_FAILED,
    INTERNAL_ERROR,
    APPROVAL_REQUIRED,
    POLICY_DENIED,
)

_MALFORMED_BASES = frozenset({
    "malformed_call",
    "malformed_arguments",
    "malformed_request",
    "malformed_jsonrpc",
    "invalid_params",
    "invalid_jsonrpc",
    "invalid_request",
})

_SIGNATURE_BASES = frozenset({
    "unsigned_manifest",
    "unverifiable_manifest",
    "signature_invalid",
    "manifest_signature_invalid",
    "rearm_signature_invalid",
    "approval_signature_invalid",
})

_INVALID_MANIFEST_BASES = frozenset({
    "expired_manifest",
    "invalid_manifest",
    "manifest_invalid",
    "missing_manifest",
})

_POLICY_UNAVAILABLE_BASES = frozenset({
    "no_tool_policy",
    "invalid_tool_policy",
    "policy_unavailable",
    "invalid_sequence_policy",
    "layer1_preflight_unavailable",
    "invalid_policy",
    "missing_policy",
    "policy_load_failed",
})

_TIMEOUT_BASES = frozenset({
    "non_response",
    "timeout",
    "approval_timeout",
    "slm_timeout",
    "execution_timeout",
    "wasm_timeout",
})

_APPROVAL_EXPIRED_BASES = frozenset({
    "approval_expired",
    "approval_expired_at_execution",
    "policy_bundle_expired",
})

_APPROVAL_REQUIRED_BASES = frozenset({
    "insufficient_disjoint_consent",
    "approval_required",
    "approval_missing",
})

_EXECUTION_FAILED_BASES = frozenset({
    "execution_refused",
    "execution_failed",
    "executor_error",
    "sandbox_error",
    "wasm_trap",
})

_INTERNAL_ERROR_BASES = frozenset({
    "internal_error",
    "indeterminate",
    "evaluation_error",
    "cascade_exception",
    "gateway_failure",
})


def describe(code: str) -> str:
    """Human-readable sentence for one taxonomy code (fail-closed default)."""
    spec = ERRORS.get(code)
    return spec.message if spec is not None else ERRORS[INTERNAL_ERROR].message


def is_known_code(code: Any) -> bool:
    return isinstance(code, str) and code in ERRORS


def code_for_reason(reason: Any) -> str:
    """Map one legacy reason string to its taxonomy code."""
    if not isinstance(reason, str) or not reason.strip():
        return INTERNAL_ERROR
    text = reason.strip().lower()
    base = text.split(":", 1)[0]

    if base in _MALFORMED_BASES or text.startswith("malformed_call:"):
        return MALFORMED_CALL
    if (
        base in {"unknown_rule", "rule_unknown"}
        or text.startswith("unknown_rule:")
        or text.startswith("indeterminate:unknown_rule_effect:")
        or text.startswith("indeterminate:malformed_rule:")
        or text.startswith("indeterminate:invalid_rule")
    ):
        return UNKNOWN_RULE
    if (
        base in _SIGNATURE_BASES
        or "signature" in base and ("invalid" in text or "verify" in text or "missing" in text)
        or "verification key" in text
        or "unsigned" in text
    ):
        return SIGNATURE_INVALID
    if base in _INVALID_MANIFEST_BASES:
        return INVALID_MANIFEST
    if base in _POLICY_UNAVAILABLE_BASES:
        return POLICY_UNAVAILABLE
    if (
        "no tools policy" in text
        or "tool policy" in text
        or "policy unavailable" in text
        or "preflight" in text and "unavailable" in text
        or "sequence policy" in text
        or "invalid policy" in text
    ):
        return POLICY_UNAVAILABLE
    if base in _TIMEOUT_BASES or "timeout" in base or "timed_out" in text:
        return TIMEOUT
    if base in _APPROVAL_EXPIRED_BASES or "approval_expired" in text:
        return APPROVAL_EXPIRED
    if base in _EXECUTION_FAILED_BASES or text.startswith("executor_error:"):
        return EXECUTION_FAILED
    if base in _APPROVAL_REQUIRED_BASES:
        return APPROVAL_REQUIRED
    if (
        base in _INTERNAL_ERROR_BASES
        or text.startswith("internal_error:")
        or text.startswith("indeterminate:evaluation_error:")
        or text.startswith("indeterminate:rule_error:")
        or text.startswith("indeterminate:invalid_obligation:")
        or "secure_state:" in text and "exception" in text
        or "_exception:" in base
    ):
        return INTERNAL_ERROR
    if "manifest" in text and any(word in text for word in ("missing", "invalid", "expired", "unreadable", "cannot be read", "no such file")):
        return INVALID_MANIFEST
    if "ledger" in text and any(word in text for word in ("cannot", "fails", "broken", "malformed", "unreadable")):
        return INTERNAL_ERROR
    if "signature" in text or "manifest key" in text:
        return SIGNATURE_INVALID
    return POLICY_DENIED


def _normalise_reasons(reasons: Any) -> list[str]:
    if reasons is None:
        return []
    if isinstance(reasons, str):
        return [reasons] if reasons else []
    if isinstance(reasons, Iterable):
        return [r for r in reasons if isinstance(r, str)]
    return []


def code_for_reasons(reasons: Any) -> str:
    """Choose the most specific taxonomy code across a decision's reasons."""
    items = _normalise_reasons(reasons)
    if not items:
        return INTERNAL_ERROR
    found = {code_for_reason(reason) for reason in items}
    for code in _PRIORITY:
        if code in found:
            return code
    return INTERNAL_ERROR


def classify_reasons(reasons: Any) -> tuple[str, str]:
    """Return ``(code, human_reason)`` for a decision's reason list."""
    code = code_for_reasons(reasons)
    return code, describe(code)


def deny_metadata(reasons: Any) -> dict[str, str]:
    """Additive code+reason fields placed on every denial record."""
    items = _normalise_reasons(reasons)
    code = code_for_reasons(items)
    return {
        "error_code": code,
        "error_reason": describe(code),
        "reason": items[0] if items else code,
    }


def taxonomy() -> dict[str, Any]:
    """Machine-readable taxonomy for CLI/documentation output."""
    return {
        "version": 1,
        "codes": [
            {"code": spec.code, "reason": spec.message}
            for spec in _SPECS
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi fail-closed error taxonomy")
    parser.add_argument("--json", action="store_true", help="Emit the finite taxonomy as JSON")
    args = parser.parse_args(argv)
    document = taxonomy()
    if args.json:
        print(json.dumps(document, indent=2, sort_keys=True))
    else:
        for item in document["codes"]:
            print(f"{item['code']:<20} {item['reason']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
