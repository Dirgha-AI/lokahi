# -*- coding: utf-8 -*-
"""Disjointness attestation graph for threshold consent (G-28).

The consent engine takes ``distinct_operators`` from the caller. This module
turns that assertion into a signed, verifiable graph: each operator signs an
attestation naming its legal entity, key-custody holder and infrastructure
owner (plus optional evidence references), and a quorum check accepts only
operators whose attested dimensions are pairwise disjoint.

An attestation is detached-Ed25519 signed over the RFC 8785 canonical bytes of
``{format, operator, claims, issued_at, expires_at}`` (no signature field).
Missing dimensions, expired attestations, duplicated operator ids, or any
shared value in a required dimension make the quorum fail closed.

Standard library only; Ed25519 is the existing optional ``signatures`` extra.
"""
from __future__ import annotations

import hashlib
import math
import time
from typing import Any, Iterable, Mapping, Optional

from lokahi import canonical_jcs

__all__ = [
    "DisjointnessError",
    "ATTESTATION_FORMAT",
    "REQUIRED_DIMENSIONS",
    "sign_attestation",
    "verify_attestation",
    "operator_graph",
    "check_attested_quorum",
]

ATTESTATION_FORMAT = "lokahi-disjointness-attestation/1"
REQUIRED_DIMENSIONS = ("legal_entity", "key_custody", "infrastructure")
_MAX_FUTURE_SKEW_S = 300.0


class DisjointnessError(ValueError):
    """An attestation or quorum failed; ``code`` names the reason."""

    def __init__(self, message: str, code: str = "disjointness_error") -> None:
        super().__init__(message)
        self.code = code


try:  # Ed25519 is the existing optional extra
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519_AVAILABLE = True
except ImportError:  # pragma: no cover
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519_AVAILABLE = False


def _validate_operator(operator: Any) -> str:
    if not isinstance(operator, str) or not operator.strip() or len(operator) > 200:
        raise DisjointnessError("operator id must be a non-empty string", "operator_invalid")
    return operator.strip()


def _validate_claims(claims: Any) -> dict[str, dict[str, str]]:
    if not isinstance(claims, Mapping):
        raise DisjointnessError("claims must be a mapping", "claims_invalid")
    out: dict[str, dict[str, str]] = {}
    for dimension in REQUIRED_DIMENSIONS:
        entry = claims.get(dimension)
        if not isinstance(entry, Mapping):
            raise DisjointnessError(
                f"claim dimension {dimension!r} is missing", "claims_incomplete",
            )
        value = entry.get("value")
        if not isinstance(value, str) or not value.strip():
            raise DisjointnessError(
                f"claim dimension {dimension!r} has no value", "claims_incomplete",
            )
        evidence = entry.get("evidence")
        if evidence is not None and not isinstance(evidence, str):
            raise DisjointnessError(
                f"claim dimension {dimension!r} evidence must be a string",
                "claims_invalid",
            )
        out[dimension] = {"value": value.strip()}
        if isinstance(evidence, str) and evidence.strip():
            out[dimension]["evidence"] = evidence.strip()
    return out


def _unsigned_body(operator: str, claims: Mapping[str, Any], issued_at: float,
                   expires_at: Optional[float]) -> dict:
    return {
        "format": ATTESTATION_FORMAT,
        "operator": operator,
        "claims": {dim: dict(claims[dim]) for dim in REQUIRED_DIMENSIONS},
        "issued_at": float(issued_at),
        "expires_at": None if expires_at is None else float(expires_at),
    }


def _signing_bytes(body: Mapping[str, Any]) -> bytes:
    return canonical_jcs(dict(body))


def sign_attestation(
    operator: str,
    claims: Mapping[str, Any],
    signer: Any,
    *,
    issued_at: Optional[float] = None,
    expires_at: Optional[float] = None,
) -> dict[str, Any]:
    """Create a signed disjointness attestation document."""
    if not _ED25519_AVAILABLE:
        raise DisjointnessError(
            "Ed25519 signing needs the signatures extra (cryptography)",
            "signatures_extra_missing",
        )
    operator = _validate_operator(operator)
    clean_claims = _validate_claims(claims)
    try:
        issued = time.time() if issued_at is None else float(issued_at)
        if not math.isfinite(issued):
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise DisjointnessError("issued_at must be finite", "validity_invalid") from None
    if expires_at is not None:
        try:
            expires = float(expires_at)
            if not math.isfinite(expires) or expires <= issued:
                raise ValueError
        except (TypeError, ValueError, OverflowError):
            raise DisjointnessError(
                "expires_at must be finite and after issued_at", "validity_invalid"
            ) from None
    else:
        expires = None
    body = _unsigned_body(operator, clean_claims, issued, expires)
    signature = signer.sign(_signing_bytes(body))
    document = dict(body)
    document["signature"] = signature
    return document


def verify_attestation(document: Mapping[str, Any], verifier: Any, *,
                       now: Optional[float] = None) -> dict[str, Any]:
    """Verify one attestation; raises :class:`DisjointnessError` when refused."""
    if not _ED25519_AVAILABLE:
        raise DisjointnessError(
            "Ed25519 verification needs the signatures extra (cryptography)",
            "signatures_extra_missing",
        )
    if not isinstance(document, Mapping):
        raise DisjointnessError("attestation must be an object", "attestation_invalid")
    if document.get("format") != ATTESTATION_FORMAT:
        raise DisjointnessError("unknown attestation format", "attestation_invalid")
    operator = _validate_operator(document.get("operator"))
    claims = _validate_claims(document.get("claims"))
    issued_raw = document.get("issued_at")
    expires_raw = document.get("expires_at")
    try:
        if not isinstance(issued_raw, (int, float)) or isinstance(issued_raw, bool):
            raise ValueError
        issued = float(issued_raw)
        if not math.isfinite(issued):
            raise ValueError
    except (TypeError, ValueError, OverflowError):
        raise DisjointnessError("issued_at must be a finite number", "attestation_invalid") from None
    if expires_raw is None:
        expires = None
    else:
        try:
            if not isinstance(expires_raw, (int, float)) or isinstance(expires_raw, bool):
                raise ValueError
            expires = float(expires_raw)
            if not math.isfinite(expires):
                raise ValueError
        except (TypeError, ValueError, OverflowError):
            raise DisjointnessError(
                "expires_at must be a finite number or null", "attestation_invalid"
            ) from None
    if expires is not None and expires <= issued:
        raise DisjointnessError("expires_at must be after issued_at", "validity_invalid")
    signature = document.get("signature")
    if not isinstance(signature, str) or not signature:
        raise DisjointnessError("attestation is unsigned", "signature_missing")
    body = _unsigned_body(operator, claims, issued, expires)
    try:
        ok = bool(verifier.verify(_signing_bytes(body), signature))
    except Exception:  # noqa: BLE001 - any verifier error is a refusal
        ok = False
    if not ok:
        raise DisjointnessError("attestation signature is invalid", "signature_invalid")
    check_now = time.time() if now is None else float(now)
    if issued > check_now + _MAX_FUTURE_SKEW_S:
        raise DisjointnessError("attestation is not yet valid", "attestation_not_yet_valid")
    if expires is not None and check_now >= expires:
        raise DisjointnessError("attestation has expired", "attestation_expired")
    return {
        "operator": operator,
        "claims": claims,
        "issued_at": issued,
        "expires_at": expires,
        "sha256": "sha256:" + hashlib.sha256(_signing_bytes(body)).hexdigest()[:16],
    }


def _resolve_verifier(verifiers: Any, operator: Optional[str]) -> Any:
    if operator is None:
        return None
    if isinstance(verifiers, Mapping):
        candidate = verifiers.get(operator)
    elif callable(verifiers):
        try:
            candidate = verifiers(operator)
        except Exception:  # noqa: BLE001 - a resolver error is a missing verifier
            candidate = None
    else:
        candidate = None
    if candidate is not None and callable(candidate) and not hasattr(candidate, "verify"):
        try:
            candidate = candidate(operator)
        except Exception:  # noqa: BLE001
            return None
    return candidate


def operator_graph(attestations: Iterable[Mapping[str, Any]],
                   verifiers: Any,
                   *,
                   now: Optional[float] = None,
                   dimensions: Iterable[str] = REQUIRED_DIMENSIONS) -> dict[str, Any]:
    """Verify attestations and report shared control across operators.

    ``verifiers`` maps operator id to an Ed25519Verifier, or is a callable
    taking the operator id and returning a verifier. Returns ``operators``
    (verified records), ``refusals`` (operator -> code), ``duplicates``
    (operator ids seen more than once) and ``shared`` edges:
    ``[{"a", "b", "dimension", "value"}]`` for every shared dimension value.
    A duplicated operator id is excluded from ``operators`` entirely. An
    operator id that appears with any refused attestation (for example an
    invalid one) plus a valid one is treated as a duplicate and fails closed
    for the quorum; availability of a quorum therefore assumes callers submit
    one attestation per operator id.
    """
    dims = tuple(dimensions)
    if not dims:
        raise DisjointnessError("dimensions must not be empty", "dimension_invalid")
    for dim in dims:
        if dim not in REQUIRED_DIMENSIONS:
            raise DisjointnessError(f"unknown dimension {dim!r}", "dimension_invalid")
    verified: dict[str, dict[str, Any]] = {}
    refusals: dict[str, str] = {}
    duplicates: set[str] = set()
    seen: set[str] = set()
    for document in attestations:
        operator = document.get("operator") if isinstance(document, Mapping) else None
        lookup = operator if isinstance(operator, str) else None
        if isinstance(lookup, str) and lookup in seen:
            duplicates.add(lookup)
            refusals[lookup] = "operator_duplicate"
            verified.pop(lookup, None)
            continue
        verifier = _resolve_verifier(verifiers, lookup)
        if verifier is None:
            refusals[str(lookup or "?")] = "verifier_missing"
            continue
        if isinstance(lookup, str):
            seen.add(lookup)
        try:
            record = verify_attestation(document, verifier, now=now)
        except DisjointnessError as exc:
            refusals[str(lookup or "?")] = exc.code
            continue
        if record["operator"] in verified:
            duplicates.add(record["operator"])
            refusals[record["operator"]] = "operator_duplicate"
            verified.pop(record["operator"], None)
            continue
        verified[record["operator"]] = record
    shared: list[dict[str, str]] = []
    names = sorted(verified)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            for dim in dims:
                va = verified[a]["claims"][dim].get("value")
                vb = verified[b]["claims"][dim].get("value")
                if va is not None and va == vb:
                    shared.append({"a": a, "b": b, "dimension": dim, "value": va})
    return {"operators": verified, "refusals": refusals, "duplicates": sorted(duplicates),
            "shared": shared}


def check_attested_quorum(
    attestations: Iterable[Mapping[str, Any]],
    verifiers: Mapping[str, Any],
    quorum: int,
    *,
    now: Optional[float] = None,
    dimensions: Iterable[str] = REQUIRED_DIMENSIONS,
) -> dict[str, Any]:
    """Return whether at least ``quorum`` pairwise-disjoint attested operators exist.

    Exact backtracking search over verified operators (worst case exponential
    when no quorum exists), so a disjoint quorum is found even when a greedy
    choice would miss it. ``dimensions`` must be a non-empty subset of
    ``REQUIRED_DIMENSIONS``; a subset checks only those dimensions and the
    default checks all three. The result is ``{"sufficient": bool, "quorum":
    quorum, "operators": [...], "graph": {...}}``; callers refuse consent
    with ``insufficient_attested_disjointness`` when ``sufficient`` is false.
    A duplicated operator id fails closed for the whole quorum.
    """
    if not isinstance(quorum, int) or isinstance(quorum, bool) or quorum < 1:
        raise DisjointnessError("quorum must be a positive integer", "quorum_invalid")
    dims = tuple(dimensions)
    graph = operator_graph(attestations, verifiers, now=now, dimensions=dims)
    if graph.get("duplicates"):
        return {"sufficient": False, "quorum": quorum, "operators": [], "graph": graph}
    names = sorted(graph["operators"])

    def compatible(a: str, b: str) -> bool:
        ca = graph["operators"][a]["claims"]
        cb = graph["operators"][b]["claims"]
        return all(ca[dim]["value"] != cb[dim]["value"] for dim in dims)

    def search(start: int, chosen: list[str]) -> Optional[list[str]]:
        if len(chosen) >= quorum:
            return chosen
        if len(chosen) + (len(names) - start) < quorum:
            return None
        for index in range(start, len(names)):
            name = names[index]
            if all(compatible(name, other) for other in chosen):
                found = search(index + 1, chosen + [name])
                if found is not None:
                    return found
        return None

    selected = search(0, []) or []
    return {
        "sufficient": len(selected) >= quorum,
        "quorum": quorum,
        "operators": selected,
        "graph": graph,
    }
