# -*- coding: utf-8 -*-
"""Signed policy bundles, version store, and reproducible snapshot tokens.

This module is the signed-policy lifecycle layer for Lokahi:

* **Policy bundle format** (``lokahi-policy-bundle/v1``) -- a JSON document
  carrying ``bundle_id``, integer ``version``, a ``payload`` with either
  ordered ``rules`` (evaluated by :func:`lokahi.evaluate_rules`) or a
  Lokahi ``manifest`` (evaluated by the 15-rule engine), a SHA-256 digest of
  the RFC 8785 (JCS) canonical body, and at least one Ed25519 signature over
  those canonical bytes.  The Ed25519 primitives are the repository's
  existing optional-extra implementation (``lokahi_consent`` /
  ``cryptography``); a missing extra refuses with a typed error rather than
  falling back to an unauthenticated format.
* **Version store** (:class:`PolicyBundleStore`) -- an on-disk store that
  verifies a bundle against caller-trusted keys before activating it, keeps
  every stored version immutable, rejects a version conflict (the same
  ``bundle_id`` and ``version`` with a different digest, or a stale version
  number), and rolls the active pointer back to the previous version.
* **Snapshot token** (``lokahi-snapshot-token/v1``) -- captures the bundle
  id/version/digest, the call input, and the decision record.  Its own digest
  covers every field so tampering is refused; :func:`replay_snapshot_token`
  re-evaluates the signed bundle from the token input and requires the
  decision to reproduce byte-identically under JCS.

CLI (also dispatched by the ``lokahi`` entry point as ``lokahi bundle ...``)::

    lokahi bundle sign --id safety --version 2 --payload rules.json \\
        --key signing.key --out bundle.json
    lokahi bundle verify bundle.json --key signing.key.pub
    lokahi bundle activate bundle.json --key signing.key.pub --store ./store
    lokahi bundle rollback --store ./store --bundle-id safety
    lokahi bundle decide bundle.json --key signing.key.pub \\
        --input input.json --out token.json
    lokahi bundle replay --token token.json --bundle bundle.json \\
        --key signing.key.pub

Exit codes: 0 verified/evaluated, 1 refused (tampered, unsigned, wrong key,
version conflict, no previous version, token/replay mismatch), 3 usage or
infrastructure error (bad invocation, unreadable file or key).

Standard library only; Ed25519 is the existing optional ``signatures`` extra.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import hmac
import json
import os
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Sequence, Union

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

import lokahi_bundle  # noqa: E402
from lokahi import (  # noqa: E402
    Action,
    Consent,
    Decision,
    Manifest,
    bind_consents,
    canonical_jcs,
    evaluate,
    evaluate_rules,
)

try:  # noqa: E402 - Ed25519 is the existing optional extra, never a core dep
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519_AVAILABLE = True
except ImportError:  # pragma: no cover
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519_AVAILABLE = False


POLICY_BUNDLE_FORMAT = "lokahi-policy-bundle/v1"
SNAPSHOT_TOKEN_FORMAT = "lokahi-snapshot-token/v1"
STORE_FORMAT = "lokahi-policy-store/v1"
ALG_ED25519 = "ed25519"
BUNDLE_KEYS = frozenset({"format", "bundle_id", "version", "payload", "digest", "signatures"})
TOKEN_KEYS = frozenset({"format", "bundle", "input", "decision", "decision_digest", "digest"})
MAX_BUNDLE_BYTES = 16 * 1024 * 1024


# ---------------------------------------------------------------------------
# Typed errors
# ---------------------------------------------------------------------------

class PolicyBundleError(Exception):
    """Base class for every policy-bundle refusal. Callers fail closed."""


class PolicyBundleFormatError(PolicyBundleError):
    """The bundle, store index, or token is structurally malformed."""


class PolicyBundleIOError(PolicyBundleFormatError):
    """A bundle, token, or payload file could not be read."""


class PolicyBundleInputError(PolicyBundleError):
    """Call input for a bundle decision is missing or malformed."""


class PolicyBundleIntegrityError(PolicyBundleError):
    """The canonical digest does not match the bundle body."""


class PolicyBundleSignatureError(PolicyBundleError):
    """The bundle is unsigned or no signature verifies against a trusted key."""


class UntrustedBundleKeyError(PolicyBundleSignatureError):
    """The bundle names an unknown algorithm or no trusted key verifies it."""


class BundleVersionConflictError(PolicyBundleError):
    """A version conflict: same id/version with different content, or stale."""


class BundleStoreError(PolicyBundleError):
    """The version store could not be read or written safely."""


class BundleNotFoundError(BundleStoreError, LookupError):
    """No stored bundle matches the requested id/version."""


class RollbackUnavailableError(BundleStoreError):
    """There is no previous activated version to roll back to."""


class SnapshotTokenError(PolicyBundleError):
    """A snapshot token is malformed, tampered with, or fails replay."""


class SnapshotTokenTamperedError(SnapshotTokenError):
    """The token digest or decision digest does not match its contents."""


class SnapshotTokenReplayError(SnapshotTokenError):
    """Replaying the token against the bundle did not reproduce the decision."""


class PolicyBundleKeyFileError(PolicyBundleError):
    """A CLI key file could not be read or is not an Ed25519 key."""


# ---------------------------------------------------------------------------
# Validation helpers
# ---------------------------------------------------------------------------

def _validate_bundle_id(value: Any) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyBundleFormatError(f"bundle_id must be a non-empty string, got {value!r}")
    if len(value) > 128:
        raise PolicyBundleFormatError("bundle_id must be at most 128 characters")
    if value in (".", ".."):
        raise PolicyBundleFormatError(f"bundle_id {value!r} is not a valid id")
    for char in value:
        if not (char.isalnum() or char in "._:-"):
            raise PolicyBundleFormatError(
                f"bundle_id {value!r} may contain only letters, digits, '.', '_', ':', '-'"
            )
    return value


def _validate_version(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise PolicyBundleFormatError(f"bundle version must be an integer >= 1, got {value!r}")
    return value


def _json_copy(value: Any, *, what: str) -> Any:
    """Deep-copy a JSON value and refuse non-finite / non-JSON content."""
    try:
        copied = copy.deepcopy(value)
        canonical_jcs(copied)
    except (TypeError, ValueError) as exc:
        raise PolicyBundleFormatError(f"{what} is not canonical JSON: {exc}") from exc
    return copied


def _validate_payload(payload: Any) -> dict:
    if not isinstance(payload, Mapping):
        raise PolicyBundleFormatError("bundle payload must be a JSON object")
    copied = _json_copy(dict(payload), what="bundle payload")
    has_rules = "rules" in copied
    has_manifest = "manifest" in copied
    if has_rules == has_manifest:
        raise PolicyBundleFormatError(
            "bundle payload must carry exactly one of 'rules' or 'manifest'"
        )
    if has_rules:
        rules = copied["rules"]
        if not isinstance(rules, list):
            raise PolicyBundleFormatError("bundle payload 'rules' must be a list")
        for index, rule in enumerate(rules):
            if not isinstance(rule, dict):
                raise PolicyBundleFormatError(f"bundle rule[{index}] must be an object")
            raw_effect = rule.get("effect", rule.get("verdict"))
            if not isinstance(raw_effect, str) or not raw_effect.strip():
                raise PolicyBundleFormatError(
                    f"bundle rule[{index}] needs a non-empty string 'effect'"
                )
            if "when" in rule:
                raise PolicyBundleFormatError(
                    f"bundle rule[{index}] cannot carry a callable 'when'; use 'conditions'"
                )
            if "conditions" in rule and not isinstance(rule["conditions"], dict):
                raise PolicyBundleFormatError(
                    f"bundle rule[{index}] 'conditions' must be an object"
                )
    else:
        manifest = copied["manifest"]
        if not isinstance(manifest, dict):
            raise PolicyBundleFormatError("bundle payload 'manifest' must be an object")
        try:
            Manifest.from_dict(manifest)
        except (TypeError, ValueError) as exc:
            raise PolicyBundleFormatError(f"bundle payload 'manifest' is invalid: {exc}") from exc
    return copied


def _canonical_body(bundle_id: Any, version: Any, payload: Any) -> dict:
    return {
        "format": POLICY_BUNDLE_FORMAT,
        "bundle_id": _validate_bundle_id(bundle_id),
        "version": _validate_version(version),
        "payload": _validate_payload(payload),
    }


def bundle_digest(bundle_id: str, version: int, payload: Mapping[str, Any]) -> str:
    """SHA-256 of the JCS canonical bundle body (id, version, payload)."""
    body = _canonical_body(bundle_id, version, payload)
    return hashlib.sha256(canonical_jcs(body)).hexdigest()


# ---------------------------------------------------------------------------
# Ed25519 signing and verification
# ---------------------------------------------------------------------------

def _require_ed25519() -> None:
    if not _ED25519_AVAILABLE:
        raise PolicyBundleSignatureError(
            "Ed25519 policy bundles require the 'cryptography' package "
            "(lokahi[signatures]); refusing rather than falling back"
        )


def _is_ed25519_signer(signer: Any) -> bool:
    if signer is None:
        return False
    if _ED25519_AVAILABLE and isinstance(signer, Ed25519Signer):
        return True
    return (
        callable(getattr(signer, "sign", None))
        and callable(getattr(signer, "verify", None))
        and hasattr(signer, "public_bytes")
        and hasattr(signer, "private_bytes")
    )


def _parse_signatures(raw: Any) -> list[dict]:
    if not isinstance(raw, list) or not raw:
        raise PolicyBundleFormatError("bundle must carry at least one signature")
    parsed: list[dict] = []
    for entry in raw:
        if not isinstance(entry, dict):
            raise PolicyBundleFormatError("bundle signature entries must be objects")
        extra = set(entry) - {"alg", "signature", "kid"}
        if extra:
            raise PolicyBundleFormatError(
                f"bundle signature entry has unknown field(s): {', '.join(sorted(extra))}"
            )
        alg = entry.get("alg")
        if not isinstance(alg, str) or not alg.strip():
            raise PolicyBundleFormatError("bundle signature entry is missing its 'alg'")
        signature = entry.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            raise PolicyBundleFormatError("bundle signature entry is missing its 'signature'")
        kid = entry.get("kid")
        if kid is not None and (not isinstance(kid, str) or not kid.strip()):
            raise PolicyBundleFormatError("bundle signature 'kid' must be a non-empty string")
        entry_out = {
            "alg": alg.strip().lower(),
            "signature": signature.strip(),
        }
        if isinstance(kid, str):
            entry_out["kid"] = kid.strip()
        parsed.append(entry_out)
    for entry in parsed:
        if entry["alg"] != ALG_ED25519:
            raise UntrustedBundleKeyError(
                f"unknown bundle signature alg {entry['alg']!r}; accepted algs: {ALG_ED25519}"
            )
    return parsed


def _normalise_trusted(trusted_keys: Any) -> tuple[Optional[dict[str, Any]], list[Any]]:
    if trusted_keys is None:
        raise PolicyBundleSignatureError("no trusted keys configured; refusing an unverified bundle")
    if isinstance(trusted_keys, Mapping):
        if not trusted_keys:
            raise PolicyBundleSignatureError("no trusted keys configured; refusing an unverified bundle")
        return {str(k): v for k, v in trusted_keys.items()}, []
    if isinstance(trusted_keys, (str, bytes, bytearray)) or hasattr(trusted_keys, "verify"):
        return None, [trusted_keys]
    entries = list(trusted_keys)  # type: ignore[arg-type]
    if not entries:
        raise PolicyBundleSignatureError("no trusted keys configured; refusing an unverified bundle")
    return None, entries


def _candidates_for(trusted: Any) -> list[Any]:
    if hasattr(trusted, "verify"):
        return [trusted]
    try:
        return list(lokahi_bundle._ed25519_candidates(trusted))  # noqa: SLF001 - shared key parsing
    except lokahi_bundle.BundleError as exc:
        raise PolicyBundleSignatureError(f"unusable trusted key: {exc}") from exc


def _try_verify(verifier: Any, payload: bytes, signature_hex: str) -> bool:
    try:
        return bool(verifier.verify(payload, signature_hex))
    except Exception:  # noqa: BLE001 - a raising verifier is a failed verification
        return False


def _verify_bundle_signatures(body: dict, signatures: list[dict], trusted_keys: Any) -> None:
    _require_ed25519()
    by_kid, entries = _normalise_trusted(trusted_keys)
    payload = canonical_jcs(body)
    verified = False
    for entry in signatures:
        if by_kid is not None:
            kid = entry.get("kid")
            if kid is not None:
                if kid not in by_kid:
                    continue
                pool = [by_kid[kid]]
            else:
                pool = list(by_kid.values())
        else:
            pool = entries
        candidates: list[Any] = []
        for trusted in pool:
            candidates.extend(_candidates_for(trusted))
        if any(_try_verify(v, payload, entry["signature"]) for v in candidates):
            verified = True
            break
    if not verified:
        raise UntrustedBundleKeyError(
            "bundle signature verifies against no trusted key "
            "(bad signature, or the signing key is not trusted here)"
        )


# ---------------------------------------------------------------------------
# Bundle sign / verify
# ---------------------------------------------------------------------------

def sign_policy_bundle(
    bundle_id: str,
    version: int,
    payload: Mapping[str, Any],
    signer: Any,
    *,
    key_id: Optional[str] = None,
) -> dict:
    """Sign a policy bundle body with an Ed25519 signer and return the document."""
    _require_ed25519()
    if not _is_ed25519_signer(signer):
        raise PolicyBundleSignatureError(
            "policy bundles require an Ed25519 signer (the existing optional "
            "'signatures' extra); refusing another key type"
        )
    if key_id is not None and (not isinstance(key_id, str) or not key_id.strip()):
        raise PolicyBundleFormatError("key_id must be a non-empty string when given")
    body = _canonical_body(bundle_id, version, payload)
    payload_bytes = canonical_jcs(body)
    digest_hex = hashlib.sha256(payload_bytes).hexdigest()
    signature = signer.sign(payload_bytes)
    if isinstance(signature, (bytes, bytearray)):
        signature = bytes(signature).hex()
    if not isinstance(signature, str) or not signature.strip():
        raise PolicyBundleSignatureError("signer returned an empty signature")
    entry: dict[str, Any] = {"alg": ALG_ED25519, "signature": signature.strip()}
    if key_id is not None:
        entry["kid"] = key_id.strip()
    return {**body, "digest": digest_hex, "signatures": [entry]}


def _verify_bundle_integrity(document: Any) -> dict:
    """Validate structure + canonical digest without checking trusted keys."""
    if isinstance(document, (str, os.PathLike)):
        document = _read_json_file(Path(document), what="policy bundle")
    if not isinstance(document, Mapping):
        raise PolicyBundleFormatError("policy bundle must be a JSON object")
    extra = set(document) - BUNDLE_KEYS
    if extra:
        raise PolicyBundleFormatError(
            f"policy bundle has unknown field(s): {', '.join(sorted(extra))}"
        )
    if document.get("format") != POLICY_BUNDLE_FORMAT:
        raise PolicyBundleFormatError(
            f"policy bundle format must be {POLICY_BUNDLE_FORMAT!r}, "
            f"got {document.get('format')!r}"
        )
    body = _canonical_body(
        document.get("bundle_id"),
        document.get("version"),
        document.get("payload"),
    )
    declared = document.get("digest")
    if (
        not isinstance(declared, str)
        or len(declared) != 64
        or any(c not in "0123456789abcdef" for c in declared)
    ):
        raise PolicyBundleFormatError("bundle digest must be 64 lowercase hex characters")
    computed = hashlib.sha256(canonical_jcs(body)).hexdigest()
    if not hmac.compare_digest(computed, declared):
        raise PolicyBundleIntegrityError(
            f"bundle digest mismatch: declared {declared[:12]}..., computed {computed[:12]}..."
        )
    signatures = _parse_signatures(document.get("signatures"))
    normalized = {
        **body,
        "digest": declared,
        "signatures": signatures,
    }
    return normalized


def verify_policy_bundle(document: Any, trusted_keys: Any) -> dict:
    """Verify a bundle document (or path) against trusted Ed25519 keys."""
    bundle = _verify_bundle_integrity(document)
    body = {
        "format": bundle["format"],
        "bundle_id": bundle["bundle_id"],
        "version": bundle["version"],
        "payload": bundle["payload"],
    }
    _verify_bundle_signatures(body, bundle["signatures"], trusted_keys)
    return bundle


def verify_policy_bundle_file(path: Union[str, os.PathLike], trusted_keys: Any) -> dict:
    """Read and verify a policy bundle JSON file against trusted keys."""
    return verify_policy_bundle(_read_json_file(Path(path), what="policy bundle"), trusted_keys)


def write_policy_bundle(path: Union[str, os.PathLike], bundle: Mapping[str, Any]) -> None:
    """Write a signed bundle as deterministic canonical JSON."""
    normalized = _verify_bundle_integrity(bundle)
    _atomic_write(Path(path), canonical_jcs(normalized) + b"\n")


# ---------------------------------------------------------------------------
# Decision evaluation and snapshot tokens
# ---------------------------------------------------------------------------

def _decision_to_dict(decision: Decision) -> dict:
    return {
        "verdict": decision.verdict,
        "reasons": list(decision.reasons),
        "quorum_required": int(decision.quorum_required),
        "quorum_met": int(decision.quorum_met),
        "actuator_interlock": decision.actuator_interlock,
        "allowed": bool(decision.allowed),
        "outcome": decision.outcome,
        "on_fail": decision.on_fail,
        "obligations": [obligation.to_dict() for obligation in decision.obligations],
    }


class _BundleAuthVerifier:
    """Manifest marker verifier for a bundle-authenticated manifest payload.

    The bundle's Ed25519 signature covers the manifest bytes; after the bundle
    verifies, the 15-rule engine still runs every other check (expiry,
    forbidden features, jurisdiction, residency, physical envelope, consent)
    against a manifest marked with this bundle's digest.
    """

    def __init__(self, marker: str) -> None:
        self._marker = marker

    def verify(self, payload: bytes, signature: str) -> bool:
        return (
            isinstance(signature, str)
            and signature.isascii()
            and hmac.compare_digest(signature, self._marker)
        )


def _action_from_input(spec: Any) -> Action:
    if not isinstance(spec, Mapping):
        raise PolicyBundleInputError("manifest bundle input 'action' must be an object")
    allowed = {
        "requester", "tool", "features", "jurisdiction", "requester_operator",
        "purpose", "reversible", "population_affecting", "stores_in",
        "declared_by", "exceptions_used", "physical_params",
    }
    unknown = set(spec) - allowed
    if unknown:
        raise PolicyBundleInputError(
            f"manifest bundle input 'action' has unknown field(s): {', '.join(sorted(unknown))}"
        )
    missing = [key for key in ("requester", "tool", "features", "jurisdiction") if key not in spec]
    if missing:
        raise PolicyBundleInputError(
            f"manifest bundle input 'action' is missing field(s): {', '.join(missing)}"
        )
    if not isinstance(spec["features"], list) or not all(isinstance(f, str) for f in spec["features"]):
        raise PolicyBundleInputError("action.features must be a list of strings")
    stores_in = spec.get("stores_in", [])
    if not isinstance(stores_in, list) or not all(isinstance(s, str) for s in stores_in):
        raise PolicyBundleInputError("action.stores_in must be a list of strings")
    if not isinstance(spec["requester"], str) or not isinstance(spec["tool"], str):
        raise PolicyBundleInputError("action.requester and action.tool must be strings")
    if not isinstance(spec["jurisdiction"], str):
        raise PolicyBundleInputError("action.jurisdiction must be a string")
    for flag in ("reversible", "population_affecting"):
        if flag in spec and not isinstance(spec[flag], bool):
            raise PolicyBundleInputError(f"action.{flag} must be a boolean")
    if "exceptions_used" in spec and (
        isinstance(spec["exceptions_used"], bool) or not isinstance(spec["exceptions_used"], int)
    ):
        raise PolicyBundleInputError("action.exceptions_used must be an integer")
    if "physical_params" in spec and spec["physical_params"] is not None and not isinstance(
        spec["physical_params"], Mapping
    ):
        raise PolicyBundleInputError("action.physical_params must be an object or null")
    try:
        return Action(
            requester=spec["requester"],
            tool=spec["tool"],
            features=list(spec["features"]),
            jurisdiction=spec["jurisdiction"],
            requester_operator=str(spec.get("requester_operator", "")),
            purpose=str(spec.get("purpose", "")),
            reversible=bool(spec.get("reversible", True)),
            population_affecting=bool(spec.get("population_affecting", False)),
            stores_in=list(stores_in),
            declared_by=spec.get("declared_by"),
            exceptions_used=int(spec.get("exceptions_used", 0)),
            physical_params=(
                dict(spec["physical_params"])
                if spec.get("physical_params") is not None else None
            ),
        )
    except (TypeError, ValueError) as exc:
        raise PolicyBundleInputError(f"invalid action input: {exc}") from exc


def _consents_from_input(value: Any) -> list[Consent]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise PolicyBundleInputError("manifest bundle input 'consents' must be a list")
    out: list[Consent] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise PolicyBundleInputError(f"consents[{index}] must be an object")
        try:
            out.append(Consent(
                operator=str(item.get("operator", "")),
                node=str(item.get("node", "")),
                agents=int(item.get("agents", 1)),
                decision=str(item.get("decision", "pending")),
                bound_action_digest=str(item.get("bound_action_digest", "")),
                approval_nonce=str(item.get("approval_nonce", "")),
            ))
        except (TypeError, ValueError) as exc:
            raise PolicyBundleInputError(f"consents[{index}] is invalid: {exc}") from exc
    return out


def evaluate_policy_bundle(bundle: Mapping[str, Any], inputs: Mapping[str, Any]) -> dict:
    """Evaluate one call input against an integrity-checked policy bundle.

    The bundle digest must match its body. Signature trust is established by
    :func:`verify_policy_bundle` before calling this (or by
    :func:`replay_snapshot_token` with ``trusted_keys``).
    """
    verified = _verify_bundle_integrity(bundle)
    if not isinstance(inputs, Mapping):
        raise PolicyBundleInputError("bundle call input must be a JSON object")
    try:
        input_copy = _json_copy(dict(inputs), what="bundle call input")
    except PolicyBundleFormatError as exc:
        raise PolicyBundleInputError(str(exc)) from exc
    payload = verified["payload"]
    if "rules" in payload:
        decision = evaluate_rules(payload["rules"], input_copy)
        return _decision_to_dict(decision)

    # Manifest payload: the bundle signature authenticates the manifest bytes,
    # then the normal 15-rule engine runs with a deterministic clock from input.
    manifest_doc = copy.deepcopy(payload["manifest"])
    allowed_inputs = {"action", "consents", "now", "timed_out", "round_nonce"}
    unknown = set(input_copy) - allowed_inputs
    if unknown:
        raise PolicyBundleInputError(
            f"manifest bundle input has unknown field(s): {', '.join(sorted(unknown))}"
        )
    if "action" not in input_copy:
        raise PolicyBundleInputError("manifest bundle input needs an 'action' object")
    now = input_copy.get("now")
    if isinstance(now, bool) or not isinstance(now, (int, float)):
        raise PolicyBundleInputError("manifest bundle input needs a numeric 'now'")
    timed_out = input_copy.get("timed_out", False)
    if not isinstance(timed_out, bool):
        raise PolicyBundleInputError("manifest bundle input 'timed_out' must be a boolean")
    round_nonce = input_copy.get("round_nonce", "")
    if not isinstance(round_nonce, str):
        raise PolicyBundleInputError("manifest bundle input 'round_nonce' must be a string")
    action = _action_from_input(input_copy["action"])
    consents = _consents_from_input(input_copy.get("consents"))
    manifest = Manifest.from_dict(manifest_doc)
    marker = f"bundle-authenticated:{verified['digest']}"
    manifest.signature = marker
    if any(not c.bound_action_digest for c in consents):
        consents = bind_consents(consents, manifest, action, round_nonce)
    decision = evaluate(
        manifest,
        action,
        consents,
        signer=_BundleAuthVerifier(marker),
        now=float(now),
        timed_out=timed_out,
        round_nonce=round_nonce,
    )
    return _decision_to_dict(decision)


def create_snapshot_token(bundle: Mapping[str, Any], inputs: Mapping[str, Any]) -> dict:
    """Create a digest-bound snapshot token for one bundle decision."""
    verified = _verify_bundle_integrity(bundle)
    if not isinstance(inputs, Mapping):
        raise PolicyBundleInputError("bundle call input must be a JSON object")
    try:
        input_copy = _json_copy(dict(inputs), what="bundle call input")
    except PolicyBundleFormatError as exc:
        raise PolicyBundleInputError(str(exc)) from exc
    decision = evaluate_policy_bundle(verified, input_copy)
    decision_digest = hashlib.sha256(canonical_jcs(decision)).hexdigest()
    body = {
        "format": SNAPSHOT_TOKEN_FORMAT,
        "bundle": {
            "bundle_id": verified["bundle_id"],
            "version": verified["version"],
            "digest": verified["digest"],
        },
        "input": input_copy,
        "decision": decision,
        "decision_digest": decision_digest,
    }
    token_digest = hashlib.sha256(canonical_jcs(body)).hexdigest()
    return {**body, "digest": token_digest}


def _verify_snapshot_token(token: Any) -> dict:
    if not isinstance(token, Mapping):
        raise SnapshotTokenError("snapshot token must be a JSON object")
    extra = set(token) - TOKEN_KEYS
    if extra:
        raise SnapshotTokenError(f"snapshot token has unknown field(s): {', '.join(sorted(extra))}")
    if token.get("format") != SNAPSHOT_TOKEN_FORMAT:
        raise SnapshotTokenError(
            f"snapshot token format must be {SNAPSHOT_TOKEN_FORMAT!r}, got {token.get('format')!r}"
        )
    bundle_ref = token.get("bundle")
    if not isinstance(bundle_ref, Mapping) or set(bundle_ref) != {"bundle_id", "version", "digest"}:
        raise SnapshotTokenError("snapshot token 'bundle' must have bundle_id, version, digest")
    try:
        bundle_id = _validate_bundle_id(bundle_ref.get("bundle_id"))
        version = _validate_version(bundle_ref.get("version"))
    except PolicyBundleFormatError as exc:
        raise SnapshotTokenError(f"snapshot token bundle reference is invalid: {exc}") from exc
    bundle_digest_value = bundle_ref.get("digest")
    if (
        not isinstance(bundle_digest_value, str)
        or len(bundle_digest_value) != 64
        or any(c not in "0123456789abcdef" for c in bundle_digest_value)
    ):
        raise SnapshotTokenError("snapshot token bundle digest must be 64 lowercase hex characters")
    input_value = token.get("input")
    if not isinstance(input_value, Mapping):
        raise SnapshotTokenError("snapshot token 'input' must be an object")
    try:
        input_copy = _json_copy(dict(input_value), what="snapshot token input")
        decision = token.get("decision")
        if not isinstance(decision, Mapping):
            raise SnapshotTokenError("snapshot token 'decision' must be an object")
        decision_copy = _json_copy(dict(decision), what="snapshot token decision")
    except PolicyBundleFormatError as exc:
        raise SnapshotTokenError(str(exc)) from exc
    declared_decision_digest = token.get("decision_digest")
    computed_decision_digest = hashlib.sha256(canonical_jcs(decision_copy)).hexdigest()
    if not isinstance(declared_decision_digest, str) or not hmac.compare_digest(
        declared_decision_digest, computed_decision_digest
    ):
        raise SnapshotTokenTamperedError("snapshot token decision digest mismatch")
    declared_digest = token.get("digest")
    body = {
        "format": SNAPSHOT_TOKEN_FORMAT,
        "bundle": {
            "bundle_id": bundle_id,
            "version": version,
            "digest": bundle_digest_value,
        },
        "input": input_copy,
        "decision": decision_copy,
        "decision_digest": declared_decision_digest,
    }
    computed_digest = hashlib.sha256(canonical_jcs(body)).hexdigest()
    if not isinstance(declared_digest, str) or not hmac.compare_digest(declared_digest, computed_digest):
        raise SnapshotTokenTamperedError("snapshot token digest mismatch")
    return {**body, "digest": declared_digest}


def verify_snapshot_token(token: Any) -> dict:
    """Verify a snapshot token's shape and self-digest; return the normalized token."""
    return _verify_snapshot_token(token)


def replay_snapshot_token(
    token: Any,
    bundle: Any,
    *,
    trusted_keys: Any = None,
) -> dict:
    """Recompute the decision from token input and require byte-identical JCS.

    With ``trusted_keys`` the bundle signature is verified as well; without it
    the bundle's canonical digest is still checked and must match the token's
    pinned bundle digest. Returns the reproduced decision record.
    """
    normalized = _verify_snapshot_token(token)
    if trusted_keys is not None:
        verified = verify_policy_bundle(bundle, trusted_keys)
    else:
        verified = _verify_bundle_integrity(bundle)
    ref = normalized["bundle"]
    if (
        verified["bundle_id"] != ref["bundle_id"]
        or verified["version"] != ref["version"]
        or verified["digest"] != ref["digest"]
    ):
        raise SnapshotTokenReplayError(
            "snapshot token pins bundle "
            f"{ref['bundle_id']} v{ref['version']} ({ref['digest'][:12]}...) "
            f"but supplied bundle is {verified['bundle_id']} v{verified['version']} "
            f"({verified['digest'][:12]}...)"
        )
    recomputed = evaluate_policy_bundle(verified, normalized["input"])
    recomputed_bytes = canonical_jcs(recomputed)
    expected_bytes = canonical_jcs(normalized["decision"])
    if recomputed_bytes != expected_bytes:
        raise SnapshotTokenReplayError(
            "snapshot token decision does not reproduce byte-identically from bundle + input"
        )
    if hashlib.sha256(recomputed_bytes).hexdigest() != normalized["decision_digest"]:
        raise SnapshotTokenReplayError("reproduced decision digest does not match token")
    return recomputed


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def _read_json_file(path: Path, *, what: str) -> Any:
    try:
        raw = path.read_bytes()
    except (OSError, ValueError) as exc:
        raise PolicyBundleIOError(f"{what} {path} is unreadable: {exc}") from exc
    if len(raw) > MAX_BUNDLE_BYTES:
        raise PolicyBundleFormatError(f"{what} {path} exceeds {MAX_BUNDLE_BYTES} bytes")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise PolicyBundleFormatError(f"{what} {path} is not valid UTF-8 JSON: {exc}") from exc


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Version store
# ---------------------------------------------------------------------------

@dataclass
class _BundleState:
    versions: dict[int, str]      # version -> digest
    history: list[int]            # activation stack
    cursor: int                   # index of active version in history

    @property
    def active_version(self) -> Optional[int]:
        if not self.history:
            return None
        return self.history[self.cursor]

    def to_dict(self) -> dict:
        return {
            "versions": [
                {"version": version, "digest": self.versions[version]}
                for version in sorted(self.versions)
            ],
            "history": list(self.history),
            "cursor": self.cursor,
        }

    @classmethod
    def from_dict(cls, data: Any, *, bundle_id: str) -> "_BundleState":
        if not isinstance(data, Mapping):
            raise BundleStoreError(f"store state for {bundle_id!r} must be an object")
        raw_versions = data.get("versions")
        if not isinstance(raw_versions, list):
            raise BundleStoreError(f"store versions for {bundle_id!r} must be a list")
        versions: dict[int, str] = {}
        for entry in raw_versions:
            if not isinstance(entry, Mapping):
                raise BundleStoreError(f"store version entry for {bundle_id!r} must be an object")
            try:
                version = _validate_version(entry.get("version"))
            except PolicyBundleFormatError as exc:
                raise BundleStoreError(f"store version for {bundle_id!r} is invalid: {exc}") from exc
            digest = entry.get("digest")
            if (
                not isinstance(digest, str)
                or len(digest) != 64
                or any(c not in "0123456789abcdef" for c in digest)
            ):
                raise BundleStoreError(f"store digest for {bundle_id!r} v{version} is invalid")
            if version in versions:
                raise BundleStoreError(f"store lists duplicate version {version} for {bundle_id!r}")
            versions[version] = digest
        history = data.get("history")
        if not isinstance(history, list) or not all(
            isinstance(v, int) and not isinstance(v, bool) for v in history
        ):
            raise BundleStoreError(f"store history for {bundle_id!r} must be a list of integers")
        if any(v not in versions for v in history):
            raise BundleStoreError(f"store history for {bundle_id!r} references an unknown version")
        cursor = data.get("cursor")
        if isinstance(cursor, bool) or not isinstance(cursor, int):
            raise BundleStoreError(f"store cursor for {bundle_id!r} must be an integer")
        if history:
            if not (0 <= cursor < len(history)):
                raise BundleStoreError(f"store cursor for {bundle_id!r} is out of range")
        elif cursor != 0:
            raise BundleStoreError(f"store cursor for empty {bundle_id!r} must be 0")
        return cls(versions=versions, history=history, cursor=cursor)


class PolicyBundleStore:
    """On-disk signed policy bundle versions with activate and rollback."""

    def __init__(self, path: Union[str, os.PathLike]) -> None:
        self.path = Path(path)
        try:
            self.path.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise BundleStoreError(f"cannot create policy bundle store {self.path}: {exc}") from exc
        if not self.path.is_dir():
            raise BundleStoreError(f"policy bundle store {self.path} is not a directory")
        self._index_path = self.path / "index.json"
        self._bundles = self._load_index()

    def _load_index(self) -> dict[str, _BundleState]:
        if not self._index_path.exists():
            return {}
        try:
            raw = _read_json_file(self._index_path, what="policy bundle store index")
        except PolicyBundleFormatError as exc:
            raise BundleStoreError(str(exc)) from exc
        if not isinstance(raw, Mapping) or raw.get("format") != STORE_FORMAT:
            raise BundleStoreError(
                f"policy bundle store index format must be {STORE_FORMAT!r}"
            )
        bundles = raw.get("bundles")
        if not isinstance(bundles, Mapping):
            raise BundleStoreError("policy bundle store index 'bundles' must be an object")
        states: dict[str, _BundleState] = {}
        for bundle_id, state in bundles.items():
            _validate_bundle_id(bundle_id)
            states[bundle_id] = _BundleState.from_dict(state, bundle_id=bundle_id)
        return states

    def _save_index(self) -> None:
        doc = {
            "format": STORE_FORMAT,
            "bundles": {
                bundle_id: state.to_dict()
                for bundle_id, state in sorted(self._bundles.items())
            },
        }
        try:
            _atomic_write(self._index_path, canonical_jcs(doc) + b"\n")
        except OSError as exc:
            raise BundleStoreError(f"cannot write policy bundle store index: {exc}") from exc

    def _bundle_path(self, bundle_id: str, version: int) -> Path:
        return self.path / "bundles" / _validate_bundle_id(bundle_id) / f"{_validate_version(version)}.json"

    def _load_stored(
        self,
        bundle_id: str,
        version: int,
        *,
        expected_digest: Optional[str] = None,
        trusted_keys: Any = None,
    ) -> dict:
        path = self._bundle_path(bundle_id, version)
        try:
            document = _read_json_file(path, what="stored policy bundle")
        except PolicyBundleFormatError as exc:
            raise BundleStoreError(str(exc)) from exc
        if trusted_keys is not None:
            verified = verify_policy_bundle(document, trusted_keys)
        else:
            verified = _verify_bundle_integrity(document)
        if verified["bundle_id"] != bundle_id or verified["version"] != version:
            raise BundleStoreError(
                f"stored bundle {path} does not match {bundle_id} v{version}"
            )
        if expected_digest is not None and verified["digest"] != expected_digest:
            raise PolicyBundleIntegrityError(
                f"stored bundle {bundle_id} v{version} digest does not match store index"
            )
        return verified

    def _report(self, bundle_id: str, action: str, previous: Optional[int], changed: bool) -> dict:
        state = self._bundles[bundle_id]
        active = state.active_version
        return {
            "bundle_id": bundle_id,
            "action": action,
            "active_version": active,
            "active_digest": state.versions[active] if active is not None else None,
            "previous_version": previous,
            "history": list(state.history),
            "cursor": state.cursor,
            "changed": changed,
        }

    def activate(self, bundle: Any, trusted_keys: Any) -> dict:
        """Verify and activate a new bundle version; refuse conflicts.

        ``bundle`` may be a bundle document or a path to one. The signature is
        always verified against ``trusted_keys`` before anything is stored.
        """
        verified = verify_policy_bundle(bundle, trusted_keys)
        bundle_id = verified["bundle_id"]
        version = verified["version"]
        digest = verified["digest"]
        state = self._bundles.get(bundle_id)
        if state is None:
            state = _BundleState(versions={}, history=[], cursor=0)
        previous = state.active_version
        if version in state.versions:
            if state.versions[version] != digest:
                raise BundleVersionConflictError(
                    f"version conflict for {bundle_id} v{version}: stored digest "
                    f"{state.versions[version][:12]}... differs from {digest[:12]}..."
                )
            if previous == version:
                return self._report(bundle_id, "activate", previous, False)
            raise BundleVersionConflictError(
                f"{bundle_id} v{version} is already stored but not active; "
                "use rollback to return to a stored version or sign a new version"
            )
        if state.versions and version <= max(state.versions):
            raise BundleVersionConflictError(
                f"version conflict for {bundle_id}: v{version} is not newer than "
                f"stored v{max(state.versions)}; sign a newer version or use rollback"
            )
        path = self._bundle_path(bundle_id, version)
        try:
            _atomic_write(path, canonical_jcs(verified) + b"\n")
        except OSError as exc:
            raise BundleStoreError(f"cannot write stored bundle {path}: {exc}") from exc
        state.versions[version] = digest
        state.history = state.history[: state.cursor + 1] + [version]
        state.cursor = len(state.history) - 1
        self._bundles[bundle_id] = state
        self._save_index()
        return self._report(bundle_id, "activate", previous, True)

    def rollback(self, bundle_id: str, *, trusted_keys: Any = None) -> dict:
        """Move the active pointer to the previous activated version."""
        _validate_bundle_id(bundle_id)
        state = self._bundles.get(bundle_id)
        if state is None or not state.history:
            raise BundleNotFoundError(f"no stored versions for bundle {bundle_id!r}")
        previous = state.active_version
        if state.cursor <= 0:
            raise RollbackUnavailableError(
                f"no previous version to roll back to for {bundle_id!r} (active v{previous})"
            )
        target_cursor = state.cursor - 1
        target_version = state.history[target_cursor]
        # Verify the stored bundle before moving the pointer: a tampered file
        # must not become active even if the index still names its digest.
        self._load_stored(
            bundle_id,
            target_version,
            expected_digest=state.versions[target_version],
            trusted_keys=trusted_keys,
        )
        state.cursor = target_cursor
        self._save_index()
        return self._report(bundle_id, "rollback", previous, True)

    def get(
        self,
        bundle_id: str,
        version: int,
        *,
        trusted_keys: Any = None,
    ) -> dict:
        """Load a stored bundle version, checking digest and optionally signature."""
        _validate_bundle_id(bundle_id)
        _validate_version(version)
        state = self._bundles.get(bundle_id)
        if state is None or version not in state.versions:
            raise BundleNotFoundError(f"bundle {bundle_id!r} v{version} is not in the store")
        return self._load_stored(
            bundle_id,
            version,
            expected_digest=state.versions[version],
            trusted_keys=trusted_keys,
        )

    def active(self, bundle_id: str, *, trusted_keys: Any = None) -> dict:
        """Load the active bundle version for ``bundle_id``."""
        _validate_bundle_id(bundle_id)
        state = self._bundles.get(bundle_id)
        if state is None or state.active_version is None:
            raise BundleNotFoundError(f"no active version for bundle {bundle_id!r}")
        version = state.active_version
        return self.get(bundle_id, version, trusted_keys=trusted_keys)

    def status(self, bundle_id: Optional[str] = None) -> dict:
        """Return the store state (one bundle or all bundles)."""
        if bundle_id is not None:
            _validate_bundle_id(bundle_id)
            state = self._bundles.get(bundle_id)
            if state is None:
                raise BundleNotFoundError(f"no stored versions for bundle {bundle_id!r}")
            active = state.active_version
            return {
                "bundle_id": bundle_id,
                "active_version": active,
                "active_digest": state.versions[active] if active is not None else None,
                "history": list(state.history),
                "cursor": state.cursor,
                "versions": [
                    {"version": v, "digest": state.versions[v]} for v in sorted(state.versions)
                ],
            }
        return {
            "format": STORE_FORMAT,
            "bundles": {
                bid: self.status(bid) for bid in sorted(self._bundles)
            },
        }


class BundleStoreWatcher:
    """Poll a :class:`PolicyBundleStore` and hot-swap the gateway on change.

    ``check_once()`` reads the store's active version for ``bundle_id``; when
    it differs from the last applied version the new bundle is loaded and
    verified against ``trusted_keys`` through the store and handed to
    ``on_change(loaded)``. A refusal is recorded in ``status()`` and keeps
    the last good bundle active (the applied version only advances on a
    successful swap). Single-flight like the other watchers.
    """

    def __init__(
        self,
        store: "PolicyBundleStore",
        bundle_id: str,
        trusted_keys: Any,
        *,
        poll_interval: float = 1.0,
        clock: Any = None,
        on_change: Any = None,
    ) -> None:
        if not isinstance(store, PolicyBundleStore):
            raise BundleStoreError("store must be a PolicyBundleStore")
        _validate_bundle_id(bundle_id)
        if not isinstance(poll_interval, (int, float)) or isinstance(poll_interval, bool) \
                or not (0 < float(poll_interval) <= 3600):
            raise BundleStoreError("poll_interval must be a number of seconds in (0, 3600]")
        if on_change is not None and not callable(on_change):
            raise BundleStoreError("on_change must be callable")
        self.store = store
        self.bundle_id = bundle_id
        self.trusted_keys = trusted_keys
        self.poll_interval = float(poll_interval)
        self._clock = clock if clock is not None else time.time
        self._on_change = on_change
        self._lock = threading.RLock()
        self._check_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._applied_version: Optional[int] = None
        self._last_error: Optional[str] = None
        self._checks = 0
        self._swaps = 0
        self._failures = 0

    @property
    def running(self) -> bool:
        with self._lock:
            return self._thread is not None and self._thread.is_alive()

    def seed(self, version: int) -> None:
        with self._lock:
            self._applied_version = version

    def check_once(self) -> bool:
        if not self._check_lock.acquire(blocking=False):
            return False
        try:
            try:
                store = PolicyBundleStore(self.store.path)
                status = store.status(self.bundle_id)
                active = status.get("active_version")
                if active is None:
                    raise BundleNotFoundError(
                        f"no active version for bundle {self.bundle_id!r}"
                    )
                with self._lock:
                    self._checks += 1
                    changed = active != self._applied_version
                if changed:
                    loaded = store.active(self.bundle_id, trusted_keys=self.trusted_keys)
                    if self._on_change is not None:
                        self._on_change(loaded)
                    loaded_version = loaded.get("version") if isinstance(loaded, dict) else None
                    if not isinstance(loaded_version, int):
                        loaded_version = active
                    with self._lock:
                        self._applied_version = loaded_version
                        self._swaps += 1
                with self._lock:
                    self._last_error = None
                return True
            except Exception as exc:  # noqa: BLE001 - keep last good bundle
                with self._lock:
                    self._failures += 1
                    self._last_error = f"{type(exc).__name__}: {exc}"
                return False
        finally:
            self._check_lock.release()

    def _run(self) -> None:
        while not self._stop.is_set():
            self.check_once()
            self._stop.wait(self.poll_interval)

    def start(self) -> bool:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return False
            self._stop.clear()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
            return True

    def stop(self, timeout: Optional[float] = None) -> bool:
        self._stop.set()
        with self._lock:
            thread = self._thread
        stopped = True
        if thread is not None:
            thread.join(timeout=timeout if timeout is not None else max(2.0, self.poll_interval * 2))
            stopped = not thread.is_alive()
        with self._lock:
            if stopped and self._thread is thread:
                self._thread = None
        return stopped

    def status(self) -> dict:
        with self._lock:
            return {
                "enabled": True,
                "bundle_id": self.bundle_id,
                "applied_version": self._applied_version,
                "checks": self._checks,
                "swaps": self._swaps,
                "failures": self._failures,
                "last_error": self._last_error,
                "running": self.running,
                "poll_interval_s": self.poll_interval,
            }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_signing_key_file(path: str) -> Any:
    try:
        signer = lokahi_bundle._load_signing_key_file(path)  # noqa: SLF001 - shared key loader
    except (OSError, ValueError, lokahi_bundle.BundleError) as exc:
        raise PolicyBundleKeyFileError(f"cannot load signing key {path}: {exc}") from exc
    if not _is_ed25519_signer(signer):
        raise PolicyBundleKeyFileError(
            f"{path}: policy bundle signing requires an Ed25519 key "
            "(ed25519:<hex> seed or PEM private key)"
        )
    return signer


def _load_trusted_key_files(paths: Sequence[str]) -> list[str]:
    keys: list[str] = []
    for path in paths:
        try:
            keys.append(lokahi_bundle._load_trusted_key_file(path))  # noqa: SLF001
        except OSError as exc:
            raise PolicyBundleKeyFileError(f"cannot read trusted key {path}: {exc}") from exc
    return keys


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "bundle":
        args = args[1:]
    parser = argparse.ArgumentParser(
        prog="lokahi bundle",
        description="Sign, verify, activate, roll back, and replay signed policy bundles",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sign_p = sub.add_parser("sign", help="Sign a policy payload into a bundle document")
    sign_p.add_argument("--id", dest="bundle_id", help="Bundle id")
    sign_p.add_argument("--version", type=int, help="Bundle version (integer >= 1)")
    sign_p.add_argument("--payload", help="JSON file with a payload object (rules or manifest)")
    sign_p.add_argument("--in", dest="unsigned", help="Unsigned bundle JSON (bundle_id/version/payload)")
    sign_p.add_argument("--key", required=True, help="Ed25519 signing key file")
    sign_p.add_argument("--out", required=True, help="Output signed bundle JSON")
    sign_p.add_argument("--kid", default=None, help="Optional key id recorded with the signature")
    sign_p.add_argument("--json", dest="json_output", action="store_true", help="Print the signed bundle")

    verify_p = sub.add_parser("verify", help="Verify a signed bundle against trusted key(s)")
    verify_p.add_argument("bundle", help="Signed bundle JSON")
    verify_p.add_argument("--key", required=True, action="append", help="Trusted Ed25519 key file (repeatable)")
    verify_p.add_argument("--json", dest="json_output", action="store_true", help="Print the verified bundle")

    activate_p = sub.add_parser("activate", help="Verify and activate a bundle version in the store")
    activate_p.add_argument("bundle", help="Signed bundle JSON")
    activate_p.add_argument("--key", required=True, action="append", help="Trusted Ed25519 key file (repeatable)")
    activate_p.add_argument("--store", required=True, help="Version store directory")
    activate_p.add_argument("--json", dest="json_output", action="store_true", help="Print the activation report")

    rollback_p = sub.add_parser("rollback", help="Roll the active bundle back to the previous version")
    rollback_p.add_argument("--store", required=True, help="Version store directory")
    rollback_p.add_argument("--bundle-id", required=True, help="Bundle id to roll back")
    rollback_p.add_argument("--key", action="append", default=None, help="Optional trusted key file(s) to re-verify")
    rollback_p.add_argument("--json", dest="json_output", action="store_true", help="Print the rollback report")

    decide_p = sub.add_parser("decide", help="Evaluate call input and write a snapshot token")
    decide_p.add_argument("bundle", help="Signed bundle JSON")
    decide_p.add_argument("--key", required=True, action="append", help="Trusted Ed25519 key file (repeatable)")
    decide_p.add_argument("--input", required=True, help="Call input JSON")
    decide_p.add_argument("--out", required=True, help="Output snapshot token JSON")
    decide_p.add_argument("--json", dest="json_output", action="store_true", help="Print the snapshot token")

    replay_p = sub.add_parser("replay", help="Replay a snapshot token against its bundle and verify")
    replay_p.add_argument("--token", required=True, help="Snapshot token JSON")
    replay_p.add_argument("--bundle", help="Signed bundle JSON")
    replay_p.add_argument("--store", help="Version store directory (loads the token's bundle version)")
    replay_p.add_argument("--key", action="append", default=None, help="Trusted Ed25519 key file(s)")
    replay_p.add_argument("--json", dest="json_output", action="store_true", help="Print the reproduced decision")

    try:
        parsed = parser.parse_args(args)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    try:
        if parsed.command == "sign":
            if parsed.unsigned:
                if parsed.bundle_id or parsed.version is not None or parsed.payload:
                    raise PolicyBundleFormatError(
                        "--in cannot be combined with --id/--version/--payload"
                    )
                doc = _read_json_file(Path(parsed.unsigned), what="unsigned bundle")
                if not isinstance(doc, Mapping):
                    raise PolicyBundleFormatError("unsigned bundle must be a JSON object")
                extra = set(doc) - {"bundle_id", "version", "payload"}
                if extra:
                    raise PolicyBundleFormatError(
                        f"unsigned bundle has unknown field(s): {', '.join(sorted(extra))}"
                    )
                bundle_id = doc.get("bundle_id")
                version = doc.get("version")
                payload = doc.get("payload")
            else:
                if not parsed.bundle_id or parsed.version is None or not parsed.payload:
                    raise PolicyBundleFormatError(
                        "sign needs --id, --version, and --payload (or --in UNSIGNED.json)"
                    )
                bundle_id = parsed.bundle_id
                version = parsed.version
                payload = _read_json_file(Path(parsed.payload), what="policy payload")
            signer = _load_signing_key_file(parsed.key)
            bundle = sign_policy_bundle(
                bundle_id, version, payload, signer, key_id=parsed.kid
            )
            write_policy_bundle(parsed.out, bundle)
            if parsed.json_output:
                _print_json(bundle)
            else:
                print(
                    f"wrote signed policy bundle {bundle['bundle_id']} v{bundle['version']} "
                    f"to {parsed.out} (digest {bundle['digest']})"
                )
            return 0

        if parsed.command == "verify":
            keys = _load_trusted_key_files(parsed.key)
            bundle = verify_policy_bundle_file(parsed.bundle, keys)
            if parsed.json_output:
                _print_json(bundle)
            else:
                print(
                    f"OK: {parsed.bundle} verified "
                    f"({bundle['bundle_id']} v{bundle['version']}, digest {bundle['digest']})"
                )
            return 0

        if parsed.command == "activate":
            keys = _load_trusted_key_files(parsed.key)
            store = PolicyBundleStore(parsed.store)
            report = store.activate(parsed.bundle, keys)
            if parsed.json_output:
                _print_json(report)
            else:
                print(
                    f"active: {report['bundle_id']} v{report['active_version']} "
                    f"(digest {report['active_digest']}, changed={report['changed']})"
                )
            return 0

        if parsed.command == "rollback":
            keys = _load_trusted_key_files(parsed.key) if parsed.key else None
            store = PolicyBundleStore(parsed.store)
            report = store.rollback(parsed.bundle_id, trusted_keys=keys)
            if parsed.json_output:
                _print_json(report)
            else:
                print(
                    f"rolled back: {report['bundle_id']} v{report['previous_version']} -> "
                    f"v{report['active_version']} (digest {report['active_digest']})"
                )
            return 0

        if parsed.command == "decide":
            keys = _load_trusted_key_files(parsed.key)
            bundle = verify_policy_bundle_file(parsed.bundle, keys)
            inputs = _read_json_file(Path(parsed.input), what="bundle call input")
            token = create_snapshot_token(bundle, inputs)
            _atomic_write(Path(parsed.out), canonical_jcs(token) + b"\n")
            if parsed.json_output:
                _print_json(token)
            else:
                print(
                    f"wrote snapshot token for {token['bundle']['bundle_id']} "
                    f"v{token['bundle']['version']} to {parsed.out} "
                    f"(verdict {token['decision']['verdict']}, digest {token['digest']})"
                )
            return 0

        if parsed.command == "replay":
            if bool(parsed.bundle) == bool(parsed.store):
                raise PolicyBundleFormatError("replay needs exactly one of --bundle or --store")
            token = _read_json_file(Path(parsed.token), what="snapshot token")
            normalized = _verify_snapshot_token(token)
            keys = _load_trusted_key_files(parsed.key) if parsed.key else None
            if parsed.bundle:
                if keys is None:
                    raise PolicyBundleKeyFileError("replay --bundle requires --key")
                decision = replay_snapshot_token(
                    normalized,
                    _read_json_file(Path(parsed.bundle), what="policy bundle"),
                    trusted_keys=keys,
                )
            else:
                store = PolicyBundleStore(parsed.store)
                ref = normalized["bundle"]
                bundle = store.get(ref["bundle_id"], ref["version"], trusted_keys=keys)
                decision = replay_snapshot_token(normalized, bundle, trusted_keys=keys)
            if parsed.json_output:
                _print_json(decision)
            else:
                print(
                    f"replayed: verdict {decision['verdict']} "
                    f"({', '.join(decision['reasons'])}) matches token "
                    f"{normalized['digest']}"
                )
            return 0
    except (PolicyBundleKeyFileError, PolicyBundleIOError) as exc:
        print(f"lokahi-bundle: {exc}", file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"lokahi-bundle: {exc}", file=sys.stderr)
        return 3
    except PolicyBundleError as exc:
        print(f"lokahi-bundle: refused: {exc}", file=sys.stderr)
        return 1
    raise AssertionError("unreachable")


if __name__ == "__main__":
    sys.exit(main())
