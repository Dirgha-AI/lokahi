# -*- coding: utf-8 -*-
"""SCITT-shaped Signed Statements for DAK receipts (in-toto agent-decision/v1).

Wraps a canonical Lokahi/DAK receipt (§5.3 in ``lokahi_dak``) in an in-toto
v1 Statement whose predicate type is ``agent-decision/v1``, and envelopes that
statement as a SCITT-shaped Signed Statement modelled on the COSE_Sign1
structure (RFC 9052): a protected header, an unprotected header carrying the
key id, the payload, and a signature over a Sig_structure-shaped signing
input. Signing uses Ed25519 when the signer is an Ed25519 signer
(``lokahi_consent.Ed25519Signer``, the same optional-``cryptography`` pattern
as ``lokahi_sign``); an HMAC signer is labelled ``HS256`` honestly rather than
being dressed up as EdDSA.

Honest scope, stated plainly (see docs/SCITT.md): this is a JSON envelope
mirroring the COSE_Sign1 *structure*, not a wire-compatible CBOR COSE
envelope, and verification is fully offline — no transparency service is
contacted and no inclusion proof is issued. The Sig_structure-shaped signing
input is canonical JSON (RFC 8785 JCS) so any party can reproduce it; a
future CBOR envelope can carry the same payload and predicate unchanged.

The offline verifier rejects, among other things: payload-digest mismatch,
bad or unknown-key signatures, subject/predicate binding breaks, receipt-hash
tampering, policy-digest mismatch, missing or mismatched checkpoint anchors,
expired receipts, and receipt-profile violations (T-173: a partial receipt
without a valid ``bound{limit, unit, consumed, remainder}``).
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import time
from typing import Any, Mapping, Optional

from lokahi import Signer, canonical_jcs

import lokahi_dak as dak

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "agent-decision/v1"
ENVELOPE_FORMAT = "scitt-signed-statement/1"
COSE_CBOR_FORMAT = "cose-sign1-cbor"
COSE_CONTENT_TYPE = "application/agent-decision+json"
COSE_ALG_IDS = {"EdDSA": -8, "HS256": -5}
SUPPORTED_ALGS = ("EdDSA", "HS256")


class ScittError(ValueError):
    """A statement or envelope is structurally unusable."""


# ---------------------------------------------------------------------------
# Encoding helpers
# ---------------------------------------------------------------------------

def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: Any) -> bytes:
    if not isinstance(text, str) or not text:
        raise ScittError("expected a non-empty base64url string")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ScittError(f"invalid base64url: {exc}") from exc


def _signature_bytes(signature: Any) -> bytes:
    if isinstance(signature, bytes):
        return signature
    if isinstance(signature, str):
        try:
            return bytes.fromhex(signature)
        except ValueError:
            return signature.encode("utf-8")
    raise ScittError(f"unsupported signature type: {type(signature).__name__}")


def _signer_alg(signer: Any) -> str:
    if type(signer).__name__ == "Ed25519Signer" or callable(getattr(signer, "public_bytes", None)):
        return "EdDSA"
    return "HS256"


def _signing_input(protected: Mapping[str, Any], payload_b64: str) -> bytes:
    """COSE_Sign1 Sig_structure shape: [context, protected, external_aad, payload]."""
    return canonical_jcs(["Signature1", dict(protected), "", payload_b64])


def _is_hex64(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        bytes.fromhex(value)
    except ValueError:
        return False
    return True


def _key_kind(key: Any) -> Optional[str]:
    """Key type derived from the *trusted* entry alone -- never from the
    attacker-controlled envelope ``alg``.

    Returns ``"EdDSA"``, ``"HMAC"``, ``"object"`` (a caller-configured
    verifier object of no recognised class) or ``None`` (unusable /
    unsupported entry, which must never verify).

    Repo convention: a 64-hex-char string or raw 32-byte value is an
    Ed25519 *public* key and therefore EdDSA-only -- public keys are
    public, so treating one as an HMAC secret would let anyone forge an
    HS256 envelope (alg confusion). Other non-empty bytes/text are HMAC
    material. A 32-byte HMAC secret must be passed via the explicit
    ``hmac_key=`` parameter, not as a bare keyring entry.
    """
    if hasattr(key, "verify"):
        module = type(key).__module__ or ""
        name = type(key).__name__
        if module.startswith("cryptography"):
            return "EdDSA" if name.startswith("Ed25519") else None
        if name in ("Ed25519Verifier", "Ed25519Signer"):
            return "EdDSA"
        if name == "Signer":
            return "HMAC"
        return "object"
    if _is_hex64(key):
        return "EdDSA"
    if isinstance(key, (bytes, bytearray)):
        if len(key) == 32:
            return "EdDSA"
        return "HMAC" if len(key) else None
    if isinstance(key, str):
        return "HMAC" if key else None
    return None


def _alg_matches_key_kind(alg: Any, kind: Optional[str]) -> bool:
    """True only when the envelope alg agrees with the trusted key kind."""
    if kind == "EdDSA":
        return alg == "EdDSA"
    if kind == "HMAC":
        return alg == "HS256"
    if kind == "object":
        return alg in SUPPORTED_ALGS
    return False


def _verifier_for_key(key: Any, alg: str, *, explicit_kind: Optional[str] = None) -> Any:
    """Coerce one keyring entry for a known algorithm.

    EdDSA entries: an object with ``verify`` (e.g. ``Ed25519Verifier``), a
    64-hex-char public-key string, or raw 32-byte public key bytes.
    HS256 entries: an object with ``verify``, HMAC key bytes, or key text.

    The entry's type is re-derived here and must match ``alg``: an
    Ed25519-shaped entry is *refused* for HS256 (and vice versa) rather
    than coerced across algorithms, so no caller can reintroduce
    alg confusion by passing an attacker-chosen alg. ``explicit_kind``
    is caller configuration (the ``hmac_key=`` parameter declares an
    HMAC secret outright, even one that is 32 bytes long) and overrides
    shape inference -- it must never be derived from envelope data.
    """
    if alg not in SUPPORTED_ALGS:
        raise ScittError(f"unsupported alg: {alg!r}")
    kind = explicit_kind or _key_kind(key)
    if not _alg_matches_key_kind(alg, kind):
        raise ScittError(
            f"alg/key mismatch: trusted key kind {kind!r} cannot be used for alg {alg!r}"
        )
    if hasattr(key, "verify"):
        return key
    if alg == "EdDSA":
        from lokahi_consent import Ed25519Verifier

        if _is_hex64(key):
            return Ed25519Verifier.from_public_bytes(bytes.fromhex(key))
        if isinstance(key, (bytes, bytearray)) and len(key) == 32:
            return Ed25519Verifier.from_public_bytes(bytes(key))
        raise ScittError(f"cannot build an Ed25519 verifier from {type(key).__name__}")
    return Signer(key.encode("utf-8") if isinstance(key, str) else bytes(key))


def _verifier_for_checkpoint_key(key: Any, *, explicit_kind: Optional[str] = None) -> Any:
    """Checkpoint signers may be Ed25519 or HMAC; infer from the keyring entry.

    Same trusted-entry classification as ``_key_kind``: a raw 32-byte or
    hex64 entry is an Ed25519 public key, never an HMAC secret.
    ``explicit_kind="HMAC"`` is for the explicit ``hmac_key=`` parameter.
    """
    kind = explicit_kind or _key_kind(key)
    if kind == "EdDSA":
        if hasattr(key, "verify"):
            return key
        from lokahi_consent import Ed25519Verifier

        if _is_hex64(key):
            return Ed25519Verifier.from_public_bytes(bytes.fromhex(key))
        return Ed25519Verifier.from_public_bytes(bytes(key))
    if kind == "HMAC":
        if hasattr(key, "verify"):
            return key
        return Signer(key.encode("utf-8") if isinstance(key, str) else bytes(key))
    if kind == "object":
        return key
    raise ScittError(f"cannot build a checkpoint verifier from {type(key).__name__}")


def _record_body(record: Mapping[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k not in ("sig", "hash")}


# ---------------------------------------------------------------------------
# Statement construction
# ---------------------------------------------------------------------------

def builder_subject_name(receipt: Mapping[str, Any]) -> str:
    return f"dak-receipt:{receipt.get('receipt_id')}"


def build_statement(
    receipt: Mapping[str, Any],
    *,
    signer: Any,
    key_id: str,
    checkpoint: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Emit one Signed Statement wrapping a DAK receipt.

    The signer signs whatever payload is presented — including a mismatched
    checkpoint anchor if the caller supplies one. Detecting that mismatch is
    the verifier's job, which is the correct split: transparency-log style
    signing must not silently repair caller-supplied anchors. One exception
    is structural: a receipt that violates the receipt profile (T-173) --
    ``status="partial"`` without a valid ``bound{limit, unit, consumed,
    remainder}``, or an invalid bound at any status -- is refused here
    rather than wrapped, because emitting it would mint a profile-invalid
    statement. The verifier re-checks the same rule on presented statements.
    """
    for field_name in ("receipt_id", "hash", "policy_digest", "decision"):
        if field_name not in receipt:
            raise ScittError(f"receipt is missing required field: {field_name}")
    profile_problems = dak.receipt_profile_problems(receipt)
    if profile_problems:
        raise ScittError(f"receipt violates the receipt profile: {'; '.join(profile_problems)}")
    if not isinstance(key_id, str) or not key_id:
        raise ScittError("key_id must be a non-empty string")
    predicate: dict[str, Any] = {
        "source": "lokahi-dak/1",
        "receipt": dict(receipt),
        "decision": receipt.get("decision"),
        "policy_digest": receipt.get("policy_digest"),
        "checkpoint": dict(checkpoint) if checkpoint is not None else None,
        "advisor_status": receipt.get("advisor_status") or dak.ADVISOR_STATUS,
    }
    statement: dict[str, Any] = {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": builder_subject_name(receipt),
                "digest": {"sha256": receipt.get("hash")},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }
    payload_bytes = canonical_jcs(statement)
    payload_b64 = _b64url_encode(payload_bytes)
    protected = {"alg": _signer_alg(signer), "typ": "application-agent-decision+json"}
    signature = _signature_bytes(signer.sign(_signing_input(protected, payload_b64)))
    return {
        "format": ENVELOPE_FORMAT,
        "protected": protected,
        "unprotected": {"kid": key_id},
        "payload": payload_b64,
        "payload_digest": {"sha256": hashlib.sha256(payload_bytes).hexdigest()},
        "signature": _b64url_encode(signature),
        "signer_key_id": key_id,
    }


def wrap_receipts(
    receipts: Any,
    checkpoints: Any = (),
    *,
    signer: Any,
    key_id: str,
    require_checkpoint: bool = True,
) -> list[dict[str, Any]]:
    """Wrap each receipt with the checkpoint anchoring its ``seq``.

    With ``require_checkpoint`` (the default) an unanchored receipt is an
    error, not a silently checkpoint-less statement.
    """
    anchor_by_seq: dict[Any, Mapping[str, Any]] = {}
    for checkpoint in checkpoints or ():
        if isinstance(checkpoint, Mapping) and isinstance(checkpoint.get("seq"), int):
            anchor_by_seq[checkpoint["seq"]] = checkpoint
    statements: list[dict[str, Any]] = []
    for receipt in receipts or ():
        seq = receipt.get("seq") if isinstance(receipt, Mapping) else None
        anchor = anchor_by_seq.get(seq)
        if anchor is None and require_checkpoint:
            raise ScittError(f"receipt seq {seq!r} has no checkpoint anchor")
        statements.append(build_statement(receipt, signer=signer, key_id=key_id, checkpoint=anchor))
    return statements


def statement_payload(statement: Mapping[str, Any]) -> dict[str, Any]:
    """Decode (without verifying) the payload of a Signed Statement envelope."""
    payload_bytes = _b64url_decode(statement.get("payload"))
    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ScittError(f"payload is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ScittError("payload must be a JSON object")
    return payload


# ---------------------------------------------------------------------------
# CBOR COSE_Sign1 wire envelope (RFC 9052 / RFC 9943 shape)
# ---------------------------------------------------------------------------

def encode_cose_cbor(statement: Any, *, signer: Any, key_id: str) -> bytes:
    """Encode a statement as a CBOR COSE_Sign1 (RFC 9052) Signed Statement.

    ``statement`` is either an in-toto Statement dict or the JSON envelope
    returned by :func:`build_statement` (its payload bytes are reused
    unchanged). The protected header is the CBOR map
    ``{1: alg_id, 3: content_type, 4: kid}``; the signature covers the CBOR
    Sig_structure ``["Signature1", protected, b"", payload]``. The result is
    the CBOR array ``[protected, {}, payload, signature]``, verifiable with
    ``lokahi_scitt_generic.verify_generic_scitt_statement`` or any RFC 9052
    COSE implementation.
    """
    if not isinstance(key_id, str) or not key_id:
        raise ScittError("key_id must be a non-empty string")
    if isinstance(statement, Mapping) and "payload" in statement and "_type" not in statement:
        payload_bytes = _b64url_decode(statement.get("payload"))
    elif isinstance(statement, Mapping):
        payload_bytes = canonical_jcs(dict(statement))
    else:
        raise ScittError("statement must be an in-toto Statement or Signed Statement envelope")
    alg = _signer_alg(signer)
    alg_id = COSE_ALG_IDS.get(alg)
    if alg_id is None:
        raise ScittError(f"COSE encoding does not support signer algorithm {alg!r}")
    import lokahi_scitt_generic as generic

    protected = generic._cbor_encode({1: alg_id, 3: COSE_CONTENT_TYPE, 4: key_id})  # noqa: SLF001
    signing_input = generic._cbor_encode(["Signature1", protected, b"", payload_bytes])  # noqa: SLF001
    signature = _signature_bytes(signer.sign(signing_input))
    return generic._cbor_encode([protected, {}, payload_bytes, signature])  # noqa: SLF001


def decode_cose_cbor(data: Any) -> dict[str, Any]:
    """Decode a CBOR COSE_Sign1 envelope without verifying it.

    Returns the decoded in-toto statement, protected/unprotected headers,
    ``alg`` and ``kid``. Structural problems raise :class:`ScittError`.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ScittError("COSE CBOR input must be bytes")
    import lokahi_scitt_generic as generic

    try:
        decoded = generic._cbor_decode(bytes(data))  # noqa: SLF001
    except Exception as exc:  # noqa: BLE001 - decoder errors are structural
        raise ScittError(f"not a CBOR COSE_Sign1 envelope: {exc}") from exc
    if not isinstance(decoded, list) or len(decoded) != 4:
        raise ScittError("CBOR COSE_Sign1 must be an array of 4 elements")
    protected_bstr, unprotected, payload_bytes, signature = decoded
    if not isinstance(protected_bstr, (bytes, bytearray)):
        raise ScittError("COSE_Sign1 protected header must be a byte string")
    if not isinstance(payload_bytes, (bytes, bytearray)):
        raise ScittError("COSE_Sign1 payload must be a byte string (detached payloads unsupported)")
    if not isinstance(signature, (bytes, bytearray)):
        raise ScittError("COSE_Sign1 signature must be a byte string")
    protected: dict[str, Any] = {}
    if bytes(protected_bstr):
        try:
            raw = generic._cbor_decode(bytes(protected_bstr))  # noqa: SLF001
        except Exception as exc:  # noqa: BLE001
            raise ScittError(f"protected header is not CBOR: {exc}") from exc
        if not isinstance(raw, Mapping):
            raise ScittError("protected header must decode to a CBOR map")
        protected = dict(raw)
    alg_value = protected.get(1, protected.get("alg"))
    alg = generic._COSE_ALG_NAMES.get(alg_value) if isinstance(alg_value, int) else None  # noqa: SLF001
    kid = protected.get(4, protected.get("kid"))
    if isinstance(kid, (bytes, bytearray)):
        kid = bytes(kid).decode("utf-8", errors="replace")
    if not isinstance(unprotected, Mapping):
        unprotected = {}
    try:
        statement = json.loads(bytes(payload_bytes).decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ScittError(f"COSE payload is not JSON: {exc}") from exc
    if not isinstance(statement, dict):
        raise ScittError("COSE payload must be a JSON object")
    return {
        "format": COSE_CBOR_FORMAT,
        "statement": statement,
        "protected": protected,
        "unprotected": dict(unprotected),
        "alg": alg,
        "kid": kid,
        "payload": _b64url_encode(bytes(payload_bytes)),
        "signature": _b64url_encode(bytes(signature)),
    }


def verify_cose_cbor(
    data: Any,
    *,
    keys: Optional[Mapping[str, Any]] = None,
    hmac_key: Any = None,
    our_key_ids: Any = None,
) -> Any:
    """Verify a CBOR COSE_Sign1 statement via the generic verifier.

    Checks the CBOR envelope, the Sig_structure signature under a caller
    trusted key, and the in-toto statement shape. The DAK receipt-level
    checks (receipt hash, policy digest, checkpoint anchor) stay in
    :func:`verify_statement`; decode with :func:`decode_cose_cbor` and pass
    the recovered statement through the JSON envelope checks when needed.
    """
    import lokahi_scitt_generic as generic

    if not isinstance(data, (bytes, bytearray)):
        return generic.verify_generic_scitt_statement(data, trusted_keys=keys,
                                                      hmac_key=hmac_key,
                                                      our_key_ids=our_key_ids)
    return generic.verify_generic_scitt_statement(bytes(data), trusted_keys=keys,
                                                  hmac_key=hmac_key,
                                                  our_key_ids=our_key_ids)


# ---------------------------------------------------------------------------
# Offline verification
# ---------------------------------------------------------------------------

def verify_statement(
    statement: Any,
    *,
    keys: Optional[Mapping[str, Any]] = None,
    hmac_key: Any = None,
    now: Optional[float] = None,
    expected_policy_digest: Optional[str] = None,
    require_checkpoint: bool = True,
    receipt_chain: Any = None,
    receipt_checkpoints: Any = (),
) -> dak.VerificationReport:
    """Verify one Signed Statement offline. Tampered input fails checks; it never raises.

    ``keys`` maps signer ``kid`` to a verifier entry (see ``_verifier_for_key``).
    ``hmac_key`` is a single-key convenience for HS256 envelopes. When
    ``receipt_chain`` is supplied, the full DAK chain verifier also runs
    (its keyring entries are verifier objects or HMAC bytes/str — see
    ``lokahi_dak.verify_receipt_chain``).
    """
    report = dak.VerificationReport()
    now_value = time.time() if now is None else float(now)
    if not isinstance(statement, Mapping):
        report.add("envelope structure", False, "statement is not an object")
        return report

    protected = statement.get("protected") if isinstance(statement.get("protected"), Mapping) else {}
    unprotected = statement.get("unprotected") if isinstance(statement.get("unprotected"), Mapping) else {}
    alg = protected.get("alg")
    kid = unprotected.get("kid") or statement.get("signer_key_id")
    structure_problems: list[str] = []
    if "unprotected" in statement and not isinstance(statement.get("unprotected"), Mapping):
        structure_problems.append("unprotected must be an object")
    if statement.get("format") != ENVELOPE_FORMAT:
        structure_problems.append(f"format must be {ENVELOPE_FORMAT}")
    if alg not in SUPPORTED_ALGS:
        structure_problems.append(f"unsupported alg: {alg!r}")
    if not kid:
        structure_problems.append("missing signer kid")
    if unprotected.get("kid") and statement.get("signer_key_id") and unprotected["kid"] != statement["signer_key_id"]:
        structure_problems.append("unprotected.kid and signer_key_id disagree")
    payload_b64 = statement.get("payload")
    payload_bytes: Optional[bytes] = None
    try:
        payload_bytes = _b64url_decode(payload_b64)
    except ScittError as exc:
        structure_problems.append(str(exc))
    signature_bytes: Optional[bytes] = None
    try:
        signature_bytes = _b64url_decode(statement.get("signature"))
    except ScittError as exc:
        structure_problems.append(str(exc))
    report.add("envelope structure", not structure_problems, "; ".join(structure_problems))
    if structure_problems and payload_bytes is None:
        return report

    # Payload digest.
    claimed_digest = (statement.get("payload_digest") or {}).get("sha256") if isinstance(statement.get("payload_digest"), Mapping) else None
    digest_ok = (
        payload_bytes is not None
        and isinstance(claimed_digest, str)
        and hashlib.sha256(payload_bytes).hexdigest() == claimed_digest
    )
    report.add("payload digest", digest_ok)

    # Signature (unknown kid fails closed).
    verifier = None
    verifier_problem = ""
    if isinstance(kid, str) and keys is not None and kid in keys:
        # Key type comes from the trusted entry only; an envelope alg that
        # does not match that type is refused (alg confusion: an HS256
        # envelope must never turn a trusted Ed25519 public key into the
        # HMAC secret). Unknown algs are never coerced to HS256.
        entry_kind = _key_kind(keys[kid])
        if not _alg_matches_key_kind(alg, entry_kind):
            verifier_problem = (
                f"alg/key mismatch for kid {kid!r}: "
                f"envelope alg {alg!r} does not match trusted key kind {entry_kind!r}"
            )
        else:
            try:
                verifier = _verifier_for_key(keys[kid], alg)
            except Exception as exc:  # noqa: BLE001
                verifier_problem = f"unusable key for kid {kid!r}: {exc}"
    elif hmac_key is not None and alg == "HS256":
        try:
            verifier = _verifier_for_key(hmac_key, "HS256", explicit_kind="HMAC")
        except Exception as exc:  # noqa: BLE001
            verifier_problem = str(exc)
    else:
        verifier_problem = f"unknown signer kid: {kid!r}"
    signature_ok = False
    if verifier is not None and signature_bytes is not None and isinstance(payload_b64, str):
        try:
            signing_input = _signing_input(dict(protected), payload_b64)
        except (ValueError, TypeError, KeyError, AttributeError):
            signing_input = None
            verifier_problem = "protected header is not canonical JSON"
        if signing_input is not None:
            signature_ok = _verify_signature(verifier, signing_input, signature_bytes)
    report.add("signature", signature_ok, verifier_problem if verifier is None else "")

    # Payload: in-toto statement shape.
    payload: Optional[dict[str, Any]] = None
    if payload_bytes is not None:
        try:
            decoded = json.loads(payload_bytes.decode("utf-8"))
            payload = decoded if isinstance(decoded, dict) else None
        except (UnicodeDecodeError, ValueError):
            payload = None
    shape_ok = bool(
        payload is not None
        and payload.get("_type") == STATEMENT_TYPE
        and payload.get("predicateType") == PREDICATE_TYPE
    )
    report.add("in-toto statement shape", shape_ok)
    if payload is None:
        return report
    predicate = payload.get("predicate") if isinstance(payload.get("predicate"), Mapping) else {}
    receipt = predicate.get("receipt") if isinstance(predicate.get("receipt"), Mapping) else {}

    # Subject binding.
    subject = (payload.get("subject") or [{}])[0] if isinstance(payload.get("subject"), list) and payload.get("subject") else {}
    try:
        subject_ok = (
            isinstance(subject, Mapping)
            and (subject.get("digest") or {}).get("sha256") == receipt.get("hash")
            and subject.get("name") == builder_subject_name(receipt)
        )
    except (ValueError, TypeError, KeyError, AttributeError):
        subject_ok = False
    report.add("subject binding", subject_ok)

    # Receipt integrity + policy digest + advisor + expiry.
    try:
        receipt_hash_ok = bool(receipt) and dak.body_hash(_record_body(receipt)) == receipt.get("hash")
    except (ValueError, TypeError, KeyError, AttributeError):
        receipt_hash_ok = False
    report.add("receipt hash", receipt_hash_ok)
    policy_ok = predicate.get("policy_digest") == receipt.get("policy_digest")
    if expected_policy_digest is not None:
        policy_ok = policy_ok and receipt.get("policy_digest") == expected_policy_digest
    report.add("policy digest", policy_ok)
    report.add(
        "advisor not used",
        predicate.get("advisor_status") == dak.ADVISOR_STATUS
        and receipt.get("advisor_status") == dak.ADVISOR_STATUS,
    )
    expires_at = receipt.get("expires_at")
    try:
        expiry_ok = (
            isinstance(expires_at, (int, float))
            and not isinstance(expires_at, bool)
            and now_value <= float(expires_at)
        )
    except (ValueError, TypeError, OverflowError):
        expiry_ok = False
    report.add(
        "receipt expiry",
        expiry_ok,
        "" if isinstance(expires_at, (int, float)) else "receipt has no numeric expires_at",
    )
    # Receipt profile (T-173): partial <=> valid bound, as in the DAK chain
    # verifier. Pre-profile receipts conform by absence.
    try:
        profile_problems = dak.receipt_profile_problems(receipt) if receipt else ["missing receipt"]
    except (ValueError, TypeError, KeyError, AttributeError) as exc:
        profile_problems = [f"receipt profile unreadable: {exc}"]
    report.add("receipt profile", not profile_problems, "; ".join(profile_problems))

    # Checkpoint anchor.
    checkpoint = predicate.get("checkpoint")
    anchor_problems: list[str] = []
    if checkpoint is None:
        if require_checkpoint:
            anchor_problems.append("missing checkpoint anchor")
    elif not isinstance(checkpoint, Mapping):
        anchor_problems.append("checkpoint is not an object")
    else:
        if checkpoint.get("head_hash") != receipt.get("hash"):
            anchor_problems.append("checkpoint head_hash does not match receipt hash")
        if checkpoint.get("seq") != receipt.get("seq"):
            anchor_problems.append("checkpoint seq does not match receipt seq")
        try:
            checkpoint_hash_ok = dak.body_hash(_record_body(checkpoint)) == checkpoint.get("hash")
        except (ValueError, TypeError, KeyError, AttributeError):
            checkpoint_hash_ok = False
        if not checkpoint_hash_ok:
            anchor_problems.append("checkpoint hash mismatch")
        ckpt_verifier = None
        ckpt_kid = checkpoint.get("key_id")
        if isinstance(ckpt_kid, str) and keys is not None and ckpt_kid in keys:
            try:
                ckpt_verifier = _verifier_for_checkpoint_key(keys[ckpt_kid])
            except Exception as exc:  # noqa: BLE001
                anchor_problems.append(f"unusable checkpoint key: {exc}")
        elif hmac_key is not None:
            try:
                ckpt_verifier = _verifier_for_checkpoint_key(hmac_key, explicit_kind="HMAC")
            except Exception as exc:  # noqa: BLE001
                anchor_problems.append(f"unusable checkpoint key: {exc}")
        else:
            anchor_problems.append(f"unknown checkpoint key: {ckpt_kid!r}")
        if ckpt_verifier is not None:
            try:
                checkpoint_signing_input = canonical_jcs(_record_body(checkpoint))
                checkpoint_signature = _signature_bytes(checkpoint.get("sig", ""))
            except (ValueError, TypeError, KeyError, AttributeError, ScittError):
                checkpoint_signing_input = None
                checkpoint_signature = None
                anchor_problems.append("checkpoint signature malformed")
            if checkpoint_signing_input is not None and checkpoint_signature is not None and not _verify_signature(
                ckpt_verifier, checkpoint_signing_input, checkpoint_signature
            ):
                anchor_problems.append("checkpoint signature mismatch")
    report.add("checkpoint anchor", not anchor_problems, "; ".join(anchor_problems))

    # Optional full-chain verification (truncation/replay live here).
    if receipt_chain is not None:
        try:
            chain_report = dak.verify_receipt_chain(
                receipt_chain,
                receipt_checkpoints,
                keys=keys,
                hmac_key=hmac_key,
                now=now_value,
                expected_policy_digest=expected_policy_digest,
            )
            failing = [c["check"] for c in chain_report.checks if not c["passed"]]
            report.add("receipt chain", chain_report.ok, "; ".join(failing))
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            report.add("receipt chain", False, f"receipt chain unreadable: {exc}")
    return report


def _verify_signature(verifier: Any, payload: bytes, signature_bytes: bytes) -> bool:
    try:
        return bool(verifier.verify(payload, signature_bytes.hex()))
    except Exception:  # noqa: BLE001
        return False


def verify_statements(statements: Any, **kwargs: Any) -> dak.VerificationReport:
    """Verify a list of Signed Statements; one aggregate check per statement."""
    report = dak.VerificationReport()
    items = list(statements or [])
    if not items:
        report.add("statements present", False, "no statements supplied")
        return report
    for index, statement in enumerate(items):
        item_report = verify_statement(statement, **kwargs)
        label = f"statement[{index}]"
        if isinstance(statement, Mapping):
            try:
                payload = statement_payload(statement)
                rid = ((payload.get("predicate") or {}).get("receipt") or {}).get("receipt_id")
                if rid:
                    label = f"statement[{index}] {rid}"
            except ScittError:
                pass
        failing = [c["check"] for c in item_report.checks if not c["passed"]]
        report.add(label, item_report.ok, "; ".join(failing))
    return report
