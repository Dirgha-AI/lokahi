# -*- coding: utf-8 -*-
"""Key rotation, revocation and signed key history for Lokahi signing keys.

A key history is a small signed document (``lokahi-key-history/1``) that
records every signing key an issuer has used, with ``kid`` derived from the
SHA-256 of the raw public key, validity windows, and revocation links::

    {
      "format": "lokahi-key-history/1",
      "issuer": "steward:board",
      "issued_at": 1800000000.0,
      "keys": [
        {"kid": "sha256:<16 hex>", "public_key": "<64 hex>",
         "not_before": 0.0, "not_after": null,
         "revoked_at": null, "revoked_reason": null,
         "supersedes": null},
        ...
      ],
      "signatures": [{"alg": "ed25519", "kid": "sha256:<16 hex>",
                      "signature": "<hex>"}]
    }

Rules are fail-closed:

* ``kid`` is derived, never trusted from the caller: it is
  ``sha256(raw public key)[:16]``.  A document whose ``kid`` disagrees with
  its ``public_key`` is refused.
* A signature is accepted only from a key that is active for the document's
  ``issued_at`` (not revoked on/before that time, inside its validity
  window), and the signed bytes are the RFC 8785 canonical body without
  ``signatures``.
* Verification of a payload at time ``at`` refuses an unknown ``kid``, a key
  outside its validity window, and any key revoked at or before ``at``.
  Key rotation keeps the old key in the history as retired, so a payload
  signed before the rotation still verifies; after a revocation it never does.

Standard library only; Ed25519 is the optional ``signatures`` extra
(``cryptography``) and refuses when absent rather than downgrading.
"""
from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional

from lokahi import canonical_jcs

FORMAT = "lokahi-key-history/1"


class KeyHistoryError(ValueError):
    """The key-history document is malformed or tampered."""


class KeyHistorySignatureError(KeyHistoryError):
    """The key-history document has no valid signature from a trusted key."""


class KeyRevokedError(KeyHistoryError):
    """The requested key was revoked at or before the verification time."""


class KeyNotValidError(KeyHistoryError):
    """The requested key is unknown, not yet valid, or expired at the time."""


def key_id(public_key_hex: str) -> str:
    """Derive the kid of a raw Ed25519 public key (64 hex chars)."""
    try:
        raw = bytes.fromhex(public_key_hex)
    except (TypeError, ValueError) as exc:
        raise KeyHistoryError("public_key must be 64 hex characters") from exc
    if len(raw) != 32:
        raise KeyHistoryError("public_key must be a raw 32-byte Ed25519 key")
    return "sha256:" + hashlib.sha256(raw).hexdigest()[:16]


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _validate_time(value: Any, what: str, *, allow_none: bool = False) -> Optional[float]:
    if value is None and allow_none:
        return None
    if not _is_number(value):
        raise KeyHistoryError(f"{what} must be a number")
    return float(value)


@dataclass(frozen=True)
class KeyRecord:
    kid: str
    public_key: str
    not_before: float = 0.0
    not_after: Optional[float] = None
    revoked_at: Optional[float] = None
    revoked_reason: Optional[str] = None
    supersedes: Optional[str] = None

    @classmethod
    def from_public_key(cls, public_key_hex: str, *, not_before: float = 0.0,
                        not_after: Optional[float] = None,
                        supersedes: Optional[str] = None) -> "KeyRecord":
        kid = key_id(public_key_hex)
        return cls(kid=kid, public_key=public_key_hex.lower(),
                   not_before=float(not_before), not_after=not_after,
                   supersedes=supersedes)

    @classmethod
    def from_dict(cls, data: Any) -> "KeyRecord":
        if not isinstance(data, Mapping):
            raise KeyHistoryError("key record must be an object")
        kid = data.get("kid")
        public_key = data.get("public_key")
        if not isinstance(kid, str) or not isinstance(public_key, str):
            raise KeyHistoryError("key record needs string kid and public_key")
        public_key = public_key.lower()
        if kid != key_id(public_key):
            raise KeyHistoryError(f"kid {kid!r} does not match its public_key")
        revoked_reason = data.get("revoked_reason")
        if revoked_reason is not None and not isinstance(revoked_reason, str):
            raise KeyHistoryError("revoked_reason must be a string")
        supersedes = data.get("supersedes")
        if supersedes is not None and not isinstance(supersedes, str):
            raise KeyHistoryError("supersedes must be a string")
        return cls(
            kid=kid,
            public_key=public_key,
            not_before=_validate_time(data.get("not_before", 0.0), "not_before"),
            not_after=_validate_time(data.get("not_after"), "not_after", allow_none=True),
            revoked_at=_validate_time(data.get("revoked_at"), "revoked_at", allow_none=True),
            revoked_reason=revoked_reason,
            supersedes=supersedes,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kid": self.kid,
            "public_key": self.public_key,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "revoked_at": self.revoked_at,
            "revoked_reason": self.revoked_reason,
            "supersedes": self.supersedes,
        }

    def active_at(self, at: float) -> bool:
        if at < self.not_before:
            return False
        if self.not_after is not None and at >= self.not_after:
            return False
        if self.revoked_at is not None and at >= self.revoked_at:
            return False
        return True


@dataclass
class KeyHistory:
    issuer: str
    issued_at: float
    keys: dict[str, KeyRecord] = field(default_factory=dict)
    signatures: list[dict[str, str]] = field(default_factory=list)

    # -- construction ---------------------------------------------------
    @classmethod
    def create(cls, issuer: str, issued_at: float) -> "KeyHistory":
        if not isinstance(issuer, str) or not issuer:
            raise KeyHistoryError("issuer must be a non-empty string")
        return cls(issuer=issuer, issued_at=float(issued_at))

    def body(self) -> dict[str, Any]:
        return {
            "format": FORMAT,
            "issuer": self.issuer,
            "issued_at": self.issued_at,
            "keys": [self.keys[kid].to_dict() for kid in sorted(self.keys)],
        }

    def canonical_bytes(self) -> bytes:
        return canonical_jcs(self.body())

    def to_dict(self) -> dict[str, Any]:
        document = self.body()
        document["signatures"] = [dict(sig) for sig in self.signatures]
        return document

    def sign(self, signer, kid: Optional[str] = None) -> None:
        """Append an Ed25519 signature by an active key in this history."""
        signer_kid = kid or key_id(signer.public_bytes().hex())
        record = self.keys.get(signer_kid)
        if record is None:
            raise KeyHistoryError(f"signing key {signer_kid} is not in the history")
        if not record.active_at(self.issued_at):
            raise KeyHistoryError(f"signing key {signer_kid} is not active at issued_at")
        self.signatures.append({
            "alg": "ed25519",
            "kid": signer_kid,
            "signature": signer.sign(self.canonical_bytes()),
        })

    # -- mutation -------------------------------------------------------
    def add_key(self, signer, *, not_before: Optional[float] = None,
                not_after: Optional[float] = None) -> KeyRecord:
        """Add a new active key to the history and mark the previous one superseded.

        The previous key stays in the history so payloads signed during its
        window still verify; use ``revoke`` to stop accepting it from a time.
        """
        public_key = signer.public_bytes().hex()
        kid = key_id(public_key)
        if kid in self.keys:
            raise KeyHistoryError(f"key {kid} is already in the history; revoke or rotate instead")
        added = list(self.keys)
        supersedes = added[-1] if added else None
        record = KeyRecord.from_public_key(
            public_key,
            not_before=self.issued_at if not_before is None else not_before,
            not_after=not_after,
            supersedes=supersedes,
        )
        self.keys[kid] = record
        return record

    def revoke(self, kid: str, at: float, reason: str = "revoked") -> KeyRecord:
        record = self.keys.get(kid)
        if record is None:
            raise KeyHistoryError(f"unknown kid: {kid}")
        if not isinstance(reason, str) or not reason:
            raise KeyHistoryError("revocation reason must be a non-empty string")
        if record.revoked_at is not None and record.revoked_at <= at:
            return record
        updated = KeyRecord(
            kid=record.kid, public_key=record.public_key,
            not_before=record.not_before, not_after=record.not_after,
            revoked_at=float(at), revoked_reason=reason,
            supersedes=record.supersedes,
        )
        self.keys[kid] = updated
        return updated

    # -- lookup ---------------------------------------------------------
    def active_keys(self, at: Optional[float] = None) -> list[KeyRecord]:
        when = self.issued_at if at is None else float(at)
        return [self.keys[kid] for kid in sorted(self.keys) if self.keys[kid].active_at(when)]

    def resolve(self, kid: str, at: float) -> KeyRecord:
        if not _is_number(at) or not math.isfinite(at):
            raise KeyNotValidError("verification time must be a finite number")
        record = self.keys.get(kid)
        if record is None:
            raise KeyNotValidError(f"unknown kid: {kid}")
        if record.revoked_at is not None and at >= record.revoked_at:
            raise KeyRevokedError(f"key {kid} was revoked at {record.revoked_at}")
        if not record.active_at(at):
            raise KeyNotValidError(f"key {kid} is not valid at {at}")
        return record

    def verify_signature(self, kid: str, payload: bytes, signature: str,
                         *, at: float) -> bool:
        """Verify an Ed25519 signature with a key valid at ``at``."""
        from lokahi_consent import Ed25519Verifier

        record = self.resolve(kid, at)
        verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(record.public_key))
        return verifier.verify(payload, signature)

    # -- document -------------------------------------------------------
    def verify_document(self, trusted_public_keys: Iterable[str]) -> None:
        """Require at least one valid signature from a trusted, active key."""
        trusted = set()
        for value in trusted_public_keys:
            if not isinstance(value, str) or not value:
                continue
            if value.startswith("sha256:"):
                trusted.add(value)
            else:
                trusted.add(key_id(value.lower()))
        body = self.canonical_bytes()
        from lokahi_consent import Ed25519Verifier

        valid = False
        for sig in self.signatures:
            if not isinstance(sig, Mapping):
                continue
            if sig.get("alg") != "ed25519":
                continue
            kid = sig.get("kid")
            signature = sig.get("signature")
            if not isinstance(kid, str) or not isinstance(signature, str):
                continue
            if kid not in trusted:
                continue
            record = self.keys.get(kid)
            if record is None or not record.active_at(self.issued_at):
                continue
            verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(record.public_key))
            if verifier.verify(body, signature):
                valid = True
        if not valid:
            raise KeyHistorySignatureError(
                "no active trusted key signed this key history"
            )

    @classmethod
    def from_dict(cls, document: Any) -> "KeyHistory":
        if not isinstance(document, Mapping):
            raise KeyHistoryError("key history document must be an object")
        if document.get("format") != FORMAT:
            raise KeyHistoryError(f"unsupported key history format: {document.get('format')!r}")
        issuer = document.get("issuer")
        if not isinstance(issuer, str) or not issuer:
            raise KeyHistoryError("issuer must be a non-empty string")
        issued_at = _validate_time(document.get("issued_at"), "issued_at")
        raw_keys = document.get("keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise KeyHistoryError("keys must be a non-empty list")
        keys: dict[str, KeyRecord] = {}
        for raw in raw_keys:
            record = KeyRecord.from_dict(raw)
            if record.kid in keys:
                raise KeyHistoryError(f"duplicate kid: {record.kid}")
            keys[record.kid] = record
        signatures = document.get("signatures")
        if not isinstance(signatures, list):
            raise KeyHistoryError("signatures must be a list")
        return cls(issuer=issuer, issued_at=issued_at, keys=keys,
                   signatures=[dict(sig) for sig in signatures if isinstance(sig, Mapping)])
