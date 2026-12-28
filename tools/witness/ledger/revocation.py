"""Unified key-history and revocation semantics for the witness layer.

One rule set is shared by the attestation policy, the receipt trust store and
the witness trust file:

* ``revoked_at`` present: the key is valid before ``revoked_at`` and revoked
  at/after it. Historical verification keeps working; signatures made after
  the revocation are refused.
* ``revoked`` true with no ``revoked_at``: absolute revocation, refused at any
  time.
* ``not_before`` / ``expires_at``: validity window around the revocation rule;
  a key is expired at/after ``expires_at``.

Signed revocation statements (``hetu-revocation/1``) let an operator publish a
revocation under the root key so it can be anchored in checkpoints:

    {
      "spec_version": "hetu-revocation/1",
      "key": "<64 hex pubkey being revoked>",
      "role": "root" | "miner" | "head" | "issuer" | "recovery" | "steward",
      "revoked_at": <int unix seconds>,
      "reason": "key-compromise-confirmed" | "key-compromise-suspected" |
                "key-loss" | "operator-change" | "superseded",
      "signature": {"alg": "ed25519", "pubkey": "<64 hex>", "sig": "<128 hex>"}
    }

The signature is Ed25519 over the BLAKE3-256 digest of the RFC 8785 canonical
statement with the ``signature`` member removed (the same recipe as witnesses
and rotation ceremonies).
"""

from __future__ import annotations

from typing import Any, Mapping

from ..verifier.verify_witness import (
    CanonicalisationError,
    _crypto,
    _is_hex64,
    blake3_hex,
    canonicalise,
)

REVOCATION_SPEC_VERSION = "hetu-revocation/1"
REVOCATION_ROLES = ("root", "miner", "head", "issuer", "recovery", "steward")
REVOCATION_REASONS = (
    "key-compromise-confirmed",
    "key-compromise-suspected",
    "key-loss",
    "operator-change",
    "superseded",
)
_REQUIRED = ("spec_version", "key", "role", "revoked_at", "reason", "signature")
_ALLOWED = set(_REQUIRED)


class RevocationError(ValueError):
    """A revocation statement or key-history record is malformed."""


def key_state(
    *,
    now: int,
    revoked: bool = False,
    revoked_at: int | None = None,
    not_before: int = 0,
    expires_at: int | None = None,
) -> str:
    """Return ``valid`` or the named refusal for a key at ``now``.

    Shared by the attestation policy, the receipt trust store and the witness
    trust file so the three cannot drift apart again.
    """
    if revoked_at is not None:
        if now >= revoked_at:
            return "key_revoked"
    elif revoked:
        return "key_revoked"
    if now < not_before:
        return "key_not_yet_valid"
    if expires_at is not None and now >= expires_at:
        return "key_expired"
    return "valid"


def validate_key_history(records: Any) -> list[dict[str, Any]]:
    """Validate a trust file's ``key_history`` array (fail closed)."""
    if not isinstance(records, list):
        raise RevocationError("key_history must be an array")
    out: list[dict[str, Any]] = []
    for index, record in enumerate(records):
        path = "key_history[%d]" % index
        if not isinstance(record, Mapping):
            raise RevocationError("%s must be an object" % path)
        unknown = sorted(set(record) - {"key", "role", "not_before", "revoked_at", "revoked"})
        if unknown:
            raise RevocationError("%s has unknown field(s): %s" % (path, ", ".join(unknown)))
        key = record.get("key")
        if not _is_hex64(key):
            raise RevocationError("%s.key must be 64 lowercase hex characters" % path)
        role = record.get("role")
        if not isinstance(role, str) or not role:
            raise RevocationError("%s.role must be a non-empty string" % path)
        not_before = record.get("not_before", 0)
        if not isinstance(not_before, int) or isinstance(not_before, bool) or not_before < 0:
            raise RevocationError("%s.not_before must be a non-negative integer" % path)
        revoked = record.get("revoked", False)
        if not isinstance(revoked, bool):
            raise RevocationError("%s.revoked must be a boolean" % path)
        revoked_at = record.get("revoked_at")
        if revoked_at is not None and (
            not isinstance(revoked_at, int) or isinstance(revoked_at, bool) or revoked_at < 0
        ):
            raise RevocationError("%s.revoked_at must be a non-negative integer" % path)
        out.append(
            {
                "key": key,
                "role": role,
                "not_before": not_before,
                "revoked": revoked,
                "revoked_at": revoked_at,
            }
        )
    return out


def key_history_state(history: list[dict[str, Any]], key: str, now: int) -> str:
    """State of ``key`` at ``now`` from its history records (latest wins)."""
    records = [record for record in history if record["key"] == key]
    if not records:
        return "valid"
    record = records[-1]
    return key_state(
        now=now,
        revoked=record["revoked"],
        revoked_at=record["revoked_at"],
        not_before=record["not_before"],
    )


def revocation_digest(statement: Mapping[str, Any]) -> bytes:
    body = {key: value for key, value in statement.items() if key != "signature"}
    return bytes.fromhex(blake3_hex(canonicalise(body)))


def validate_revocation(statement: Any) -> dict[str, Any]:
    """Validate the shape of a ``hetu-revocation/1`` statement."""
    if not isinstance(statement, Mapping):
        raise RevocationError("revocation statement must be a JSON object")
    unknown = sorted(set(statement) - _ALLOWED)
    if unknown:
        raise RevocationError("revocation statement has unknown field(s): %s" % ", ".join(unknown))
    missing = [name for name in _REQUIRED if name not in statement]
    if missing:
        raise RevocationError("revocation statement is missing %s" % ", ".join(missing))
    if statement["spec_version"] != REVOCATION_SPEC_VERSION:
        raise RevocationError(
            "revocation spec_version must be %s" % REVOCATION_SPEC_VERSION
        )
    if not _is_hex64(statement["key"]):
        raise RevocationError("revocation key must be 64 lowercase hex characters")
    if statement["role"] not in REVOCATION_ROLES:
        raise RevocationError("revocation role must be one of %s" % ", ".join(REVOCATION_ROLES))
    revoked_at = statement["revoked_at"]
    if not isinstance(revoked_at, int) or isinstance(revoked_at, bool) or revoked_at < 0:
        raise RevocationError("revocation revoked_at must be a non-negative integer")
    if statement["reason"] not in REVOCATION_REASONS:
        raise RevocationError("revocation reason must be one of %s" % ", ".join(REVOCATION_REASONS))
    signature = statement["signature"]
    if not isinstance(signature, Mapping):
        raise RevocationError("revocation signature must be an object")
    if set(signature) != {"alg", "pubkey", "sig"}:
        raise RevocationError("revocation signature must carry alg, pubkey and sig only")
    if signature["alg"] != "ed25519":
        raise RevocationError("revocation signature alg must be ed25519")
    if not _is_hex64(signature["pubkey"]):
        raise RevocationError("revocation signature pubkey must be 64 lowercase hex characters")
    sig = signature["sig"]
    if not isinstance(sig, str) or len(sig) != 128 or any(c not in "0123456789abcdef" for c in sig):
        raise RevocationError("revocation signature sig must be 128 lowercase hex characters")
    return dict(statement)


def sign_revocation(
    *,
    key: str,
    role: str,
    revoked_at: int,
    reason: str,
    private_key_hex: str,
) -> dict[str, Any]:
    """Sign a ``hetu-revocation/1`` statement with the root key."""
    crypto = _crypto()
    private = crypto["Ed25519PrivateKey"].from_private_bytes(bytes.fromhex(private_key_hex.strip()))
    pubkey = (
        private.public_key()
        .public_bytes(
            crypto["serialization"].Encoding.Raw, crypto["serialization"].PublicFormat.Raw
        )
        .hex()
    )
    body = {
        "spec_version": REVOCATION_SPEC_VERSION,
        "key": key,
        "role": role,
        "revoked_at": revoked_at,
        "reason": reason,
    }
    validate_revocation({**body, "signature": {"alg": "ed25519", "pubkey": pubkey, "sig": "0" * 128}})
    try:
        digest = revocation_digest(body)
    except CanonicalisationError as exc:  # pragma: no cover - validated above
        raise RevocationError(str(exc)) from exc
    signature = private.sign(digest).hex()
    statement = {**body, "signature": {"alg": "ed25519", "pubkey": pubkey, "sig": signature}}
    return validate_revocation(statement)


def verify_revocation(statement: Any, root_key: str) -> dict[str, Any]:
    """Verify a revocation statement's shape and signature under ``root_key``.

    Raises :class:`RevocationError` on any mismatch.
    """
    validated = validate_revocation(statement)
    if not _is_hex64(root_key):
        raise RevocationError("root_key must be 64 lowercase hex characters")
    if validated["signature"]["pubkey"] != root_key:
        raise RevocationError("revocation statement is not signed by the pinned root key")
    crypto = _crypto()
    try:
        digest = revocation_digest(validated)
        public = crypto["Ed25519PublicKey"].from_public_bytes(bytes.fromhex(root_key))
        public.verify(bytes.fromhex(validated["signature"]["sig"]), digest)
    except crypto["InvalidSignature"] as exc:
        raise RevocationError("revocation statement signature does not verify") from exc
    except (CanonicalisationError, ValueError) as exc:
        raise RevocationError("revocation statement cannot be verified: %s" % exc) from exc
    return validated


def revocation_applies(statement: Mapping[str, Any], key: str, now: int) -> bool:
    """True when ``statement`` revokes ``key`` at ``now``."""
    return statement["key"] == key and now >= statement["revoked_at"]
