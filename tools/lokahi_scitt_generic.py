# -*- coding: utf-8 -*-
"""Generic SCITT Signed Statement verifier: anyone's receipt, not only ours.

``lokahi_scitt.verify_statement`` is deliberately ours-only: it requires our
``scitt-signed-statement/1`` envelope, our ``agent-decision/v1`` predicate,
a DAK receipt binding, a checkpoint anchor and a policy digest. That is the
right strictness for *our* receipts, but a pilot partner needs to hand us a
receipt *they* issued -- a different issuer, a different predicate type, a
standard envelope -- and get an honest answer: does the signature verify
under a key *we* trust, is the payload a well-formed in-toto Statement, and
is this ours or foreign? This module is that verifier. It never raises on
untrusted input; malformed input yields ``ok=False, malformed=True``.

Interoperability targets (documented, **not** depended on)
-----------------------------------------------------------
* **scitt-verifier** -- a small reference verifier for SCITT Signed
  Statements (COSE_Sign1-shaped). We use its *shape* as a test oracle: a
  statement a foreign issuer builds with that shape must verify here, and a
  tampered one must not. We do not import, vendor or require it.
* **proofbundle** -- a proof-bundle tool (beta, single maintainer). Its
  bundles carry DSSE-enveloped in-toto statements; we accept that DSSE
  envelope shape so a proofbundle-style bundle verifies structurally here
  without trusting its tooling. We do not import, vendor or require it;
  depending on a beta, single-maintainer package for a pilot-blocker would
  swap one risk for another. Interop is by format, not by dependency.

Accepted envelopes (all parsed with the pure standard library)
--------------------------------------------------------------
1. **JSON COSE_Sign1 mirror** -- the ``lokahi_scitt`` shape:
   ``{"format": "scitt-signed-statement/1", "protected": {"alg": ...},
   "unprotected": {"kid": ...}, "payload": <base64url>, "signature":
   <base64url>}``. Signature over the Sig_structure-shaped JCS input
   ``["Signature1", protected, "", payload_b64]`` (see ``lokahi_scitt``).
   A ``protected`` header carried as base64url CBOR bytes, and the bare
   COSE array JSON form ``[protected, unprotected, payload, signature]``,
   are also accepted; those use the CBOR Sig_structure signing input.
2. **DSSE envelope** -- ``{"payloadType": ..., "payload": <base64>,
   "signatures": [{"keyid": ..., "sig": <base64>}, ...]}``. Signature over
   the DSSE Pre-Authentication Encoding (PAE) of
   ``(payloadType, payload_bytes)``.
3. **CBOR COSE_Sign1** -- raw bytes (RFC 9052 section 3, the RFC 9943 SCITT
   Signed Statement shape): ``[protected_bstr, unprotected_map,
   payload_bstr, signature_bstr]`` with ``alg`` (label 1) and ``kid``
   (label 4) in the headers. Signature over the CBOR Sig_structure
   ``["Signature1", protected_bstr, b"", payload_bstr]``. A minimal CBOR
   decoder/encoder lives in this module -- still pure stdlib.

A JSON text (``str``/``bytes``) holding form 1 or 2 is accepted too. One
wrapper level (``{"statement": ...}`` / ``{"signed_statement": ...}`` /
``{"envelope": ...}``) is unwrapped.

Payload check: any predicate type
---------------------------------
The decoded payload must be an in-toto v1 Statement
(``_type == "https://in-toto.io/Statement/v1"``) with a non-empty
``subject`` list (each entry a ``name`` plus a non-empty ``digest`` map),
a non-empty string ``predicateType`` -- *any* predicate type, not only our
``agent-decision/v1`` -- and an object ``predicate``. No subject-binding,
receipt-hash, checkpoint, expiry or policy-digest semantics are imposed:
those are ours-only checks and remain ``lokahi_scitt``'s job.

Trust and attribution
---------------------
* Keys come **only** from the caller (``trusted_keys`` / ``keys`` mapping
  kid -> key entry, a single unnamed key, or ``hmac_key``). A key id inside
  the envelope is a *claim* used to look up the caller's keyring; it is
  never itself trusted. An unknown kid fails closed.
* Key entries follow the repo convention (see ``lokahi_scitt``): a verifier
  object with ``verify(payload, signature_hex)``, a 64-hex-char or raw
  32-byte Ed25519 public key (needs the optional ``cryptography`` package,
  exactly as elsewhere in this repo), HMAC key bytes/text for HS256, or a
  structured entry mapping such as ``{"public_key_hex": ...}``. Plain
  ``cryptography`` public-key objects (``verify(sig, data)``, returning
  ``None`` on success) are recognised too. **Key type comes from the
  trusted entry only, never from the attacker-controlled envelope
  ``alg``**: a 64-hex-char or raw 32-byte entry is an Ed25519 public key
  and is EdDSA-only, however the envelope labels itself; HMAC is used
  only for entries that are HMAC secrets by shape (other bytes/text), by
  explicit structured metadata (``{"alg": "HS256", ...}`` /
  ``{"hmac_key": ...}``), or via the explicit ``hmac_key`` parameter --
  and an envelope alg that does not match the trusted key type (or is
  not a supported alg at all) is refused, never coerced. A 32-byte HMAC
  secret therefore belongs in ``hmac_key=`` or a structured HS entry,
  not as a bare keyring value. (Alg confusion: public keys are public,
  so an HS256 envelope signed with a trusted Ed25519 public key must
  never verify under that key.)
* The report carries ``signature_valid``, ``issuer_key_id`` (the claimed
  kid; trustworthy only when ``signature_valid``), ``verified_key_id``
  (the trusted kid that actually verified, when any), ``predicate_type``,
  and ``origin``: ``"ours"``, ``"foreign"`` or ``"unknown"``. Origin is
  **never assumed**: when the signature does not verify, origin is
  ``"unknown"`` -- nobody's claim is attributed on an unverified payload.
  When the signature verifies, pass ``our_key_ids`` for key-based
  attribution (authoritative). Without it, origin falls back to the signed
  markers -- our predicate type inside our envelope shape is ``"ours"``,
  any other signed predicate type is ``"foreign"``, and a signed payload
  with no predicate type at all stays ``"unknown"``.

Offline only: no transparency service is contacted and no inclusion proof
is checked. This verifies signature + statement shape, nothing more.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac as _hmac
import json
import struct
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional, Sequence

from lokahi import canonical_jcs

import lokahi_scitt as scitt

__all__ = [
    "GenericScittError",
    "GenericVerificationReport",
    "verify_generic_scitt_statement",
    "verify_any_scitt_statement",
    "dsse_pae",
    "ORIGIN_OURS",
    "ORIGIN_FOREIGN",
    "ORIGIN_UNKNOWN",
]

IN_TOTO_STATEMENT_TYPE = scitt.STATEMENT_TYPE
OUR_PREDICATE_TYPE = scitt.PREDICATE_TYPE
OUR_ENVELOPE_FORMAT = scitt.ENVELOPE_FORMAT

ORIGIN_OURS = "ours"
ORIGIN_FOREIGN = "foreign"
ORIGIN_UNKNOWN = "unknown"

FORMAT_COSE_JSON = "cose-sign1-json"
FORMAT_DSSE = "dsse"
FORMAT_COSE_CBOR = "cose-sign1-cbor"

_MAX_INPUT_BYTES = 10_000_000

_COSE_ALG_NAMES = {-8: "EdDSA", -5: "HS256", -6: "HS384", -7: "HS512"}


class GenericScittError(ValueError):
    """An envelope or payload is structurally unusable (never escapes verify)."""


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------

@dataclass
class GenericVerificationReport:
    """Verdict for one foreign-or-ours Signed Statement. Never raises."""

    ok: bool = False
    signature_valid: bool = False
    issuer_key_id: Optional[str] = None       # claimed kid from the envelope
    verified_key_id: Optional[str] = None     # trusted kid that verified, if any
    predicate_type: Optional[str] = None
    origin: str = ORIGIN_UNKNOWN              # ours | foreign | unknown
    envelope_format: Optional[str] = None     # cose-sign1-json | dsse | cose-sign1-cbor
    alg: Optional[str] = None
    malformed: bool = False
    in_toto_valid: bool = False
    checks: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    payload: Optional[dict[str, Any]] = None  # decoded in-toto Statement, if parseable

    @property
    def is_ours(self) -> bool:
        return self.origin == ORIGIN_OURS

    @property
    def is_foreign(self) -> bool:
        return self.origin == ORIGIN_FOREIGN

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})

    def check(self, name: str) -> Optional[dict[str, Any]]:
        for entry in reversed(self.checks):
            if entry["check"] == name:
                return entry
        return None

    def render(self) -> str:
        lines = [
            f"[{'PASS' if c['passed'] else 'FAIL'}] {c['check']}"
            + (f" — {c['detail']}" if c["detail"] else "")
            for c in self.checks
        ]
        lines.append(
            f"signature_valid={self.signature_valid} issuer_key_id={self.issuer_key_id!r} "
            f"predicate_type={self.predicate_type!r} origin={self.origin}"
        )
        lines.append("VERIFIED" if self.ok else "VERIFICATION FAILED")
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": bool(self.ok),
            "signature_valid": bool(self.signature_valid),
            "issuer_key_id": self.issuer_key_id,
            "verified_key_id": self.verified_key_id,
            "predicate_type": self.predicate_type,
            "origin": self.origin,
            "is_ours": self.is_ours,
            "is_foreign": self.is_foreign,
            "ours": self.is_ours,
            "foreign": self.is_foreign,
            "envelope_format": self.envelope_format,
            "alg": self.alg,
            "malformed": bool(self.malformed),
            "in_toto_valid": bool(self.in_toto_valid),
            "errors": list(self.errors),
            "checks": [dict(c) for c in self.checks],
        }


# ---------------------------------------------------------------------------
# Small helpers (pure stdlib)
# ---------------------------------------------------------------------------

def _b64_decode_any(value: Any, *, what: str = "value") -> bytes:
    """Decode standard or URL-safe base64, padded or not. Rejects garbage."""
    if isinstance(value, (bytes, bytearray)):
        try:
            value = bytes(value).decode("ascii")
        except UnicodeDecodeError as exc:
            raise GenericScittError(f"{what} is not ASCII base64") from exc
    if not isinstance(value, str) or not value.strip():
        raise GenericScittError(f"expected a non-empty base64 string for {what}")
    text = "".join(value.split())
    translated = text.replace("-", "+").replace("_", "/")
    translated += "=" * (-len(translated) % 4)
    try:
        return base64.b64decode(translated.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise GenericScittError(f"invalid base64 for {what}: {exc}") from exc


def _alg_text(value: Any) -> Optional[str]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, int):
        return _COSE_ALG_NAMES.get(value, f"COSE-{value}")
    if isinstance(value, str):
        word = value.strip()
        upper = word.upper().replace("-", "").replace("_", "")
        if upper in ("EDDSA", "ED25519"):
            return "EdDSA"
        if upper in ("HS256", "HMACSHA256"):
            return "HS256"
        if upper == "HS384":
            return "HS384"
        if upper == "HS512":
            return "HS512"
        return word
    return None


def _kid_text(value: Any) -> Optional[str]:
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        if not raw:
            return None
        try:
            return raw.decode("utf-8").strip() or None
        except UnicodeDecodeError:
            return raw.hex()
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return None


def _header_get(headers: Any, *names: Any) -> Any:
    """Look up a header by label/name in a dict with str or int keys."""
    if not isinstance(headers, Mapping):
        return None
    for name in names:
        if name in headers:
            return headers[name]
    return None


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding for (payloadType, payload)."""
    type_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(type_bytes)).encode("ascii")
        + b" "
        + type_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + bytes(payload)
    )


# ---------------------------------------------------------------------------
# Minimal CBOR (definite-length core + indefinite containers / break)
# ---------------------------------------------------------------------------

class _CborBreak(Exception):
    pass


def _cbor_argument(data: bytes, pos: int, ai: int) -> tuple[Optional[int], int]:
    if ai < 24:
        return ai, pos
    if ai == 24:
        width = 1
    elif ai == 25:
        width = 2
    elif ai == 26:
        width = 4
    elif ai == 27:
        width = 8
    elif ai == 31:
        return None, pos
    else:
        raise GenericScittError(f"reserved CBOR additional information: {ai}")
    if pos + width > len(data):
        raise GenericScittError("truncated CBOR")
    return int.from_bytes(data[pos:pos + width], "big"), pos + width


def _cbor_decode_at(data: bytes, pos: int, depth: int) -> tuple[Any, int]:
    if depth > 100:
        raise GenericScittError("CBOR nesting too deep")
    if pos >= len(data):
        raise GenericScittError("truncated CBOR")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 0x1F
    if major == 7 and ai == 31:
        raise _CborBreak()
    if major == 7 and ai in (25, 26, 27):
        width = {25: 2, 26: 4, 27: 8}[ai]
        if pos + width > len(data):
            raise GenericScittError("truncated CBOR float")
        raw = data[pos:pos + width]
        fmt = {25: ">e", 26: ">f", 27: ">d"}[ai]
        return struct.unpack(fmt, raw)[0], pos + width
    arg, pos = _cbor_argument(data, pos, ai)
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos  # type: ignore[operator]
    if major in (2, 3):
        if arg is None:  # indefinite-length chunked string
            chunks: list[bytes] = []
            while True:
                try:
                    chunk, pos = _cbor_decode_at(data, pos, depth + 1)
                except _CborBreak:
                    break
                if not isinstance(chunk, bytes):
                    raise GenericScittError("indefinite CBOR string chunk is not a byte string")
                chunks.append(chunk if major == 2 else chunk.encode("utf-8"))
            blob = b"".join(chunks)
            return (blob if major == 2 else blob.decode("utf-8")), pos
        if pos + arg > len(data):
            raise GenericScittError("truncated CBOR string")
        blob = data[pos:pos + arg]
        pos += arg
        if major == 2:
            return blob, pos
        try:
            return blob.decode("utf-8"), pos
        except UnicodeDecodeError as exc:
            raise GenericScittError(f"CBOR text string is not UTF-8: {exc}") from exc
    if major == 4:
        items: list[Any] = []
        if arg is None:
            while True:
                try:
                    item, pos = _cbor_decode_at(data, pos, depth + 1)
                except _CborBreak:
                    break
                items.append(item)
        else:
            for _ in range(arg):
                item, pos = _cbor_decode_at(data, pos, depth + 1)
                items.append(item)
        return items, pos
    if major == 5:
        mapping: dict[Any, Any] = {}
        if arg is None:
            while True:
                try:
                    key, pos = _cbor_decode_at(data, pos, depth + 1)
                except _CborBreak:
                    break
                value, pos = _cbor_decode_at(data, pos, depth + 1)
                _cbor_store(mapping, key, value)
        else:
            for _ in range(arg):
                key, pos = _cbor_decode_at(data, pos, depth + 1)
                value, pos = _cbor_decode_at(data, pos, depth + 1)
                _cbor_store(mapping, key, value)
        return mapping, pos
    if major == 6:  # tag: unwrap (COSE_Sign1 may arrive tagged 98)
        return _cbor_decode_at(data, pos, depth + 1)
    # major 7, definite simple values
    if ai == 20:
        return False, pos
    if ai == 21:
        return True, pos
    if ai in (22, 23):
        return None, pos
    if ai == 24:
        if pos >= len(data):
            raise GenericScittError("truncated CBOR simple value")
        return data[pos], pos + 1
    raise GenericScittError(f"unsupported CBOR simple value: {ai}")


def _cbor_store(mapping: dict[Any, Any], key: Any, value: Any) -> None:
    if not isinstance(key, (str, int, bytes)) or isinstance(key, bool):
        raise GenericScittError(f"unsupported CBOR map key: {type(key).__name__}")
    mapping[key] = value


def _cbor_decode(data: bytes) -> Any:
    if not isinstance(data, (bytes, bytearray)) or not bytes(data):
        raise GenericScittError("expected non-empty CBOR bytes")
    try:
        value, pos = _cbor_decode_at(bytes(data), 0, 0)
    except _CborBreak as exc:
        raise GenericScittError("unexpected CBOR break") from exc
    if pos != len(data):
        raise GenericScittError("trailing bytes after CBOR value")
    return value


def _cbor_head(major: int, arg: int) -> bytes:
    if arg < 0:
        raise GenericScittError("negative CBOR head argument")
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    if arg < 4294967296:
        return bytes([(major << 5) | 26]) + arg.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + arg.to_bytes(8, "big")


def _cbor_encode(value: Any) -> bytes:
    if value is None:
        return b"\xf6"
    if value is True:
        return b"\xf5"
    if value is False:
        return b"\xf4"
    if isinstance(value, int):
        if value >= 0:
            return _cbor_head(0, value)
        return _cbor_head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        blob = bytes(value)
        return _cbor_head(2, len(blob)) + blob
    if isinstance(value, str):
        blob = value.encode("utf-8")
        return _cbor_head(3, len(blob)) + blob
    if isinstance(value, (list, tuple)):
        return _cbor_head(4, len(value)) + b"".join(_cbor_encode(v) for v in value)
    if isinstance(value, Mapping):
        parts = [_cbor_head(5, len(value))]
        for key, item in value.items():
            parts.append(_cbor_encode(key))
            parts.append(_cbor_encode(item))
        return b"".join(parts)
    if isinstance(value, float):
        return b"\xfb" + struct.pack(">d", value)
    raise GenericScittError(f"cannot CBOR-encode {type(value).__name__}")


def _cose_sig_structure(protected_bstr: bytes, payload: bytes) -> bytes:
    return _cbor_encode(["Signature1", bytes(protected_bstr), b"", bytes(payload)])


# ---------------------------------------------------------------------------
# Trusted keys
# ---------------------------------------------------------------------------

# (kid_or_None, entry, is_hmac_fallback)
_TrustedEntry = tuple[Optional[str], Any, bool]


def _normalize_trusted(
    trusted_keys: Any,
    keys: Any,
    hmac_key: Any,
) -> list[_TrustedEntry]:
    entries: list[_TrustedEntry] = []

    def add(obj: Any, *, fallback: bool = False) -> None:
        if obj is None:
            return
        if isinstance(obj, Mapping):
            for kid, entry in obj.items():
                entries.append((_kid_text(kid) or (str(kid) if kid is not None else None), entry, fallback))
            return
        if isinstance(obj, (bytes, bytearray, str)) or hasattr(obj, "verify"):
            entries.append((None, obj, fallback))
            return
        if isinstance(obj, (list, tuple, set, frozenset)):
            for item in obj:
                if isinstance(item, Mapping) and any(
                    name in item for name in ("kid", "keyid", "key_id", "id")
                ):
                    kid = item.get("kid", item.get("keyid", item.get("key_id", item.get("id"))))
                    entries.append((_kid_text(kid), item, fallback))
                else:
                    add(item, fallback=fallback)
            return
        entries.append((None, obj, fallback))

    add(trusted_keys)
    add(keys)
    if hmac_key is not None:
        entries.append((None, hmac_key, True))
    # De-duplicate identical (kid, entry-id) pairs when both aliases are passed.
    seen: set[tuple[Any, Any]] = set()
    unique: list[_TrustedEntry] = []
    for kid, entry, fallback in entries:
        marker = (kid, id(entry))
        if marker in seen:
            continue
        seen.add(marker)
        unique.append((kid, entry, fallback))
    return unique


_SUPPORTED_GENERIC_ALGS = ("EdDSA", "HS256", "HS384", "HS512")
_HMAC_DIGESTS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}
_STRUCTURED_FIELDS = ("public_key_hex", "public_key", "key", "hmac_key", "secret", "material", "verifier")


def _kind_for_alg_text(alg_text: Optional[str]) -> Optional[str]:
    """Trusted-metadata alg label -> key kind (None: unsupported label)."""
    if alg_text == "EdDSA":
        return "EdDSA"
    if alg_text in _HMAC_DIGESTS:
        return "HMAC"
    return None


def _entry_kind(entry: Any, explicit_kind: Optional[str] = None) -> Optional[str]:
    """Key type derived from the *trusted* entry alone -- never the envelope.

    Returns ``"EdDSA"``, ``"HMAC"``, ``"object"`` (a caller-configured
    verifier object of no recognised class) or ``None`` (unusable /
    unsupported entry, which must never verify). ``explicit_kind`` is
    caller configuration (the ``hmac_key=`` parameter, a structured
    entry's own alg/secret fields, a tuple entry's alg label) and wins
    over shape inference. Repo convention: 64-hex-char text or raw
    32-byte material is an Ed25519 *public* key, hence EdDSA-only --
    using it as the HMAC secret for an attacker-labelled HS256 envelope
    would be a forgery anyone can compute, because public keys are
    public. Other non-empty bytes/text are HMAC material.
    """
    if explicit_kind is not None:
        return explicit_kind
    if isinstance(entry, Mapping):
        for field_name in ("alg", "algorithm", "key_type", "type", "kind"):
            if field_name in entry:
                alg_text = _alg_text(entry[field_name])
                if alg_text is not None:
                    return _kind_for_alg_text(alg_text)
        for field_name in _STRUCTURED_FIELDS:
            if field_name in entry:
                if field_name in ("hmac_key", "secret"):
                    return "HMAC"
                return _entry_kind(entry[field_name])
        return None
    if isinstance(entry, (tuple, list)) and len(entry) == 2 and isinstance(entry[0], str):
        alg_text = _alg_text(entry[0])
        if alg_text is not None:
            return _kind_for_alg_text(alg_text)
        return _entry_kind(entry[1])
    if hasattr(entry, "verify"):
        module = type(entry).__module__ or ""
        name = type(entry).__name__
        if module.startswith("cryptography"):
            return "EdDSA" if name.startswith("Ed25519") else None
        if name in ("Ed25519Verifier", "Ed25519Signer"):
            return "EdDSA"
        if name == "Signer":
            return "HMAC"
        return "object"
    if isinstance(entry, (bytes, bytearray)):
        if len(entry) == 32:
            return "EdDSA"
        return "HMAC" if len(entry) else None
    if isinstance(entry, str):
        if scitt._is_hex64(entry):
            return "EdDSA"
        return "HMAC" if entry else None
    return None


def _alg_matches_kind(alg: Optional[str], kind: Optional[str]) -> bool:
    """Envelope alg (None for DSSE, which carries no alg) vs trusted kind."""
    if alg is not None and alg not in _SUPPORTED_GENERIC_ALGS:
        return False  # unknown alg: refuse, never fall back to HMAC
    if kind == "EdDSA":
        return alg in (None, "EdDSA")
    if kind == "HMAC":
        return alg is None or alg in _HMAC_DIGESTS
    if kind == "object":
        return True  # supported alg or DSSE; the configured object decides
    return False


def _try_verify(
    entry: Any,
    alg: Optional[str],
    signing_input: bytes,
    signature: bytes,
    *,
    explicit_kind: Optional[str] = None,
) -> bool:
    """Try one trusted entry under the repo's verifier conventions; never raises."""
    try:
        return _try_verify_inner(entry, alg, signing_input, signature, explicit_kind=explicit_kind)
    except Exception:  # noqa: BLE001 - a hostile/unusable key entry is a failed check
        return False


def _try_verify_inner(
    entry: Any,
    alg: Optional[str],
    signing_input: bytes,
    signature: bytes,
    *,
    explicit_kind: Optional[str] = None,
) -> bool:
    kind = _entry_kind(entry, explicit_kind)
    if kind is None or not _alg_matches_kind(alg, kind):
        return False
    if isinstance(entry, Mapping):
        for field_name in _STRUCTURED_FIELDS:
            if field_name in entry:
                return _try_verify_inner(
                    entry[field_name], alg, signing_input, signature, explicit_kind=kind
                )
        return False
    if isinstance(entry, (tuple, list)) and len(entry) == 2 and isinstance(entry[0], str):
        return _try_verify_inner(entry[1], alg, signing_input, signature, explicit_kind=kind)

    if hasattr(entry, "verify"):
        # A recognised verifier class keeps its inherent kind even when an
        # outer structured/tuple entry claimed another alg.
        inherent = _entry_kind(entry)
        if inherent is None or not _alg_matches_kind(alg, inherent):
            return False
        module = type(entry).__module__ or ""
        if module.startswith("cryptography"):
            try:
                entry.verify(signature, signing_input)  # cryptography: (sig, data) -> None
                return True
            except Exception:  # noqa: BLE001
                return False
        # Repo convention first: verify(payload, signature_hex) -> bool.
        try:
            if entry.verify(signing_input, signature.hex()):
                return True
        except Exception:  # noqa: BLE001
            pass
        # Raw-bytes conventions (data, sig) and (sig, data); None == success
        # for libraries whose verify() returns None and raises on failure.
        for args in ((signing_input, signature), (signature, signing_input)):
            try:
                result = entry.verify(*args)
            except Exception:  # noqa: BLE001
                continue
            if result is True or result is None:
                return True
        return False

    # Plain key material: the trusted kind, not the envelope alg, decides.
    if kind == "EdDSA":
        verifier = scitt._verifier_for_key(entry, "EdDSA")
        return bool(verifier.verify(signing_input, signature.hex()))
    if kind == "HMAC" and isinstance(entry, (bytes, bytearray, str)):
        # alg None is the DSSE shape (no alg field): HMAC-SHA256, and only
        # because the caller configured this entry as an HMAC secret.
        digestmod = _HMAC_DIGESTS[alg or "HS256"]
        key_bytes = entry.encode("utf-8") if isinstance(entry, str) else bytes(entry)
        if not key_bytes:
            return False
        expected = _hmac.new(key_bytes, signing_input, digestmod).digest()
        return _hmac.compare_digest(expected, signature)
    return False


def _verify_candidates(
    candidates: list[tuple[Optional[str], bytes]],
    trusted: list[_TrustedEntry],
    alg: Optional[str],
    signing_input: bytes,
) -> tuple[bool, Optional[str], str]:
    """Verify any candidate signature; return (ok, verified_kid, detail)."""
    if not candidates:
        return False, None, "no signature present"
    if not trusted:
        return False, None, "no trusted keys configured (fails closed)"
    failures: list[str] = []
    for kid, signature in candidates:
        if kid:
            matching = [e for e in trusted if e[0] == kid]
            if matching:
                for entry_kid, entry, fallback in matching:
                    if _try_verify(
                        entry, alg, signing_input, signature,
                        explicit_kind="HMAC" if fallback else None,
                    ):
                        return True, entry_kid or kid, ""
            else:
                # Only the explicit ``hmac_key=`` convenience entries are
                # fallbacks, and they are HMAC secrets by configuration.
                fallback_entries = [e for e in trusted if e[2]]
                tried = False
                for entry_kid, entry, _fallback in fallback_entries:
                    tried = True
                    if _try_verify(
                        entry, alg, signing_input, signature, explicit_kind="HMAC"
                    ):
                        return True, entry_kid, ""
                failures.append(
                    f"unknown signer kid: {kid!r}" + ("" if tried else " (no single-key fallback configured)")
                )
                continue
            failures.append(f"signature mismatch for kid {kid!r}")
        else:
            verified = False
            for entry_kid, entry, fallback in trusted:
                if _try_verify(
                    entry, alg, signing_input, signature,
                    explicit_kind="HMAC" if fallback else None,
                ):
                    return True, entry_kid, ""
                verified = True  # at least attempted
            failures.append("signature mismatch under every trusted key" if verified else "no trusted keys")
    return False, None, "; ".join(failures[:3])


# ---------------------------------------------------------------------------
# Envelope parsing
# ---------------------------------------------------------------------------

@dataclass
class _Parsed:
    envelope_format: str
    alg: Optional[str]
    kid: Optional[str]
    payload_bytes: bytes
    signing_input: bytes
    candidates: list[tuple[Optional[str], bytes]]
    payload_digest_claimed: Optional[str] = None
    declared_format: Optional[str] = None


def _payload_json(payload_bytes: bytes) -> dict[str, Any]:
    try:
        decoded = json.loads(payload_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GenericScittError(f"payload is not valid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise GenericScittError("payload must be a JSON object (an in-toto Statement)")
    return decoded


def _parse_cose_json(env: Mapping[str, Any]) -> _Parsed:
    protected = env.get("protected")
    unprotected = env.get("unprotected") if isinstance(env.get("unprotected"), Mapping) else {}
    payload_value = env.get("payload")
    signature_value = env.get("signature")
    if isinstance(payload_value, Mapping):
        raise GenericScittError(
            "payload must be the as-signed base64 string, not a bare object "
            "(its exact signed bytes cannot be assumed)"
        )
    if not isinstance(payload_value, str) or not isinstance(signature_value, str):
        raise GenericScittError("COSE_Sign1 JSON envelope needs string payload and signature")
    payload_bytes = _b64_decode_any(payload_value, what="payload")
    signature = _b64_decode_any(signature_value, what="signature")

    protected_bstr: Optional[bytes] = None
    protected_map: Mapping[str, Any] = {}
    if isinstance(protected, Mapping):
        protected_map = protected
    elif isinstance(protected, str):
        # COSE JSON serialises an empty protected header as "".
        protected_bstr = b"" if not protected.strip() else _b64_decode_any(protected, what="protected header")
        if protected_bstr:
            decoded = _cbor_decode(protected_bstr)
            if not isinstance(decoded, Mapping):
                raise GenericScittError("protected header must decode to a CBOR map")
            protected_map = decoded
    elif protected is not None:
        raise GenericScittError("unsupported protected header type")

    alg = _alg_text(_header_get(protected_map, "alg", 1, "1"))
    kid = _kid_text(_header_get(unprotected, "kid", 4, "4")) or _kid_text(env.get("signer_key_id"))
    if protected_bstr is not None:
        signing_input = _cose_sig_structure(protected_bstr, payload_bytes)
    else:
        # Our mirror shape: Sig_structure-canonical worked on the exact
        # presented payload_b64 string (see lokahi_scitt._signing_input).
        signing_input = canonical_jcs(["Signature1", dict(protected_map), "", payload_value])

    claimed = None
    digest_obj = env.get("payload_digest")
    if isinstance(digest_obj, Mapping) and isinstance(digest_obj.get("sha256"), str):
        claimed = digest_obj["sha256"]
    declared = env.get("format") if isinstance(env.get("format"), str) else None
    return _Parsed(
        FORMAT_COSE_JSON, alg, kid, payload_bytes, signing_input,
        [(kid, signature)], claimed, declared,
    )


def _parse_cose_array_json(env: Sequence[Any]) -> _Parsed:
    if len(env) != 4:
        raise GenericScittError("COSE_Sign1 array must have exactly 4 elements")
    protected, unprotected, payload_value, signature_value = env
    as_map: dict[str, Any] = {
        "protected": protected,
        "unprotected": unprotected if isinstance(unprotected, Mapping) else {},
        "payload": payload_value,
        "signature": signature_value,
    }
    if isinstance(payload_value, (bytes, bytearray)):
        # Already-decoded payload bytes in a hybrid form: re-encode unsigned
        # shape is ambiguous, so refuse rather than guess the signed bytes.
        raise GenericScittError("COSE_Sign1 JSON array payload must be a base64 string")
    return _parse_cose_json(as_map)


def _parse_dsse(env: Mapping[str, Any]) -> _Parsed:
    payload_type = env.get("payloadType")
    if not isinstance(payload_type, str) or not payload_type:
        raise GenericScittError("DSSE envelope needs a non-empty payloadType")
    payload_bytes = _b64_decode_any(env.get("payload"), what="DSSE payload")
    signatures = env.get("signatures")
    if not isinstance(signatures, (list, tuple)) or not signatures:
        raise GenericScittError("DSSE envelope needs a non-empty signatures list")
    candidates: list[tuple[Optional[str], bytes]] = []
    for entry in signatures:
        if not isinstance(entry, Mapping) or "sig" not in entry:
            raise GenericScittError("each DSSE signature needs a sig field")
        kid = _kid_text(entry.get("keyid") or entry.get("kid") or entry.get("keyId"))
        candidates.append((kid, _b64_decode_any(entry.get("sig"), what="DSSE signature")))
    return _Parsed(
        FORMAT_DSSE, None, candidates[0][0] if candidates else None,
        payload_bytes, dsse_pae(payload_type, payload_bytes), candidates,
    )


def _parse_cbor_cose(data: bytes) -> _Parsed:
    decoded = _cbor_decode(data)
    if not isinstance(decoded, list) or len(decoded) != 4:
        raise GenericScittError("CBOR COSE_Sign1 must be an array of 4 elements")
    protected_bstr, unprotected, payload_bytes, signature = decoded
    if not isinstance(protected_bstr, (bytes, bytearray)):
        raise GenericScittError("COSE_Sign1 protected header must be a byte string")
    if payload_bytes is None:
        raise GenericScittError("detached COSE_Sign1 payloads are not supported")
    if not isinstance(payload_bytes, (bytes, bytearray)):
        raise GenericScittError("COSE_Sign1 payload must be a byte string")
    if not isinstance(signature, (bytes, bytearray)):
        raise GenericScittError("COSE_Sign1 signature must be a byte string")
    protected_map: Mapping[str, Any] = {}
    if bytes(protected_bstr):
        decoded_protected = _cbor_decode(bytes(protected_bstr))
        if not isinstance(decoded_protected, Mapping):
            raise GenericScittError("COSE_Sign1 protected header must decode to a map")
        protected_map = decoded_protected
    if not isinstance(unprotected, Mapping):
        unprotected = {}
    alg = _alg_text(_header_get(protected_map, "alg", 1, "1"))
    kid = (
        _kid_text(_header_get(protected_map, "kid", 4, "4"))
        or _kid_text(_header_get(unprotected, "kid", 4, "4"))
    )
    payload = bytes(payload_bytes)
    return _Parsed(
        FORMAT_COSE_CBOR, alg, kid, payload,
        _cose_sig_structure(bytes(protected_bstr), payload),
        [(kid, bytes(signature))],
    )


def _unwrap(value: Any) -> Any:
    if isinstance(value, Mapping) and not any(
        key in value for key in ("payload", "signatures", "protected", "payloadType")
    ):
        for key in ("statement", "signed_statement", "signedStatement", "envelope", "dsse", "cose_sign1"):
            if key in value:
                return value[key]
    return value


def _parse_envelope(statement: Any) -> _Parsed:
    if isinstance(statement, (bytes, bytearray)):
        raw = bytes(statement)
        if len(raw) > _MAX_INPUT_BYTES:
            raise GenericScittError("statement exceeds maximum size")
        stripped = raw.lstrip()
        if stripped[:1] in (b"{", b"["):
            try:
                return _parse_envelope(json.loads(raw.decode("utf-8")))
            except (UnicodeDecodeError, ValueError) as exc:
                raise GenericScittError(f"statement bytes are not valid JSON: {exc}") from exc
        return _parse_cbor_cose(raw)
    if isinstance(statement, str):
        text = statement.strip()
        if len(text.encode("utf-8")) > _MAX_INPUT_BYTES:
            raise GenericScittError("statement exceeds maximum size")
        if text[:1] in ("{", "["):
            try:
                return _parse_envelope(json.loads(text))
            except ValueError as exc:
                raise GenericScittError(f"statement text is not valid JSON: {exc}") from exc
        # Bare base64 text: try CBOR COSE_Sign1 under it.
        return _parse_cbor_cose(_b64_decode_any(text, what="statement"))
    statement = _unwrap(statement)
    if isinstance(statement, Mapping):
        if "signatures" in statement or "payloadType" in statement:
            return _parse_dsse(statement)  # type: ignore[arg-type]
        if "payload" in statement and "signature" in statement:
            return _parse_cose_json(statement)
        raise GenericScittError(
            "unrecognised envelope: expected a COSE_Sign1 JSON shape "
            "(protected/unprotected/payload/signature), a DSSE envelope "
            "(payloadType/payload/signatures), a COSE_Sign1 array, or CBOR bytes"
        )
    if isinstance(statement, (list, tuple)):
        return _parse_cose_array_json(statement)
    raise GenericScittError(f"statement must be an object, array, JSON text or CBOR bytes, got {type(statement).__name__}")


# ---------------------------------------------------------------------------
# in-toto Statement shape (any predicate type)
# ---------------------------------------------------------------------------

def _check_in_toto(payload: Mapping[str, Any]) -> tuple[bool, Optional[str], list[str]]:
    problems: list[str] = []
    predicate_type = payload.get("predicateType") if isinstance(payload.get("predicateType"), str) else None
    if payload.get("_type") != IN_TOTO_STATEMENT_TYPE:
        problems.append(f"_type must be {IN_TOTO_STATEMENT_TYPE}")
    if not predicate_type or not predicate_type.strip():
        problems.append("predicateType must be a non-empty string")
        predicate_type = None
    subject = payload.get("subject")
    if not isinstance(subject, list) or not subject:
        problems.append("subject must be a non-empty list")
    else:
        for index, entry in enumerate(subject):
            if not isinstance(entry, Mapping):
                problems.append(f"subject[{index}] must be an object")
                continue
            if not isinstance(entry.get("name"), str) or not entry["name"]:
                problems.append(f"subject[{index}].name must be a non-empty string")
            digest = entry.get("digest")
            if (
                not isinstance(digest, Mapping)
                or not digest
                or not all(isinstance(k, str) and k and isinstance(v, str) and v for k, v in digest.items())
            ):
                problems.append(f"subject[{index}].digest must be a non-empty string map")
    if not isinstance(payload.get("predicate"), Mapping):
        problems.append("predicate must be an object")
    return not problems, predicate_type, problems


# ---------------------------------------------------------------------------
# Public verifier
# ---------------------------------------------------------------------------

def _our_key_id_set(our_key_ids: Any) -> Optional[set[str]]:
    if our_key_ids is None:
        return None
    if isinstance(our_key_ids, str):
        return {our_key_ids}
    result: set[str] = set()
    for item in our_key_ids or ():
        text = _kid_text(item)
        if text:
            result.add(text)
    return result


def verify_generic_scitt_statement(
    statement: Any,
    *,
    trusted_keys: Any = None,
    keys: Any = None,
    hmac_key: Any = None,
    our_key_ids: Any = None,
) -> GenericVerificationReport:
    """Verify any issuer's SCITT-shaped Signed Statement. Never raises.

    ``trusted_keys`` (alias ``keys``) is the caller-trusted key set: a
    mapping kid -> key entry, or a single unnamed key. ``hmac_key`` is a
    single-key HS256 convenience (also tried for DSSE, which carries no
    alg). ``our_key_ids`` names which trusted kids are *ours* for origin
    attribution; when omitted, origin falls back to the signed predicate /
    envelope markers (see module docstring), and is ``"unknown"`` whenever
    the signature does not verify.

    The report's ``ok`` is true only when the envelope parses, the payload
    is a valid in-toto Statement (any predicate type), and a signature
    verifies under a caller-trusted key.
    """
    report = GenericVerificationReport()
    try:
        return _verify_inner(statement, trusted_keys, keys, hmac_key, our_key_ids, report)
    except GenericScittError as exc:
        report.malformed = True
        report.errors.append(str(exc))
        report.add("envelope structure", False, str(exc))
        # A payload may still have been decoded before the failure point in
        # some paths; _verify_inner fills predicate_type before raising for
        # shape-only problems, envelope problems leave it unknown.
        report.add("signature", False, "unverifiable envelope")
        report.add("in-toto statement shape", False, "payload unavailable or invalid")
        report.ok = False
        report.origin = ORIGIN_UNKNOWN
        return report
    except Exception as exc:  # noqa: BLE001 - a verifier must never traceback on input
        report.malformed = True
        detail = f"unverifiable statement: {type(exc).__name__}: {exc}"
        report.errors.append(detail)
        report.add("envelope structure", False, detail)
        report.add("signature", False, "unverifiable envelope")
        report.add("in-toto statement shape", False, "payload unavailable or invalid")
        report.ok = False
        report.origin = ORIGIN_UNKNOWN
        return report


def _verify_inner(
    statement: Any,
    trusted_keys: Any,
    keys: Any,
    hmac_key: Any,
    our_key_ids: Any,
    report: GenericVerificationReport,
) -> GenericVerificationReport:
    parsed = _parse_envelope(statement)
    report.envelope_format = parsed.envelope_format
    report.alg = parsed.alg
    report.issuer_key_id = parsed.kid
    report.add("envelope structure", True, parsed.envelope_format)

    if parsed.payload_digest_claimed is not None:
        digest_ok = hashlib.sha256(parsed.payload_bytes).hexdigest() == parsed.payload_digest_claimed
        report.add("payload digest", digest_ok)

    # Signature first: it can be judged even over a non-JSON payload, and
    # attribution (below) must never rest on an unverified claim.
    trusted = _normalize_trusted(trusted_keys, keys, hmac_key)
    signature_ok, verified_kid, detail = _verify_candidates(
        parsed.candidates, trusted, parsed.alg, parsed.signing_input
    )
    report.signature_valid = signature_ok
    report.verified_key_id = verified_kid
    report.add("signature", signature_ok, detail)

    try:
        payload = _payload_json(parsed.payload_bytes)
    except GenericScittError as exc:
        report.malformed = True
        report.errors.append(str(exc))
        report.add("in-toto statement shape", False, str(exc))
        payload = None
    if payload is not None:
        report.payload = payload
        in_toto_ok, predicate_type, problems = _check_in_toto(payload)
        report.predicate_type = predicate_type
        report.in_toto_valid = in_toto_ok
        report.add("in-toto statement shape", in_toto_ok, "; ".join(problems))
    else:
        in_toto_ok = False
        predicate_type = None

    # Attribution: never assume. Unverified => unknown, whoever claims it.
    ours_ids = _our_key_id_set(our_key_ids)
    if not signature_ok:
        report.origin = ORIGIN_UNKNOWN
    elif ours_ids is not None:
        report.origin = ORIGIN_OURS if verified_kid in ours_ids else ORIGIN_FOREIGN
    elif predicate_type == OUR_PREDICATE_TYPE and (
        parsed.envelope_format == FORMAT_COSE_JSON and parsed.declared_format == OUR_ENVELOPE_FORMAT
    ):
        report.origin = ORIGIN_OURS
    elif predicate_type is not None:
        report.origin = ORIGIN_FOREIGN
    else:
        # Validly signed, but no predicate type to attribute: still unknown.
        report.origin = ORIGIN_UNKNOWN

    report.ok = bool(
        signature_ok
        and in_toto_ok
        and not report.malformed
        and all(c["passed"] for c in report.checks)
    )
    if not report.ok and not report.errors:
        failing = [c["check"] for c in report.checks if not c["passed"]]
        if failing:
            report.errors.append("; ".join(failing))
    return report


# Friendlier alias: the point is that *any* issuer's statement verifies here.
verify_any_scitt_statement = verify_generic_scitt_statement
