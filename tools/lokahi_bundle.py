# -*- coding: utf-8 -*-
"""Signed policy bundles -- a distribution format for policy + data.

Gap 1 from `competitive/opa/GAPS.md` (OPA parity): a bundle is a directory
or a ``.tar.gz`` carrying policy files and data files, a ``manifest.json``
listing every payload file with its SHA-256 and size, and a
``signatures.json`` holding signature(s) over the manifest. Verification
re-hashes every file and refuses on any mismatch, missing, or unlisted
file, on a bad or untrusted signature, and on an unknown ``alg`` -- before
any policy bytes are handed to a caller.

Format (``lokahi-bundle/v1``)::

    manifest.json     {"format": "lokahi-bundle/v1",
                       "files": [{"path": "policy/pack.json",
                                  "sha256": "<64 hex>", "size": 123}, ...]}
    signatures.json   {"format": "lokahi-bundle-signatures/v1",
                       "signatures": [{"alg": "ed25519",
                                       "signature": "<hex>"}, ...]}
    policy/...        JSON policy packs (parsed by ``load_bundle``)
    data/...          JSON data files (parsed by ``load_bundle``)
    ...anything else  carried verbatim, available as raw bytes

The signed payload is the RFC 8785 (JCS) canonical bytes of the manifest
object -- the same canonicalisation DAK receipt verification signs
(``lokahi_dak.verify_body``) -- so ``manifest.json`` whitespace is not
load-bearing, but any change to a listed path, hash, or size breaks the
signature. ``manifest.json`` and ``signatures.json`` themselves are
metadata and are never listed as payload files.

Signature algorithms honour the existing Lokahi ``alg`` dispatch, and
nothing else is accepted:

* ``ed25519`` -- via ``lokahi_consent.Ed25519Signer`` / ``Ed25519Verifier``
  (the repo's Ed25519 implementation, backed by the *existing optional*
  ``cryptography`` dependency; no new dependencies are introduced).
  Trusted keys may be verifier objects, ``ed25519pub:<hex>`` public keys,
  ``ed25519:<hex>`` seeds, raw/hex public keys, or PEM (SPKI public or
  PKCS8 private, via the ``lokahi_receipt_compat`` loaders).
* ``hmac-sha256`` -- via the stdlib ``lokahi.Signer`` (HMAC-SHA256 over
  the canonical bytes), exactly as manifests are signed today. Trusted
  keys may be ``Signer`` objects, raw bytes, or key text.

This module is otherwise pure standard library (``tarfile``, ``hashlib``,
``json``). If ``cryptography`` is unavailable, ``ed25519`` bundles and PEM
keys are refused with a typed error -- never silently downgraded.

A bundle carries at least one signature, and every signature entry's
``alg`` must be known. Verification succeeds when at least one signature
verifies against a trusted key for its declared ``alg``. With
``kid``-keyed trusted keys (a dict), a signature naming a ``kid`` is only
checked against that key.

CLI::

    python tools/lokahi_bundle.py create policies/ \
        --key signing-private.pem --out policies.lokahi-bundle.tar.gz
    python tools/lokahi_bundle.py verify policies.lokahi-bundle.tar.gz \
        --key signing-public.pem            # repeat --key for more keys

``verify`` exit codes (Wave 5A-1 contract): 0 = verified, 1 = refused
(malformed bundle, hash/integrity mismatch, or no signature verifies
against a trusted key), 3 = usage/infra (unreadable/unusable trusted
key file, argparse errors). ``verify --json`` prints the verified
manifest as JSON on success.

``lokahi_http`` can load a verified bundle at startup (see
``bundle_path`` / ``bundle_trusted_keys`` there); a bundle that does not
verify refuses startup.
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import json
import os
import sys
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional, Union

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import Signer, canonical_jcs  # noqa: E402

try:  # noqa: E402 - Ed25519 is a soft dependency, as everywhere in the repo
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519_AVAILABLE = True
except ImportError:  # pragma: no cover
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519_AVAILABLE = False


BUNDLE_FORMAT = "lokahi-bundle/v1"
SIGNATURES_FORMAT = "lokahi-bundle-signatures/v1"
MANIFEST_NAME = "manifest.json"
SIGNATURES_NAME = "signatures.json"
ALG_ED25519 = "ed25519"
ALG_HMAC_SHA256 = "hmac-sha256"
KNOWN_ALGS = (ALG_ED25519, ALG_HMAC_SHA256)
METADATA_NAMES = (MANIFEST_NAME, SIGNATURES_NAME)

# Generous but bounded: a policy bundle is config, not an archive of media.
# Refusing oversized input keeps a hostile tar from becoming a memory event.
MAX_BUNDLE_FILES = 10_000
MAX_BUNDLE_BYTES = 64 * 1024 * 1024


class BundleError(Exception):
    """Base class for every bundle refusal. Callers fail closed on this."""


class BundleFormatError(BundleError):
    """The bundle is not a well-formed lokahi-bundle/v1 object."""


class BundleIntegrityError(BundleError):
    """A payload file is missing, unlisted, resized, or hash-mismatched."""


class BundleSignatureError(BundleError):
    """No signature verified against the trusted keys."""


class UntrustedKeyError(BundleSignatureError):
    """Signatures are well-formed but no trusted key verifies one."""


class UnknownAlgorithmError(BundleSignatureError):
    """A signature entry names an ``alg`` this loader does not accept."""


# ---------------------------------------------------------------------------
# Paths inside a bundle
# ---------------------------------------------------------------------------

def _validate_relpath(path: Any, *, what: str = "file path") -> str:
    """Return `path` if it is a safe bundle-relative POSIX path, else refuse."""
    if not isinstance(path, str) or not path:
        raise BundleFormatError(f"{what} must be a non-empty string, got {path!r}")
    if "\\" in path or "\x00" in path:
        raise BundleFormatError(f"{what} {path!r} must use '/' separators")
    if path.startswith("/") or (len(path) > 1 and path[1] == ":"):
        raise BundleFormatError(f"{what} {path!r} must be relative")
    parts = path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BundleFormatError(f"{what} {path!r} contains an empty, '.' or '..' component")
    return path


def _normalize_member_name(name: str) -> str:
    """Normalise a tar member name (strip leading ``./``) for validation."""
    while name.startswith("./"):
        name = name[2:]
    return name


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------

def build_manifest(files: Mapping[str, bytes]) -> dict:
    """Build the unsigned manifest object listing every payload file."""
    entries = []
    for path in sorted(files):
        _validate_relpath(path)
        if path in METADATA_NAMES:
            raise BundleFormatError(f"{path!r} is bundle metadata, not a payload file")
        data = files[path]
        entries.append(
            {
                "path": path,
                "sha256": hashlib.sha256(data).hexdigest(),
                "size": len(data),
            }
        )
    return {"format": BUNDLE_FORMAT, "files": entries}


def _signed_payload(manifest: dict) -> bytes:
    return canonical_jcs(manifest)


def _parse_manifest(raw: bytes) -> dict:
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleFormatError(f"{MANIFEST_NAME} is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise BundleFormatError(f"{MANIFEST_NAME} must be a JSON object")
    if manifest.get("format") != BUNDLE_FORMAT:
        raise BundleFormatError(
            f"{MANIFEST_NAME} format must be {BUNDLE_FORMAT!r}, got {manifest.get('format')!r}"
        )
    entries = manifest.get("files")
    if not isinstance(entries, list):
        raise BundleFormatError(f"{MANIFEST_NAME} 'files' must be a list")
    seen: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise BundleFormatError(f"{MANIFEST_NAME} file entries must be objects")
        path = _validate_relpath(entry.get("path"), what="manifest file path")
        if path in METADATA_NAMES:
            raise BundleFormatError(f"{path!r} is bundle metadata and must not be listed")
        if path in seen:
            raise BundleFormatError(f"{MANIFEST_NAME} lists {path!r} more than once")
        seen.add(path)
        digest = entry.get("sha256")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(c not in "0123456789abcdefABCDEF" for c in digest)
        ):
            raise BundleFormatError(f"manifest sha256 for {path!r} must be 64 hex characters")
        size = entry.get("size")
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise BundleFormatError(f"manifest size for {path!r} must be a non-negative integer")
    return manifest


def _parse_signatures(raw: bytes) -> list[dict]:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleFormatError(f"{SIGNATURES_NAME} is not valid UTF-8 JSON: {exc}") from exc
    if isinstance(doc, list):
        entries = doc
    elif isinstance(doc, dict):
        fmt = doc.get("format")
        if fmt is not None and fmt != SIGNATURES_FORMAT:
            raise BundleFormatError(
                f"{SIGNATURES_NAME} format must be {SIGNATURES_FORMAT!r}, got {fmt!r}"
            )
        entries = doc.get("signatures")
    else:
        raise BundleFormatError(f"{SIGNATURES_NAME} must be a JSON object or list")
    if not isinstance(entries, list) or not entries:
        raise BundleFormatError(f"{SIGNATURES_NAME} must carry at least one signature")
    parsed: list[dict] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise BundleFormatError(f"{SIGNATURES_NAME} entries must be objects")
        alg = entry.get("alg")
        if not isinstance(alg, str) or not alg.strip():
            raise BundleFormatError("signature entry is missing its 'alg'")
        signature = entry.get("signature")
        if not isinstance(signature, str) or not signature.strip():
            raise BundleFormatError("signature entry is missing its 'signature'")
        kid = entry.get("kid")
        if kid is not None and not isinstance(kid, str):
            raise BundleFormatError("signature 'kid' must be a string when present")
        parsed.append({"alg": alg.strip().lower(), "signature": signature.strip(), "kid": kid})
    return parsed


# ---------------------------------------------------------------------------
# Signing keys (create) and trusted keys (verify)
# ---------------------------------------------------------------------------

def _alg_for_signer(signer: Any) -> str:
    if _ED25519_AVAILABLE and isinstance(signer, Ed25519Signer):
        return ALG_ED25519
    if type(signer).__name__ == "Ed25519Signer":  # pragma: no cover - soft-dep fallback
        return ALG_ED25519
    return ALG_HMAC_SHA256


def _require_ed25519() -> None:
    if not _ED25519_AVAILABLE:
        raise BundleSignatureError(
            "Ed25519 requires the 'cryptography' package (lokahi[signatures]); "
            "refusing rather than falling back to another algorithm"
        )


def _ed25519_signer_from_private_key(key_obj: Any) -> Any:
    _require_ed25519()
    return Ed25519Signer(key_obj)


def coerce_signer(key: Any) -> Any:
    """Coerce a programmatic signing key into a signer with ``sign(bytes) -> hex``.

    Accepts repo signer objects (``lokahi.Signer``, ``Ed25519Signer``),
    raw HMAC key bytes, key text (``ed25519:<hex>`` seed or a PEM private
    key signs as Ed25519; anything else is an HMAC secret, mirroring
    ``lokahi_evidence._load_manifest_verifier``), and raw cryptography
    Ed25519 private keys.
    """
    if hasattr(key, "sign"):
        return key
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
        # A raw 32-byte value passed as bytes is an HMAC secret here, not an
        # Ed25519 seed: programmatic Ed25519 signing uses Ed25519Signer.
        try:
            return Signer(raw)
        except ValueError as exc:
            raise BundleError(f"signing key is unusable: {exc}") from exc
    if isinstance(key, str):
        text = key.strip()
        if text.startswith("-----BEGIN"):
            from lokahi_receipt_compat import load_private_key

            return _ed25519_signer_from_private_key(load_private_key(text))
        if text.startswith("ed25519pub:"):
            raise BundleError("an ed25519pub: public key cannot sign a bundle")
        if text.startswith("ed25519:"):
            _require_ed25519()
            try:
                seed = bytes.fromhex(text[len("ed25519:"):])
            except ValueError as exc:
                raise BundleError(f"ed25519: signing key is not hex: {exc}") from exc
            if len(seed) != 32:
                raise BundleError("ed25519: signing seed must be 32 bytes")
            return Ed25519Signer.from_private_bytes(seed)
        try:
            return Signer(text.encode("utf-8"))
        except ValueError as exc:
            raise BundleError(f"signing key is unusable: {exc}") from exc
    raise BundleError(f"unsupported signing key type: {type(key).__name__}")


def _signatures_for(manifest: dict, key: Any, kid: Optional[str]) -> list[dict]:
    signer = coerce_signer(key)
    signature = signer.sign(_signed_payload(manifest))
    if isinstance(signature, (bytes, bytearray)):  # raw cryptography keys sign to bytes
        signature = bytes(signature).hex()
    entry: dict[str, Any] = {"alg": _alg_for_signer(signer), "signature": str(signature)}
    if kid is not None:
        entry["kid"] = str(kid)
    return [entry]


def _hmac_candidates(entry: Any) -> list[Any]:
    """Verifiers for one trusted-key entry under the hmac-sha256 alg."""
    if hasattr(entry, "verify"):
        return [entry]
    if isinstance(entry, (bytes, bytearray)):
        try:
            return [Signer(bytes(entry))]
        except ValueError:
            return []
    if isinstance(entry, str):
        text = entry.strip()
        if text.startswith(("-----BEGIN", "ed25519:", "ed25519pub:")):
            return []  # an Ed25519 key, not an HMAC secret
        candidates = []
        try:
            candidates.append(Signer(text.encode("utf-8")))
        except ValueError:
            pass
        # A 64-char hex string may be the hex text of the secret (repo
        # convention) or the hex encoding of raw key bytes; both readings
        # are derived solely from trusted configuration, so try both.
        if len(text) == 64:
            try:
                candidates.append(Signer(bytes.fromhex(text)))
            except ValueError:
                pass
        return candidates
    return []


def _ed25519_candidates(entry: Any) -> list[Any]:
    """Verifiers for one trusted-key entry under the ed25519 alg."""
    if hasattr(entry, "verify"):
        return [entry]
    if isinstance(entry, (bytes, bytearray)):
        raw = bytes(entry)
        if len(raw) != 32:
            return []
        _require_ed25519()
        return [Ed25519Verifier.from_public_bytes(raw)]
    if isinstance(entry, str):
        text = entry.strip()
        if text.startswith("-----BEGIN"):
            _require_ed25519()
            from lokahi_receipt_compat import load_public_key

            # A PEM *private* key also works as a trusted key (its public
            # half verifies); accept it rather than make operators mint a
            # second file for the same keypair.
            try:
                pub = load_public_key(text)
            except Exception:  # noqa: BLE001 - not a public PEM; try private
                from lokahi_receipt_compat import load_private_key

                return [_ed25519_signer_from_private_key(load_private_key(text))]
            return [Ed25519Verifier(pub)]
        if text.startswith("ed25519pub:"):
            _require_ed25519()
            try:
                raw = bytes.fromhex(text[len("ed25519pub:"):])
            except ValueError as exc:
                raise BundleError(f"trusted ed25519pub: key is not hex: {exc}") from exc
            if len(raw) != 32:
                raise BundleError("trusted ed25519pub: key must be 32 bytes")
            return [Ed25519Verifier.from_public_bytes(raw)]
        if text.startswith("ed25519:"):
            _require_ed25519()
            try:
                seed = bytes.fromhex(text[len("ed25519:"):])
            except ValueError as exc:
                raise BundleError(f"trusted ed25519: key is not hex: {exc}") from exc
            if len(seed) != 32:
                raise BundleError("trusted ed25519: seed must be 32 bytes")
            return [Ed25519Signer.from_private_bytes(seed)]
        if len(text) == 64:  # raw public key, hex-encoded
            try:
                raw = bytes.fromhex(text)
            except ValueError:
                return []
            _require_ed25519()
            return [Ed25519Verifier.from_public_bytes(raw)]
        return []
    # A raw cryptography Ed25519 public key object.
    if type(entry).__name__ == "Ed25519PublicKey":
        _require_ed25519()
        return [Ed25519Verifier(entry)]  # type: ignore[arg-type]
    return []


def _normalise_trusted(trusted_keys: Any) -> tuple[Optional[dict[str, Any]], list[Any]]:
    """Return (by_kid, entries). Exactly one shape applies to a call."""
    if trusted_keys is None:
        raise BundleSignatureError("no trusted keys configured; refusing an unverified bundle")
    if isinstance(trusted_keys, Mapping):
        if not trusted_keys:
            raise BundleSignatureError("no trusted keys configured; refusing an unverified bundle")
        return {str(k): v for k, v in trusted_keys.items()}, []
    if isinstance(trusted_keys, (str, bytes, bytearray)) or hasattr(trusted_keys, "verify"):
        return None, [trusted_keys]
    entries = list(trusted_keys)  # type: ignore[arg-type]
    if not entries:
        raise BundleSignatureError("no trusted keys configured; refusing an unverified bundle")
    return None, entries


def _try_verify(verifier: Any, payload: bytes, signature_hex: str) -> bool:
    try:
        return bool(verifier.verify(payload, signature_hex))
    except Exception:  # noqa: BLE001 - a raising verifier is a failed verification
        return False


def _verify_signatures(manifest: dict, signatures: list[dict], trusted_keys: Any) -> None:
    by_kid, entries = _normalise_trusted(trusted_keys)
    payload = _signed_payload(manifest)
    for entry in signatures:
        # Unknown alg anywhere in the bundle refuses the bundle outright --
        # even when another signature would verify. An attacker must not be
        # able to smuggle a downgrade past a verifier that ignores entries
        # it does not understand.
        if entry["alg"] not in KNOWN_ALGS:
            raise UnknownAlgorithmError(
                f"unknown signature alg {entry['alg']!r}; accepted algs: {', '.join(KNOWN_ALGS)}"
            )
    verified = False
    for entry in signatures:
        pool = entries
        if by_kid is not None:
            kid = entry.get("kid")
            if kid is not None:
                if kid not in by_kid:
                    continue  # names a key we do not trust
                pool = [by_kid[kid]]
            else:
                pool = list(by_kid.values())
        candidates: list[Any] = []
        for trusted in pool:
            if entry["alg"] == ALG_ED25519:
                candidates.extend(_ed25519_candidates(trusted))
            else:
                candidates.extend(_hmac_candidates(trusted))
        if any(_try_verify(v, payload, entry["signature"]) for v in candidates):
            verified = True
            break
    if not verified:
        raise UntrustedKeyError(
            "manifest signature verifies against no trusted key "
            "(bad signature, or the signing key is not trusted here)"
        )


def _verify_files(files: Mapping[str, bytes], manifest: dict) -> None:
    expected = {e["path"]: e for e in manifest["files"]}
    actual = set(files)
    missing = sorted(set(expected) - actual)
    if missing:
        raise BundleIntegrityError(f"bundle is missing listed file(s): {', '.join(missing)}")
    unlisted = sorted(actual - set(expected))
    if unlisted:
        raise BundleIntegrityError(f"bundle carries unlisted file(s): {', '.join(unlisted)}")
    for path, entry in expected.items():
        data = files[path]
        if len(data) != entry["size"]:
            raise BundleIntegrityError(
                f"{path}: size {len(data)} does not match manifest size {entry['size']}"
            )
        digest = hashlib.sha256(data).hexdigest()
        if not hmac.compare_digest(digest, entry["sha256"].lower()):
            raise BundleIntegrityError(f"{path}: sha256 mismatch against manifest")


# ---------------------------------------------------------------------------
# Reading a bundle (directory or tar.gz)
# ---------------------------------------------------------------------------

def _read_directory(root: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for dirname in list(dirnames):
            if os.path.islink(os.path.join(dirpath, dirname)):
                raise BundleFormatError(f"bundle directory contains a symlinked directory: {dirname!r}")
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            if full.is_symlink():
                raise BundleFormatError(f"bundle contains a symlink: {full.relative_to(root)}")
            if not full.is_file():
                raise BundleFormatError(f"bundle contains a non-regular file: {full.relative_to(root)}")
            rel = _validate_relpath(full.relative_to(root).as_posix())
            if len(files) >= MAX_BUNDLE_FILES:
                raise BundleFormatError(f"bundle exceeds {MAX_BUNDLE_FILES} files")
            data = full.read_bytes()
            total += len(data)
            if total > MAX_BUNDLE_BYTES:
                raise BundleFormatError(f"bundle exceeds {MAX_BUNDLE_BYTES} bytes uncompressed")
            files[rel] = data
    return files


def _read_tar(path: Path) -> dict[str, bytes]:
    files: dict[str, bytes] = {}
    total = 0
    try:
        tar = tarfile.open(path, "r:*")
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BundleFormatError(f"{path} is not a readable tar bundle: {exc}") from exc
    with tar:
        for member in tar:
            name = _normalize_member_name(member.name)
            if not name or name == ".":
                continue
            if member.isdir():
                _validate_relpath(name.rstrip("/"), what="tar member path")
                continue
            _validate_relpath(name, what="tar member path")
            if member.issym() or member.islnk() or not member.isreg():
                raise BundleFormatError(f"tar bundle member {name!r} is not a regular file")
            if name in files:
                raise BundleFormatError(f"tar bundle lists {name!r} more than once")
            if len(files) >= MAX_BUNDLE_FILES:
                raise BundleFormatError(f"bundle exceeds {MAX_BUNDLE_FILES} files")
            if member.size < 0 or total + member.size > MAX_BUNDLE_BYTES:
                raise BundleFormatError(f"bundle exceeds {MAX_BUNDLE_BYTES} bytes uncompressed")
            extracted = tar.extractfile(member)
            if extracted is None:
                raise BundleFormatError(f"tar bundle member {name!r} cannot be read")
            data = extracted.read()
            if len(data) != member.size:
                raise BundleFormatError(f"tar bundle member {name!r} is truncated")
            total += len(data)
            files[name] = data
    return files


def _read_bundle(path: Union[str, os.PathLike]) -> tuple[dict[str, bytes], dict, list[dict]]:
    """Read all files; return (payload files, manifest, signature entries)."""
    bundle_path = Path(path)
    if not bundle_path.exists():
        raise BundleFormatError(f"bundle not found: {path}")
    if bundle_path.is_dir():
        all_files = _read_directory(bundle_path)
    elif bundle_path.is_file():
        all_files = _read_tar(bundle_path)
    else:
        raise BundleFormatError(f"bundle path is neither a directory nor a file: {path}")
    if MANIFEST_NAME not in all_files:
        raise BundleFormatError(f"bundle has no {MANIFEST_NAME}")
    if SIGNATURES_NAME not in all_files:
        raise BundleFormatError(f"bundle has no {SIGNATURES_NAME}")
    manifest = _parse_manifest(all_files[MANIFEST_NAME])
    signatures = _parse_signatures(all_files[SIGNATURES_NAME])
    payload = {p: data for p, data in all_files.items() if p not in METADATA_NAMES}
    return payload, manifest, signatures


def _load_verified(path: Union[str, os.PathLike], trusted_keys: Any) -> tuple[dict[str, bytes], dict, list[dict]]:
    """Read, authenticate the manifest, then re-hash every payload file."""
    payload, manifest, signatures = _read_bundle(path)
    _verify_signatures(manifest, signatures, trusted_keys)
    _verify_files(payload, manifest)
    return payload, manifest, signatures


# ---------------------------------------------------------------------------
# Public load API
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LoadedBundle:
    """A bundle whose manifest signature and file hashes all verified."""

    manifest: dict
    signatures: list
    files: dict = field(default_factory=dict)      # path -> raw bytes, every payload file
    policies: dict = field(default_factory=dict)   # path -> parsed JSON, files under policy/
    data: dict = field(default_factory=dict)       # path -> parsed JSON, files under data/


def verify_bundle(path: Union[str, os.PathLike], trusted_keys: Any) -> dict:
    """Verify `path` against `trusted_keys`; return the verified manifest.

    Refuses (typed `BundleError` subclasses) on: malformed manifest or
    signatures, an unknown ``alg``, a signature no trusted key verifies,
    and any payload file that is missing, unlisted, resized, or
    hash-mismatched. `trusted_keys` is a single key, a list of keys, or a
    ``{kid: key}`` mapping -- see the module docstring for accepted forms.
    """
    _payload, manifest, _signatures = _load_verified(path, trusted_keys)
    return manifest


def load_bundle(path: Union[str, os.PathLike], trusted_keys: Any) -> LoadedBundle:
    """Verify `path`, then return its policy + data.

    Files under ``policy/`` and ``data/`` must be JSON and are returned
    parsed; every other payload file is available raw via ``.files``.
    Raises a typed `BundleError` subclass on any refusal -- unverified
    bytes are never returned.
    """
    payload, manifest, signatures = _load_verified(path, trusted_keys)

    def _parse_json(prefix: str) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for name in sorted(payload):
            if not name.startswith(prefix):
                continue
            try:
                out[name] = json.loads(payload[name].decode("utf-8"))
            except (UnicodeDecodeError, ValueError) as exc:
                raise BundleFormatError(f"{name} under {prefix} is not valid UTF-8 JSON: {exc}") from exc
        return out

    return LoadedBundle(
        manifest=manifest,
        signatures=signatures,
        files=dict(payload),
        policies=_parse_json("policy/"),
        data=_parse_json("data/"),
    )


# ---------------------------------------------------------------------------
# Creating a bundle
# ---------------------------------------------------------------------------

def _collect_source(source: Path) -> dict[str, bytes]:
    if not source.is_dir():
        raise BundleFormatError(f"bundle source is not a directory: {source}")
    files: dict[str, bytes] = {}
    for dirpath, dirnames, filenames in os.walk(source):
        dirnames.sort()
        for dirname in list(dirnames):
            if os.path.islink(os.path.join(dirpath, dirname)):
                raise BundleFormatError(f"bundle source contains a symlinked directory: {dirname!r}")
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            if full.is_symlink():
                raise BundleFormatError(f"bundle source contains a symlink: {full.relative_to(source)}")
            if not full.is_file():
                raise BundleFormatError(f"bundle source contains a non-regular file: {full.relative_to(source)}")
            rel = full.relative_to(source).as_posix()
            if rel in METADATA_NAMES:
                continue  # re-bundling a bundle directory: prefix metadata is regenerated
            files[_validate_relpath(rel)] = full.read_bytes()
    if not files:
        raise BundleFormatError(f"bundle source {source} contains no files to bundle")
    return files


def _is_tar_out(out: Path) -> bool:
    return out.name.endswith((".tar.gz", ".tgz", ".tar"))


def _check_out_placement(source: Path, out: Path) -> None:
    src = source.resolve()
    dest = out.resolve()
    for candidate, label in ((dest, "output"),):
        if candidate == src or candidate.is_relative_to(src):
            raise BundleFormatError(f"bundle {label} {out} must not be inside the source directory {source}")
        if src.is_relative_to(candidate):
            raise BundleFormatError(f"bundle source {source} must not be inside the output directory {out}")


def create_bundle(
    source: Union[str, os.PathLike],
    key: Any,
    out: Optional[Union[str, os.PathLike]] = None,
    *,
    kid: Optional[str] = None,
) -> dict:
    """Create a signed bundle from directory `source`; return the manifest.

    `key` is any signing key `coerce_signer` accepts. When `out` is given
    it is written as a ``.tar.gz`` (suffix ``.tar.gz``/``.tgz``/``.tar``)
    or as a bundle directory otherwise; an existing non-empty output
    directory is refused rather than overwritten with stale files.
    """
    src = Path(source)
    files = _collect_source(src)
    manifest = build_manifest(files)
    signatures = _signatures_for(manifest, key, kid)
    signatures_doc = {"format": SIGNATURES_FORMAT, "signatures": signatures}
    if out is None:
        return manifest
    dest = Path(out)
    _check_out_placement(src, dest)
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    signatures_bytes = (json.dumps(signatures_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if _is_tar_out(dest):
        dest.parent.mkdir(parents=True, exist_ok=True)
        members: dict[str, bytes] = dict(files)
        members[MANIFEST_NAME] = manifest_bytes
        members[SIGNATURES_NAME] = signatures_bytes
        with open(dest, "wb") as raw:
            import gzip

            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w") as tar:
                    for name in sorted(members):
                        data = members[name]
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        info.mtime = 0
                        info.mode = 0o644
                        tar.addfile(info, io.BytesIO(data))
    else:
        if dest.exists() and any(dest.iterdir()):
            raise BundleFormatError(f"bundle output directory {dest} already exists and is not empty")
        dest.mkdir(parents=True, exist_ok=True)
        for name, data in sorted(files.items()):
            target = dest / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        (dest / MANIFEST_NAME).write_bytes(manifest_bytes)
        (dest / SIGNATURES_NAME).write_bytes(signatures_bytes)
    return manifest


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _load_signing_key_file(path: str) -> Any:
    """Load a CLI --key file for signing, mirroring `lokahi_sign._load_signer`."""
    data = Path(path).read_bytes().strip()
    if data.startswith(b"-----BEGIN"):
        from lokahi_receipt_compat import load_private_key

        return _ed25519_signer_from_private_key(load_private_key(data))
    if data.startswith(b"ed25519pub:"):
        raise BundleError(f"{path}: an ed25519pub: public key cannot sign a bundle")
    if data.startswith(b"ed25519:"):
        _require_ed25519()
        try:
            seed = bytes.fromhex(data[len(b"ed25519:"):].decode("ascii"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise BundleError(f"{path}: ed25519: signing key is not hex: {exc}") from exc
        if len(seed) != 32:
            raise BundleError(f"{path}: ed25519: signing seed must be 32 bytes")
        return Ed25519Signer.from_private_bytes(seed)
    try:
        return Signer(data)
    except ValueError as exc:
        raise BundleError(f"{path}: signing key is unusable: {exc}") from exc


def _load_trusted_key_file(path: str) -> str:
    """Load a CLI --key file for verification as key text.

    Stripped file text keeps PEM blocks intact and matches the HMAC file
    convention (the stripped contents are the secret), so a key file used
    to create a bundle verifies the same bundle.
    """
    return Path(path).read_bytes().decode("utf-8").strip()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Create and verify signed Lokahi policy bundles")
    sub = parser.add_subparsers(dest="command", required=True)

    c = sub.add_parser("create", help="Sign a directory into a bundle (tar.gz or directory)")
    c.add_argument("source", help="Directory of policy/data files to bundle")
    c.add_argument("--key", required=True, help="Signing key file (PEM private, ed25519:<hex>, or HMAC key file)")
    c.add_argument("--out", default=None, help="Output .tar.gz or bundle directory (default: <source>.lokahi-bundle.tar.gz)")
    c.add_argument("--kid", default=None, help="Optional key id recorded with the signature")

    v = sub.add_parser("verify", help="Verify a bundle against trusted key(s)")
    v.add_argument("bundle", help="Bundle directory or .tar.gz to verify")
    v.add_argument("--key", required=True, action="append", help="Trusted key file (repeatable): PEM public/private, ed25519pub:<hex> file, or HMAC key file")
    v.add_argument("--json", dest="json_output", action="store_true", help="Print the verified manifest as JSON")

    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc
    try:
        if args.command == "create":
            out = args.out or (args.source + ".lokahi-bundle.tar.gz")
            manifest = create_bundle(args.source, _load_signing_key_file(args.key), out, kid=args.kid)
            print(f"wrote signed bundle to {out} ({len(manifest['files'])} file(s) in manifest)")
            return 0
        trusted = [_load_trusted_key_file(p) for p in args.key]
        manifest = verify_bundle(args.bundle, trusted)
        if args.json_output:
            print(json.dumps(manifest, indent=2, sort_keys=True))
        else:
            print(f"OK: {args.bundle} verified ({len(manifest['files'])} file(s), signature trusted)")
        return 0
    except (BundleIntegrityError, BundleSignatureError, BundleFormatError) as exc:
        # Verify: the bundle affirmatively failed (tamper, malformed,
        # or no trusted signature). Create keeps its legacy 2.
        print(f"lokahi-bundle: refused: {exc}", file=sys.stderr)
        return 1 if args.command == "verify" else 2
    except BundleError as exc:
        # Verify: plain BundleError here is an unusable trusted key.
        print(f"lokahi-bundle: refused: {exc}", file=sys.stderr)
        return 3 if args.command == "verify" else 2
    except OSError as exc:
        print(f"lokahi-bundle: {exc}", file=sys.stderr)
        return 3 if args.command == "verify" else 2


if __name__ == "__main__":
    sys.exit(main())
