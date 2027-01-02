#!/usr/bin/env python3
"""Hybrid Ed25519 + ML-DSA (NIST FIPS 204) receipts for ``hetu-receipt/1``.

``receipts.py`` signs the BLAKE3-256 digest of the RFC 8785 canonical envelope
(minus ``signature``) with Ed25519 and a fixed six-field ``signature`` object
whose ``alg`` is always ``"ed25519"``. This module keeps that envelope and the
classical signature byte-for-byte and makes ``signature.alg`` crypto-agile:

``ed25519``
    Identical to ``receipts.sign_receipt``; no post-quantum members.
``ed25519+ml-dsa-44`` / ``ed25519+ml-dsa-65``
    Hybrid dual signature over the same 32-byte digest. The classical half
    stays in ``pubkey``/``sig``; the post-quantum half is ``pq_pubkey`` and
    ``pq_sig`` (ML-DSA-44: 1312 / 2420 bytes, ML-DSA-65: 1952 / 3309 bytes)
    plus ``pq_alg`` naming the exact FIPS 204 parameter set.

Verification is offline and fail-closed. ``require_pq=True`` and/or
``min_alg="ed25519+ml-dsa-44"`` turn a classical-only receipt, a stripped PQ
half, an unknown algorithm, a tampered body/key/signature or an unknown policy
into a hard ``FAIL`` with a named reason; it never warns or silently passes.

ML-DSA comes from a real FIPS 204 implementation, imported lazily: ``pqcrypto``
(compiled PQClean) is preferred, ``dilithium-py`` (pure Python) is the
fallback. A missing backend is a named ``missing_dependency`` refusal naming
``lokahi[pq]``, never a mock. See docs/PQC-HYBRID-RECEIPTS.md.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from dataclasses import dataclass
from typing import Any, Mapping

from . import receipts as _receipts
from ..verifier.verify_witness import _is_hex64

SCHEMA = _receipts.RECEIPT_SCHEMA
CLASSICAL_ALG = "ed25519"
HYBRID_44 = "ed25519+ml-dsa-44"
HYBRID_65 = "ed25519+ml-dsa-65"
ALGORITHMS = (CLASSICAL_ALG, HYBRID_44, HYBRID_65)
ALG_RANK = {name: rank for rank, name in enumerate(ALGORITHMS)}
# FIPS 204 key and signature sizes in bytes.
PQ_PARAMS = {
    HYBRID_44: {"pk": 1312, "sk": 2560, "sig": 2420},
    HYBRID_65: {"pk": 1952, "sk": 4032, "sig": 3309},
}

CLASSICAL_FIELDS = (
    "alg",
    "canonicalisation",
    "hash",
    "pubkey",
    "sig",
    "receipt_digest",
)
HYBRID_FIELDS = CLASSICAL_FIELDS + ("pq_alg", "pq_pubkey", "pq_sig")

# Every reason verify_pq_receipt / pq_backend can return. Shared envelope faults
# reuse receipts.py's names; the PQ-specific ones are listed first.
PQ_REASONS = (
    "unsupported_algorithm",
    "unsupported_policy",
    "unsupported_scheme",
    "pq_required",
    "algorithm_downgrade",
    "missing_pq_signature",
    "pq_key_mismatch",
    "bad_pq_signature",
    "missing_dependency",
    "malformed",
    "key_mismatch",
    "digest_mismatch",
    "bad_signature",
)


def pq_backend(alg: str):
    """Return ``(name, keygen, sign, verify)`` for a real ML-DSA backend.

    ``keygen() -> (pk, sk)``; ``sign(sk, msg) -> sig``; ``verify(pk, msg, sig)``
    returns a truthy value only for a valid signature (exceptions read False).
    """
    if alg not in PQ_PARAMS:
        raise _receipts.ReceiptError("unsupported_algorithm", "no ML-DSA backend for %r" % (alg,))
    try:
        from pqcrypto.sign import ml_dsa_44, ml_dsa_65

        module = ml_dsa_44 if alg == HYBRID_44 else ml_dsa_65

        def verify(public: bytes, message: bytes, signature: bytes, _m=module) -> bool:
            try:
                return _m.verify(public, message, signature) is None
            except Exception:
                return False

        return "pqcrypto", module.keygen, module.sign, verify
    except ImportError:
        pass
    try:
        from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65

        cls = ML_DSA_44 if alg == HYBRID_44 else ML_DSA_65

        def verify(public: bytes, message: bytes, signature: bytes, _c=cls) -> bool:
            try:
                return bool(_c.verify(public, message, signature))
            except Exception:
                return False

        return "dilithium-py", cls.keygen, cls.sign, verify
    except ImportError:
        raise _receipts.ReceiptError(
            "missing_dependency",
            "ML-DSA requires the 'pq' extra: pip install 'lokahi[pq]'",
        ) from None


def _ed25519():
    """Lazy ``cryptography`` Ed25519 surface, or a named refusal."""
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
    except ImportError:
        raise _receipts.ReceiptError(
            "missing_dependency",
            "Ed25519 requires the 'signatures' extra: pip install 'lokahi[signatures]'",
        ) from None
    return Ed25519PrivateKey, Ed25519PublicKey, serialization, InvalidSignature


def _public_hex(private: Any) -> str:
    _, _, serialization, _ = _ed25519()
    return private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    ).hex()


@dataclass(frozen=True)
class PQKeyPair:
    """One Ed25519 key and, for hybrid algs, one ML-DSA key pair (hex)."""

    alg: str
    ed25519_private: str
    ed25519_public: str
    pq_private: str | None = None
    pq_public: str | None = None

    def to_dict(self) -> dict:
        payload = {
            "alg": self.alg,
            "ed25519_private": self.ed25519_private,
            "ed25519_public": self.ed25519_public,
        }
        if self.pq_private is not None:
            payload["pq_private"] = self.pq_private
        if self.pq_public is not None:
            payload["pq_public"] = self.pq_public
        return payload


def generate_keypair(alg: str = HYBRID_44, *, ed25519_private_hex: str | None = None) -> PQKeyPair:
    """Generate a fresh Ed25519 key, plus ML-DSA keys when ``alg`` is hybrid."""
    if alg not in ALG_RANK:
        raise _receipts.ReceiptError("unsupported_algorithm", "unsupported signature algorithm %r" % (alg,))
    private_cls, _, serialization, _ = _ed25519()
    if ed25519_private_hex is None:
        private = private_cls.generate()
        seed_hex = private.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        ).hex()
    else:
        seed_hex = ed25519_private_hex.strip().lower()
        try:
            private = private_cls.from_private_bytes(bytes.fromhex(seed_hex))
        except (ValueError, TypeError) as exc:
            raise _receipts.ReceiptError("malformed", "signing key is not 32-byte hex: %s" % exc) from None
    public_hex = _public_hex(private)
    if alg == CLASSICAL_ALG:
        return PQKeyPair(alg, seed_hex, public_hex)
    name, keygen, _, _ = pq_backend(alg)
    pq_public, pq_secret = keygen()
    params = PQ_PARAMS[alg]
    if len(pq_public) != params["pk"] or len(pq_secret) != params["sk"]:
        raise _receipts.ReceiptError(
            "malformed",
            "ML-DSA backend %s returned key sizes %d/%d, expected %d/%d"
            % (name, len(pq_public), len(pq_secret), params["pk"], params["sk"]),
        )
    return PQKeyPair(alg, seed_hex, public_hex, bytes(pq_secret).hex(), bytes(pq_public).hex())


def load_keypair(payload: Mapping[str, Any]) -> PQKeyPair:
    """Load a ``PQKeyPair`` from a mapping (e.g. a key file written by keygen)."""
    if not isinstance(payload, Mapping):
        raise _receipts.ReceiptError("malformed", "key pair must be a JSON object")
    alg = payload.get("alg")
    if alg not in ALG_RANK:
        raise _receipts.ReceiptError("unsupported_algorithm", "unsupported signature algorithm %r" % (alg,))
    ed_private, ed_public = payload.get("ed25519_private"), payload.get("ed25519_public")
    if not isinstance(ed_private, str) or not _is_hex64(ed_private):
        raise _receipts.ReceiptError("malformed", "ed25519_private must be 64 lowercase hex characters")
    if not _is_hex64(ed_public):
        raise _receipts.ReceiptError("malformed", "ed25519_public must be 64 lowercase hex characters")
    pq_private, pq_public = payload.get("pq_private"), payload.get("pq_public")
    if alg == CLASSICAL_ALG:
        if pq_private is not None or pq_public is not None:
            raise _receipts.ReceiptError("malformed", "classical key pair must not carry ML-DSA keys")
        return PQKeyPair(alg, ed_private, ed_public)
    params = PQ_PARAMS[alg]
    if not _receipts._is_hex(pq_private, params["sk"] * 2):
        raise _receipts.ReceiptError("malformed", "pq_private does not match %s secret-key size" % alg)
    if not _receipts._is_hex(pq_public, params["pk"] * 2):
        raise _receipts.ReceiptError("malformed", "pq_public does not match %s public-key size" % alg)
    return PQKeyPair(alg, ed_private, ed_public, pq_private, pq_public)


@dataclass(frozen=True)
class PQVerifyResult:
    """Outcome of offline hybrid verification; ``verdict`` is PASS or FAIL."""

    ok: bool
    algorithm: str
    reason: str
    detail: str = ""

    @property
    def verdict(self) -> str:
        return "PASS" if self.ok else "FAIL"

    def as_dict(self) -> dict:
        return {
            "ok": self.ok,
            "verdict": self.verdict,
            "algorithm": self.algorithm,
            "reason": self.reason,
            "detail": self.detail,
        }


def sign_pq_receipt(receipt: Mapping[str, Any], keypair: PQKeyPair, *, alg: str | None = None) -> dict:
    """Sign an unsigned ``hetu-receipt/1`` envelope with ``keypair``.

    ``alg=None`` uses ``keypair.alg``. ``alg="ed25519"`` on a hybrid key pair
    writes only the classical half (the downgrade case the verifier refuses
    under a PQ policy).
    """
    target = keypair.alg if alg is None else alg
    if target not in ALG_RANK:
        raise _receipts.ReceiptError("unsupported_algorithm", "unsupported signature algorithm %r" % (target,))
    if not isinstance(receipt, Mapping):
        raise _receipts.ReceiptError("malformed", "receipt must be an object, got %s" % type(receipt).__name__)
    unsigned = {key: copy.deepcopy(value) for key, value in receipt.items() if key != "signature"}
    _receipts._validate_unsigned(unsigned)
    private_cls, _, _, _ = _ed25519()
    try:
        private = private_cls.from_private_bytes(bytes.fromhex(keypair.ed25519_private))
    except (ValueError, TypeError) as exc:
        raise _receipts.ReceiptError("malformed", "signing key is not 32-byte hex: %s" % exc) from None
    if unsigned["issuer"] != keypair.ed25519_public or _public_hex(private) != keypair.ed25519_public:
        raise _receipts.ReceiptError(
            "malformed",
            "receipt issuer %s does not match the signing key %s"
            % (unsigned["issuer"], keypair.ed25519_public),
        )
    digest = _receipts.receipt_digest(unsigned)
    digest_bytes = bytes.fromhex(digest)
    signature: dict[str, Any] = {
        "alg": target,
        "canonicalisation": "RFC8785",
        "hash": "blake3",
        "pubkey": keypair.ed25519_public,
        "sig": private.sign(digest_bytes).hex(),
        "receipt_digest": digest,
    }
    if target in PQ_PARAMS:
        if keypair.alg != target or not keypair.pq_private or not keypair.pq_public:
            raise _receipts.ReceiptError(
                "malformed", "hybrid signing %s requires a matching ML-DSA key pair" % target
            )
        name, _, sign, _ = pq_backend(target)
        pq_sig = bytes(sign(bytes.fromhex(keypair.pq_private), digest_bytes))
        params = PQ_PARAMS[target]
        if len(pq_sig) != params["sig"]:
            raise _receipts.ReceiptError(
                "malformed",
                "ML-DSA backend %s returned a %d-byte signature, expected %d"
                % (name, len(pq_sig), params["sig"]),
            )
        signature["pq_alg"] = target
        signature["pq_pubkey"] = keypair.pq_public
        signature["pq_sig"] = pq_sig.hex()
    signed = unsigned
    signed["signature"] = signature
    return signed


def verify_pq_receipt(
    receipt: Mapping[str, Any],
    *,
    ed25519_public_key_hex: str | None = None,
    pq_public_key_hex: str | None = None,
    require_pq: bool = False,
    min_alg: str = CLASSICAL_ALG,
) -> PQVerifyResult:
    """Verify a ``hetu-receipt/1`` envelope offline; every fault is a FAIL."""

    def fail(reason: str, detail: str, algorithm: str = "unknown") -> PQVerifyResult:
        return PQVerifyResult(False, algorithm, reason, detail)

    if min_alg not in ALG_RANK:
        return fail("unsupported_policy", "unknown min_alg %r" % (min_alg,))
    if not isinstance(require_pq, bool):
        return fail("unsupported_policy", "require_pq must be a boolean")
    if not isinstance(receipt, Mapping):
        return fail("malformed", "receipt must be an object, got %s" % type(receipt).__name__)
    unsigned = {key: value for key, value in receipt.items() if key != "signature"}
    try:
        _receipts._validate_unsigned(unsigned)
    except _receipts.ReceiptError as exc:
        return fail(exc.reason, exc.detail)
    signature = receipt.get("signature")
    if not isinstance(signature, Mapping):
        return fail("malformed", "receipt has no signature object")
    if any(not isinstance(key, str) for key in signature):
        return fail("malformed", "signature member names must be strings")
    alg = signature.get("alg")
    if not isinstance(alg, str) or alg not in ALG_RANK:
        return fail("unsupported_algorithm", "unsupported signature algorithm %r" % (alg,))
    if require_pq and alg not in PQ_PARAMS:
        return fail("pq_required", "policy requires a post-quantum signature; receipt alg is %r" % alg, alg)
    if ALG_RANK[alg] < ALG_RANK[min_alg]:
        return fail(
            "algorithm_downgrade",
            "receipt alg %r is below policy minimum %r" % (alg, min_alg),
            alg,
        )
    required = HYBRID_FIELDS if alg in PQ_PARAMS else CLASSICAL_FIELDS
    missing = [name for name in required if name not in signature]
    if missing:
        reason = "missing_pq_signature" if alg in PQ_PARAMS else "malformed"
        return fail(reason, "signature is missing members: %s" % ", ".join(missing), alg)
    unknown = sorted(set(signature) - set(required))
    if unknown:
        return fail("malformed", "signature has unknown members: %s" % ", ".join(unknown), alg)
    if signature["canonicalisation"] != "RFC8785" or signature["hash"] != "blake3":
        return fail(
            "unsupported_scheme",
            "unsupported signature scheme %r/%r/%r"
            % (signature["alg"], signature["canonicalisation"], signature["hash"]),
            alg,
        )
    if not _is_hex64(signature["pubkey"]) or not _receipts._is_hex(signature["sig"], 128):
        return fail("malformed", "Ed25519 pubkey/sig must be lowercase hex of 64/128 chars", alg)
    if not _is_hex64(signature["receipt_digest"]):
        return fail("malformed", "receipt_digest must be 64 lowercase hex characters", alg)
    if alg in PQ_PARAMS:
        params = PQ_PARAMS[alg]
        if signature["pq_alg"] != alg:
            return fail(
                "unsupported_algorithm",
                "pq_alg %r does not match alg %r" % (signature["pq_alg"], alg),
                alg,
            )
        if not _receipts._is_hex(signature["pq_pubkey"], params["pk"] * 2) or not _receipts._is_hex(
            signature["pq_sig"], params["sig"] * 2
        ):
            return fail(
                "malformed",
                "%s pq_pubkey/pq_sig must be %d/%d lowercase hex characters"
                % (alg, params["pk"] * 2, params["sig"] * 2),
                alg,
            )
    if signature["pubkey"] != receipt["issuer"]:
        return fail("key_mismatch", "signature pubkey does not equal receipt issuer", alg)
    if ed25519_public_key_hex is not None and (
        not isinstance(ed25519_public_key_hex, str) or ed25519_public_key_hex.lower() != signature["pubkey"]
    ):
        return fail("key_mismatch", "receipt Ed25519 key does not match the pinned key", alg)
    if alg in PQ_PARAMS and pq_public_key_hex is not None and (
        not isinstance(pq_public_key_hex, str) or pq_public_key_hex.lower() != signature["pq_pubkey"]
    ):
        return fail("pq_key_mismatch", "receipt ML-DSA key does not match the pinned key", alg)
    digest = _receipts.receipt_digest(unsigned)
    if signature["receipt_digest"] != digest:
        return fail("digest_mismatch", "signature receipt_digest does not match the envelope digest", alg)
    digest_bytes = bytes.fromhex(digest)
    _, public_cls, _, invalid = _ed25519()
    try:
        public_cls.from_public_bytes(bytes.fromhex(signature["pubkey"])).verify(
            bytes.fromhex(signature["sig"]), digest_bytes
        )
    except (invalid, ValueError):
        return fail("bad_signature", "Ed25519 signature does not verify over the digest", alg)
    if alg in PQ_PARAMS:
        try:
            _, _, _, verify = pq_backend(alg)
        except _receipts.ReceiptError as exc:
            return fail(exc.reason, exc.detail, alg)
        if not verify(
            bytes.fromhex(signature["pq_pubkey"]),
            digest_bytes,
            bytes.fromhex(signature["pq_sig"]),
        ):
            return fail("bad_pq_signature", "ML-DSA signature does not verify over the digest", alg)
    return PQVerifyResult(True, alg, "ok")


def _read_json(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hybrid Ed25519 + ML-DSA receipts")
    sub = parser.add_subparsers(dest="command", required=True)
    keygen = sub.add_parser("keygen", help="Generate a hybrid or classical key pair")
    keygen.add_argument("--alg", default=HYBRID_44, choices=ALGORITHMS)
    keygen.add_argument("--out", required=True, help="Key pair JSON (mode 0600)")
    keygen.add_argument("--force", action="store_true")
    keygen.add_argument("--ed25519-key", default=None, help="Optional 32-byte hex seed")
    sign = sub.add_parser("sign", help="Sign a hetu-receipt/1 envelope")
    sign.add_argument("--key", required=True)
    sign.add_argument("--in", dest="src", required=True)
    sign.add_argument("--out", required=True)
    sign.add_argument("--alg", default=None, choices=ALGORITHMS)
    verify = sub.add_parser("verify", help="Verify a receipt offline (0 PASS / 1 FAIL)")
    verify.add_argument("--receipt", required=True)
    verify.add_argument("--pubkey", default=None, help="Pin the Ed25519 public key hex")
    verify.add_argument("--pq-pubkey", default=None, help="Pin the ML-DSA public key hex")
    verify.add_argument("--require-pq", action="store_true")
    verify.add_argument("--min-alg", default=CLASSICAL_ALG)
    verify.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            pair = generate_keypair(args.alg, ed25519_private_hex=args.ed25519_key)
            flags = os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if args.force else os.O_EXCL)
            try:
                fd = os.open(args.out, flags, 0o600)
            except FileExistsError:
                print("pq-receipts: %s exists; use --force" % args.out, file=sys.stderr)
                return 2
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(pair.to_dict(), handle, indent=2, sort_keys=True)
                handle.write("\n")
            print("alg %s ed25519 %s pq %s" % (pair.alg, pair.ed25519_public, pair.pq_public))
            return 0
        if args.command == "sign":
            pair = load_keypair(_read_json(args.key))
            unsigned = _read_json(args.src)
            signed = sign_pq_receipt(unsigned, pair, alg=args.alg)
            with open(args.out, "w", encoding="utf-8") as handle:
                json.dump(signed, handle, indent=2, sort_keys=True)
                handle.write("\n")
            print("signed %s with %s" % (unsigned.get("receipt_id"), signed["signature"]["alg"]))
            return 0
        result = verify_pq_receipt(
            _read_json(args.receipt),
            ed25519_public_key_hex=args.pubkey,
            pq_public_key_hex=args.pq_pubkey,
            require_pq=args.require_pq,
            min_alg=args.min_alg,
        )
        if args.as_json:
            print(json.dumps(result.as_dict(), sort_keys=True))
        else:
            print("%s %s %s" % (result.verdict, result.algorithm, result.reason))
        return 0 if result.ok else 1
    except (OSError, json.JSONDecodeError, _receipts.ReceiptError) as exc:
        print("pq-receipts: %s" % exc, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
