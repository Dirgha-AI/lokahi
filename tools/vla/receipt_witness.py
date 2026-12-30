"""Bind a signed VLA rollout receipt into a `hetu-receipt/1` witness receipt.

`lokahi-vla-receipt/1` is verified offline by `lokahi-vla-verify`; the folded
witness layer (`lokahi.witness`) verifies `hetu-receipt/1` envelopes against a
trust store. This module is the bridge: it signs a `hetu-receipt/1` envelope
whose integer/string-only body pins the rollout receipt's canonical SHA-256
digest and summary fields, so the witness verifier confirms which rollout
receipt was attested and the rollout verifier can require the binding in the
same run.

The binding is a receipt, not a `hetu-witness/1` refutation witness; the two
wire formats stay separate. Floats are never placed in the body (the witness
canonicaliser forbids them); the rollout receipt's floats are covered by the
digest.

`lokahi-vla-bind verify` is the standalone verifier for both layers at once:
exit 0 both verify, 1 either fails, 2 unreadable input, 3 usage error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
import uuid
from typing import Any, Mapping, Sequence

from lokahi import canonical_jcs

from .rollout_receipt import RECEIPT_FORMAT, verify_receipt

BINDING_SCHEMA = "lokahi-vla-receipt-binding/1"
WITNESS_RECEIPT_SCHEMA = "hetu-receipt/1"
TRUST_SCHEMA = "hetu-key-trust/1"
TRUST_LABEL = "lokahi-vla-receipt"


class ReceiptBindingError(ValueError):
    """The binding could not be built or verified; `reason` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        self.detail = detail
        super().__init__(f"{reason}: {detail}" if detail else reason)


def _witness_receipts():
    try:
        from ..witness.ledger import receipts as witness_receipts  # installed: lokahi.witness
    except ImportError:
        from witness.ledger import receipts as witness_receipts  # source tree: tools/ on sys.path
    return witness_receipts


def _public_key_hex(private_key_hex: str) -> str:
    try:
        from ..witness.verifier.verify_witness import public_key_hex
    except ImportError:
        from witness.verifier.verify_witness import public_key_hex
    return public_key_hex(private_key_hex.strip())


def rollout_receipt_digest(receipt: Mapping[str, Any]) -> str:
    """SHA-256 of the RFC 8785 canonical JSON of the full rollout receipt document."""
    if not isinstance(receipt, Mapping):
        raise ReceiptBindingError("malformed", "rollout receipt must be an object")
    try:
        canonical = canonical_jcs(dict(receipt))
    except Exception as exc:  # noqa: BLE001 - a non-canonicalisable receipt cannot be bound
        raise ReceiptBindingError("malformed", f"rollout receipt is not canonicalisable: {exc}") from exc
    return hashlib.sha256(canonical).hexdigest()


def binding_body(receipt: Mapping[str, Any]) -> dict[str, Any]:
    """The integer/string-only binding body derived from a rollout receipt."""
    if not isinstance(receipt, Mapping):
        raise ReceiptBindingError("malformed", "rollout receipt must be an object")
    if receipt.get("format") != RECEIPT_FORMAT:
        raise ReceiptBindingError("malformed", f"expected {RECEIPT_FORMAT}, got {receipt.get('format')!r}")
    for field in ("step_count", "intervention_count", "created_ts_ns"):
        value = receipt.get(field)
        if isinstance(value, bool) or not isinstance(value, int):
            raise ReceiptBindingError("malformed", f"{field} must be an integer")
    for field in ("ledger_root", "manifest_hash", "policy_id", "execution_mode", "episode_id"):
        value = receipt.get(field)
        if not isinstance(value, str) or not value:
            raise ReceiptBindingError("malformed", f"{field} must be a non-empty string")
    counts = receipt.get("verdict_counts")
    if not isinstance(counts, Mapping):
        raise ReceiptBindingError("malformed", "verdict_counts must be an object")
    clean_counts: dict[str, int] = {}
    for key, value in counts.items():
        if not isinstance(key, str) or isinstance(value, bool) or not isinstance(value, int):
            raise ReceiptBindingError("malformed", f"verdict_counts[{key!r}] must be an integer")
        clean_counts[key] = value
    return {
        "schema": BINDING_SCHEMA,
        "vla_receipt_format": RECEIPT_FORMAT,
        "vla_receipt_digest": rollout_receipt_digest(receipt),
        "ledger_root": receipt["ledger_root"],
        "manifest_hash": receipt["manifest_hash"],
        "policy_id": receipt["policy_id"],
        "execution_mode": receipt["execution_mode"],
        "episode_id": receipt["episode_id"],
        "step_count": receipt["step_count"],
        "intervention_count": receipt["intervention_count"],
        "verdict_counts": dict(sorted(clean_counts.items())),
        "created_ts_ns": receipt["created_ts_ns"],
    }


def trust_document(public_key_hex: str, *, not_before: int = 0, label: str = TRUST_LABEL) -> dict[str, Any]:
    """A `hetu-key-trust/1` trust store pinning the binding signer."""
    return {
        "schema": TRUST_SCHEMA,
        "keys": [{"pubkey": public_key_hex, "label": label, "not_before": int(not_before), "expires_at": None}],
    }


def bind_rollout_receipt(
    receipt: Mapping[str, Any],
    private_key_hex: str,
    *,
    receipt_id: str | None = None,
    issued_at: int | None = None,
    pubkey: str | None = None,
) -> dict[str, Any]:
    """Sign a `hetu-receipt/1` binding for a verified rollout receipt."""
    if not isinstance(private_key_hex, str):
        raise ReceiptBindingError("malformed", "signing key must be a hex string")
    report = verify_receipt(receipt, pubkey=pubkey)
    if not report.ok:
        raise ReceiptBindingError("rollout_receipt_invalid", report.reason or "rollout receipt does not verify")
    body = binding_body(receipt)
    witness_receipts = _witness_receipts()
    try:
        issuer = _public_key_hex(private_key_hex)
    except Exception as exc:  # noqa: BLE001 - bad key material is a refusal
        raise ReceiptBindingError("malformed", f"signing key is not 32-byte hex: {exc}") from exc
    if issued_at is None:
        issued = int(time.time())
    else:
        if (isinstance(issued_at, bool) or not isinstance(issued_at, int)
                or not 0 <= issued_at <= 2**63 - 1):
            raise ReceiptBindingError("malformed", "issued_at must be a non-negative 63-bit integer")
        issued = issued_at
    unsigned = {
        "schema": WITNESS_RECEIPT_SCHEMA,
        "receipt_id": receipt_id or ("urn:uuid:" + str(uuid.uuid4())),
        "issuer": issuer,
        "issued_at": issued,
        "body": body,
    }
    try:
        return witness_receipts.sign_receipt(unsigned, private_key_hex.strip())
    except Exception as exc:  # noqa: BLE001 - signing failure is a refusal
        raise ReceiptBindingError("malformed", f"cannot sign the witness receipt: {exc}") from exc


def verify_bound_receipt(
    receipt: Mapping[str, Any],
    envelope: Mapping[str, Any],
    trust: Mapping[str, Any] | str,
    *,
    now: int,
    max_age_s: int | None = None,
    pubkey: str | None = None,
) -> dict[str, Any]:
    """Verify the rollout receipt and its `hetu-receipt/1` binding together.

    ``max_age_s`` bounds how old the binding may be at ``now``; without it the
    witness verifier enforces only the future-date skew and the trust store's
    key window, so a captured binding can be replayed while its key is valid.
    """
    problems: list[str] = []
    rollout_info: dict[str, Any] = {"ok": False, "status": "UNVERIFIABLE", "reason": "verifier_error"}
    try:
        rollout = verify_receipt(receipt, pubkey=pubkey)
    except Exception as exc:  # noqa: BLE001 - a verifier fault is a failed check
        problems.append(f"rollout_receipt:{type(exc).__name__}")
    else:
        rollout_info = {"ok": rollout.ok, "status": rollout.status, "reason": rollout.reason}
        if not rollout.ok:
            problems.append(f"rollout_receipt:{rollout.reason or 'invalid'}")
    witness_info: dict[str, Any] | None = None
    witness_ok = False
    try:
        witness_receipts = _witness_receipts()
        witness_info = witness_receipts.verify_receipt_document(
            envelope, trust, now=int(now), max_age_s=max_age_s)
        witness_ok = True
    except Exception as exc:  # noqa: BLE001 - any witness rejection is a failed verification
        problems.append(f"witness_receipt:{exc}")
    if witness_ok:
        try:
            expected = binding_body(receipt)
        except ReceiptBindingError as exc:
            problems.append(f"binding:{exc}")
        else:
            body = envelope.get("body") if isinstance(envelope, Mapping) else None
            if not isinstance(body, Mapping):
                problems.append("binding:body_not_an_object")
            else:
                extra = sorted(set(body) - set(expected))
                if extra:
                    problems.append(f"binding_unexpected_member:{extra[0]}")
                for key, value in expected.items():
                    actual = body.get(key)
                    if type(actual) is not type(value) or actual != value:
                        problems.append(f"binding_mismatch:{key}")
                        break
    return {
        "ok": not problems,
        "reason": problems[0] if problems else None,
        "problems": problems,
        "rollout": rollout_info,
        "witness": witness_info,
    }


def _load_json(path: str, what: str) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ReceiptBindingError("unreadable", f"cannot read {what} {path}: {exc}") from exc


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="lokahi-vla-bind",
        description="Verify a signed VLA rollout receipt and its hetu-receipt/1 witness binding.",
    )
    sub = parser.add_subparsers(dest="verb", required=True)
    verify = sub.add_parser("verify", help="verify the rollout receipt and its witness binding")
    verify.add_argument("--receipt", required=True, help="rollout receipt JSON")
    verify.add_argument("--bound", required=True, help="hetu-receipt/1 binding envelope JSON")
    verify.add_argument("--trust", required=True, help="hetu-key-trust/1 trust store JSON")
    verify.add_argument("--now", required=True, type=int, help="evaluation time (Unix seconds)")
    verify.add_argument("--max-age", type=int, default=None, help="reject a binding older than this many seconds")
    verify.add_argument("--pubkey", help="pinned rollout receipt Ed25519 public key (64 hex)")
    verify.add_argument("--json", action="store_true", help="emit a machine-readable report")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc
    try:
        receipt = _load_json(args.receipt, "rollout receipt")
        envelope = _load_json(args.bound, "binding envelope")
        trust = _load_json(args.trust, "trust store")
        if not isinstance(receipt, Mapping) or not isinstance(envelope, Mapping) or not isinstance(trust, Mapping):
            raise ReceiptBindingError("unreadable", "receipt, envelope and trust store must be JSON objects")
    except ReceiptBindingError as exc:
        print(f"RECEIPT UNVERIFIABLE: {exc}", file=sys.stderr)
        return 2
    result = verify_bound_receipt(receipt, envelope, trust, now=args.now, max_age_s=args.max_age, pubkey=args.pubkey)
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True, default=str))
    elif result["ok"]:
        print("RECEIPT VERIFIED (rollout receipt + hetu-receipt/1 binding)")
    else:
        print(f"RECEIPT FAILED VERIFICATION: {result['reason']}", file=sys.stderr)
    return 0 if result["ok"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
