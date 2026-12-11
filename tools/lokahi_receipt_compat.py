# -*- coding: utf-8 -*-
"""Dirgha <-> Lokahi receipt compatibility: verify Dirgha receipts in Lokahi,
and emit Lokahi verdicts in a Dirgha-compatible envelope.

Integrate-first (factory POLICY.md; lokahi product mapping: "build the
receipt/refusal semantics and the offline verifier", evaluate/adopt the
commodity parts first):

* Canonical JSON is **not** re-invented here. This module reuses Lokahi's
  existing RFC 8785 implementation, `lokahi.canonical_jcs` (canon version 2,
  `tools/lokahi.py:148-152`), which is already tested against RFC 8785
  Appendix B bit patterns (`tests/test_canonical_jcs.py`). Dirgha's signer
  uses the same RFC 8785 rules (`src/safety/lokahi-crypto.ts:35-59` in the
  Dirgha tree).
* Ed25519 is **not** hand-rolled. Verification/signing uses the project's
  existing optional `cryptography` dependency (`pyproject.toml` `signatures`
  extra, Apache-2.0/BSD-3-Clause per the POLICY licence ladder) behind the
  small loaders below. With no `cryptography` installed, signature checks are
  reported as not checked -- never silently passed.
* SHA-256 is `hashlib` from the standard library.

No new dependency is added by this module. The differentiator built here is
the interop semantics only (POLICY "Build"): the mapping between the two
receipt formats, an honest `notChecked` report, and the envelope Lokahi
emits so a Dirgha-rules verifier accepts it.

Dirgha formats handled (schemaVersion values are Dirgha's):

* ``dirgha.lokahi-trace.v1`` -- the signed, hash-chained trace used by
  `dirgha demo` and the control plane (`src/safety/lokahi-trace.ts`,
  `src/demo/offline-demo.mjs` in Dirgha). Entry hash: SHA-256 over the RFC
  8785 canonical form of ``{seq, ts, kind, subject, verdict, reason, detail,
  prevHash}`` (`lokahi-trace.ts:71-84`); chain seed ``GENESIS``; head signed
  with Ed25519 over the canonical document without ``signature``
  (`lokahi-crypto.ts:115-208`).
* ``dirgha.gpu-receipt.v1`` -- per-job GPU receipt (`src/gpu/receipt.ts`):
  ``hash`` is SHA-256 over the canonical *payload* (an explicit field list,
  `receipt.ts:152-186`), commercial invariants (`receipt.ts:193-236`), and
  the same Ed25519 envelope.
* ``dirgha.teleop-report.v1`` -- the teleop verifier's *report*
  (`src/safety/teleop-verifier.ts:104-124,534-548`): ``digests.reportSha256``
  binds the report core and the report may be Ed25519-signed. A report alone
  does not carry the bundle (telemetry/video/manifest), so those checks are
  `notChecked` here, mirroring Dirgha's own ``insufficient_provenance``
  outcome (`teleop-verifier.ts:826-844`).

Honesty rule (inherited from both codebases): any check this verifier cannot
perform is listed in the report's ``notChecked`` with its check entry ``ok``
set to ``null``. It is never recorded as a pass.

CLI::

    lokahi-receipt verify --format dirgha-receipt <file> [--pubkey <file-or-hex>] [--json]
    lokahi-receipt emit --format dirgha-envelope --input <verdicts.json> \
        --key <key-file> --out <envelope.json> [--pubkey-out <pem-file>]

Exit codes for ``verify`` (Wave 5A-1 contract; the ``insufficient``
status that used to exit 3 mirroring the teleop verifier is now 2):
0 verified, 1 failed (tamper/chain/signature mismatch), 2 inconclusive
(insufficient provenance / a required check not performed, or the
receipt file cannot be read so no verdict can be established),
3 usage/infra error (bad ``--pubkey``, argparse errors).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from lokahi import canonical_jcs  # noqa: E402  (existing RFC 8785 impl)

TRACE_SCHEMA = "dirgha.lokahi-trace.v1"
GPU_RECEIPT_SCHEMA = "dirgha.gpu-receipt.v1"
TELEOP_REPORT_SCHEMA = "dirgha.teleop-report.v1"

GENESIS = "GENESIS"  # Dirgha trace/teleop chain seed (lokahi-trace.ts:110, teleop-verifier.ts:41)

VERIFIED = "verified"
FAILED = "failed"
INSUFFICIENT = "insufficient_provenance"

try:  # pragma: no cover - exercised only where the extra is absent
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    _CRYPTOGRAPHY_AVAILABLE = True
except ImportError:  # pragma: no cover
    _CRYPTOGRAPHY_AVAILABLE = False


class CompatKeyError(ValueError):
    """A key source could not be loaded. Named, never a silent fallback."""


# --------------------------------------------------------------------------
# Keys: PEM (Dirgha/Node SPKI/PKCS8) or raw 32-byte seed/public key (Lokahi)
# --------------------------------------------------------------------------

def _require_cryptography() -> None:
    if not _CRYPTOGRAPHY_AVAILABLE:
        raise CompatKeyError(
            "Ed25519 verification needs the 'cryptography' package "
            "(install lokahi[signatures]); signature left notChecked, not passed"
        )


def load_public_key(source: Any):
    """Load an Ed25519 public key from PEM text, 64-char hex, or raw 32 bytes."""
    _require_cryptography()
    if isinstance(source, Ed25519PublicKey):
        return source
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
        try:
            return Ed25519PublicKey.from_public_bytes(raw)
        except Exception as exc:  # noqa: BLE001
            raise CompatKeyError(f"raw public key must be 32 bytes: {exc}") from exc
    if isinstance(source, str):
        text = source.strip()
        if text.startswith("-----BEGIN"):
            try:
                key = serialization.load_pem_public_key(text.encode("utf-8"))
            except Exception as exc:  # noqa: BLE001
                raise CompatKeyError(f"unreadable PEM public key: {exc}") from exc
            if not isinstance(key, Ed25519PublicKey):
                raise CompatKeyError("PEM public key is not Ed25519")
            return key
        if text.startswith("ed25519pub:"):
            text = text[len("ed25519pub:"):]
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise CompatKeyError("public key text is neither PEM nor 64-char hex") from exc
        if len(raw) != 32:
            raise CompatKeyError(f"Ed25519 public key must be 32 bytes, got {len(raw)}")
        return Ed25519PublicKey.from_public_bytes(raw)
    raise CompatKeyError(f"unsupported public key source: {type(source).__name__}")


def load_private_key(source: Any):
    """Load an Ed25519 private key from PEM text, ``ed25519:<hex>``, 64-char
    hex seed, or raw 32-byte seed."""
    _require_cryptography()
    if isinstance(source, Ed25519PrivateKey):
        return source
    if isinstance(source, (bytes, bytearray)):
        raw = bytes(source)
        if len(raw) == 32:
            return Ed25519PrivateKey.from_private_bytes(raw)
        try:
            key = serialization.load_pem_private_key(raw, password=None)
        except Exception as exc:  # noqa: BLE001
            raise CompatKeyError(f"unreadable private key bytes: {exc}") from exc
        if not isinstance(key, Ed25519PrivateKey):
            raise CompatKeyError("PEM private key is not Ed25519")
        return key
    if isinstance(source, str):
        text = source.strip()
        if text.startswith("-----BEGIN"):
            try:
                key = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
            except Exception as exc:  # noqa: BLE001
                raise CompatKeyError(f"unreadable PEM private key: {exc}") from exc
            if not isinstance(key, Ed25519PrivateKey):
                raise CompatKeyError("PEM private key is not Ed25519")
            return key
        if text.startswith("ed25519:"):
            text = text[len("ed25519:"):]
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise CompatKeyError("private key text is neither PEM nor 64-char hex seed") from exc
        if len(raw) != 32:
            raise CompatKeyError(f"Ed25519 seed must be 32 bytes, got {len(raw)}")
        return Ed25519PrivateKey.from_private_bytes(raw)
    raise CompatKeyError(f"unsupported private key source: {type(source).__name__}")


def public_fingerprint(public_key) -> str:
    """SHA-256 (hex) of the SPKI DER encoding -- Dirgha's fingerprint rule
    (`lokahi-crypto.ts:86-91,120-121`)."""
    der = public_key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return hashlib.sha256(der).hexdigest()


def public_key_pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")


def signature_fingerprint(private_key_source: Any) -> str:
    return public_fingerprint(load_private_key(private_key_source).public_key())


# --------------------------------------------------------------------------
# Dirgha Ed25519 envelope (lokahi-crypto.ts sign/verify rules)
# --------------------------------------------------------------------------

def _sha256_hex(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def sign_dirgha_document(document: dict, private_key_source: Any) -> dict:
    """Sign a document exactly as Dirgha's ``signManifestEd25519`` does:
    body = document without ``signature``, plus ``signature_algorithm`` and
    ``signer_key_fingerprint``; signature is ``ed25519:<base64>`` over the
    RFC 8785 canonical body (``lokahi-crypto.ts:115-142``)."""
    private_key = load_private_key(private_key_source)
    body = {k: v for k, v in document.items() if k != "signature"}
    body["signature_algorithm"] = "RFC8785-Ed25519"
    body["signer_key_fingerprint"] = public_fingerprint(private_key.public_key())
    signature = private_key.sign(canonical_jcs(body))
    return {**body, "signature": "ed25519:" + base64.b64encode(signature).decode("ascii")}


def _verify_dirgha_signature(document: dict, public_key) -> tuple[bool, Optional[str], Optional[str]]:
    """One Dirgha-rules signature check. Returns (valid, reason, fingerprint).
    Reason strings mirror `lokahi-crypto.ts:155-208` /
    `offline-demo.mjs:189-226`."""
    raw = document.get("signature")
    if not isinstance(raw, str) or not raw.startswith("ed25519:"):
        return False, "signature_format_invalid: expected 'ed25519:<base64>'", None
    b64 = raw[len("ed25519:"):].strip()
    if not b64:
        return False, "signature_empty", None
    try:
        signature = base64.b64decode(b64, validate=False)
    except Exception as exc:  # noqa: BLE001
        return False, f"crypto_verify_error: {exc}", None
    if not signature:
        return False, "signature_empty", None
    fingerprint = public_fingerprint(public_key)
    claimed = document.get("signer_key_fingerprint")
    if isinstance(claimed, str) and claimed != fingerprint:
        return False, "signer_fingerprint_mismatch", fingerprint
    body = {k: v for k, v in document.items() if k != "signature"}
    try:
        public_key.verify(signature, canonical_jcs(body))
    except InvalidSignature:
        return False, "ed25519_verification_failed", fingerprint
    except Exception as exc:  # noqa: BLE001
        return False, f"crypto_verify_error: {exc}", fingerprint
    return True, None, fingerprint


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------

@dataclass
class CompatReport:
    schema_version: Optional[str] = None
    status: str = FAILED
    checks: list = field(default_factory=list)
    not_checked: list = field(default_factory=list)
    reason: Optional[str] = None
    entry_count: Optional[int] = None
    chain_head: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.status == VERIFIED

    def add(self, name: str, passed: Optional[bool], detail: str = "") -> None:
        self.checks.append({"check": name, "passed": passed, "detail": detail})
        if passed is None:
            # A None check is by definition not checked; record it in both
            # places so prose output and machine output agree.
            self.mark_not_checked(name)

    def mark_not_checked(self, name: str) -> None:
        if name not in self.not_checked:
            self.not_checked.append(name)

    def fail(self, reason: str) -> None:
        self.status = FAILED
        if self.reason is None:
            self.reason = reason

    def to_dict(self) -> dict:
        return {
            "schemaVersion": self.schema_version,
            "status": self.status,
            "ok": self.ok,
            "reason": self.reason,
            "entryCount": self.entry_count,
            "chainHead": self.chain_head,
            "checks": self.checks,
            "notChecked": list(self.not_checked),
        }

    def render(self) -> str:
        lines = []
        for c in self.checks:
            mark = "PASS" if c["passed"] is True else "FAIL" if c["passed"] is False else "NOT CHECKED"
            line = f"[{mark}] {c['check']}"
            if c["detail"]:
                line += f" — {c['detail']}"
            lines.append(line)
        if self.not_checked:
            lines.append(f"notChecked: {', '.join(self.not_checked)}")
        lines.append("")
        lines.append(
            "RECEIPT VERIFIED" if self.status == VERIFIED
            else "RECEIPT INSUFFICIENT PROVENANCE" if self.status == INSUFFICIENT
            else "RECEIPT FAILED VERIFICATION"
        )
        return "\n".join(lines)


def _resolve_public_key(report: CompatReport, public_key: Any, check_name: str = "signature"):
    """Return a loaded public key, or None with the signature recorded as
    notChecked (never as a pass). Key-load errors are named failures only
    when a key was actually supplied and is malformed."""
    if public_key is None:
        report.add(check_name, None, "public_key_not_supplied")
        report.mark_not_checked("signature")
        return None
    try:
        return load_public_key(public_key)
    except CompatKeyError as exc:
        if not _CRYPTOGRAPHY_AVAILABLE:
            report.add(check_name, None, str(exc))
            report.mark_not_checked("signature")
            return None
        report.add(check_name, False, f"crypto_verify_error: {exc}")
        report.fail(f"signature_invalid:crypto_verify_error: {exc}")
        return None


def _signature_check(report: CompatReport, document: dict, public_key: Any, *, required: bool) -> None:
    """Shared signature handling. `required` mirrors each Dirgha verifier:
    trace requires a signature, GPU allows an unsigned receipt, teleop
    reports may be unsigned but then the signature is still notChecked."""
    raw = document.get("signature")
    if not isinstance(raw, str) or not raw:
        if required:
            report.add("signature", False, "signature_invalid:signature_format_invalid: expected 'ed25519:<base64>'")
            report.fail("signature_invalid:signature_format_invalid: expected 'ed25519:<base64>'")
        else:
            report.add("signature", None, "unsigned")
            report.mark_not_checked("signature")
        return
    key = _resolve_public_key(report, public_key)
    if key is None:
        # Either already recorded as a named failure (malformed key) or as
        # notChecked. If notChecked, the receipt cannot be "verified":
        # insufficient provenance, not a silent pass.
        if report.status != FAILED:
            report.status = INSUFFICIENT
        return
    valid, reason, _fp = _verify_dirgha_signature(document, key)
    if valid:
        report.add("signature", True, "ed25519 signature valid (RFC8785-Ed25519)")
    else:
        report.add("signature", False, f"signature_invalid:{reason}")
        report.fail(f"signature_invalid:{reason}")


# --------------------------------------------------------------------------
# dirgha.lokahi-trace.v1
# --------------------------------------------------------------------------

def dirgha_entry_hash(entry: dict) -> str:
    """SHA-256 over the RFC 8785 canonical entry subset
    (`lokahi-trace.ts:71-84`, `offline-demo.mjs:122-136`).

    `ts` is omitted when absent: in JS the field is `undefined`, and
    Dirgha's canonicalizer drops undefined object properties
    (`lokahi-crypto.ts:52-54`). `detail` defaults to null."""
    body: dict[str, Any] = {}
    for key in ("seq", "kind", "subject", "verdict", "reason", "prevHash"):
        body[key] = entry.get(key)
    if entry.get("ts") is not None:
        body["ts"] = entry["ts"]
    body["detail"] = entry.get("detail") if entry.get("detail") is not None else None
    return _sha256_hex(canonical_jcs(body))


def _verify_trace(document: dict, public_key: Any) -> CompatReport:
    report = CompatReport(schema_version=TRACE_SCHEMA)
    report.status = VERIFIED  # provisional: fail()/_signature_check downgrade it
    entries = document.get("entries") if isinstance(document.get("entries"), list) else []
    report.entry_count = len(entries)
    if isinstance(document.get("chainHead"), str):
        report.chain_head = document["chainHead"]
    if not entries:
        report.add("entries", False, "trace_has_no_entries")
        report.fail("trace_has_no_entries")
        return report
    report.add("entries", True, f"{len(entries)} entries")

    # Dirgha does not assert seq contiguity in its verifier
    # (lokahi-trace.ts:185-211 checks seq only via the hash input); say so.
    report.mark_not_checked("seq_contiguity")

    prev = GENESIS
    broken = None
    for entry in entries:
        if not isinstance(entry, dict) or entry.get("prevHash") != prev or entry.get("hash") != dirgha_entry_hash(entry):
            broken = entry.get("seq") if isinstance(entry, dict) else None
            break
        prev = entry["hash"]
    if broken is not None:
        report.add("chain", False, f"chain_broken_at_entry_{broken}")
        report.fail(f"chain_broken_at_entry_{broken}")
        report.add("signature", None, "chain failed first; head signature not evaluated as a pass")
        report.mark_not_checked("signature")
        return report
    report.add("chain", True, f"chain {len(entries)}/{len(entries)} from GENESIS")

    last = entries[-1]
    if document.get("entryCount") != len(entries) or document.get("chainHead") != last.get("hash"):
        report.add("chain_head", False, "chain_head_mismatch")
        report.fail("chain_head_mismatch")
        return report
    report.add("chain_head", True, "entryCount and chainHead match the last entry")

    _signature_check(report, document, public_key, required=True)
    if report.status == FAILED:
        return report
    if report.status == INSUFFICIENT:
        return report
    # Signature absent would have failed above (required); signature checked
    # and valid here. GPU-style unsigned acceptance does not apply to traces.
    if not any(c["check"] == "signature" and c["passed"] is True for c in report.checks):
        report.status = INSUFFICIENT
        return report
    report.status = VERIFIED
    return report


# --------------------------------------------------------------------------
# dirgha.gpu-receipt.v1
# --------------------------------------------------------------------------

_GPU_FIELDS = {
    "schemaVersion", "receiptId", "jobId", "specDigest", "providerId", "offerId",
    "benchmarkDigest", "startedAt", "endedAt", "metering", "cost", "outcome",
    "completion", "hash", "signature_algorithm", "signer_key_fingerprint", "signature",
}
_METERING_FIELDS = {"unit", "gpuSeconds", "billableGpuSeconds", "tokensProcessed"}
_COST_FIELDS = {"currency", "quotedUsd", "actualUsd"}
_COMPLETION_FIELDS = {"completedUnits", "lostUnits", "partial"}
_HEX64_RE = re.compile(r"^[a-f0-9]{64}$")
_ISO_DT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})$")


def gpu_receipt_payload(source: dict) -> dict:
    """The exact hashed payload (`receipt.ts:152-181`). Extra fields in the
    document are refused by the verifier, never silently folded in."""
    return {
        "schemaVersion": source.get("schemaVersion"),
        "receiptId": source.get("receiptId"),
        "jobId": source.get("jobId"),
        "specDigest": source.get("specDigest"),
        "providerId": source.get("providerId"),
        "offerId": source.get("offerId"),
        "benchmarkDigest": source.get("benchmarkDigest"),
        "startedAt": source.get("startedAt"),
        "endedAt": source.get("endedAt"),
        "metering": {
            "unit": (source.get("metering") or {}).get("unit"),
            "gpuSeconds": (source.get("metering") or {}).get("gpuSeconds"),
            "billableGpuSeconds": (source.get("metering") or {}).get("billableGpuSeconds"),
            "tokensProcessed": (source.get("metering") or {}).get("tokensProcessed"),
        },
        "cost": {
            "currency": (source.get("cost") or {}).get("currency"),
            "quotedUsd": (source.get("cost") or {}).get("quotedUsd"),
            "actualUsd": (source.get("cost") or {}).get("actualUsd"),
        },
        "outcome": source.get("outcome"),
        "completion": {
            "completedUnits": list((source.get("completion") or {}).get("completedUnits") or []),
            "lostUnits": list((source.get("completion") or {}).get("lostUnits") or []),
            "partial": (source.get("completion") or {}).get("partial"),
        },
    }


def gpu_receipt_hash(source: dict) -> str:
    return _sha256_hex(canonical_jcs(gpu_receipt_payload(source)))


def _parse_iso_ms(value: Any) -> Optional[float]:
    if not isinstance(value, str) or not _ISO_DT_RE.match(value):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.timestamp()


def _gpu_invariant_problem(payload: dict) -> Optional[str]:
    """Commercial invariants, mirroring `receipt.ts:193-236` inspectPayload."""
    if payload["outcome"] not in ("completed", "preempted", "failed"):
        return f"outcome_invalid:{payload['outcome']}"
    if payload["metering"]["unit"] != "gpu-seconds":
        return "metering_unit_invalid"
    if payload["cost"]["currency"] != "USD":
        return "cost_currency_invalid"
    for value in (
        payload["metering"]["gpuSeconds"], payload["metering"]["billableGpuSeconds"],
        payload["metering"]["tokensProcessed"], payload["cost"]["quotedUsd"], payload["cost"]["actualUsd"],
    ):
        if not isinstance(value, (int, float)) or isinstance(value, bool) or value != value or value in (float("inf"), float("-inf")) or value < 0:
            return "metering_value_invalid"
    if payload["metering"]["billableGpuSeconds"] > payload["metering"]["gpuSeconds"]:
        return "billable_exceeds_metered"
    started = _parse_iso_ms(payload["startedAt"])
    ended = _parse_iso_ms(payload["endedAt"])
    if started is None or ended is None or ended < started:
        return "receipt_timestamps_invalid"
    partial = len(payload["completion"]["lostUnits"]) > 0
    if payload["completion"]["partial"] != partial:
        return "partial_flag_inconsistent"
    if payload["outcome"] == "completed":
        if payload["completion"]["lostUnits"]:
            return "completed_receipt_has_lost_units"
        if payload["metering"]["billableGpuSeconds"] != payload["metering"]["gpuSeconds"]:
            return "completed_receipt_not_fully_billed"
    if payload["outcome"] == "preempted":
        if not payload["completion"]["completedUnits"]:
            return "preempted_receipt_has_no_completed_work"
        if not payload["completion"]["lostUnits"]:
            return "preempted_receipt_has_no_lost_work"
        if payload["metering"]["billableGpuSeconds"] >= payload["metering"]["gpuSeconds"]:
            return "preempted_receipt_billed_in_full"
    return None


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != float("inf")


def _verify_gpu(document: dict, public_key: Any) -> CompatReport:
    report = CompatReport(schema_version=GPU_RECEIPT_SCHEMA)
    report.status = VERIFIED  # provisional: fail()/_signature_check downgrade it
    report.entry_count = 1

    def reject(name: str, reason: str) -> CompatReport:
        report.add(name, False, reason)
        report.fail(reason)
        return report

    for key in document:
        if key not in _GPU_FIELDS:
            return reject("fields", f"receipt_unknown_field:{key}")
    for label, fields, allowed in (
        ("metering", document.get("metering"), _METERING_FIELDS),
        ("cost", document.get("cost"), _COST_FIELDS),
        ("completion", document.get("completion"), _COMPLETION_FIELDS),
    ):
        if isinstance(fields, dict):
            for key in fields:
                if key not in allowed:
                    return reject("fields", f"{label}_unknown_field:{key}")
    string_fields = ("receiptId", "jobId", "specDigest", "providerId", "offerId",
                     "benchmarkDigest", "startedAt", "endedAt", "outcome")
    if any(not isinstance(document.get(f), str) for f in string_fields):
        return reject("fields", "receipt_field_invalid")
    if not isinstance(document.get("hash"), str) or not _HEX64_RE.match(document["hash"]):
        return reject("hash", "receipt_hash_invalid")
    if not all(isinstance(document.get(s), dict) for s in ("metering", "cost", "completion")):
        return reject("structure", "receipt_structure_invalid")
    if not all(_is_number(document["metering"].get(f)) for f in ("gpuSeconds", "billableGpuSeconds", "tokensProcessed")) \
            or not all(_is_number(document["cost"].get(f)) for f in ("quotedUsd", "actualUsd")):
        return reject("numbers", "receipt_number_invalid")
    comp = document["completion"]
    if not (isinstance(comp.get("completedUnits"), list) and all(isinstance(x, str) for x in comp["completedUnits"])
            and isinstance(comp.get("lostUnits"), list) and all(isinstance(x, str) for x in comp["lostUnits"])
            and isinstance(comp.get("partial"), bool)):
        return reject("completion", "completion_invalid")
    if _parse_iso_ms(document["startedAt"]) is None or _parse_iso_ms(document["endedAt"]) is None:
        return reject("timestamps", "receipt_timestamps_invalid")
    if not document["specDigest"]:
        return reject("specDigest", "spec_digest_missing")
    if document["metering"].get("unit") != "gpu-seconds":
        return reject("metering", "metering_unit_invalid")
    if document["cost"].get("currency") != "USD":
        return reject("cost", "cost_currency_invalid")
    report.add("fields", True, "known fields only, types as receipt.ts requires")

    expected = gpu_receipt_hash(document)
    if expected != document["hash"]:
        report.add("hash", False, "hash_mismatch")
        report.fail("hash_mismatch")
        report.add("signature", None, "hash failed first")
        report.mark_not_checked("signature")
        return report
    report.add("hash", True, "payload hash recomputes")

    payload = gpu_receipt_payload(document)
    problem = _gpu_invariant_problem(payload)
    if problem:
        report.add("invariants", False, problem)
        report.fail(problem)
        return report
    report.add("invariants", True, "commercial invariants hold (receipt.ts inspectPayload)")

    _signature_check(report, document, public_key, required=False)
    if report.status == FAILED:
        return report
    if report.status == INSUFFICIENT:
        return report
    # Unsigned GPU receipts are valid in Dirgha (hash-only, receipt.ts:389-392);
    # the signature check stays visible as None/notChecked above.
    report.status = VERIFIED
    return report


# --------------------------------------------------------------------------
# dirgha.teleop-report.v1 (report only; the bundle is not in the document)
# --------------------------------------------------------------------------

def _verify_teleop_report(document: dict, public_key: Any) -> CompatReport:
    report = CompatReport(schema_version=TELEOP_REPORT_SCHEMA)
    report.status = VERIFIED  # provisional: downgraded to insufficient below (bundle absent)
    digests = document.get("digests") if isinstance(document.get("digests"), dict) else {}
    report.chain_head = digests.get("chainHead") if isinstance(digests.get("chainHead"), str) else None

    # Recompute reportSha256 exactly as buildReport does: SHA-256 over the
    # canonical core, where the core's digests omit reportSha256 itself
    # (teleop-verifier.ts:534-548). Signature fields are not part of the core.
    stored = digests.get("reportSha256")
    core = {k: v for k, v in document.items()
            if k not in ("signature", "signature_algorithm", "signer_key_fingerprint")}
    if isinstance(core.get("digests"), dict):
        core = dict(core)
        core["digests"] = {k: v for k, v in core["digests"].items() if k != "reportSha256"}
    try:
        recomputed = _sha256_hex(canonical_jcs(core))
    except Exception as exc:  # noqa: BLE001
        recomputed = None
        report.add("report_sha256", False, f"report_sha256_uncomputable:{exc}")
        report.fail("report_sha256_mismatch")
    if recomputed is not None:
        if isinstance(stored, str) and stored == recomputed:
            report.add("report_sha256", True, "digests.reportSha256 recomputes from the report core")
        else:
            report.add("report_sha256", False, "report_sha256_mismatch")
            report.fail("report_sha256_mismatch")
            return report

    _signature_check(report, document, public_key, required=False)

    # Everything that lives in the bundle, not the report, is notChecked.
    # The report's own verdict/checks are integrity-bound by the signature
    # above, but Lokahi cannot re-derive them without the bundle.
    for name in ("telemetry_presence", "telemetry_digest", "telemetry_chain",
                 "video_digest", "capture_manifest_signature", "mode_consistency",
                 "probe", "verdict_rederivation"):
        report.mark_not_checked(name)
    if report.status != FAILED:
        # Even a perfectly signed report is insufficient provenance *here*:
        # the evidence it summarizes is not in this document.
        report.status = INSUFFICIENT
    return report


# --------------------------------------------------------------------------
# Dispatch
# --------------------------------------------------------------------------

def verify_dirgha_receipt(document: Any, *, public_key: Any = None) -> CompatReport:
    """Verify a Dirgha receipt document offline. `public_key` may be PEM
    text, 64-char hex, or raw 32 bytes (see `load_public_key`)."""
    report = CompatReport()
    if not isinstance(document, dict):
        report.add("structure", False, "receipt_not_object")
        report.fail("receipt_not_object")
        return report
    report.schema_version = document.get("schemaVersion") if isinstance(document.get("schemaVersion"), str) else None
    schema = document.get("schemaVersion")
    if schema == TRACE_SCHEMA:
        return _verify_trace(document, public_key)
    if schema == GPU_RECEIPT_SCHEMA:
        return _verify_gpu(document, public_key)
    if schema == TELEOP_REPORT_SCHEMA:
        return _verify_teleop_report(document, public_key)
    # GPU verifier names its schema refusal receipt_schema_unsupported:;
    # the trace verifier names unsupported_trace_schema:. Preserve both
    # words so either side's log search finds it.
    reason = f"unsupported_schema:{schema} (trace: unsupported_trace_schema / gpu: receipt_schema_unsupported)"
    report.add("schema", False, reason)
    report.fail(f"unsupported_trace_schema:{schema}")
    return report


# --------------------------------------------------------------------------
# Emit: Lokahi verdicts -> Dirgha-compatible envelope (dirgha.lokahi-trace.v1)
# --------------------------------------------------------------------------

_TRACE_KINDS = ("manifest", "policy_decision", "approval", "note")
_VERDICT_MAP = {
    "compliant": "ALLOW",
    "forbidden": "REFUSE",
    "escalate": "ESCALATE",
    "allow": "ALLOW",
    "refuse": "REFUSE",
    "approved": "APPROVED",
    "info": "INFO",
}


def _iso_from_epoch(ts: Any) -> Optional[str]:
    if isinstance(ts, bool) or not isinstance(ts, (int, float)):
        return ts if isinstance(ts, str) and ts else None
    dt = datetime.fromtimestamp(ts, tz=timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def lokahi_decision_to_trace_input(entry: dict) -> dict:
    """Map one Lokahi ledger entry (or a plain verdict dict) to a Dirgha
    trace-entry input. The mapping is deliberately lossy in the verdict
    vocabulary (compliant->ALLOW, forbidden->REFUSE, escalate->ESCALATE --
    the same word) and lossless in `detail`, which carries the original
    Lokahi verdict, reasons and ledger hash for audit."""
    if not isinstance(entry, dict):
        raise ValueError("decision entry must be an object")
    raw_verdict = entry.get("verdict")
    mapped = _VERDICT_MAP.get(str(raw_verdict).lower()) if raw_verdict is not None else None
    if mapped is None:
        raise ValueError(f"unmapped Lokahi verdict {raw_verdict!r}: refusing to guess a Dirgha verdict")

    kind = entry.get("kind")
    if kind == "event":
        kind = "note"
    if kind not in _TRACE_KINDS:
        kind = "policy_decision" if entry.get("tool") else "note"

    subject = entry.get("subject")
    if not subject:
        tool = entry.get("tool")
        node = entry.get("node") or "lokahi"
        subject = f"{tool}: {node}" if tool else f"lokahi:{node}"

    reasons = entry.get("reasons")
    if isinstance(reasons, (list, tuple)):
        reason = ";".join(str(r) for r in reasons) or mapped
    elif entry.get("reason"):
        reason = str(entry["reason"])
    else:
        reason = mapped

    detail: dict[str, Any] = {}
    if isinstance(entry.get("detail"), dict):
        detail.update(entry["detail"])
    detail["lokahi_verdict"] = str(raw_verdict)
    if isinstance(reasons, (list, tuple)):
        detail["reasons"] = [str(r) for r in reasons]
    for src, dst in (("node", "node"), ("tool", "tool"), ("requester", "requester"),
                     ("declared_by", "declared_by"), ("quorum_required", "quorum_required"),
                     ("quorum_met", "quorum_met"), ("action_digest", "action_digest"),
                     ("hash", "lokahi_hash"), ("prev", "lokahi_prev"), ("seq", "lokahi_seq"),
                     ("ts", "lokahi_ts")):
        if src in entry and entry[src] is not None:
            detail[dst] = entry[src]

    ts = _iso_from_epoch(entry.get("ts"))
    out: dict[str, Any] = {
        "kind": kind,
        "subject": str(subject),
        "verdict": mapped,
        "reason": reason,
        "detail": detail,
    }
    if ts is not None:
        out["ts"] = ts
    return out


def build_dirgha_envelope(
    decisions: list,
    private_key_source: Any,
    *,
    trace_id: Optional[str] = None,
    workspace: str = "lokahi",
    created_at: Optional[str] = None,
) -> dict:
    """Build and Ed25519-sign a ``dirgha.lokahi-trace.v1`` document from
    Lokahi decisions, using Dirgha's chain and signing rules exactly."""
    if not decisions:
        raise ValueError("refusing to emit an empty envelope (Dirgha rejects empty traces)")
    entries: list[dict] = []
    prev = GENESIS
    for i, decision in enumerate(decisions):
        mapped = lokahi_decision_to_trace_input(decision)
        unsigned = {
            "seq": i + 1,
            "kind": mapped["kind"],
            "subject": mapped["subject"],
            "verdict": mapped["verdict"],
            "reason": mapped["reason"],
            "detail": mapped["detail"],
            "prevHash": prev,
        }
        if mapped.get("ts") is not None:
            unsigned["ts"] = mapped["ts"]
        entry = {**unsigned, "hash": dirgha_entry_hash(unsigned)}
        entries.append(entry)
        prev = entry["hash"]
    document: dict[str, Any] = {
        "schemaVersion": TRACE_SCHEMA,
        "traceId": trace_id or f"lokahi-{prev[:16]}",
        "workspace": workspace,
        "entryCount": len(entries),
        "chainHead": prev,
        "entries": entries,
    }
    if created_at:
        document["createdAt"] = created_at
    return sign_dirgha_document(document, private_key_source)


def public_pem_from_private(private_key_source: Any) -> str:
    return public_key_pem(load_private_key(private_key_source).public_key())


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def _read_key_source(path_or_text: str) -> str:
    """A --pubkey/--key argument is a file path when it exists, else literal
    key text (PEM block or hex seed)."""
    if os.path.exists(path_or_text):
        with open(path_or_text, encoding="utf-8") as f:
            return f.read().strip()
    return path_or_text.strip()


def _load_json_file(path: str):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _decisions_from_input(data: Any) -> list:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("decisions", "entries"):
            if isinstance(data.get(key), list):
                return data[key]
        return [data]
    raise ValueError("input must be a JSON object or list of verdicts")


def main(argv: Optional[list[str]] = None) -> int:
    import argparse

    p = argparse.ArgumentParser(prog="lokahi-receipt", description="Dirgha <-> Lokahi receipt compatibility")
    sub = p.add_subparsers(dest="command", required=True)

    v = sub.add_parser("verify", help="Verify a Dirgha receipt offline")
    v.add_argument("file")
    v.add_argument("--format", default="dirgha-receipt", choices=["dirgha-receipt"],
                   help="receipt family (only dirgha-receipt is defined)")
    v.add_argument("--pubkey", help="Ed25519 public key: PEM/hex file path or literal PEM/hex")
    v.add_argument("--json", action="store_true", help="machine-readable report")

    e = sub.add_parser("emit", help="Emit Lokahi verdicts as a Dirgha-compatible envelope")
    e.add_argument("--format", default="dirgha-envelope", choices=["dirgha-envelope"])
    e.add_argument("--input", required=True, help="JSON verdict(s): list, {decisions:[...]}, or one object")
    e.add_argument("--key", required=True, help="Ed25519 private key file (PEM or hex seed) or literal hex seed")
    e.add_argument("--out", required=True)
    e.add_argument("--pubkey-out", help="also write the matching public key (PEM) here")
    e.add_argument("--trace-id")
    e.add_argument("--workspace", default="lokahi")
    e.add_argument("--created-at", help="ISO timestamp recorded as createdAt (omitted when not given)")

    try:
        a = p.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    if a.command == "verify":
        try:
            document = _load_json_file(a.file)
        except Exception as exc:  # noqa: BLE001
            # No readable evidence: inconclusive, not a failure verdict.
            print(f"cannot read receipt: {exc}", file=sys.stderr)
            return 2
        public_key = None
        if a.pubkey:
            try:
                public_key = _read_key_source(a.pubkey)
                # Fail fast on a malformed supplied key as a usage error,
                # rather than burying it in a verification report.
                load_public_key(public_key)
            except Exception as exc:  # noqa: BLE001
                print(f"cannot load public key: {exc}", file=sys.stderr)
                return 3
        report = verify_dirgha_receipt(document, public_key=public_key)
        if a.json:
            print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        else:
            print(report.render())
            if report.reason:
                print(f"reason: {report.reason}")
        return 0 if report.status == VERIFIED else 2 if report.status == INSUFFICIENT else 1

    # emit
    try:
        decisions = _decisions_from_input(_load_json_file(a.input))
        key_source = _read_key_source(a.key)
        envelope = build_dirgha_envelope(
            decisions, key_source,
            trace_id=a.trace_id, workspace=a.workspace, created_at=a.created_at,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"cannot emit envelope: {exc}", file=sys.stderr)
        return 2
    try:
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2, sort_keys=True)
            f.write("\n")
        if a.pubkey_out:
            with open(a.pubkey_out, "w", encoding="utf-8") as f:
                f.write(public_pem_from_private(key_source))
    except Exception as exc:  # noqa: BLE001
        print(f"cannot write envelope: {exc}", file=sys.stderr)
        return 2
    print(
        f"wrote dirgha envelope {a.out}: {envelope['entryCount']} entries, "
        f"chain head {envelope['chainHead'][:16]}, "
        f"signer {envelope['signer_key_fingerprint'][:16]}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
