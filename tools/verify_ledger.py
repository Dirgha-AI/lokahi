# -*- coding: utf-8 -*-
"""Standalone offline verifier for a Lokahi ledger JSONL file.

This is the downloadable, gateway-free check an auditor runs over a ledger
file on their own machine: it needs no gateway, no manifest and no network.
What it verifies, per entry line of the JSONL file:

* the line parses as one JSON object (``malformed-json`` if it does not);
* the entry carries the chain fields ``seq``/``prev``/``hash``
  (``missing-fields`` if it does not — ``Ledger.verify()`` would raise
  ``KeyError`` there, so this verifier names the failure instead);
* ``seq`` is consecutive from 0 in file order (``chain-break``) — the
  ``Ledger.from_entries`` restart rule;
* ``prev`` links to the previous entry's ``hash``, starting from
  ``GENESIS`` for the first entry (``chain-break`` if it does not);
* ``hash`` recomputes as ``lokahi.digest(entry_canon, entry without hash)``
  (``hash-mismatch`` if it does not; an unreadable ``canon`` version is a
  recomputation failure, exactly as ``Ledger.verify()`` treats it).

The walk deliberately mirrors ``Ledger.verify()`` (``tools/lokahi.py``):
same genesis rule, same prev-then-hash order, same ``digest`` helper
imported rather than reimplemented. The one addition is the ``seq``
consecutiveness check from ``Ledger.from_entries``, reported as
``chain-break``. ``tests/test_verify_ledger.py`` pins the equivalence:
on valid and on field-tampered fixtures this verifier's verdict agrees
with ``Ledger.verify()`` (and with ``Ledger.from_entries`` refusing a
holed chain).

Signatures (optional, ``--key``): a plain ``Ledger`` writes no per-entry
signature — the signature-bearing objects in this repo are manifests,
approvals, evidence packs and checkpoints — but a ledger sealed with an
opt-in signer (``tools/ledger_signing.py``: ``Ledger(signer=...)`` or the
gateway's ``LOKAHI_LEDGER_SIGN_KEY``) carries one on every entry. If an entry
does carry a ``signature`` field (hex, as ``Ed25519Signer.sign`` returns), then
with ``--key <ed25519-public-key-file>`` each signature is checked with
the repo's existing verifier, ``lokahi_consent.Ed25519Verifier``, over
``lokahi.canonical(entry without "hash" and without "signature")`` — the
repo's usual "canonical body minus the signature" pattern, with ``hash``
also excluded so a signature can be seated inside the entry hash without
breaking ``Ledger.verify()``. Key files may hold a bare 64-char hex public
key (the ``.pub`` form ``lokahi_sign keygen --ed25519`` writes),
``ed25519pub:<hex>``, or a PEM SPKI public key. With ``--key`` supplied,
an entry carrying no usable signature fails ``signature-invalid``
(fail-closed, mirroring ``lokahi_checkpoint``). Without the optional
``cryptography`` package no Ed25519 verifier exists in the standard
library, so ``--key`` then verifies the chain only and says so in so
many words: ``signatures NOT checked: no verifier available``. It never
claims a signature check it did not perform.

What this does **not** prove:

* **Completeness beyond the presented file.** Any valid *prefix* of a
  chain verifies cleanly over whatever remains, so tail truncation is
  invisible from inside the file. Anchor the head with a signed
  checkpoint kept outside the ledger directory (``lokahi_checkpoint.py``)
  if truncation must be detected.
* **Key trust.** A ``--key`` supplied by the caller is trusted as-is:
  this verifier checks signatures against that key, it does not prove
  the key belongs to who the caller hopes, nor that distinct keys are
  distinct people.
* Software correctness of the gateway that wrote the ledger, the truth
  of timestamps, or that a decision *should* have been recorded at all.

The verifier is read-only: it opens the ledger (and key file) for
reading only and never writes or modifies them.

CLI::

    python -m tools.verify_ledger --ledger <path> [--key <ed25519-public-key-file>] [--json]

Exit codes (Wave 5A-1 contract): 0 = valid (an empty file is valid,
0 entries), 1 = verification failure (tamper, hash/chain break,
malformed entry), 2 = inconclusive (ledger absent/unreadable so no
verdict can be established, or ``--key`` was supplied but no verifier
is available so signatures were not checked), 3 = usage/infra error
(including an unreadable or malformed ``--key`` file and argparse
errors). ``--json`` prints exactly one JSON object to stdout in every
verdict case; otherwise a human summary.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import CANON_PY, GENESIS, canonical, digest  # noqa: E402

__all__ = [
    "NOT_CHECKED_NOTE",
    "verify_ledger_file",
    "render_report",
    "main",
]

NOT_CHECKED_NOTE = "signatures NOT checked: no verifier available"

REASON_MALFORMED_JSON = "malformed-json"
REASON_HASH_MISMATCH = "hash-mismatch"
REASON_CHAIN_BREAK = "chain-break"
REASON_SIGNATURE_INVALID = "signature-invalid"
REASON_MISSING_FIELDS = "missing-fields"
REASON_UNREADABLE = "unreadable"
REASON_BAD_KEY = "bad-key"

SIGNATURES_NOT_REQUESTED = "not_requested"
SIGNATURES_CHECKED = "checked"
SIGNATURES_NOT_CHECKED_NO_VERIFIER = "not_checked_no_verifier"


def _load_ed25519_verifier(text: str):
    """Build an Ed25519 verifier (``.verify(payload_bytes, hex_sig)``).

    Accepts the repo's public-key forms: bare 64-char hex,
    ``ed25519pub:<hex>``, ``ed25519:<hex seed>`` (public key derived, as
    ``lokahi_evidence._load_manifest_verifier`` allows) and PEM SPKI text.
    Raises ``ImportError`` when the ``cryptography`` package is absent
    (no verifier available) and ``ValueError`` for malformed key text.
    """
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    text = text.strip()
    if not text:
        raise ValueError("key file is empty")
    if text.startswith("ed25519pub:"):
        return Ed25519Verifier.from_public_bytes(_hex_key(text[len("ed25519pub:"):]))
    if text.startswith("ed25519:"):
        return Ed25519Signer.from_private_bytes(_hex_key(text[len("ed25519:"):]))
    if text.startswith("-----BEGIN"):
        from lokahi_receipt_compat import load_public_key

        return Ed25519Verifier(load_public_key(text))
    return Ed25519Verifier.from_public_bytes(_hex_key(text))


def _hex_key(text: str) -> bytes:
    raw = bytes.fromhex(text.strip())
    if len(raw) != 32:
        raise ValueError(f"Ed25519 key must be 32 bytes, got {len(raw)}")
    return raw


def _report(
    *,
    valid: bool,
    ledger: str,
    entries: int,
    first_bad_line: Optional[int],
    reason: Optional[str],
    detail: str,
    signatures: str,
    signatures_checked: int = 0,
    note: Optional[str] = None,
) -> dict:
    return {
        "valid": valid,
        "ledger": ledger,
        "entries": entries,
        "first_bad_line": first_bad_line,
        "reason": reason,
        "detail": detail,
        "signatures": signatures,
        "signatures_checked": signatures_checked,
        "note": note,
    }


def verify_ledger_file(
    path: Any,
    *,
    verifier: Any = None,
    signatures: str = SIGNATURES_NOT_REQUESTED,
    note: Optional[str] = None,
) -> dict:
    """Verify the JSONL ledger at ``path`` read-only. Returns the report dict.

    ``verifier`` is required iff ``signatures == "checked"``; it must offer
    ``verify(payload: bytes, signature_hex: str) -> bool`` (the
    ``lokahi_consent`` Ed25519 types). ``signatures`` is one of
    ``"not_requested"`` / ``"checked"`` / ``"not_checked_no_verifier"``.
    """
    ledger_path = str(path)
    if signatures == SIGNATURES_CHECKED and verifier is None:
        raise ValueError("signatures='checked' requires a verifier")
    try:
        with open(ledger_path, encoding="utf-8") as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError) as exc:
        return _report(
            valid=False, ledger=ledger_path, entries=0, first_bad_line=None,
            reason=REASON_UNREADABLE, detail=str(exc),
            signatures=signatures, note=note,
        )

    # Entries are the non-blank lines, as Ledger.from_jsonl reads them;
    # line numbers reported to the caller stay physical (1-based).
    total = sum(1 for line in lines if line.strip())

    def fail(line: int, reason: str, detail: str, checked: int = 0) -> dict:
        return _report(
            valid=False, ledger=ledger_path, entries=total, first_bad_line=line,
            reason=reason, detail=detail, signatures=signatures,
            signatures_checked=checked, note=note,
        )

    prev = GENESIS
    index = 0
    signatures_checked = 0
    for lineno, raw in enumerate(lines, start=1):
        text = raw.strip()
        if not text:
            continue
        try:
            entry = json.loads(text)
        except ValueError as exc:
            return fail(lineno, REASON_MALFORMED_JSON, f"line is not valid JSON: {exc}", signatures_checked)
        if not isinstance(entry, dict):
            return fail(lineno, REASON_MISSING_FIELDS, "entry is not a JSON object", signatures_checked)
        problems = []
        for field_name in ("seq", "prev", "hash"):
            if field_name not in entry:
                problems.append(f"missing {field_name}")
        if "seq" in entry and (not isinstance(entry["seq"], int) or isinstance(entry["seq"], bool)):
            problems.append("seq is not an integer")
        for field_name in ("prev", "hash"):
            if field_name in entry and not isinstance(entry[field_name], str):
                problems.append(f"{field_name} is not a string")
        if problems:
            return fail(lineno, REASON_MISSING_FIELDS, "; ".join(problems), signatures_checked)
        if entry["seq"] != index:
            return fail(
                lineno, REASON_CHAIN_BREAK,
                f"seq {entry['seq']!r} != expected {index} (entries must be consecutive from 0)",
                signatures_checked,
            )
        if entry["prev"] != prev:
            return fail(
                lineno, REASON_CHAIN_BREAK,
                "prev does not link to the previous entry hash" if index else "genesis entry prev is not GENESIS",
                signatures_checked,
            )
        body = {k: v for k, v in entry.items() if k != "hash"}
        try:
            recomputed = digest(int(entry.get("canon", CANON_PY)), body)
        except (ValueError, TypeError) as exc:
            return fail(lineno, REASON_HASH_MISMATCH, f"hash recomputation failed: {exc}", signatures_checked)
        if recomputed != entry["hash"]:
            return fail(
                lineno, REASON_HASH_MISMATCH,
                f"stored hash {entry['hash'][:12]}... != recomputed {recomputed[:12]}...",
                signatures_checked,
            )
        if signatures == SIGNATURES_CHECKED:
            signature = entry.get("signature")
            if not isinstance(signature, str) or not signature:
                return fail(
                    lineno, REASON_SIGNATURE_INVALID,
                    "entry carries no signature but --key was supplied",
                    signatures_checked,
                )
            payload = canonical({k: v for k, v in entry.items() if k not in ("hash", "signature")})
            try:
                signature_ok = bool(verifier.verify(payload, signature))
            except Exception:  # noqa: BLE001 - a verifier error is a failed check, never a pass
                signature_ok = False
            if not signature_ok:
                return fail(
                    lineno, REASON_SIGNATURE_INVALID,
                    "Ed25519 signature does not verify against the supplied key",
                    signatures_checked,
                )
            signatures_checked += 1
        prev = entry["hash"]
        index += 1

    detail = "empty ledger (0 entries) is valid" if total == 0 else "hash chain intact"
    return _report(
        valid=True, ledger=ledger_path, entries=total, first_bad_line=None,
        reason=None, detail=detail, signatures=signatures,
        signatures_checked=signatures_checked, note=note,
    )


def render_report(report: dict) -> str:
    lines = []
    if report["valid"]:
        lines.append(f"ledger valid: {report['entries']} entries, {report['detail']}")
    else:
        where = f"line {report['first_bad_line']}" if report["first_bad_line"] is not None else "file"
        reason = report["reason"] or "invalid"
        detail = f" — {report['detail']}" if report.get("detail") else ""
        lines.append(f"ledger INVALID at {where}: {reason}{detail}")
        lines.append(f"entries: {report['entries']}")
    if report.get("signatures") == SIGNATURES_CHECKED:
        lines.append(f"signatures verified: {report.get('signatures_checked', 0)}")
    if report.get("note"):
        lines.append(report["note"])
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass

    parser = argparse.ArgumentParser(
        prog="python -m tools.verify_ledger",
        description="Offline verifier for a Lokahi ledger JSONL file. Read-only; "
        "checks the hash chain (and, with --key, per-entry Ed25519 signatures when present).",
    )
    parser.add_argument("--ledger", required=True, help="Ledger JSONL file to verify (read-only)")
    parser.add_argument(
        "--key",
        help="Ed25519 public key file: bare hex, ed25519pub:<hex>, or PEM SPKI. "
        "Entries carrying a signature are then checked against it; without the "
        "'cryptography' package signatures are reported as NOT checked.",
    )
    parser.add_argument("--json", action="store_true", help="Print one JSON report object to stdout")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    signatures = SIGNATURES_NOT_REQUESTED
    verifier = None
    note = None
    if args.key:
        try:
            with open(args.key, encoding="utf-8") as f:
                key_text = f.read()
        except (OSError, UnicodeDecodeError) as exc:
            return _bad_key(args, f"cannot read --key file: {exc}")
        try:
            verifier = _load_ed25519_verifier(key_text)
        except ImportError:
            verifier = None
            signatures = SIGNATURES_NOT_CHECKED_NO_VERIFIER
            note = NOT_CHECKED_NOTE
        except ValueError as exc:
            return _bad_key(args, f"cannot load --key file: {exc}")
        else:
            signatures = SIGNATURES_CHECKED

    report = verify_ledger_file(
        args.ledger, verifier=verifier, signatures=signatures, note=note,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_report(report))
    if report["valid"]:
        # --key requested but no verifier: signatures inconclusive.
        if report.get("signatures") == SIGNATURES_NOT_CHECKED_NO_VERIFIER:
            return 2
        return 0
    if report.get("reason") == REASON_UNREADABLE:
        # Ledger absent/unreadable: no evidence for a verdict.
        return 2
    return 1


def _bad_key(args: argparse.Namespace, detail: str) -> int:
    if args.json:
        report = _report(
            valid=False, ledger=str(args.ledger), entries=0, first_bad_line=None,
            reason=REASON_BAD_KEY, detail=detail, signatures=SIGNATURES_NOT_REQUESTED,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"verify_ledger: {detail}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
