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

Consent recount (optional, ``--approvers``): FROST Phase 0
(FROST-DESIGN-2026-12-11.md §2.5/§4) ledgers the counted Layer-A approval
bodies + signatures inside each consent entry (``layerA``). With
``--approvers <approvers.json>`` (the gateway's registry format: public keys
only) this verifier re-checks every ledgered vote -- registered operator,
signature over ``canonical(Approval.body())``, action-digest binding to the
entry, nonce uniqueness, expiry at the entry timestamp, emergency-declarant
conflict-of-interest -- and recounts distinct yes/no operators against the
entry's claimed ``quorum_met``/``quorum_required`` (and a compliant verdict
against the dissent veto). A quorum-claiming entry with no ``layerA``
evidence (every pre-Phase-0 entry) is **inconclusive** (exit 2), never a
silent pass; evidence that does not recount to the claim is a verification
failure (exit 1). On top of the per-entry recount, recount mode walks the
whole ledger for single-use approval fingerprints (I3 recount requirement,
I3-APPROVAL-ONCE-DESIGN-2026-12-11.md §4/§5): a fingerprint -- ``operator:nonce``,
the identity ``lokahi_temporal.check_replay`` compares (its compliant-entry
scan, ``lokahi_temporal.py:555-562``) -- appearing on **two distinct
compliant entries** is a recount mismatch (``consent-replay-reuse``, exit 1)
at the second entry, because an approval nonce is spent once it lands on an
allowed entry. Only compliant entries spend (or trigger): a refused entry's
votes were never consumed. Distinct fresh approvals bound to the same digest
are *not* flagged by this walk -- that digest-level rule is the gateway's
``check_replay`` arm, not the recount's. Without ``--approvers`` no recount
is requested and the verdict is chain-only, exactly as before. Scope limit,
stated plainly: this
recount needs no manifest, so it cannot reproduce manifest-side checks
(consent group membership, role policy, the gateway operator's own
conflict-of-interest exclusion); those remain gateway-side until a
manifest-aware verifier lands with the FROST hybrid layer.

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
malformed entry, consent evidence that does not recount), 2 =
inconclusive (ledger absent/unreadable so no verdict can be established,
``--key``/``--approvers`` supplied but no verifier is available so those
checks were not performed, or a quorum-claiming entry carries no
``layerA`` consent evidence to recount), 3 = usage/infra error
(including an unreadable or malformed ``--key``/``--approvers`` file and
argparse errors). ``--json`` prints exactly one JSON object to stdout in
every verdict case; otherwise a human summary.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import Approval, CANON_PY, GENESIS, SUSPENSION_QUORUM, canonical, digest  # noqa: E402

__all__ = [
    "NOT_CHECKED_NOTE",
    "CONSENT_NOT_CHECKED_NOTE",
    "verify_ledger_file",
    "render_report",
    "main",
]

NOT_CHECKED_NOTE = "signatures NOT checked: no verifier available"
CONSENT_NOT_CHECKED_NOTE = "consent recount NOT checked: no verifier available"

REASON_MALFORMED_JSON = "malformed-json"
REASON_HASH_MISMATCH = "hash-mismatch"
REASON_CHAIN_BREAK = "chain-break"
REASON_SIGNATURE_INVALID = "signature-invalid"
REASON_MISSING_FIELDS = "missing-fields"
REASON_UNREADABLE = "unreadable"
REASON_BAD_KEY = "bad-key"
REASON_BAD_APPROVERS = "bad-approvers"
REASON_CONSENT_EVIDENCE_MISSING = "consent-evidence-missing"
REASON_CONSENT_RECOUNT_MISMATCH = "consent-recount-mismatch"
REASON_CONSENT_REPLAY_REUSE = "consent-replay-reuse"

SIGNATURES_NOT_REQUESTED = "not_requested"
SIGNATURES_CHECKED = "checked"
SIGNATURES_NOT_CHECKED_NO_VERIFIER = "not_checked_no_verifier"

CONSENT_NOT_REQUESTED = "not_requested"
CONSENT_CHECKED = "checked"
CONSENT_NOT_CHECKED_NO_VERIFIER = "not_checked_no_verifier"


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


def _load_consent_registry(text: str):
    """Parse an approvers registry (the gateway's ``--validator-keys`` format:
    ``{"threshold": {"m":…,"n":…}, "validators": {operator: pubhex}}``) into
    ``{operator: Ed25519Verifier}`` plus the threshold config (or None).

    Raises ``ImportError`` when ``cryptography`` is absent (no verifier) and
    ``ValueError`` for malformed registry content.
    """
    from lokahi_consent import Ed25519Verifier

    try:
        data = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"approvers registry is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("approvers registry must be a JSON object")
    validators = data.get("validators")
    if not isinstance(validators, dict) or not validators:
        raise ValueError("approvers registry must carry a non-empty validators object")
    threshold = data.get("threshold")
    if threshold is not None:
        if not isinstance(threshold, dict):
            raise ValueError("approvers registry threshold must be an object with m and n")
        m_val, n_val = threshold.get("m"), threshold.get("n")
        if (not isinstance(m_val, int) or isinstance(m_val, bool)
                or not isinstance(n_val, int) or isinstance(n_val, bool)
                or m_val < 1 or n_val < m_val):
            raise ValueError("approvers registry threshold must satisfy 1 <= m <= n")
    verifiers = {}
    for operator, pub_hex in validators.items():
        if not isinstance(operator, str) or not operator:
            raise ValueError("approvers registry operator ids must be non-empty strings")
        pub_text = str(pub_hex).strip()
        if pub_text.startswith("ed25519pub:"):
            pub_text = pub_text[len("ed25519pub:"):]
        try:
            raw = _hex_key(pub_text)
        except ValueError as exc:
            raise ValueError(f"public key for {operator}: {exc}") from exc
        verifiers[operator] = Ed25519Verifier.from_public_bytes(raw)
    return verifiers, threshold


def _recount_consent(entry: dict, consent_verifiers: dict, consent_threshold: Optional[dict]):
    """Recount one entry's ``layerA`` evidence. Returns ``(ok, detail)``.

    Mirrors ``ConsentFramework.check_consent``'s counting core over the
    ledgered votes: registered operator, signature over the canonical
    approval body, digest bound to this entry, nonce used once, unexpired
    at the entry timestamp, emergency declarant excluded; then distinct
    yes/no counts against the entry's claimed quorum numbers (and the
    dissent veto for a compliant verdict). Manifest-side group/role checks
    are not reproducible without a manifest and are out of scope here.
    """
    layer_a = entry.get("layerA")
    if not isinstance(layer_a, dict):
        return False, "layerA is not an object"
    yes_votes, no_votes = layer_a.get("yes"), layer_a.get("no")
    if not isinstance(yes_votes, list) or not isinstance(no_votes, list):
        return False, "layerA yes/no must be lists of votes"
    expected_sha = layer_a.get("approvals_sha256")
    if expected_sha is not None:
        actual_sha = hashlib.sha256(canonical({"yes": yes_votes, "no": no_votes})).hexdigest()
        if actual_sha != expected_sha:
            return False, "layerA approvals_sha256 does not match the ledgered votes"
    entry_digest = entry.get("action_digest")
    if not isinstance(entry_digest, str) or not entry_digest:
        return False, "entry carries layerA but no action_digest to bind the votes to"
    ts = entry.get("ts")
    declared_by = entry.get("declared_by")
    seen_nonces: set = set()
    counts = {"yes": [], "no": []}
    for bucket, votes in (("yes", yes_votes), ("no", no_votes)):
        for vote in votes:
            if not isinstance(vote, dict):
                return False, f"layerA {bucket} vote is not an object"
            for field_name in Approval.FIELDS + ("signature",):
                if not isinstance(vote.get(field_name), str) or not vote.get(field_name):
                    return False, f"layerA {bucket} vote lacks a valid {field_name}"
            if vote["decision"] != bucket:
                return False, f"layerA {bucket} vote carries decision {vote['decision']!r}"
            if vote["action_digest"] != entry_digest:
                return False, "layerA vote is bound to a different action_digest"
            operator = vote["operator"]
            verifier = consent_verifiers.get(operator)
            if verifier is None:
                return False, f"layerA vote from unregistered operator {operator}"
            if declared_by is not None and operator == declared_by:
                return False, f"layerA vote from the emergency declarant {operator} (conflict of interest)"
            if vote["nonce"] in seen_nonces:
                return False, f"layerA nonce reused: {vote['nonce']}"
            approval = Approval(
                operator=vote["operator"], node=vote["node"], decision=vote["decision"],
                action_digest=vote["action_digest"], expires=vote["expires"],
                nonce=vote["nonce"], signature=vote["signature"],
            )
            if isinstance(ts, (int, float)) and not isinstance(ts, bool) and approval.expired(float(ts)):
                return False, f"layerA vote from {operator} was expired at the entry timestamp"
            try:
                signature_ok = bool(verifier.verify(canonical(approval.body()), vote["signature"]))
            except Exception:  # noqa: BLE001 - a verifier error is a failed check, never a pass
                signature_ok = False
            if not signature_ok:
                return False, f"layerA signature from {operator} does not verify"
            seen_nonces.add(vote["nonce"])
            if operator not in counts[bucket]:
                counts[bucket].append(operator)
    recount_yes, recount_no = len(counts["yes"]), len(counts["no"])
    quorum_required = entry.get("quorum_required")
    quorum_met = entry.get("quorum_met")
    if isinstance(quorum_required, int) and quorum_required > 0:
        if consent_threshold is not None and quorum_required != consent_threshold.get("m"):
            return False, (
                f"entry quorum_required {quorum_required} != registry threshold "
                f"m={consent_threshold.get('m')}"
            )
        if quorum_met != recount_yes:
            return False, f"claimed quorum_met {quorum_met} != recounted {recount_yes} valid yes signature(s)"
        if entry.get("verdict") == "compliant":
            if recount_yes < quorum_required:
                return False, f"compliant entry recounts {recount_yes} yes signature(s), below required {quorum_required}"
            if recount_no >= SUSPENSION_QUORUM:
                return False, f"compliant entry carries {recount_no} valid dissent signature(s) (suspension quorum {SUSPENSION_QUORUM})"
        if entry.get("verdict") == "forbidden" and "suspended_by_ring" in (entry.get("reasons") or []):
            if recount_no < SUSPENSION_QUORUM:
                return False, f"suspended_by_ring entry recounts only {recount_no} dissent signature(s)"
    # No positive quorum_required claim to compare against: engine-refusal
    # (F-01, invariant 1) and replay entries carry the Decision defaults
    # quorum_required=0/quorum_met=0 even when valid framework votes were
    # ledgered as layerA evidence. Those placeholder numbers are not a
    # claim that zero votes existed, so they must not be compared to the
    # recount -- the signatures above were still fully validated, and a
    # compliant verdict carrying a real quorum claim is checked by the
    # positive branch above. (Recovery fix: the original elif compared
    # quorum_met=0 to a recounted 2 and failed legitimate F-01 refusals.)
    return True, ""


def _layera_fingerprints(entry: dict) -> list[str]:
    """Approval fingerprints (``operator:nonce``) of an entry's layerA votes.

    The fingerprint is the identity the gateway records for consumed
    approvals (``mcp_stdio_proxy._approval_fingerprints``) and that
    ``lokahi_temporal.check_replay`` matches against fingerprints already on
    compliant entries (``lokahi_temporal.py:558-562``); the approval nonce is
    single-use across the whole ledger (``lokahi_temporal.py:542-545``).
    Called only after ``_recount_consent`` has validated every vote, so the
    fields read here are known strings.
    """
    fingerprints = []
    layer_a = entry.get("layerA") or {}
    for bucket in ("yes", "no"):
        for vote in layer_a.get(bucket) or []:
            if isinstance(vote, dict) and vote.get("operator") and vote.get("nonce"):
                fingerprints.append(f"{vote['operator']}:{vote['nonce']}")
    return fingerprints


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
    consent: str = CONSENT_NOT_REQUESTED,
    consent_checked: int = 0,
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
        "consent": consent,
        "consent_checked": consent_checked,
    }


def verify_ledger_file(
    path: Any,
    *,
    verifier: Any = None,
    signatures: str = SIGNATURES_NOT_REQUESTED,
    note: Optional[str] = None,
    consent_verifiers: Optional[dict] = None,
    consent_threshold: Optional[dict] = None,
    consent: str = CONSENT_NOT_REQUESTED,
) -> dict:
    """Verify the JSONL ledger at ``path`` read-only. Returns the report dict.

    ``verifier`` is required iff ``signatures == "checked"``; it must offer
    ``verify(payload: bytes, signature_hex: str) -> bool`` (the
    ``lokahi_consent`` Ed25519 types). ``signatures`` is one of
    ``"not_requested"`` / ``"checked"`` / ``"not_checked_no_verifier"``.

    ``consent_verifiers`` (``{operator: verifier}`` from an approvers
    registry) is required iff ``consent == "checked"``; then every
    quorum-claiming entry's ``layerA`` evidence is recounted (see
    ``_recount_consent``) and a quorum-claiming entry without evidence
    fails inconclusive (``consent-evidence-missing``), never silently.
    Recount mode also walks spent approval fingerprints across entries:
    the same ``operator:nonce`` fingerprint on two distinct compliant
    entries fails at the second (``consent-replay-reuse``).
    """
    ledger_path = str(path)
    if signatures == SIGNATURES_CHECKED and verifier is None:
        raise ValueError("signatures='checked' requires a verifier")
    if consent == CONSENT_CHECKED and consent_verifiers is None:
        raise ValueError("consent='checked' requires consent_verifiers")
    try:
        with open(ledger_path, encoding="utf-8") as f:
            lines = f.readlines()
    except (OSError, UnicodeDecodeError) as exc:
        return _report(
            valid=False, ledger=ledger_path, entries=0, first_bad_line=None,
            reason=REASON_UNREADABLE, detail=str(exc),
            signatures=signatures, note=note, consent=consent,
        )

    # Entries are the non-blank lines, as Ledger.from_jsonl reads them;
    # line numbers reported to the caller stay physical (1-based).
    total = sum(1 for line in lines if line.strip())

    consent_checked = 0
    # I3 recount walk: approval fingerprint -> seq of the first compliant
    # entry that spent it. Per-entry recount alone (fresh seen_nonces per
    # entry) cannot see the same approval ledgered twice.
    spent_approvals: dict[str, int] = {}

    def fail(line: int, reason: str, detail: str, checked: int = 0) -> dict:
        return _report(
            valid=False, ledger=ledger_path, entries=total, first_bad_line=line,
            reason=reason, detail=detail, signatures=signatures,
            signatures_checked=checked, note=note,
            consent=consent, consent_checked=consent_checked,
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
        if consent == CONSENT_CHECKED:
            quorum_required = entry.get("quorum_required")
            needs_recount = isinstance(quorum_required, int) and quorum_required > 0
            if needs_recount and "layerA" not in entry:
                return fail(
                    lineno, REASON_CONSENT_EVIDENCE_MISSING,
                    "entry claims quorum but carries no layerA signature evidence to recount (inconclusive, not a pass)",
                )
            if "layerA" in entry:
                recount_ok, recount_detail = _recount_consent(
                    entry, consent_verifiers or {}, consent_threshold,
                )
                if not recount_ok:
                    return fail(lineno, REASON_CONSENT_RECOUNT_MISMATCH, recount_detail)
                if entry.get("verdict") == "compliant":
                    # Cross-entry single-use walk (I3 design §4/§5): only
                    # compliant entries spend fingerprints, mirroring
                    # check_replay's compliant-only scan
                    # (lokahi_temporal.py:555-562). A fingerprint spent on an
                    # earlier compliant entry reappearing here means one
                    # signed approval was counted as consent twice.
                    fingerprints = _layera_fingerprints(entry)
                    reused = sorted({fp for fp in fingerprints if fp in spent_approvals})
                    if reused:
                        return fail(
                            lineno, REASON_CONSENT_REPLAY_REUSE,
                            "approval fingerprint(s) "
                            + ", ".join(reused)
                            + f" already spent on compliant entry seq {spent_approvals[reused[0]]}"
                            + " (approval nonces are single-use across the ledger)",
                        )
                    for fingerprint in fingerprints:
                        spent_approvals.setdefault(fingerprint, entry["seq"])
                consent_checked += 1
        prev = entry["hash"]
        index += 1

    detail = "empty ledger (0 entries) is valid" if total == 0 else "hash chain intact"
    return _report(
        valid=True, ledger=ledger_path, entries=total, first_bad_line=None,
        reason=None, detail=detail, signatures=signatures,
        signatures_checked=signatures_checked, note=note,
        consent=consent, consent_checked=consent_checked,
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
    if report.get("consent") == CONSENT_CHECKED:
        lines.append(f"consent recount checked: {report.get('consent_checked', 0)} entries")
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
        "checks the hash chain (and, with --key, per-entry Ed25519 signatures when present; "
        "and, with --approvers, recounts ledgered consent signatures against claimed quorum).",
    )
    parser.add_argument("--ledger", required=True, help="Ledger JSONL file to verify (read-only)")
    parser.add_argument(
        "--key",
        help="Ed25519 public key file: bare hex, ed25519pub:<hex>, or PEM SPKI. "
        "Entries carrying a signature are then checked against it; without the "
        "'cryptography' package signatures are reported as NOT checked.",
    )
    parser.add_argument(
        "--approvers",
        help="approvers.json registry (public keys only, gateway format). When supplied, "
        "each quorum-claiming entry's ledgered layerA signatures are recounted; an entry "
        "claiming quorum without that evidence is inconclusive (exit 2), and evidence "
        "that does not recount to the claim fails (exit 1). Recount mode also fails "
        "(exit 1, consent-replay-reuse) when the same approval fingerprint "
        "(operator:nonce) appears on two distinct compliant entries.",
    )
    parser.add_argument(
        "--decision-log",
        help="Optional decision-log NDJSON file to verify against this ledger "
        "(schema, hash chain, ledger linkage and 100%% coverage).",
    )
    parser.add_argument("--json", action="store_true", help="Print one JSON report object to stdout")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    signatures = SIGNATURES_NOT_REQUESTED
    verifier = None
    notes: list = []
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
            notes.append(NOT_CHECKED_NOTE)
        except ValueError as exc:
            return _bad_key(args, f"cannot load --key file: {exc}")
        else:
            signatures = SIGNATURES_CHECKED

    consent = CONSENT_NOT_REQUESTED
    consent_verifiers = None
    consent_threshold = None
    if args.approvers:
        try:
            with open(args.approvers, encoding="utf-8") as f:
                approvers_text = f.read()
        except (OSError, UnicodeDecodeError) as exc:
            return _bad_approvers(args, f"cannot read --approvers file: {exc}")
        try:
            consent_verifiers, consent_threshold = _load_consent_registry(approvers_text)
        except ImportError:
            consent_verifiers = None
            consent_threshold = None
            consent = CONSENT_NOT_CHECKED_NO_VERIFIER
            notes.append(CONSENT_NOT_CHECKED_NOTE)
        except ValueError as exc:
            return _bad_approvers(args, f"cannot load --approvers file: {exc}")
        else:
            consent = CONSENT_CHECKED

    report = verify_ledger_file(
        args.ledger, verifier=verifier, signatures=signatures,
        note="; ".join(notes) if notes else None,
        consent_verifiers=consent_verifiers, consent_threshold=consent_threshold,
        consent=consent,
    )
    decision_log_report = None
    if getattr(args, "decision_log", None):
        from verify_decision_log import verify_decision_log_file

        decision_log_report = verify_decision_log_file(args.decision_log, args.ledger)
        report["decision_log"] = decision_log_report
        if report.get("valid") and not decision_log_report.get("valid"):
            report["valid"] = False
            report["reason"] = decision_log_report.get("reason")
            report["detail"] = decision_log_report.get("detail")
            report["first_bad_line"] = decision_log_report.get("first_bad_line")
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_report(report))
    if report["valid"]:
        # A requested check that could not be performed is inconclusive.
        if report.get("signatures") == SIGNATURES_NOT_CHECKED_NO_VERIFIER:
            return 2
        if report.get("consent") == CONSENT_NOT_CHECKED_NO_VERIFIER:
            return 2
        return 0
    if report.get("reason") in (REASON_UNREADABLE, REASON_CONSENT_EVIDENCE_MISSING):
        # No evidence for a verdict (ledger absent, or quorum claimed
        # without ledgered signature evidence to recount).
        return 2
    if report.get("reason") == "unreadable" or (
        decision_log_report is not None
        and decision_log_report.get("reason") == "unreadable"
    ):
        return 2
    return 1


def _bad_key(args: argparse.Namespace, detail: str) -> int:
    return _bad_input(args, detail, REASON_BAD_KEY)


def _bad_approvers(args: argparse.Namespace, detail: str) -> int:
    return _bad_input(args, detail, REASON_BAD_APPROVERS)


def _bad_input(args: argparse.Namespace, detail: str, reason: str) -> int:
    if args.json:
        report = _report(
            valid=False, ledger=str(args.ledger), entries=0, first_bad_line=None,
            reason=reason, detail=detail, signatures=SIGNATURES_NOT_REQUESTED,
        )
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"verify_ledger: {detail}", file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
