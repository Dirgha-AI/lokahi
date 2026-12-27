# -*- coding: utf-8 -*-
"""Auditor evidence packs.

An evidence pack is a self-contained JSON bundle for one decision. It is
designed to be verified by someone who does not run Lokahi: an auditor, a
regulator, or an opposing party.

What a pack proves, offline:

1. **The decision record is intact.** The entry's hash recomputes from its own
   fields, and it links to the previous entry's hash.
2. **The manifest is the one that was signed.** The manifest's canonical bytes
   verify against the manifest key the auditor was given out of band.
3. **The approvals are real.** Each approval signature verifies against that
   validator's public key, and every approval names the same action digest.
4. **The pack itself was not edited.** If the pack was signed, its body
   verifies against the pack signer's key.

What it does not prove (stated plainly, because an auditor will ask):

- that the gateway behaved correctly in software (that is the test suite and,
  later, the conformance suite);
- that the human behind a key is a distinct person (disjointness attestation is
  roadmap item R3);
- that a tool server did not lie about its schema (tool pinning covers drift,
  not deception at call time).

Standard library for assembly; `cryptography` only if Ed25519 keys are used.

CLI verify exit codes (Wave 5A-1 contract): 0 = every check passed,
1 = a check failed, 2 = inconclusive (pack unreadable/absent),
3 = usage/infra (unreadable key/validators files, argparse errors).
``verify --json`` prints ``{"ok": ..., "checks": [...]}``.
"""
from __future__ import annotations

import copy
import hashlib
import json
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

from lokahi import (
    CANON_PY,
    GENESIS,
    Approval,
    Manifest,
    Signer,
    canonical,
    compute_action_digest,
    digest,
)

EVIDENCE_FORMAT = "lokahi-evidence/1"
LEDGER_ALGORITHM = "sha256(canonical-version(entry without hash))"
RANGE_FORMAT = "lokahi-evidence-range/2"
ZIP_MANIFEST_FORMAT = "lokahi-evidence-manifest/1"
REGULATOR_FORMAT = "lokahi-regulator-tables/1"
TEMPLATES_DIR = Path(__file__).resolve().parent / "evidence_templates"


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    return digest(int(entry.get("canon", CANON_PY)), body)


def find_entry(entries: Iterable[dict], seq: int) -> dict:
    for e in entries:
        if int(e.get("seq", -1)) == int(seq):
            return e
    raise KeyError(f"no ledger entry with seq {seq}")


def build_evidence(
    entries: list[dict],
    seq: int,
    manifest: Manifest,
    *,
    approvals: Optional[Iterable[Approval]] = None,
    action_digest: Optional[str] = None,
    pack_signer: Optional[Signer] = None,
    created_at: Optional[float] = None,
) -> dict:
    """Assemble an evidence bundle for one decision.

    `entries` is the full ledger (in order). `approvals` are the signed records
    that were counted for this call, if any; they are included so an auditor can
    verify the signers independently.
    """
    entry = find_entry(entries, seq)
    prev_entry = None
    if int(seq) > 0:
        prev_entry = find_entry(entries, int(seq) - 1)

    manifest_dict = manifest.to_dict()
    if manifest.signature:
        manifest_dict["signature"] = manifest.signature

    digest = action_digest or entry.get("action_digest")
    bundle: dict[str, Any] = {
        "format": EVIDENCE_FORMAT,
        "created_at": int(created_at if created_at is not None else time.time()),
        "node": entry.get("node", manifest.node),
        "decision": entry,
        "chain": {
            "seq": int(seq),
            "prev_hash": entry.get("prev"),
            "prev_entry": prev_entry,
            "algorithm": LEDGER_ALGORITHM,
        },
        "manifest": manifest_dict,
        "action_digest": digest,
        "approvals": [
            a.to_dict() if isinstance(a, Approval) else dict(a) for a in (approvals or [])
        ],
        "claims": {
            "proves": [
                "decision record integrity",
                "decision links to the previous record",
                "manifest signature",
                "approval signatures bind to the action digest",
            ],
            "does_not_prove": [
                "software correctness (see the test suite and conformance suite)",
                "that signing keys belong to distinct people (R3 attestation)",
                "that a tool server described its schema truthfully at call time",
            ],
        },
    }

    if pack_signer is not None:
        bundle["pack_signature"] = pack_signer.sign(canonical(bundle))
    return bundle


# ---------------------------------------------------------------------------
# Verification
# ---------------------------------------------------------------------------

@dataclass
class EvidenceReport:
    ok: bool = True
    checks: list[dict] = field(default_factory=list)

    def add(self, name: str, passed: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "passed": bool(passed), "detail": detail})
        if not passed:
            self.ok = False

    def render(self) -> str:
        lines = []
        for c in self.checks:
            mark = "PASS" if c["passed"] else "FAIL"
            line = f"[{mark}] {c['check']}"
            if c["detail"]:
                line += f" — {c['detail']}"
            lines.append(line)
        lines.append("")
        lines.append("EVIDENCE VERIFIED" if self.ok else "EVIDENCE FAILED VERIFICATION")
        return "\n".join(lines)


def _load_manifest_verifier(text: str):
    """Build a manifest verifier from key text.

    Accepted forms:
      ed25519pub:<64 hex>  public key (preferred for auditors)
      ed25519:<64 hex>     private seed, derives the public key
      anything else        HMAC-SHA256 secret
    """
    text = text.strip()
    if text.startswith("ed25519pub:"):
        try:
            from lokahi_consent import Ed25519Verifier
        except ImportError as exc:  # pragma: no cover
            raise ValueError("Ed25519 verification needs the 'cryptography' package") from exc
        return Ed25519Verifier.from_public_bytes(bytes.fromhex(text[len("ed25519pub:"):]))
    if text.startswith("ed25519:"):
        try:
            from lokahi_consent import Ed25519Signer
        except ImportError as exc:  # pragma: no cover
            raise ValueError("Ed25519 verification needs the 'cryptography' package") from exc
        return Ed25519Signer.from_private_bytes(bytes.fromhex(text[len("ed25519:"):]))
    return Signer(text.encode("utf-8"))


def verify_evidence(
    bundle: dict,
    *,
    manifest_key: Optional[str] = None,
    validators: Optional[dict[str, str]] = None,
    pack_key: Optional[str] = None,
) -> EvidenceReport:
    """Verify an evidence bundle offline.

    Parameters
    ----------
    bundle: the pack as loaded from JSON.
    manifest_key: key text for the manifest signature (see `_load_manifest_verifier`).
    validators: optional map of operator id -> Ed25519 public key hex. When
        supplied, every included approval is checked.
    pack_key: optional key text for the pack signature.
    """
    report = EvidenceReport()

    if not isinstance(bundle, dict) or bundle.get("format") != EVIDENCE_FORMAT:
        report.add("format", False, f"expected {EVIDENCE_FORMAT}")
        return report
    report.add("format", True)

    entry = bundle.get("decision") or {}
    chain_raw = bundle.get("chain")
    chain = chain_raw if isinstance(chain_raw, dict) else {}

    # 1. Entry integrity.
    try:
        recomputed = _entry_hash(entry)
        report.add(
            "decision hash",
            recomputed == entry.get("hash"),
            f"stored {str(entry.get('hash'))[:12]} recomputed {recomputed[:12]}",
        )
    except Exception as exc:  # noqa: BLE001
        report.add("decision hash", False, str(exc))
        return report

    # 2. Chain link.
    if chain_raw is not None and not isinstance(chain_raw, dict):
        report.add("chain link", False, "chain must be an object")
        prev_entry = None
        chain_invalid = True
    else:
        prev_entry = chain.get("prev_entry")
        chain_invalid = False
    if chain_invalid:
        pass
    elif prev_entry is not None:
        try:
            prev_ok = _entry_hash(prev_entry) == prev_entry.get("hash")
            linked = entry.get("prev") == prev_entry.get("hash")
            report.add(
                "chain link",
                bool(prev_ok and linked),
                "previous entry intact and referenced by this entry"
                if prev_ok and linked
                else "previous entry does not match the recorded prev hash",
            )
        except Exception as exc:  # noqa: BLE001
            report.add("chain link", False, str(exc))
    else:
        is_genesis = entry.get("seq") == 0 and entry.get("prev") == GENESIS
        report.add(
            "chain link",
            bool(is_genesis),
            "genesis entry (no previous record in pack)"
            if is_genesis
            else "non-genesis entry has no previous record in pack",
        )

    # 3. Manifest signature.
    if manifest_key is None:
        report.add("manifest signature", False, "no manifest key supplied")
    else:
        try:
            verifier = _load_manifest_verifier(manifest_key)
            m = dict(bundle.get("manifest") or {})
            signature = m.pop("signature", "")
            m.pop("signature_algorithm", None)
            if not signature:
                report.add("manifest signature", False, "manifest carries no signature")
            else:
                report.add(
                    "manifest signature",
                    bool(verifier.verify(canonical(m), signature)),
                )
        except Exception as exc:  # noqa: BLE001
            report.add("manifest signature", False, str(exc))

    # 4. Approvals bind to the action digest.
    approvals_raw = bundle.get("approvals")
    approvals = approvals_raw if isinstance(approvals_raw, list) else []
    digest = bundle.get("action_digest")
    if approvals_raw is not None and not isinstance(approvals_raw, list):
        report.add("approval binding", False, "approvals must be a list")
    elif approvals:
        if not digest:
            report.add("approval binding", False, "approvals present but no action digest")
        else:
            mismatched = [
                a.get("operator", "?") if isinstance(a, dict) else f"approval[{index}]"
                for index, a in enumerate(approvals)
                if not isinstance(a, dict) or a.get("action_digest") != digest
            ]
            report.add(
                "approval binding",
                not mismatched,
                f"{len(approvals)} approval(s) name this digest"
                if not mismatched
                else f"approvals name a different digest: {mismatched}",
            )

        if validators:
            bad = []
            for index, a in enumerate(approvals):
                if not isinstance(a, dict):
                    bad.append(f"approval[{index}]: not an object")
                    continue
                operator = a.get("operator", "")
                pub = validators.get(operator)
                if not pub:
                    bad.append(f"{operator}: no key")
                    continue
                try:
                    from lokahi_consent import Ed25519Verifier

                    verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(pub))
                    body = {k: a.get(k, "") for k in Approval.FIELDS}
                    if not verifier.verify(canonical(body), a.get("signature", "")):
                        bad.append(f"{operator}: bad signature")
                except Exception as exc:  # noqa: BLE001
                    bad.append(f"{operator}: {type(exc).__name__}")
            report.add(
                "approval signatures",
                not bad,
                f"{len(approvals)} signature(s) verified" if not bad else "; ".join(bad),
            )
    else:
        report.add("approval binding", True, "no approvals in pack (fast-path decision)")

    # 4b. Fields the pack repeats must agree with the record they repeat.
    #
    # These copies sit outside the entry hash, so tampering one used to verify: the
    # tamper harness changed `chain.prev_hash`, `chain.seq`, `node` and the
    # top-level `action_digest`, and every one of them passed. A copy that can
    # disagree with its source is a second, unsigned version of the record — and it
    # is the version an auditor reading the pack top-down would believe.
    decision = bundle.get("decision") if isinstance(bundle.get("decision"), dict) else {}
    chain = chain_raw if isinstance(chain_raw, dict) else {}
    mismatches = []
    if bundle.get("node") != decision.get("node"):
        mismatches.append(f"node {bundle.get('node')!r} != decision.node {decision.get('node')!r}")
    if chain.get("seq") != decision.get("seq"):
        mismatches.append(f"chain.seq {chain.get('seq')!r} != decision.seq {decision.get('seq')!r}")
    if chain.get("prev_hash") != decision.get("prev"):
        mismatches.append("chain.prev_hash != decision.prev")
    entry_digest = decision.get("action_digest")
    if entry_digest is not None and bundle.get("action_digest") != entry_digest:
        mismatches.append("action_digest != decision.action_digest")
    report.add(
        "field consistency",
        not mismatches,
        "; ".join(mismatches) if mismatches else "repeated fields agree with the record",
    )

    # 5. Pack signature.
    if pack_key is not None:
        try:
            signature = bundle.get("pack_signature", "")
            body = {k: v for k, v in bundle.items() if k != "pack_signature"}
            verifier = _load_manifest_verifier(pack_key)
            report.add("pack signature", bool(verifier.verify(canonical(body), signature)))
        except Exception as exc:  # noqa: BLE001
            report.add("pack signature", False, str(exc))
    else:
        # Say what is not covered. `created_at` and `claims` are new information, not
        # repeats, so no check can derive them; only a pack signature covers them.
        report.add(
            "pack coverage",
            True,
            "no pack key supplied: created_at and claims are outside every check "
            "(pass pack_key= to cover the whole bundle with a signature)",
        )

    return report


# ---------------------------------------------------------------------------
# Range packs (T-314): one bundle for ledger seq A..B
# ---------------------------------------------------------------------------
#
# A range pack carries the entry slice plus its anchor (the entry just
# before the range, proving the link into the prior chain), one signed
# manifest with its policy_sha256 fingerprint, and approvals grouped by
# action digest. Verification deliberately does not re-implement the v1
# checks: for each entry it builds the v1 bundle for that single decision
# (from anchor + slice) and runs verify_evidence on it, aggregating the
# sub-checks. Range semantics are therefore exactly the per-decision
# semantics, applied N times, plus range-level completeness, policy-digest,
# approval-scoping and pack-signature checks.
#
# A range pack covers one manifest. Ledger entries do not record which
# manifest version decided them (the action digest binds one decision's
# manifest, approvals aside), so pretending a mixed-manifest range could be
# verified per entry would be inventing a binding that is not there.

def policy_sha256(manifest: Manifest) -> str:
    """SHA-256 fingerprint of the manifest's signed policy content.

    Computed over `manifest.to_dict()` — the same canonical bytes the
    manifest signature covers (the signature field itself is excluded) — so
    an auditor who holds the manifest key can bind the pack to exactly the
    policy that was signed.
    """
    return digest(CANON_PY, manifest.to_dict())


def _group_approvals_by_digest(approvals: Optional[Iterable[Any]]) -> dict[str, list[dict]]:
    grouped: dict[str, list[dict]] = {}
    for approval in approvals or []:
        record = approval.to_dict() if isinstance(approval, Approval) else dict(approval)
        grouped.setdefault(str(record.get("action_digest", "")), []).append(record)
    return grouped


def build_range_evidence(
    entries: list[dict],
    manifest: Manifest,
    from_seq: int,
    to_seq: int,
    *,
    approvals: Optional[Iterable[Any]] = None,
    pack_signer: Optional[Signer] = None,
    created_at: Optional[float] = None,
) -> dict:
    """Assemble a range pack for ledger seq `from_seq`..`to_seq` inclusive.

    Read-only over the input: entries and approvals are deep-copied into the
    pack, and the caller's list is never mutated or reordered. Structure is
    validated (every seq in range present, chain links consecutive, the
    anchor entry supplied when the range does not start at genesis, one
    node throughout); entry *hashes* are not recomputed here — that is
    verification's job, so a pack built from a tampered ledger fails
    `verify_range_evidence` instead of being silently blessed at build.
    """
    lo, hi = int(from_seq), int(to_seq)
    if lo < 0 or hi < lo:
        raise ValueError(f"invalid range {lo}..{hi}: need 0 <= from_seq <= to_seq")

    by_seq: dict[int, dict] = {}
    for entry in entries:
        try:
            seq_key = int(entry.get("seq"))  # type: ignore[arg-type]
        except (TypeError, ValueError) as exc:
            raise ValueError(f"ledger entry has an unreadable seq: {entry.get('seq')!r}") from exc
        by_seq[seq_key] = entry

    missing = [s for s in range(lo, hi + 1) if s not in by_seq]
    if missing:
        raise ValueError(f"ledger entries missing for seq {missing[0]}..{missing[-1]} in range {lo}..{hi}")
    if lo > 0 and (lo - 1) not in by_seq:
        raise ValueError(
            f"range starts at seq {lo} but the preceding entry seq {lo - 1} was not supplied; "
            "the anchor entry is required to prove the link into the prior chain"
        )

    anchor = copy.deepcopy(by_seq[lo - 1]) if lo > 0 else None
    selected = [copy.deepcopy(by_seq[s]) for s in range(lo, hi + 1)]

    nodes = {e.get("node") for e in selected}
    if len(nodes) > 1:
        raise ValueError(f"range {lo}..{hi} spans multiple nodes {sorted(str(n) for n in nodes)}; "
                         "export one node's ledger at a time")
    prev_hash = anchor.get("hash") if anchor else GENESIS
    for entry in selected:
        if entry.get("prev") != prev_hash:
            raise ValueError(f"ledger entries do not link at seq {entry.get('seq')}")
        prev_hash = entry.get("hash")

    manifest_dict = manifest.to_dict()
    if manifest.signature:
        manifest_dict["signature"] = manifest.signature

    bundle: dict[str, Any] = {
        "format": RANGE_FORMAT,
        "created_at": int(created_at if created_at is not None else time.time()),
        "node": selected[0].get("node", manifest.node),
        "range": {"from_seq": lo, "to_seq": hi, "count": hi - lo + 1},
        "anchor": anchor,
        "entries": selected,
        "manifest": manifest_dict,
        "policy_sha256": policy_sha256(manifest),
        "approvals": _group_approvals_by_digest(approvals),
        "claims": {
            "proves": [
                "every entry in the range is intact and hash-linked to its predecessor",
                "the range links to the chain before it (anchor entry) or starts at genesis",
                "the manifest is the one that was signed (policy_sha256 binds its content)",
                "approval signatures bind to the action digests of entries in the range",
                "the pack itself was not edited (when pack-signature checked)",
            ],
            "does_not_prove": [
                "software correctness (see the test suite and conformance suite)",
                "that signing keys belong to distinct people (R3 attestation)",
                "that a tool server described its schema truthfully at call time",
                "anything about entries outside the exported range, beyond the anchor link",
                "that the source ledger file was not truncated below from_seq (anchor the tail with a signed checkpoint — see lokahi_checkpoint.py — stored outside the ledger directory)",
            ],
        },
    }
    if pack_signer is not None:
        bundle["pack_signature"] = pack_signer.sign(canonical(bundle))
    return bundle


_AGGREGATED_CHECKS = (
    "decision hash",
    "chain link",
    "manifest signature",
    "approval binding",
    "approval signatures",
    "field consistency",
)


def verify_range_evidence(
    bundle: dict,
    *,
    manifest_key: Optional[str] = None,
    validators: Optional[dict[str, str]] = None,
    pack_key: Optional[str] = None,
) -> EvidenceReport:
    """Verify a range pack offline, reusing the per-decision v1 checks.

    For each entry a v1 bundle is rebuilt from anchor + slice and run
    through `verify_evidence`; the named sub-checks are aggregated across
    the range (a name passes only if it passes for every entry). Range-level
    checks cover completeness/consecutiveness, the anchor link, the policy
    digest, approval scoping (no approval may name a digest outside the
    range) and the pack signature.
    """
    report = EvidenceReport()

    if not isinstance(bundle, dict) or bundle.get("format") != RANGE_FORMAT:
        report.add("format", False, f"expected {RANGE_FORMAT}")
        return report
    report.add("format", True)

    rng = bundle.get("range") or {}
    entries = bundle.get("entries")
    anchor = bundle.get("anchor")
    try:
        lo, hi = int(rng.get("from_seq")), int(rng.get("to_seq"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        lo = hi = -1
    seqs = [e.get("seq") for e in entries] if isinstance(entries, list) else []
    completeness_ok = (
        isinstance(entries, list)
        and bool(entries)
        and lo >= 0
        and hi >= lo
        and rng.get("count") == hi - lo + 1
        and seqs == list(range(lo, hi + 1))
    )
    anchor_ok = True
    anchor_detail = ""
    if completeness_ok:
        if lo == 0:
            anchor_ok = anchor is None and entries[0].get("prev") == GENESIS
            anchor_detail = "genesis start" if anchor_ok else "range claims genesis but carries an anchor or wrong prev"
        else:
            try:
                anchor_ok = (
                    isinstance(anchor, dict)
                    and anchor.get("seq") == lo - 1
                    and _entry_hash(anchor) == anchor.get("hash")
                    and entries[0].get("prev") == anchor.get("hash")
                )
            except Exception as exc:  # noqa: BLE001
                anchor_ok = False
                anchor_detail = str(exc)
            if anchor_ok:
                anchor_detail = "anchor entry intact and referenced by the first entry"
    report.add(
        "range completeness",
        bool(completeness_ok and anchor_ok),
        anchor_detail or "entries are not the consecutive range claimed",
    )
    if not completeness_ok:
        return report

    manifest_obj: Optional[Manifest] = None
    try:
        manifest_obj = Manifest.from_dict(dict(bundle.get("manifest") or {}))
    except Exception as exc:  # noqa: BLE001 - an unreadable manifest fails closed below
        report.add("policy digest", False, f"manifest unreadable: {exc}")
        report.add("manifest signature", False, "manifest unreadable")
    if manifest_obj is not None:
        recomputed = policy_sha256(manifest_obj)
        report.add(
            "policy digest",
            recomputed == bundle.get("policy_sha256"),
            f"stored {str(bundle.get('policy_sha256'))[:12]} recomputed {recomputed[:12]}",
        )

    grouped = bundle.get("approvals")
    if grouped is None:
        grouped = {}
    if not isinstance(grouped, dict):
        report.add("approvals scoped", False, "approvals is not a digest-keyed object")
        grouped = {}
    entry_digests = {e.get("action_digest") for e in entries if e.get("action_digest")}
    orphans = sorted(str(d) for d in grouped if d not in entry_digests)
    report.add(
        "approvals scoped",
        not orphans,
        "every approval names an action digest inside the range"
        if not orphans
        else f"approvals name digests outside the range: {orphans}",
    )

    if manifest_obj is not None:
        verify_entries = ([anchor] if isinstance(anchor, dict) else []) + list(entries)
        aggregated: dict[str, list[int]] = {}
        seen: set[str] = set()
        for entry in entries:
            seq = entry.get("seq")
            try:
                synthetic = build_evidence(
                    verify_entries,
                    int(seq),
                    manifest_obj,
                    approvals=grouped.get(entry.get("action_digest"), []),
                    action_digest=entry.get("action_digest"),
                )
                sub = verify_evidence(
                    synthetic,
                    manifest_key=manifest_key,
                    validators=validators,
                    pack_key=None,
                )
            except Exception as exc:  # noqa: BLE001 - a broken entry fails its checks, not the run
                report.add("entry verification", False, f"seq {seq}: {type(exc).__name__}: {exc}")
                continue
            for check in sub.checks:
                name = check["check"]
                if name not in _AGGREGATED_CHECKS:
                    continue
                seen.add(name)
                if not check["passed"]:
                    aggregated.setdefault(name, []).append(int(seq))
        for name in _AGGREGATED_CHECKS:
            if name in seen:
                failed_at = aggregated.get(name, [])
                report.add(
                    name,
                    not failed_at,
                    "all entries pass" if not failed_at else f"fails at seq {failed_at}",
                )

    # Pack signature over the whole range bundle (same pattern as v1).
    if pack_key is not None:
        try:
            signature = bundle.get("pack_signature", "")
            body = {k: v for k, v in bundle.items() if k != "pack_signature"}
            verifier = _load_manifest_verifier(pack_key)
            report.add("pack signature", bool(verifier.verify(canonical(body), signature)))
        except Exception as exc:  # noqa: BLE001
            report.add("pack signature", False, str(exc))
    else:
        report.add(
            "pack coverage",
            True,
            "no pack key supplied: created_at and claims are outside every check "
            "(pass pack_key= to cover the whole bundle with a signature)",
        )
    return report


# ---------------------------------------------------------------------------
# Regulator tables (T-314): templates as data, rows traced to seq/hash
# ---------------------------------------------------------------------------
#
# Column sources in the template JSON ("source" per column):
#   $seq, $hash, $prev        entry fields
#   $ts_iso                   entry timestamp rendered as UTC ISO 8601
#   $policy_sha256            the pack's policy fingerprint
#   $missing                  the template's localized "not recorded" marker
#   $approval_count           approvals in the pack for this entry's digest
#   entry:<dotted.path>       a path into the ledger entry ("entry:tool")
# A path that is absent renders the missing marker; a present null renders
# empty. Static sections (NIS2 measures) carry localized rows in the
# template itself and trace to the pack range as a whole.

def load_regulator_templates(template_dir: Optional[Any] = None) -> dict[str, dict]:
    """Load every regulator template JSON from `template_dir` (default: the
    `evidence_templates` directory beside this module)."""
    directory = Path(template_dir) if template_dir is not None else TEMPLATES_DIR
    templates: dict[str, dict] = {}
    for path in sorted(directory.glob("*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ValueError(f"cannot read regulator template {path}: {exc}") from exc
        templates[str(data.get("id", path.stem))] = data
    if not templates:
        raise ValueError(f"no regulator templates found in {directory}")
    return templates


def _localized(mapping: Any, locale: str, fallback: str = "") -> str:
    if isinstance(mapping, dict):
        value = mapping.get(locale)
        if value is None:
            value = mapping.get("en")
        if value is not None:
            return str(value)
    return fallback


def _cell_text(value: Any, missing_text: str) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        return ", ".join(_cell_text(item, missing_text) for item in value)
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    return str(value)


def _resolve_cell(
    source: str,
    entry: dict,
    bundle: dict,
    approvals_by_digest: dict,
    missing_text: str,
) -> str:
    if source == "$seq":
        return _cell_text(entry.get("seq"), missing_text)
    if source == "$hash":
        return _cell_text(entry.get("hash"), missing_text)
    if source == "$prev":
        return _cell_text(entry.get("prev"), missing_text)
    if source == "$ts_iso":
        ts = entry.get("ts")
        if isinstance(ts, bool) or not isinstance(ts, (int, float)):
            return missing_text
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if source == "$policy_sha256":
        return _cell_text(bundle.get("policy_sha256"), missing_text)
    if source == "$missing":
        return missing_text
    if source == "$approval_count":
        return str(len(approvals_by_digest.get(entry.get("action_digest"), []) or []))
    if source.startswith("entry:"):
        value: Any = entry
        for part in source[len("entry:"):].split("."):
            if not isinstance(value, dict) or part not in value:
                return missing_text
            value = value[part]
        return _cell_text(value, missing_text)
    raise ValueError(f"unknown regulator template source: {source!r}")


def render_regulator_tables(
    bundle: dict,
    locale: str = "en",
    *,
    template_id: Optional[str] = None,
    templates: Optional[dict[str, dict]] = None,
) -> dict:
    """Render regulator tables for a range pack in one locale (en/de/fr).

    Every entries-section row is derived from one ledger entry and carries
    its seq and hash, so each row traces back to the hash chain. Fields the
    ledger does not record render the template's localized missing marker
    rather than an invented value.
    """
    locale = str(locale).strip().lower()
    if not locale:
        raise ValueError("locale must be a non-empty string (en, de, fr)")
    templates = templates if templates is not None else load_regulator_templates()
    if template_id is not None and template_id not in templates:
        raise ValueError(f"unknown regulator template {template_id!r}; available: {sorted(templates)}")
    available_locales: set[str] = set()
    for template in templates.values():
        available_locales.update((template.get("missing") or {}).keys())
    if available_locales and locale not in available_locales:
        raise ValueError(f"no {locale!r} localization in regulator templates; available: {sorted(available_locales)}")

    entries = bundle.get("entries")
    if not isinstance(entries, list):
        raise ValueError("range bundle has no entries list to render")
    approvals_by_digest = bundle.get("approvals") if isinstance(bundle.get("approvals"), dict) else {}
    rng = bundle.get("range") or {}
    range_ref = {
        "from_seq": rng.get("from_seq"),
        "to_seq": rng.get("to_seq"),
        "head_hash": entries[-1].get("hash") if entries else None,
        "policy_sha256": bundle.get("policy_sha256"),
    }

    tables: list[dict] = []
    notes: dict[str, list[str]] = {}
    for tid in sorted(templates):
        if template_id is not None and tid != template_id:
            continue
        template = templates[tid]
        missing_text = _localized(template.get("missing"), locale)
        if not missing_text and locale != "en":
            raise ValueError(f"template {tid!r} has no {locale!r} localization")
        notes[tid] = [str(n) for n in (template.get("notes") or {}).get(locale, (template.get("notes") or {}).get("en", []))]
        for section in template.get("sections") or []:
            title = _localized(section.get("title"), locale, str(section.get("id", "")))
            kind = section.get("kind")
            if kind == "entries":
                columns = section.get("columns") or []
                headers = [_localized(c.get("label"), locale, str(c.get("key", ""))) for c in columns]
                rows = [
                    [_resolve_cell(str(c.get("source", "")), entry, bundle, approvals_by_digest, missing_text)
                     for c in columns]
                    for entry in entries
                ]
                tables.append({
                    "template": tid,
                    "section": section.get("id"),
                    "title": title,
                    "headers": headers,
                    "rows": rows,
                })
            elif kind == "static":
                headers = (section.get("headers") or {}).get(locale) or (section.get("headers") or {}).get("en") or []
                raw_rows = (section.get("rows") or {}).get(locale) or (section.get("rows") or {}).get("en") or []
                if len(headers) != 2:
                    raise ValueError(f"static section {section.get('id')!r} in template {tid!r} needs exactly 2 headers")
                rows = []
                for raw in raw_rows:
                    label = str(raw.get("measure", ""))
                    row_id = str(raw.get("id", "")).strip()
                    rows.append([f"({row_id}) {label}" if row_id else label, str(raw.get("evidence", ""))])
                tables.append({
                    "template": tid,
                    "section": section.get("id"),
                    "title": title,
                    "headers": [str(h) for h in headers],
                    "rows": rows,
                    "trace": range_ref,
                })
            else:
                raise ValueError(f"unknown section kind {kind!r} in template {tid!r}")

    return {
        "format": REGULATOR_FORMAT,
        "locale": locale,
        "generated_from": {
            "range": {"from_seq": rng.get("from_seq"), "to_seq": rng.get("to_seq"), "count": rng.get("count")},
            "policy_sha256": bundle.get("policy_sha256"),
            "node": bundle.get("node"),
        },
        "tables": tables,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# ZIP export (T-314): bundle + regulator tables + signed manifest-of-files
# ---------------------------------------------------------------------------

def _json_bytes(obj: Any) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def write_range_zip(
    bundle: dict,
    out_path: Any,
    *,
    pack_signer: Optional[Signer] = None,
    locales: Iterable[str] = ("en", "de", "fr"),
    templates: Optional[dict[str, dict]] = None,
) -> dict:
    """Write a range pack as a ZIP bundle and return its manifest-of-files.

    Files: `pack.json` (the range bundle), `entries.jsonl`, `manifest.json`,
    `approvals.json`, one `regulator/<template>.<locale>.json` per template
    and locale, and `MANIFEST.json` last — per-file SHA-256 + size for every
    other file, range and policy digest, and (when `pack_signer` is given)
    a signature over the manifest body. Entry timestamps are pinned to the
    ZIP epoch so re-exporting the same bundle is byte-reproducible.
    """
    templates = templates if templates is not None else load_regulator_templates()
    files: dict[str, bytes] = {
        "pack.json": _json_bytes(bundle),
        "entries.jsonl": "".join(
            json.dumps(e, sort_keys=True, ensure_ascii=False) + "\n" for e in bundle.get("entries") or []
        ).encode("utf-8"),
        "manifest.json": _json_bytes(bundle.get("manifest") or {}),
        "approvals.json": _json_bytes({"by_action_digest": bundle.get("approvals") or {}}),
    }
    for locale in locales:
        rendered = render_regulator_tables(bundle, locale, templates=templates)
        for tid in sorted(templates):
            sub = {
                "format": REGULATOR_FORMAT,
                "locale": rendered["locale"],
                "template": tid,
                "regulation": _localized(templates[tid].get("regulation"), rendered["locale"]),
                "generated_from": rendered["generated_from"],
                "tables": [t for t in rendered["tables"] if t.get("template") == tid],
                "notes": rendered["notes"].get(tid, []),
            }
            files[f"regulator/{tid}.{rendered['locale']}.json"] = _json_bytes(sub)

    manifest_body: dict[str, Any] = {
        "format": ZIP_MANIFEST_FORMAT,
        "created_at": bundle.get("created_at"),
        "node": bundle.get("node"),
        "range": bundle.get("range"),
        "policy_sha256": bundle.get("policy_sha256"),
        "pack_format": bundle.get("format"),
        "files": [
            {"path": path, "sha256": hashlib.sha256(files[path]).hexdigest(), "bytes": len(files[path])}
            for path in sorted(files)
        ],
    }
    if pack_signer is not None:
        manifest_body["signature"] = pack_signer.sign(canonical(manifest_body))
    files["MANIFEST.json"] = _json_bytes(manifest_body)

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(files):
            if path == "MANIFEST.json":
                continue
            info = zipfile.ZipInfo(path, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, files[path])
        info = zipfile.ZipInfo("MANIFEST.json", date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        archive.writestr(info, files["MANIFEST.json"])
    return manifest_body


def verify_range_zip(
    path: Any,
    *,
    manifest_key: Optional[str] = None,
    validators: Optional[dict[str, str]] = None,
    pack_key: Optional[str] = None,
) -> EvidenceReport:
    """Verify a ZIP evidence bundle offline.

    Checks the manifest-of-files against the archive bytes (exact contents,
    per-file SHA-256), its consistency with the pack inside, then the pack
    itself via `verify_range_evidence`, and the MANIFEST.json signature
    when a pack key is supplied.
    """
    report = EvidenceReport()
    try:
        archive = zipfile.ZipFile(path)
    except (OSError, zipfile.BadZipFile) as exc:
        report.add("zip archive", False, str(exc))
        return report

    with archive:
        names = [n for n in archive.namelist() if not n.endswith("/")]
        if "MANIFEST.json" not in names:
            report.add("zip manifest", False, "no MANIFEST.json in archive")
            return report
        try:
            manifest_body = json.loads(archive.read("MANIFEST.json").decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            report.add("zip manifest", False, f"MANIFEST.json unreadable: {exc}")
            return report
        report.add(
            "zip manifest",
            isinstance(manifest_body, dict) and manifest_body.get("format") == ZIP_MANIFEST_FORMAT,
            f"expected {ZIP_MANIFEST_FORMAT}",
        )
        if not isinstance(manifest_body, dict):
            return report

        listed = {
            str(f.get("path")): f
            for f in (manifest_body.get("files") or [])
            if isinstance(f, dict) and f.get("path")
        }
        actual = set(names) - {"MANIFEST.json"}
        contents_ok = set(listed) == actual
        report.add(
            "zip contents",
            contents_ok,
            "archive contents match manifest-of-files"
            if contents_ok
            else f"missing={sorted(set(listed) - actual)} unlisted={sorted(actual - set(listed))}",
        )
        hash_failures: list[str] = []
        for path_name, meta in sorted(listed.items()):
            if path_name not in actual:
                continue
            data = archive.read(path_name)
            if hashlib.sha256(data).hexdigest() != meta.get("sha256") or len(data) != meta.get("bytes"):
                hash_failures.append(path_name)
        report.add(
            "file hashes",
            not hash_failures,
            "all listed files match their SHA-256 and size"
            if not hash_failures
            else f"mismatch: {hash_failures}",
        )

        try:
            bundle = json.loads(archive.read("pack.json").decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            report.add("range pack", False, f"pack.json unreadable: {exc}")
            return report
        report.add(
            "zip manifest consistency",
            manifest_body.get("range") == bundle.get("range")
            and manifest_body.get("policy_sha256") == bundle.get("policy_sha256")
            and manifest_body.get("pack_format") == bundle.get("format"),
            "manifest-of-files describes the pack inside the archive",
        )
        sub = verify_range_evidence(
            bundle, manifest_key=manifest_key, validators=validators, pack_key=pack_key
        )
        for check in sub.checks:
            report.add(check["check"], check["passed"], check["detail"])

        signature = manifest_body.get("signature", "")
        if signature:
            if pack_key is not None:
                try:
                    body = {k: v for k, v in manifest_body.items() if k != "signature"}
                    verifier = _load_manifest_verifier(pack_key)
                    report.add("zip manifest signature", bool(verifier.verify(canonical(body), signature)))
                except Exception as exc:  # noqa: BLE001
                    report.add("zip manifest signature", False, str(exc))
            else:
                report.add(
                    "zip manifest coverage",
                    True,
                    "MANIFEST.json signature present but no pack key supplied",
                )
        elif pack_key is not None:
            report.add("zip manifest signature", False, "MANIFEST.json carries no signature")
    return report


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _read_jsonl(path: str) -> list[dict]:
    entries = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries


def main(argv: Optional[list[str]] = None) -> int:
    import argparse
    import os
    import sys

    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)

    from lokahi_sign import _load_signer

    p = argparse.ArgumentParser(description="Lokahi auditor evidence packs")
    sub = p.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="Build a pack for one ledger entry")
    b.add_argument("--ledger", required=True, help="Ledger JSONL file")
    b.add_argument("--seq", required=True, type=int)
    b.add_argument("--manifest", required=True, help="Signed manifest JSON")
    b.add_argument("--out", required=True)
    b.add_argument("--approvals", help="Approvals JSONL file (optional)")
    b.add_argument("--sign-key", help="Key to sign the pack itself (optional)")

    def _add_range_args(parser, *, out_help: str) -> None:
        parser.add_argument("--ledger", required=True, help="Ledger JSONL file")
        parser.add_argument("--from-seq", required=True, type=int, dest="from_seq")
        parser.add_argument("--to-seq", required=True, type=int, dest="to_seq")
        parser.add_argument("--manifest", required=True, help="Signed manifest JSON")
        parser.add_argument("--out", required=True, help=out_help)
        parser.add_argument("--approvals", help="Approvals JSONL file (optional)")
        parser.add_argument("--sign-key", help="Key to sign the pack itself (optional)")

    br = sub.add_parser("build-range", help="Build a range pack for ledger seq A..B")
    _add_range_args(br, out_help="Range pack JSON output")

    ex = sub.add_parser(
        "export",
        help="Export a range pack as a ZIP bundle (pack, entries, manifest-of-files, regulator tables)",
    )
    _add_range_args(ex, out_help="ZIP bundle output")
    ex.add_argument("--locales", default="en,de,fr", help="Comma-separated regulator-table locales")

    def _add_verify_args(parser) -> None:
        parser.add_argument("pack")
        parser.add_argument("--manifest-key", help="Key text or file for the manifest signature")
        parser.add_argument("--manifest-key-file", help="File containing the manifest key text")
        parser.add_argument("--validators", help="JSON: {operator: ed25519 public key hex}")
        parser.add_argument("--pack-key", help="Key text or file for the pack signature")
        parser.add_argument("--pack-key-file")
        parser.add_argument("--json", dest="json_output", action="store_true",
                            help="Print the report as one JSON object")

    v = sub.add_parser("verify", help="Verify a pack offline")
    _add_verify_args(v)

    vr = sub.add_parser("verify-range", help="Verify a range pack offline")
    _add_verify_args(vr)

    vz = sub.add_parser("verify-zip", help="Verify a ZIP evidence bundle offline")
    _add_verify_args(vz)

    try:
        a = p.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    def _report_exit(report) -> int:
        # Verify verdicts (Wave 5A-1): 0 = ok, 1 = a check failed.
        # Load failures are handled by callers (2 inconclusive for an
        # unreadable pack, 3 for unreadable caller-supplied key files).
        if getattr(a, "json_output", False):
            print(json.dumps({"ok": report.ok, "checks": report.checks},
                             indent=2, sort_keys=True))
        else:
            print(report.render())
        return 0 if report.ok else 1

    def _key_value(inline: Optional[str], path: Optional[str]) -> Optional[str]:
        if path:
            with open(path, encoding="ascii") as f:
                return f.read().strip()
        return inline

    def _load_inputs():
        entries = _read_jsonl(a.ledger)
        with open(a.manifest, encoding="utf-8") as f:
            manifest = Manifest.from_dict(json.load(f))
        approvals = []
        if a.approvals and os.path.exists(a.approvals):
            approvals = [Approval.from_dict(d) for d in _read_jsonl(a.approvals)]
        pack_signer = _load_signer(a.sign_key) if a.sign_key else None
        return entries, manifest, approvals, pack_signer

    if a.command == "build":
        entries, manifest, approvals, pack_signer = _load_inputs()
        bundle = build_evidence(
            entries, a.seq, manifest, approvals=approvals, pack_signer=pack_signer
        )
        with open(a.out, "w", encoding="utf-8") as f:
            json.dump(bundle, f, indent=2, sort_keys=True)
            f.write("\n")
        print(f"wrote evidence pack for seq {a.seq} -> {a.out}")
        return 0

    if a.command in ("build-range", "export"):
        try:
            entries, manifest, approvals, pack_signer = _load_inputs()
            bundle = build_range_evidence(
                entries, manifest, a.from_seq, a.to_seq,
                approvals=approvals, pack_signer=pack_signer,
            )
            if a.command == "build-range":
                with open(a.out, "w", encoding="utf-8") as f:
                    json.dump(bundle, f, indent=2, sort_keys=True)
                    f.write("\n")
                print(f"wrote range pack seq {a.from_seq}..{a.to_seq} -> {a.out}")
            else:
                locales = [s.strip() for s in str(a.locales).split(",") if s.strip()]
                manifest_body = write_range_zip(
                    bundle, a.out, pack_signer=pack_signer, locales=locales or ["en"]
                )
                print(
                    f"wrote ZIP evidence bundle seq {a.from_seq}..{a.to_seq} "
                    f"({len(manifest_body.get('files') or [])} files) -> {a.out}"
                )
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0

    if a.command in ("verify-range", "verify-zip"):
        try:
            validators = None
            if a.validators:
                with open(a.validators, encoding="utf-8") as f:
                    validators = json.load(f)
            key_kwargs = dict(
                manifest_key=_key_value(a.manifest_key, a.manifest_key_file),
                validators=validators,
                pack_key=_key_value(a.pack_key, a.pack_key_file),
            )
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            # Caller-supplied key/validators input unreadable: usage/infra.
            print(f"error: {exc}", file=sys.stderr)
            return 3
        if a.command == "verify-range":
            try:
                with open(a.pack, encoding="utf-8") as f:
                    range_bundle = json.load(f)
            except (OSError, ValueError) as exc:
                # No readable pack evidence: inconclusive, not a verdict.
                if a.json_output:
                    print(json.dumps({"ok": False, "error": str(exc)},
                                     indent=2, sort_keys=True))
                else:
                    print(f"error: {exc}", file=sys.stderr)
                return 2
            report = verify_range_evidence(range_bundle, **key_kwargs)
        else:
            report = verify_range_zip(a.pack, **key_kwargs)
        return _report_exit(report)

    try:
        with open(a.pack, encoding="utf-8") as f:
            bundle = json.load(f)
    except (OSError, ValueError) as exc:
        # No readable pack evidence: inconclusive, not a verdict.
        if a.json_output:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        validators = None
        if a.validators:
            with open(a.validators, encoding="utf-8") as f:
                validators = json.load(f)
        key_kwargs = dict(
            manifest_key=_key_value(a.manifest_key, a.manifest_key_file),
            validators=validators,
            pack_key=_key_value(a.pack_key, a.pack_key_file),
        )
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        # Caller-supplied key/validators input unreadable: usage/infra.
        print(f"error: {exc}", file=sys.stderr)
        return 3
    report = verify_evidence(bundle, **key_kwargs)
    return _report_exit(report)


if __name__ == "__main__":
    import sys
    sys.exit(main())
