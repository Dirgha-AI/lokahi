# -*- coding: utf-8 -*-
"""Signed checkpoint anchoring for the Lokahi ledger (T-322, X-GAP-3).

A ledger prefix is a valid chain by itself, so truncating the tail of the
ledger file — deleting the last N entries — verifies cleanly over whatever
remains. That is the one tamper a hash chain cannot see from the inside.
The countermeasure is an anchor kept *outside* the ledger directory: a
small signed checkpoint recording the head sequence and head hash at a
moment in time. Verifying a ledger against a checkpoint then separates
three cases a chain alone cannot:

* **current** — the checkpoint names the ledger's actual tail;
* **stale-but-valid** — the checkpoint names an earlier entry and the chain
  has since grown past it (periodic anchoring always looks like this);
* **truncated / head-mismatch** — the checkpoint names a seq the supplied
  ledger no longer reaches, or reaches with a different hash (entries were
  rewritten and re-hashed, or the tail was cut).

Signing reuses the repo's existing paths: `Signer` (HMAC-SHA256) or the
Ed25519 signer from `lokahi_consent` when the caller supplies one, over
the canonical checkpoint body — the same `sign(canonical(...))` /
verify pattern as manifests, approvals and evidence packs. Verification
keys are read with `lokahi_evidence._load_manifest_verifier`, so the
accepted forms are `ed25519pub:<hex>`, `ed25519:<hex>` and HMAC text.

An unsigned checkpoint still detects truncation against whatever ledger
was present when it was taken, but with no signature anyone can mint a
fresh checkpoint over a truncated ledger — so `verify_checkpoint` says so
explicitly (`checkpoint coverage`) instead of treating "no key supplied"
as pass-with-signature. Store checkpoint files outside the ledger
directory: an anchor the ledger's owner can rewrite together with the
ledger anchors nothing. (The CLI warns when the checkpoint output lands
in the ledger's own directory.)

CLI ``verify`` exit codes (Wave 5A-1 contract): 0 = checkpoint
verified against a signature-checked anchor, 1 = verification failed
(including a truncated/head-mismatched ledger), 2 = inconclusive
(the ledger/checkpoint could not be read, or the checkpoint signature
was not actually verified -- unsigned checkpoint, or signed but no
key supplied -- so trusted completeness was not established),
3 = usage/infra error (bad ``--key-file``, argparse errors).
``verify --json`` prints the report as one JSON object.
"""
from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

from lokahi import CANON_PY, GENESIS, canonical, digest

CHECKPOINT_FORMAT = "lokahi-checkpoint/1"
LEDGER_ALGORITHM = "sha256(canonical-version(entry without hash))"


def _entry_hash(entry: dict) -> str:
    """Recompute an entry's hash exactly as `lokahi_evidence` does."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return digest(int(entry.get("canon", CANON_PY)), body)


def _algorithm_for_signer(signer: Any) -> str:
    try:
        from lokahi_consent import Ed25519Signer

        if isinstance(signer, Ed25519Signer):
            return "ed25519"
    except Exception:  # noqa: BLE001 - cryptography is optional; fall back to the name
        if type(signer).__name__ == "Ed25519Signer":
            return "ed25519"
    return "hmac-sha256"


@dataclass
class CheckpointReport:
    """Verification outcome: checks plus the anchor relationship.

    `status` is one of ``current`` | ``stale`` | ``truncated`` |
    ``head_mismatch`` | ``invalid``. ``stale`` is a passing outcome
    (`ok` is True): periodic checkpoints are normally behind the head.
    """

    ok: bool = True
    checks: list[dict] = field(default_factory=list)
    status: str = "invalid"
    checkpoint_seq: Optional[int] = None
    head_seq: Optional[int] = None
    node: str = ""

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
        if self.ok and self.status == "current":
            lines.append(f"CHECKPOINT VERIFIED (current at seq {self.checkpoint_seq})")
        elif self.ok and self.status == "stale":
            lines.append(
                f"CHECKPOINT VERIFIED TO SEQ {self.checkpoint_seq} (stale: "
                f"chain head is seq {self.head_seq})"
            )
        elif self.status == "truncated":
            lines.append("CHECKPOINT FAILED — LEDGER TRUNCATED")
        elif self.status == "head_mismatch":
            lines.append("CHECKPOINT FAILED — HEAD MISMATCH")
        else:
            lines.append("CHECKPOINT FAILED VERIFICATION")
        return "\n".join(lines)


def build_checkpoint(
    entries: Iterable[dict],
    node: str,
    signer: Optional[Any] = None,
    *,
    ts: Optional[float] = None,
) -> dict:
    """Anchor the head of `entries` (in chain order) in a checkpoint dict.

    The entries are read, never mutated. They must be a whole chain prefix
    (seq 0..n-1 consecutive for one node) — checkpointing a slice as if it
    were a head would anchor a fiction, so that refuses with ValueError.
    Sign with `signer` (a `lokahi.Signer` or `lokahi_consent.Ed25519Signer`)
    to bind the checkpoint; without one the checkpoint is a consistency
    record only (verification says so).
    """
    if not isinstance(node, str) or not node.strip():
        raise ValueError("node must be a non-empty string")
    materialized = list(entries)
    for index, entry in enumerate(materialized):
        if entry.get("seq") != index:
            raise ValueError(
                f"entries are not a whole chain prefix: position {index} carries seq {entry.get('seq')!r}"
            )
        if entry.get("node") not in (None, node):
            raise ValueError(
                f"entry seq {index} belongs to node {entry.get('node')!r}, not {node!r}"
            )
    seq = len(materialized) - 1
    head_hash = materialized[-1].get("hash", GENESIS) if materialized else GENESIS
    body: dict[str, Any] = {
        "format": CHECKPOINT_FORMAT,
        "node": node,
        "seq": seq,
        "head_hash": head_hash,
        "entry_count": len(materialized),
        "ts": int(ts if ts is not None else time.time()),
        "ledger_algorithm": LEDGER_ALGORITHM,
    }
    if signer is not None:
        body["signature_algorithm"] = _algorithm_for_signer(signer)
        body["signature"] = signer.sign(canonical(body))
    return body


def write_checkpoint(checkpoint: dict, path: Any) -> None:
    """Write a checkpoint dict as JSON. Store it outside the ledger dir."""
    with open(path, "w", encoding="utf-8") as f:
        json.dump(checkpoint, f, indent=2, sort_keys=True)
        f.write("\n")


def verify_checkpoint(
    checkpoint: dict,
    entries: Iterable[dict],
    *,
    key: Optional[str] = None,
) -> CheckpointReport:
    """Verify `entries` against a signed (or unsigned) checkpoint.

    `key` is verifier key text in the forms `_load_manifest_verifier`
    accepts. Read-only over both inputs. A checkpoint behind the head is
    reported `stale` (still ok) when the entry it names is intact in the
    supplied chain; a checkpoint naming a seq the chain no longer reaches
    is `truncated`; a named seq whose hash differs is `head_mismatch`.
    """
    report = CheckpointReport()
    materialized = list(entries)

    if not isinstance(checkpoint, dict) or checkpoint.get("format") != CHECKPOINT_FORMAT:
        report.add("format", False, f"expected {CHECKPOINT_FORMAT}")
        return report
    report.add("format", True)
    report.node = str(checkpoint.get("node", ""))
    try:
        checkpoint_seq = int(checkpoint.get("seq"))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        report.add("checkpoint consistency", False, f"unreadable checkpoint seq {checkpoint.get('seq')!r}")
        return report
    report.checkpoint_seq = checkpoint_seq
    head_seq = len(materialized) - 1
    report.head_seq = head_seq

    consistency: list[str] = []
    if checkpoint.get("entry_count") != checkpoint_seq + 1:
        consistency.append(
            f"entry_count {checkpoint.get('entry_count')!r} != seq+1 {checkpoint_seq + 1}"
        )
    if checkpoint_seq < -1:
        consistency.append(f"negative checkpoint seq {checkpoint_seq}")
    if materialized and checkpoint.get("node") != materialized[0].get("node"):
        consistency.append(
            f"checkpoint node {checkpoint.get('node')!r} != ledger node {materialized[0].get('node')!r}"
        )
    report.add(
        "checkpoint consistency",
        not consistency,
        "; ".join(consistency) if consistency else "checkpoint fields agree with each other and the ledger node",
    )

    # Signature over the checkpoint body (same pattern as manifests/packs).
    signature = checkpoint.get("signature", "")
    if signature:
        if key is not None:
            try:
                from lokahi_evidence import _load_manifest_verifier

                # Everything except the signature itself is signed content,
                # signature_algorithm included (unlike manifests, whose
                # signed bytes never carry that field).
                body = {k: v for k, v in checkpoint.items() if k != "signature"}
                verifier = _load_manifest_verifier(key)
                report.add(
                    "checkpoint signature",
                    bool(verifier.verify(canonical(body), signature)),
                )
            except Exception as exc:  # noqa: BLE001
                report.add("checkpoint signature", False, str(exc))
        else:
            report.add(
                "checkpoint coverage",
                True,
                "checkpoint is signed but no key supplied: authenticity not checked "
                "(pass key= to verify the signature)",
            )
    elif key is not None:
        report.add("checkpoint signature", False, "checkpoint carries no signature")
    else:
        report.add(
            "checkpoint coverage",
            True,
            "unsigned checkpoint: head comparison below still detects truncation "
            "against the ledger it was taken from, but anyone could mint one",
        )

    # Recompute the supplied chain: consecutive seqs, hashes, links.
    sequence_ok = all(entry.get("seq") == i for i, entry in enumerate(materialized))
    report.add("chain sequence", sequence_ok, "entries are seq 0..n-1 in order" if sequence_ok else "entries are not consecutive from seq 0 (reordered, holed, or sliced)")
    hashes_ok = True
    links_ok = True
    prev_hash = GENESIS
    hash_fail_at: Optional[int] = None
    link_fail_at: Optional[int] = None
    for index, entry in enumerate(materialized):
        try:
            recomputed = _entry_hash(entry)
        except Exception:  # noqa: BLE001
            recomputed = None
        if recomputed != entry.get("hash"):
            hashes_ok = False
            hash_fail_at = index
        if entry.get("prev") != prev_hash:
            links_ok = False
            link_fail_at = index
        prev_hash = entry.get("hash")
    report.add("entry hashes", hashes_ok, "every entry hash recomputes" if hashes_ok else f"first bad hash at seq {hash_fail_at}")
    report.add("chain link", links_ok, "every entry links to its predecessor" if links_ok else f"first broken link at seq {link_fail_at}")

    # Anchor comparison: what the checkpoint names vs what the chain holds.
    head_hash = materialized[-1].get("hash", GENESIS) if materialized else GENESIS
    named_hash: Optional[str] = None
    if checkpoint_seq < 0:
        named_hash = GENESIS  # the "entry before seq 0" a genesis checkpoint anchors
    elif checkpoint_seq < len(materialized):
        named_hash = materialized[checkpoint_seq].get("hash")
    if checkpoint_seq > head_seq:
        report.status = "truncated"
        report.add(
            "head anchor",
            False,
            f"checkpoint anchors seq {checkpoint_seq} but the ledger tail is seq {head_seq}: "
            f"the last {checkpoint_seq - head_seq} entr{'y is' if checkpoint_seq - head_seq == 1 else 'ies are'} missing (truncation)",
        )
    elif named_hash is not None and named_hash == checkpoint.get("head_hash"):
        if checkpoint_seq == head_seq:
            report.status = "current"
            report.add("head anchor", True, f"checkpoint is the chain tail at seq {checkpoint_seq} (head {str(head_hash)[:12]}…)")
        else:
            report.status = "stale"
            report.add(
                "head anchor",
                True,
                f"checkpoint valid to seq {checkpoint_seq}; chain has advanced to seq {head_seq} (stale, not truncated)",
            )
    else:
        report.status = "head_mismatch"
        report.add(
            "head anchor",
            False,
            f"checkpoint head {str(checkpoint.get('head_hash'))[:12]}… != ledger entry at seq {checkpoint_seq} "
            f"{str(named_hash)[:12]}… (entries rewritten/reordered, or checkpoint forged)",
        )

    if consistency and report.status in ("current", "stale"):
        report.status = "invalid"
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

    here = os.path.dirname(os.path.abspath(__file__))
    if here not in sys.path:
        sys.path.insert(0, here)

    p = argparse.ArgumentParser(description="Lokahi signed ledger checkpoints (T-322)")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("create", help="Create a checkpoint over the current ledger head")
    c.add_argument("--ledger", required=True, help="Ledger JSONL file")
    c.add_argument("--node", required=True, help="Ledger node id the checkpoint anchors")
    c.add_argument("--out", required=True, help="Checkpoint JSON output (store outside the ledger directory)")
    c.add_argument("--sign-key", help="Key file to sign the checkpoint (optional)")
    c.add_argument("--ts", type=int, help="Checkpoint timestamp (optional; default now)")

    v = sub.add_parser("verify", help="Verify a ledger against a checkpoint")
    v.add_argument("checkpoint")
    v.add_argument("--ledger", required=True, help="Ledger JSONL file")
    v.add_argument("--key", help="Checkpoint verification key text")
    v.add_argument("--key-file", help="File containing the verification key text")
    v.add_argument("--json", action="store_true", help="Print the report as one JSON object")

    try:
        a = p.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    if a.command == "create":
        try:
            entries = _read_jsonl(a.ledger)
            signer = None
            if a.sign_key:
                from lokahi_sign import _load_signer

                signer = _load_signer(a.sign_key)
            checkpoint = build_checkpoint(entries, a.node, signer, ts=a.ts)
            if Path(a.out).resolve().parent == Path(a.ledger).resolve().parent:
                print(
                    "warning: checkpoint is being written into the ledger directory; "
                    "store it outside that directory or it anchors nothing",
                    file=sys.stderr,
                )
            write_checkpoint(checkpoint, a.out)
        except (OSError, ValueError, KeyError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        signed = " signed" if a.sign_key else " unsigned"
        print(f"wrote{signed} checkpoint at seq {checkpoint['seq']} -> {a.out}")
        return 0

    try:
        with open(a.checkpoint, encoding="utf-8") as f:
            checkpoint = json.load(f)
        entries = _read_jsonl(a.ledger)
    except (OSError, ValueError) as exc:
        # No readable evidence to establish a verdict: inconclusive.
        if a.json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2, sort_keys=True))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 2
    key = None
    if a.key_file:
        try:
            with open(a.key_file, encoding="ascii") as f:
                key = f.read().strip()
        except (OSError, UnicodeDecodeError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 3
    elif a.key:
        key = a.key
    report = verify_checkpoint(checkpoint, entries, key=key)
    if a.json:
        print(json.dumps({
            "ok": report.ok, "status": report.status,
            "checkpoint_seq": report.checkpoint_seq, "head_seq": report.head_seq,
            "node": report.node, "checks": report.checks,
        }, indent=2, sort_keys=True))
    else:
        print(report.render())
    if not report.ok:
        return 1
    # An ok report whose signature was never verified (unsigned
    # checkpoint, or signed but no key supplied) passed only the
    # coverage note: trusted completeness is inconclusive, not a pass.
    signature_verified = any(
        c.get("check") == "checkpoint signature" and c.get("passed")
        for c in report.checks
    )
    return 0 if signature_verified else 2


if __name__ == "__main__":
    sys.exit(main())
