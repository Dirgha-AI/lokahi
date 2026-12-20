# -*- coding: utf-8 -*-
"""Offline verifier for a hash-chained decision log and its ledger link.

Validates every NDJSON line against the v1 decision-log schema, checks the
``log_seq``/``log_prev``/``log_hash`` chain, verifies the companion ledger
chain with the existing offline ledger verifier, checks each line's
``ledger_seq``/``receipt_id``/``ledger_hash`` against the ledger entry, and
asserts every ledger entry has exactly one decision-log line (100% coverage;
a deleted tail or head is a failure).

CLI::

    python -m tools.verify_decision_log --log decisions.ndjson --ledger ledger.jsonl [--json]

Exit codes match ``verify_ledger``: 0 valid, 1 verification failure, 2
missing/unreadable evidence, 3 usage/infra error.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Mapping, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi_decision_log_schema import (  # noqa: E402
    LOG_CHAIN_GENESIS,
    record_hash,
    validate_decision_record,
)

__all__ = ["verify_decision_log_file", "render_report", "main"]

REASON_UNREADABLE = "unreadable"
REASON_MALFORMED_JSON = "malformed-json"
REASON_SCHEMA_INVALID = "schema-invalid"
REASON_LOG_CHAIN_BREAK = "log-chain-break"
REASON_LOG_HASH_MISMATCH = "log-hash-mismatch"
REASON_LEDGER_INVALID = "ledger-invalid"
REASON_LEDGER_LINK_MISMATCH = "ledger-link-mismatch"
REASON_DUPLICATE_LEDGER_LINK = "duplicate-ledger-link"
REASON_COVERAGE_MISSING = "coverage-missing"


def _report(
    *,
    valid: bool,
    log: str,
    ledger: str,
    log_entries: int = 0,
    ledger_entries: int = 0,
    first_bad_line: Optional[int] = None,
    reason: Optional[str] = None,
    detail: str = "",
) -> dict[str, Any]:
    return {
        "valid": valid,
        "log": log,
        "ledger": ledger,
        "log_entries": log_entries,
        "ledger_entries": ledger_entries,
        "first_bad_line": first_bad_line,
        "reason": reason,
        "detail": detail,
    }


def _read_lines(path: str) -> list[str]:
    with open(path, encoding="utf-8") as handle:
        return handle.readlines()


def verify_decision_log_file(log_path: Any, ledger_path: Any) -> dict[str, Any]:
    """Verify the decision log at ``log_path`` against ``ledger_path``."""
    log_text = str(log_path)
    ledger_text = str(ledger_path)
    try:
        raw_log_lines = _read_lines(log_text)
    except (OSError, UnicodeDecodeError) as exc:
        return _report(
            valid=False, log=log_text, ledger=ledger_text,
            reason=REASON_UNREADABLE, detail=f"decision log unreadable: {exc}",
        )
    try:
        raw_ledger_lines = _read_lines(ledger_text)
    except (OSError, UnicodeDecodeError) as exc:
        return _report(
            valid=False, log=log_text, ledger=ledger_text,
            reason=REASON_UNREADABLE, detail=f"ledger unreadable: {exc}",
        )

    # 1. Verify the ledger chain with the existing offline verifier.
    import verify_ledger

    ledger_report = verify_ledger.verify_ledger_file(ledger_text)
    if not ledger_report.get("valid"):
        return _report(
            valid=False, log=log_text, ledger=ledger_text,
            ledger_entries=int(ledger_report.get("entries") or 0),
            first_bad_line=ledger_report.get("first_bad_line"),
            reason=REASON_LEDGER_INVALID,
            detail=f"{ledger_report.get('reason')}: {ledger_report.get('detail')}",
        )
    ledger_entries: list[dict[str, Any]] = []
    for line in raw_ledger_lines:
        if line.strip():
            ledger_entries.append(json.loads(line))

    # 2. Walk the decision log: parse, schema, hash chain, ledger links.
    prev = LOG_CHAIN_GENESIS
    seen_ledger_seqs: dict[int, int] = {}
    log_count = 0
    for lineno, raw in enumerate(raw_log_lines, start=1):
        text = raw.strip()
        if not text:
            continue
        log_count += 1
        try:
            record = json.loads(text)
        except ValueError as exc:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_MALFORMED_JSON,
                detail=f"line is not valid JSON: {exc}",
            )
        problems = validate_decision_record(record)
        if problems:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_SCHEMA_INVALID,
                detail="; ".join(problems),
            )
        if record["log_seq"] != log_count - 1:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_LOG_CHAIN_BREAK,
                detail=(
                    f"log_seq {record['log_seq']!r} != expected {log_count - 1} "
                    "(lines must be consecutive from 0)"
                ),
            )
        if record["log_prev"] != prev:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_LOG_CHAIN_BREAK,
                detail=(
                    "genesis log_prev is not GENESIS" if log_count == 1
                    else "log_prev does not link to the previous log_hash"
                ),
            )
        try:
            recomputed = record_hash(record)
        except (TypeError, ValueError) as exc:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_LOG_HASH_MISMATCH,
                detail=f"hash recomputation failed: {exc}",
            )
        if recomputed != record["log_hash"]:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_LOG_HASH_MISMATCH,
                detail=(
                    f"log_hash {record['log_hash'][:12]}... != recomputed "
                    f"{recomputed[:12]}..."
                ),
            )
        # Ledger linkage.
        seq = record.get("ledger_seq")
        if (
            not isinstance(seq, int) or isinstance(seq, bool)
            or seq < 0 or seq >= len(ledger_entries)
        ):
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_LEDGER_LINK_MISMATCH,
                detail=f"ledger_seq {seq!r} does not exist in the ledger",
            )
        if seq in seen_ledger_seqs:
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_DUPLICATE_LEDGER_LINK,
                detail=(
                    f"ledger_seq {seq} already referenced by log line "
                    f"{seen_ledger_seqs[seq]}"
                ),
            )
        seen_ledger_seqs[seq] = lineno
        ledger_entry = ledger_entries[seq]
        entry_hash = ledger_entry.get("hash")
        if (
            record.get("receipt_id") != entry_hash
            or record.get("ledger_hash") != entry_hash
        ):
            return _report(
                valid=False, log=log_text, ledger=ledger_text,
                log_entries=log_count - 1, ledger_entries=len(ledger_entries),
                first_bad_line=lineno, reason=REASON_LEDGER_LINK_MISMATCH,
                detail=(
                    f"receipt_id/ledger_hash do not match ledger entry {seq} hash"
                ),
            )
        prev = record["log_hash"]

    # 3. 100% coverage: every ledger entry must have exactly one log line.
    missing = [seq for seq in range(len(ledger_entries)) if seq not in seen_ledger_seqs]
    if missing:
        return _report(
            valid=False, log=log_text, ledger=ledger_text,
            log_entries=log_count, ledger_entries=len(ledger_entries),
            reason=REASON_COVERAGE_MISSING,
            detail=f"ledger entries without a decision-log line: {missing[:10]}",
        )
    return _report(
        valid=True, log=log_text, ledger=ledger_text,
        log_entries=log_count, ledger_entries=len(ledger_entries),
    )


def render_report(report: Mapping[str, Any]) -> str:
    if report.get("valid"):
        return (
            f"verify_decision_log: valid ({report.get('log_entries')} log entries, "
            f"{report.get('ledger_entries')} ledger entries)"
        )
    return (
        f"verify_decision_log: INVALID ({report.get('reason')}) at line "
        f"{report.get('first_bad_line')}: {report.get('detail')}"
    )


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m tools.verify_decision_log",
        description="Verify a hash-chained decision log and its ledger linkage offline.",
    )
    parser.add_argument("--log", required=True, help="Decision-log NDJSON file to verify")
    parser.add_argument("--ledger", required=True, help="Companion ledger JSONL file")
    parser.add_argument("--json", action="store_true", help="Print one JSON report object")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc
    report = verify_decision_log_file(args.log, args.ledger)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(render_report(report))
    if report["valid"]:
        return 0
    if report.get("reason") == REASON_UNREADABLE:
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
