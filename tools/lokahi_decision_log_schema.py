# -*- coding: utf-8 -*-
"""Validation for the version 1 decision-log record and log chain.

Pure stdlib: the JSON Schema document in
``docs/schemas/decision-log-v1.schema.json`` is the published contract and
this module enforces the same field/type/hash rules without a third-party
validator.  ``validate_decision_record`` validates one line;
``validate_log`` validates ordering and the hash chain across lines.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from lokahi import CANON_JCS, digest

DECISION_LOG_VERSION = 1
LOG_CHAIN_GENESIS = "GENESIS"

REQUIRED_FIELDS = (
    "v", "log_seq", "log_prev", "log_hash",
    "timestamp", "decision_id", "receipt_id", "principal", "action",
    "resource", "verdict", "outcome", "on_fail", "policy_version",
    "receipt_state", "ledger_seq", "ledger_hash", "reasons", "rule_id",
    "trace_digest", "details", "masking",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def validate_decision_record(record: Any) -> list[str]:
    """Return a list of schema problems for one decision-log record."""
    if not isinstance(record, Mapping):
        return ["record is not a JSON object"]
    problems: list[str] = []
    for field in REQUIRED_FIELDS:
        if field not in record:
            problems.append(f"missing field: {field}")
    if record.get("v") != DECISION_LOG_VERSION:
        problems.append("v must be 1")
    if not isinstance(record.get("log_seq"), int) or isinstance(record.get("log_seq"), bool) or record.get("log_seq", -1) < 0:
        problems.append("log_seq must be a non-negative integer")
    if not isinstance(record.get("log_prev"), str) or not record.get("log_prev"):
        problems.append("log_prev must be a non-empty string")
    if not isinstance(record.get("log_hash"), str) or not _HEX64.match(record.get("log_hash", "")):
        problems.append("log_hash must be 64 lowercase hex characters")
    for field in ("timestamp", "decision_id", "receipt_id", "principal", "action",
                  "resource", "verdict", "outcome", "on_fail", "policy_version",
                  "receipt_state", "ledger_hash", "rule_id", "trace_digest"):
        if field in record and not isinstance(record.get(field), str):
            problems.append(f"{field} must be a string")
    ledger_seq = record.get("ledger_seq")
    if ledger_seq is not None and (not isinstance(ledger_seq, int) or isinstance(ledger_seq, bool) or ledger_seq < 0):
        problems.append("ledger_seq must be null or a non-negative integer")
    reasons = record.get("reasons")
    if not isinstance(reasons, list) or not all(isinstance(r, str) for r in reasons):
        problems.append("reasons must be an array of strings")
    if not isinstance(record.get("details"), Mapping):
        problems.append("details must be an object")
    masking = record.get("masking")
    if not isinstance(masking, Mapping):
        problems.append("masking must be an object")
    else:
        if not isinstance(masking.get("applied"), bool):
            problems.append("masking.applied must be a boolean")
        if not isinstance(masking.get("redactions"), int) or isinstance(masking.get("redactions"), bool) or masking.get("redactions", -1) < 0:
            problems.append("masking.redactions must be a non-negative integer")
    return problems


def record_hash(record: Mapping[str, Any]) -> str:
    """Recompute the record hash over the record without ``log_hash``."""
    body = {k: v for k, v in record.items() if k != "log_hash"}
    return digest(CANON_JCS, body)


def validate_log(records: Iterable[Any]) -> list[str]:
    """Validate schema, contiguous sequence and hash chain for a log."""
    problems: list[str] = []
    prev = LOG_CHAIN_GENESIS
    for index, record in enumerate(records):
        line = index + 1
        record_problems = validate_decision_record(record)
        if record_problems:
            problems.extend(f"line {line}: {p}" for p in record_problems)
            # A malformed record cannot be chain-checked reliably.
            if isinstance(record, Mapping) and isinstance(record.get("log_hash"), str):
                prev = record["log_hash"]
            continue
        if record["log_seq"] != index:
            problems.append(
                f"line {line}: log_seq {record['log_seq']!r} != expected {index}"
            )
        if record["log_prev"] != prev:
            problems.append(f"line {line}: log_prev does not link to previous log_hash")
        try:
            recomputed = record_hash(record)
        except (TypeError, ValueError) as exc:
            problems.append(f"line {line}: hash recomputation failed: {exc}")
            prev = record["log_hash"]
            continue
        if recomputed != record["log_hash"]:
            problems.append(
                f"line {line}: log_hash {record['log_hash'][:12]}... != recomputed {recomputed[:12]}..."
            )
        prev = record["log_hash"]
    return problems


__all__ = [
    "DECISION_LOG_VERSION", "LOG_CHAIN_GENESIS", "REQUIRED_FIELDS",
    "validate_decision_record", "record_hash", "validate_log",
]
