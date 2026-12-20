# -*- coding: utf-8 -*-
"""L1 decision-log masking and v1 schema tests."""
from __future__ import annotations

import json
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

import lokahi_log_masking as lm  # noqa: E402
from lokahi_decision_log import (  # noqa: E402
    MASKED_PLACEHOLDER,
    RECORD_FIELDS,
    RECORD_FIELDS_V1,
    DecisionLogger,
    RingSink,
    mask_value,
)
from lokahi_decision_log_schema import (  # noqa: E402
    REQUIRED_FIELDS,
    record_hash,
    validate_decision_record,
    validate_log,
)

TS = 1735689600


def _entry(**overrides):
    entry = {
        "seq": 1, "ts": TS, "node": "node-a", "requester": "svc-meter",
        "tool": "read_meter", "verdict": "compliant", "outcome": "ALLOW",
        "on_fail": "noop", "reasons": ["within_manifest"], "hash": "a" * 64,
        "prev": "0" * 64,
    }
    entry.update(overrides)
    return entry


def test_record_fields_alias_and_schema_file_align():
    assert RECORD_FIELDS is RECORD_FIELDS_V1
    schema = json.loads(
        (ROOT / "docs" / "schemas" / "decision-log-v1.schema.json").read_text(encoding="utf-8")
    )
    assert tuple(schema["required"]) == REQUIRED_FIELDS
    assert set(schema["properties"]) == set(REQUIRED_FIELDS)


def test_v1_record_shape_types_and_hash():
    ring = RingSink()
    logger = DecisionLogger(ring, clock=lambda: TS)
    assert logger.emit(_entry())
    (record,) = ring.records()
    assert set(record) == set(RECORD_FIELDS_V1)
    assert record["v"] == 1
    assert record["log_seq"] == 0
    assert record["log_prev"] == "GENESIS"
    assert len(record["log_hash"]) == 64
    assert record["log_hash"] == record_hash(record)
    assert record["ledger_seq"] == 1
    assert record["ledger_hash"] == "a" * 64
    assert record["rule_id"] == ""
    assert record["trace_digest"] == ""
    assert record["masking"] == {"applied": False, "redactions": 0}
    assert validate_decision_record(record) == []
    assert validate_log([record]) == []


def test_pii_patterns_positive_and_negative():
    positives = {
        "alice@example.com": "[EMAIL]",
        "+91 98765 43210": "[PHONE]",
        "9876543210": "[PHONE]",
        "4111 1111 1111 1111": "[CARD]",
        "4111111111111111": "[CARD]",
        "1234 5678 9012": "[AADHAAR]",
        "123456789012": "[AADHAAR]",
        "ABCDE1234F": "[PAN]",
        "otp: 123456": "[OTP]",
        "verification code 998877": "[OTP]",
        "password=hunter2": "password=[SECRET]",
        "api_key: sk-live-xyz": "api_key: [SECRET]",
        "Bearer abcdef123456": "[SECRET]",
    }
    for raw, expected in positives.items():
        masked, count = lm.mask_text(raw)
        assert masked == expected, (raw, masked)
        assert count >= 1
    negatives = [
        "2025-01-01", "1735689600", "IN-DL", "M-101", "meter_id",
        "4111 1111 1111 1112",  # fails Luhn
        "hello world", "1.2.3.4",
    ]
    for raw in negatives:
        masked, count = lm.mask_text(raw)
        assert masked == raw, (raw, masked)
        assert count == 0


def test_otp_key_context_and_idempotence():
    masked, count = lm.mask_pii({"otp": "123456", "note": "alice@example.com"})
    assert masked == {"otp": "[OTP]", "note": "[EMAIL]"}
    assert count == 2
    again, count2 = lm.mask_pii(masked)
    assert again == masked
    assert count2 == 0


def test_nested_key_masking_bytes_sets_cycles_and_no_mutation():
    source = {
        "api_key": "sk-live-1",
        "nested": {"Password-Hash": "pbkdf2", "email": "bob@example.com"},
        "blob": b"token=abc123",
        "items": ["x", {"secret": "shh"}, "carol@example.com"],
        "set": {"4111 1111 1111 1111", "keep"},
    }
    snapshot = json.dumps(source, default=repr, sort_keys=True)
    ring = RingSink()
    logger = DecisionLogger(ring)
    assert logger.emit(_entry(arguments=source))
    (record,) = ring.records()
    line = ring.snapshot()[0]
    for raw in ("sk-live-1", "pbkdf2", "bob@example.com", "abc123", "shh",
                "carol@example.com", "4111 1111 1111 1111"):
        assert raw not in line
    args = record["details"]["arguments"]
    assert args["api_key"] == MASKED_PLACEHOLDER
    assert args["nested"]["Password-Hash"] == MASKED_PLACEHOLDER
    assert args["nested"]["email"] == "[EMAIL]"
    assert args["blob"] == "token=[SECRET]"
    assert args["items"][2] == "[EMAIL]"
    assert sorted(args["set"]) == ["[CARD]", "keep"]
    assert json.dumps(source, default=repr, sort_keys=True) == snapshot
    assert record["masking"]["applied"] is True
    assert record["masking"]["redactions"] >= 5

    cyclic: dict = {"ts": TS, "verdict": "compliant", "requester": "svc", "tool": "t"}
    cyclic["loop"] = cyclic
    ring2 = RingSink()
    assert DecisionLogger(ring2).emit(cyclic)
    rec2 = ring2.records()[0]
    assert rec2["details"]["loop"]["loop"] == MASKED_PLACEHOLDER


def test_operator_patterns_and_core_field_masking():
    entry = _entry(
        requester="alice@example.com",
        arguments={"meter_id": "M-1", "email": "bob@example.com"},
    )
    ring = RingSink()
    DecisionLogger(ring).emit(entry)
    record = ring.records()[0]
    assert record["principal"] == "[EMAIL]"
    assert record["details"]["arguments"]["email"] == "[EMAIL]"
    assert record["masking"]["applied"] is True

    ring2 = RingSink()
    DecisionLogger(ring2, mask_keys=["arguments"]).emit(entry)
    rec2 = ring2.records()[0]
    assert rec2["details"]["arguments"] == MASKED_PLACEHOLDER
    assert rec2["principal"] == "[EMAIL]"


def test_mask_value_idempotent_and_returns_copy():
    source = {"a": "alice@example.com", "b": {"token": "t"}, "c": 3}
    once = mask_value(source)
    twice = mask_value(once)
    assert once == twice
    assert source["a"] == "alice@example.com"
    assert once["b"]["token"] == MASKED_PLACEHOLDER


def test_property_injected_pii_never_leaks_and_idempotent():
    rng = random.Random(20261219)
    secrets = [
        "alice@example.com", "+91 98765 43210", "4111 1111 1111 1111",
        "1234 5678 9012", "ABCDE1234F", "password=hunter2", "Bearer abcdef123456",
    ]

    def payload(depth=0):
        if depth > 3:
            return rng.choice(secrets + ["safe", 3, True, None])
        kind = rng.randrange(4)
        if kind == 0:
            return {
                f"k{i}": payload(depth + 1)
                for i in range(rng.randrange(1, 4))
            }
        if kind == 1:
            return [payload(depth + 1) for _ in range(rng.randrange(1, 4))]
        if kind == 2:
            return rng.choice(secrets)
        return rng.choice(["safe", 1, 2.5, True, None])

    for i in range(25):
        body = payload()
        entry = _entry(arguments=body, details_extra=payload())
        ring = RingSink()
        logger = DecisionLogger(ring, clock=lambda: TS + i)
        assert logger.emit(entry)
        line = ring.snapshot()[0]
        for secret in secrets:
            assert secret not in line, (i, secret, line)
        record = ring.records()[0]
        assert validate_decision_record(record) == []
        # Idempotence on the details subtree.
        masked_once = record["details"]
        masked_twice, count = lm.mask_pii(masked_once)
        assert masked_twice == masked_once
        assert count == 0
        # Input not mutated.
        assert entry["arguments"] == body
