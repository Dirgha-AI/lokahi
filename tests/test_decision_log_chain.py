# -*- coding: utf-8 -*-
"""L1 decision-log hash chain, resume, and ledger on_append tests."""
from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi import COMPLIANT, FORBIDDEN, Action, Decision, Ledger, Manifest, Signer  # noqa: E402
from lokahi_decision_log import (  # noqa: E402
    ChainedFileSink,
    DecisionLogConfigError,
    DecisionLogger,
    RingSink,
)
from lokahi_decision_log_schema import record_hash, validate_log  # noqa: E402

KEY = b"decision-log-chain-key-0000000"
TS = 1735689600


def _entry(**overrides):
    entry = {
        "seq": 0, "ts": TS, "node": "node-a", "requester": "svc",
        "tool": "read_meter", "verdict": "compliant", "outcome": "ALLOW",
        "on_fail": "noop", "reasons": [], "hash": "b" * 64, "prev": "0" * 64,
    }
    entry.update(overrides)
    return entry


def _manifest():
    m = Manifest(
        node="node-a", informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN-DL"], exceptions={},
        expires="2030-01-01T00:00:00Z", steward="steward",
    )
    m.sign(Signer(KEY))
    return m


def test_chain_is_contiguous_and_verifies():
    ring = RingSink()
    logger = DecisionLogger(ring, clock=lambda: TS)
    for i in range(5):
        assert logger.emit(_entry(seq=i, hash=f"{i:064x}"))
    records = ring.records()
    assert [r["log_seq"] for r in records] == list(range(5))
    assert records[0]["log_prev"] == "GENESIS"
    for prev, cur in zip(records, records[1:]):
        assert cur["log_prev"] == prev["log_hash"]
    for record in records:
        assert record["log_hash"] == record_hash(record)
    assert validate_log(records) == []
    assert logger.stats()["log_seq"] == 5
    assert logger.log_head == records[-1]["log_hash"]


def test_tamper_any_field_or_line_is_rejected():
    ring = RingSink()
    logger = DecisionLogger(ring, clock=lambda: TS)
    for i in range(3):
        logger.emit(_entry(seq=i))
    records = ring.records()
    tampered = [dict(r) for r in records]
    tampered[1]["verdict"] = "FORBIDDEN"
    assert validate_log(tampered)
    # Recomputing the tampered line's own hash still fails chain continuity
    # unless every later line is rehashed too.
    tampered[1]["log_hash"] = record_hash(tampered[1])
    assert validate_log(tampered)
    deleted = [records[0], records[2]]
    assert validate_log(deleted)


def test_resume_from_valid_file_and_reject_malformed_or_tampered_tail():
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "decisions.ndjson"
        sink = ChainedFileSink(path)
        logger = DecisionLogger(sink, clock=lambda: TS)
        for i in range(2):
            assert logger.emit(_entry(seq=i))
        first_records = [json.loads(l) for l in path.read_text().splitlines()]
        assert [r["log_seq"] for r in first_records] == [0, 1]

        resumed = DecisionLogger(ChainedFileSink(path), clock=lambda: TS + 10)
        assert resumed.log_seq == 2
        assert resumed.log_prev == first_records[-1]["log_hash"]
        assert resumed.emit(_entry(seq=2))
        all_records = [json.loads(l) for l in path.read_text().splitlines()]
        assert [r["log_seq"] for r in all_records] == [0, 1, 2]
        assert validate_log(all_records) == []

        # Malformed tail refuses to extend an unverified chain.
        bad_path = Path(tmp) / "bad.ndjson"
        bad_path.write_text('{"log_seq":0,"log_hash":"x"', encoding="utf-8")
        try:
            DecisionLogger(ChainedFileSink(bad_path))
        except DecisionLogConfigError:
            pass
        else:
            raise AssertionError("malformed tail must refuse logger construction")

        # Tampered tail hash refuses too.
        tampered_path = Path(tmp) / "tampered.ndjson"
        tampered = [dict(r) for r in all_records]
        tampered[-1]["principal"] = "evil"
        tampered_path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in tampered) + "\n",
            encoding="utf-8",
        )
        try:
            DecisionLogger(ChainedFileSink(tampered_path))
        except DecisionLogConfigError:
            pass
        else:
            raise AssertionError("tampered tail must refuse logger construction")  # noqa: F821


def test_injected_clock_and_sink_failure_do_not_advance_chain():
    ring = RingSink()
    logger = DecisionLogger(ring, clock=lambda: 1735689600)
    logger.emit(_entry())
    assert ring.records()[0]["timestamp"] == "2025-01-01T00:00:00Z"

    class Broken:
        name = "broken"

        def write(self, line):
            raise OSError("disk full")

    broken = DecisionLogger(Broken())
    assert broken.emit(_entry()) is False
    assert broken.stats()["failed"] == 1
    assert broken.log_seq == 0
    assert broken.log_prev == "GENESIS"


def test_ledger_on_append_fires_for_append_and_append_event():
    seen = []
    ledger = Ledger(on_append=lambda entry: seen.append(entry))
    manifest = _manifest()
    ledger.append(
        Decision(COMPLIANT, ["within_manifest"]),
        Action(requester="svc", tool="read_meter", features=[], jurisdiction="IN-DL"),
        manifest, ts=TS,
    )
    ledger.append_event("secure_state_entered", ["cascade"], node="node-a", ts=TS + 1)
    assert len(seen) == 2
    assert [e["seq"] for e in seen] == [0, 1]
    assert seen[0]["hash"] == ledger.entries[0]["hash"]
    assert seen[1]["kind"] == "event"

    # Callback failure must never break the ledger append.
    bad_ledger = Ledger(on_append=lambda entry: (_ for _ in ()).throw(RuntimeError("boom")))
    bad_ledger.append_event("x", ["y"], node="n", ts=TS)
    assert bad_ledger.on_append_errors == 1
    assert bad_ledger.verify() == (True, 1)


if __name__ == "__main__":
    import unittest

    unittest.main()
