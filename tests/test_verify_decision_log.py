# -*- coding: utf-8 -*-
"""Offline decision-log verifier tests (schema, chain, linkage, coverage)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi import COMPLIANT, Action, Decision, Ledger, Manifest, Signer  # noqa: E402
from lokahi_decision_log import ChainedFileSink, DecisionLogger  # noqa: E402
from lokahi_decision_log_handoff import DecisionLogHandoff  # noqa: E402
from verify_decision_log import verify_decision_log_file  # noqa: E402

KEY = b"verify-decision-log-key-0000000"
TS = 1735689600


def _manifest():
    m = Manifest(
        node="verify-node", informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN-DL"], exceptions={},
        expires="2030-01-01T00:00:00Z", steward="steward",
    )
    m.sign(Signer(KEY))
    return m


def _build(tmp: Path, count=3):
    ledger = Ledger()
    manifest = _manifest()
    for i in range(count):
        ledger.append(
            Decision(COMPLIANT, ["within_manifest"]),
            Action(requester=f"svc-{i}", tool="read_meter", features=[], jurisdiction="IN-DL"),
            manifest, ts=TS + i,
        )
    ledger_path = tmp / "ledger.jsonl"
    ledger_path.write_text(
        "\n".join(json.dumps(e, sort_keys=True) for e in ledger.entries) + "\n",
        encoding="utf-8",
    )
    log_path = tmp / "decisions.ndjson"
    logger = DecisionLogger(ChainedFileSink(log_path), clock=lambda: TS)
    handoff = DecisionLogHandoff(logger, ledger)
    for entry in ledger.entries:
        assert handoff.emit_entry(entry)
    return ledger_path, log_path


def _run_cli(argv):
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "tools.verify_decision_log", *argv],
        cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
    )


def test_valid_log_and_ledger_exit_0():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path, log_path = _build(Path(tmp))
        report = verify_decision_log_file(log_path, ledger_path)
        assert report["valid"] is True
        assert report["log_entries"] == 3
        assert report["ledger_entries"] == 3
        proc = _run_cli(["--log", str(log_path), "--ledger", str(ledger_path), "--json"])
        assert proc.returncode == 0, proc.stderr
        assert json.loads(proc.stdout)["valid"] is True


def test_tampered_log_line_exit_1():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path, log_path = _build(Path(tmp))
        lines = log_path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[1])
        record["principal"] = "evil"
        lines[1] = json.dumps(record, sort_keys=True)
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        proc = _run_cli(["--log", str(log_path), "--ledger", str(ledger_path), "--json"])
        assert proc.returncode == 1
        report = json.loads(proc.stdout)
        assert report["reason"] == "log-hash-mismatch"
        assert report["first_bad_line"] == 2


def test_forged_line_with_recomputed_hash_but_no_ledger_match_exit_1():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path, log_path = _build(Path(tmp))
        lines = log_path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[1])
        record["receipt_id"] = "f" * 64
        record["ledger_hash"] = "f" * 64
        from lokahi_decision_log_schema import record_hash
        record["log_hash"] = record_hash(record)
        lines[1] = json.dumps(record, sort_keys=True)
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        report = verify_decision_log_file(log_path, ledger_path)
        assert report["valid"] is False
        assert report["reason"] == "ledger-link-mismatch"
        assert report["first_bad_line"] == 2


def test_deleted_tail_is_coverage_missing_and_deleted_head_chain_break():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path, log_path = _build(Path(tmp))
        lines = log_path.read_text(encoding="utf-8").splitlines()
        log_path.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8")
        report = verify_decision_log_file(log_path, ledger_path)
        assert report["valid"] is False
        assert report["reason"] == "coverage-missing"

        log_path.write_text("\n".join(lines[1:]) + "\n", encoding="utf-8")
        report = verify_decision_log_file(log_path, ledger_path)
        assert report["valid"] is False
        assert report["reason"] == "log-chain-break"


def test_duplicate_ledger_link_rejected():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path, log_path = _build(Path(tmp))
        from lokahi_decision_log_schema import record_hash
        lines = log_path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[1])
        record["ledger_seq"] = 0
        entry0 = json.loads(ledger_path.read_text(encoding="utf-8").splitlines()[0])
        record["receipt_id"] = entry0["hash"]
        record["ledger_hash"] = entry0["hash"]
        record["log_hash"] = record_hash(record)
        lines[1] = json.dumps(record, sort_keys=True)
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        report = verify_decision_log_file(log_path, ledger_path)
        assert report["valid"] is False
        assert report["reason"] == "duplicate-ledger-link"


def test_missing_file_exit_2_and_usage_exit_3():
    with tempfile.TemporaryDirectory() as tmp:
        missing = Path(tmp) / "nope.ndjson"
        ledger_path, _ = _build(Path(tmp))
        proc = _run_cli(["--log", str(missing), "--ledger", str(ledger_path), "--json"])
        assert proc.returncode == 2
        assert json.loads(proc.stdout)["reason"] == "unreadable"
    usage = _run_cli(["--log", "x"])
    assert usage.returncode == 3


def test_verify_ledger_accepts_optional_decision_log():
    with tempfile.TemporaryDirectory() as tmp:
        ledger_path, log_path = _build(Path(tmp))
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        ok = subprocess.run(
            [sys.executable, "-m", "tools.verify_ledger", "--ledger", str(ledger_path),
             "--decision-log", str(log_path), "--json"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
        )
        assert ok.returncode == 0, ok.stderr
        report = json.loads(ok.stdout)
        assert report["valid"] is True
        assert report["decision_log"]["valid"] is True

        # Tamper the decision log; verify_ledger must fail too.
        lines = log_path.read_text(encoding="utf-8").splitlines()
        record = json.loads(lines[0])
        record["principal"] = "evil"
        lines[0] = json.dumps(record, sort_keys=True)
        log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        bad = subprocess.run(
            [sys.executable, "-m", "tools.verify_ledger", "--ledger", str(ledger_path),
             "--decision-log", str(log_path), "--json"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60,
        )
        assert bad.returncode == 1
