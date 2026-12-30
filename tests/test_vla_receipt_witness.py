# -*- coding: utf-8 -*-
"""VLA rollout receipts bound into `hetu-receipt/1` witness receipts.

Pins the witness fold-in: a signed `lokahi-vla-receipt/1` is bound into a
`hetu-receipt/1` envelope whose integer/string-only body pins the rollout
receipt's canonical digest and summary fields, the witness verifier accepts
it against a `hetu-key-trust/1` store, and tampering with either layer is
refused (exit 0 intact, 1 failed, 2 unreadable, 3 usage).

Run: python -m pytest tests/test_vla_receipt_witness.py -q
"""
import copy
import hashlib
import json
import os
import secrets
import subprocess
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import canonical_jcs  # noqa: E402
from vla.receipt_witness import (  # noqa: E402
    BINDING_SCHEMA,
    ReceiptBindingError,
    bind_rollout_receipt,
    binding_body,
    main as bind_main,
    rollout_receipt_digest,
    trust_document,
    verify_bound_receipt,
)
from witness.ledger import receipts as witness_receipts  # noqa: E402

SIGNING_KEY = secrets.token_hex(32)
ISSUED_AT = 1_800_000_000
RECEIPT_ID = "urn:uuid:00000000-0000-4000-8000-000000000001"


@pytest.fixture(scope="module")
def artefacts(tmp_path_factory):
    out = tmp_path_factory.mktemp("receipt-out")
    proc = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "make_vla_receipt.py"), str(out), "--witness-bind"],
        cwd=ROOT, capture_output=True, text=True, check=False,
    )
    assert proc.returncode == 0, proc.stderr
    documents = {}
    for name in ("receipt", "tampered", "witness-receipt", "witness-trust", "witness-tampered"):
        documents[name] = json.loads((out / f"{name}.json").read_text(encoding="utf-8"))
    documents["pubkey"] = proc.stdout.strip()
    documents["out"] = out
    return documents


@pytest.fixture()
def receipt(artefacts):
    return artefacts["receipt"]


@pytest.fixture()
def bound(receipt):
    envelope = bind_rollout_receipt(
        receipt, SIGNING_KEY, receipt_id=RECEIPT_ID, issued_at=ISSUED_AT)
    trust = trust_document(envelope["issuer"], not_before=0)
    return envelope, trust


def test_binding_roundtrip_and_witness_verifier(receipt, bound):
    envelope, trust = bound
    assert envelope["schema"] == "hetu-receipt/1"
    assert envelope["receipt_id"] == RECEIPT_ID and envelope["issued_at"] == ISSUED_AT
    assert len(envelope["issuer"]) == 64 and envelope["issuer"] == envelope["signature"]["pubkey"]
    body = envelope["body"]
    assert body["schema"] == BINDING_SCHEMA
    assert body["vla_receipt_format"] == "lokahi-vla-receipt/1"
    assert body["vla_receipt_digest"] == hashlib.sha256(canonical_jcs(receipt)).hexdigest()
    for key, value in body.items():
        assert isinstance(value, (str, int)) or (
            key == "verdict_counts" and all(
                isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
                for k, v in value.items()))
        assert not isinstance(value, bool)
    result = verify_bound_receipt(receipt, envelope, trust, now=ISSUED_AT + 1)
    assert result["ok"] is True and result["reason"] is None and result["problems"] == []
    assert result["rollout"]["ok"] is True and result["witness"]["ok"] is True
    assert witness_receipts.verify_receipt_document(envelope, trust, now=ISSUED_AT + 1)["ok"] is True
    assert verify_bound_receipt(receipt, envelope, trust, now=ISSUED_AT + 1,
                                pubkey=receipt["signature"]["public_key"])["ok"] is True


def test_tampered_rollout_receipt_fails_binding(receipt, bound):
    envelope, trust = bound
    tampered = copy.deepcopy(receipt)
    tampered["ledger_root"] = ("1" if tampered["ledger_root"][0] == "0" else "0") + tampered["ledger_root"][1:]
    result = verify_bound_receipt(tampered, envelope, trust, now=ISSUED_AT + 1)
    assert result["ok"] is False
    assert any(p.startswith("rollout_receipt:") for p in result["problems"])
    assert "binding_mismatch:vla_receipt_digest" in result["problems"]
    latency = copy.deepcopy(receipt)
    latency["latency_percentiles"]["obs_to_action_ms"]["p50"] += 0.001
    assert binding_body(latency)["vla_receipt_digest"] != binding_body(receipt)["vla_receipt_digest"]
    assert rollout_receipt_digest(latency) != rollout_receipt_digest(receipt)


def test_tampered_binding_is_rejected(receipt, bound):
    envelope, trust = bound
    mutated = copy.deepcopy(envelope)
    mutated["body"]["step_count"] = int(mutated["body"]["step_count"]) + 1
    result = verify_bound_receipt(receipt, mutated, trust, now=ISSUED_AT + 1)
    assert result["ok"] is False
    assert any(p.startswith("witness_receipt:") for p in result["problems"])
    unsigned = {key: value for key, value in mutated.items() if key != "signature"}
    resigned = witness_receipts.sign_receipt(unsigned, SIGNING_KEY)
    result = verify_bound_receipt(receipt, resigned, trust, now=ISSUED_AT + 1)
    assert result["ok"] is False
    assert result["problems"] == ["binding_mismatch:step_count"]
    extra = copy.deepcopy(envelope)
    extra["body"]["extra"] = "x"
    extra = witness_receipts.sign_receipt(
        {key: value for key, value in extra.items() if key != "signature"}, SIGNING_KEY)
    assert verify_bound_receipt(receipt, extra, trust, now=ISSUED_AT + 1)["problems"] == [
        "binding_unexpected_member:extra"]


def test_untrusted_expired_and_not_yet_valid_keys(receipt, bound):
    envelope, trust = bound
    other = trust_document(secrets.token_hex(32), not_before=0)
    result = verify_bound_receipt(receipt, envelope, other, now=ISSUED_AT + 1)
    assert result["ok"] is False and any("unknown_key" in p for p in result["problems"])
    expired = {"schema": "hetu-key-trust/1", "keys": [
        {"pubkey": envelope["issuer"], "label": "x", "not_before": 0, "expires_at": ISSUED_AT}]}
    result = verify_bound_receipt(receipt, envelope, expired, now=ISSUED_AT + 1)
    assert result["ok"] is False and any("key_expired" in p for p in result["problems"])
    future = trust_document(envelope["issuer"], not_before=ISSUED_AT + 100)
    result = verify_bound_receipt(receipt, envelope, future, now=ISSUED_AT + 1)
    assert result["ok"] is False and any("key_not_yet_valid" in p for p in result["problems"])
    assert verify_bound_receipt(receipt, envelope, {"keys": "no"}, now=ISSUED_AT + 1)["ok"] is False


def test_bind_refuses_invalid_receipt_and_bad_keys(receipt):
    tampered = copy.deepcopy(receipt)
    tampered["ledger_root"] = "0" * len(tampered["ledger_root"])
    with pytest.raises(ReceiptBindingError) as exc:
        bind_rollout_receipt(tampered, SIGNING_KEY)
    assert exc.value.reason == "rollout_receipt_invalid"
    with pytest.raises(ReceiptBindingError) as exc:
        bind_rollout_receipt(receipt, "not-hex")
    assert exc.value.reason == "malformed"
    with pytest.raises(ReceiptBindingError) as exc:
        bind_rollout_receipt(receipt, 42)  # type: ignore[arg-type]
    assert exc.value.reason == "malformed"
    with pytest.raises(ReceiptBindingError) as exc:
        bind_rollout_receipt(["not", "a", "receipt"], SIGNING_KEY)  # type: ignore[arg-type]
    assert exc.value.reason in ("malformed", "rollout_receipt_invalid")
    for field, value in (("step_count", 1.5), ("created_ts_ns", "now"), ("policy_id", ""),
                         ("verdict_counts", {"compliant": 1.0}), ("verdict_counts", {"compliant": True}),
                         ("format", "other/1")):
        bad = copy.deepcopy(receipt)
        bad[field] = value
        with pytest.raises(ReceiptBindingError) as exc:
            binding_body(bad)
        assert exc.value.reason == "malformed"
    with pytest.raises(ReceiptBindingError) as exc:
        rollout_receipt_digest({"nested": [{"x": float("nan")}]})
    assert exc.value.reason == "malformed"


def test_binding_body_pins_summary_fields(receipt):
    base = binding_body(receipt)
    mutations = {
        "policy_id": "policy:other", "manifest_hash": "0" * 64, "execution_mode": "lazy_async",
        "episode_id": "episode:other", "step_count": base["step_count"] + 1,
        "intervention_count": base["intervention_count"] + 1,
        "verdict_counts": {"forbidden": 1}, "created_ts_ns": base["created_ts_ns"] + 1,
        "ledger_root": "0" * len(base["ledger_root"]),
    }
    for field, value in mutations.items():
        mutated = copy.deepcopy(receipt)
        mutated[field] = value
        assert binding_body(mutated)[field] != base[field]
        assert binding_body(mutated)["vla_receipt_digest"] != base["vla_receipt_digest"]


def test_cli_verify_exit_codes(receipt, bound, tmp_path, capsys):
    envelope, trust = bound
    tampered = copy.deepcopy(receipt)
    tampered["ledger_root"] = ("1" if tampered["ledger_root"][0] == "0" else "0") + tampered["ledger_root"][1:]
    tampered_envelope = copy.deepcopy(envelope)
    tampered_envelope["body"]["step_count"] += 1
    paths = {}
    for name, document in (("receipt", receipt), ("tampered", tampered), ("bound", envelope),
                           ("bound-tampered", tampered_envelope), ("trust", trust)):
        path = tmp_path / f"{name}.json"
        path.write_text(json.dumps(document), encoding="utf-8")
        paths[name] = str(path)

    def run(*names, extra=()):
        return bind_main(["verify", "--receipt", paths[names[0]], "--bound", paths[names[1]],
                          "--trust", paths["trust"], "--now", str(ISSUED_AT + 1), *extra])

    assert run("receipt", "bound") == 0
    assert "RECEIPT VERIFIED" in capsys.readouterr().out
    assert run("tampered", "bound") == 1
    assert "FAILED VERIFICATION" in capsys.readouterr().err
    assert run("receipt", "bound-tampered") == 1
    capsys.readouterr()
    assert run("receipt", "bound", extra=("--json",)) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    missing = str(tmp_path / "absent.json")
    assert bind_main(["verify", "--receipt", missing, "--bound", paths["bound"],
                      "--trust", paths["trust"], "--now", "1"]) == 2
    capsys.readouterr()
    assert bind_main(["verify", "--receipt", paths["receipt"], "--bound", paths["bound"],
                      "--trust", paths["trust"], "--now", str(ISSUED_AT - 1)]) == 1
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        bind_main(["verify", "--receipt", paths["receipt"]])
    assert exc.value.code == 3


def test_huge_int_json_is_unreadable_and_bool_body_value_does_not_match(receipt, bound, tmp_path, capsys):
    envelope, trust = bound
    huge = tmp_path / "huge.json"
    huge.write_text('{"a": ' + "9" * 5000 + "}", encoding="utf-8")
    bound_path = tmp_path / "bound.json"
    bound_path.write_text(json.dumps(envelope), encoding="utf-8")
    trust_path = tmp_path / "trust.json"
    trust_path.write_text(json.dumps(trust), encoding="utf-8")
    digit_limit = getattr(sys, "get_int_max_str_digits", None)
    limit = digit_limit() if digit_limit is not None else 0
    expected = 2 if limit and limit <= 5000 else 1
    assert bind_main(["verify", "--receipt", str(huge), "--bound", str(bound_path),
                      "--trust", str(trust_path), "--now", str(ISSUED_AT + 1)]) == expected
    err = capsys.readouterr().err
    assert ("UNVERIFIABLE" if expected == 2 else "FAILED VERIFICATION") in err
    forged = copy.deepcopy(envelope)
    forged["body"]["step_count"] = True
    forged = witness_receipts.sign_receipt(
        {key: value for key, value in forged.items() if key != "signature"}, SIGNING_KEY)
    assert verify_bound_receipt(receipt, forged, trust, now=ISSUED_AT + 1)["problems"] == [
        "binding_mismatch:step_count"]


def test_make_vla_receipt_witness_bind_writes_artifacts(artefacts):
    document, envelope = artefacts["receipt"], artefacts["witness-receipt"]
    trust, tampered = artefacts["witness-trust"], artefacts["witness-tampered"]
    assert document["signature"]["public_key"] == artefacts["pubkey"]
    now = envelope["issued_at"] + 1
    assert verify_bound_receipt(document, envelope, trust, now=now, pubkey=artefacts["pubkey"])["ok"] is True
    assert verify_bound_receipt(artefacts["tampered"], envelope, trust, now=now)["ok"] is False
    assert verify_bound_receipt(document, tampered, trust, now=now)["ok"] is False
    with pytest.raises(witness_receipts.ReceiptError):
        witness_receipts.verify_receipt_document(tampered, trust, now=now)
    assert (artefacts["out"] / "witness-tampered.json").exists()
