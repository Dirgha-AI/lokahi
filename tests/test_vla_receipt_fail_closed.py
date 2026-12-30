"""The rollout receipt verifier never raises on a malformed document.

`lokahi-vla-verify` is the only program an auditor runs, and its contract is the
exit code: 0 intact, 1 tampered, 2 cannot evaluate. A verifier crash is not a
verdict, so malformed entries, non-numeric latencies, non-string signature
values and deeply nested JSON must return a failed report (or exit 2 when the
file cannot be parsed), never a traceback.
"""
import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from lokahi import CANON_JCS, digest
from lokahi_consent import Ed25519Signer
from vla.rollout_receipt import (
    ReceiptError,
    RolloutReceipt,
    _entry_hash,
    _signature_block,
    load_receipt,
    main as vla_verify_main,
    verify_receipt,
)
from vla.vla_gate import LokahiVLAGate

T0 = 1_000_000_000_000
WRENCH = {"force_n": 0.0, "torque_nm": 0.0}

MANIFEST = {
    "node": "robot:receipt-fail-closed",
    "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
    "physical_vla": {
        "max_action_age_ms": 150.0,
        "watchdog_timeout_ms": 500.0,
        "control_period_ms": 20.0,
        "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
        "kinematic_limits": {"max_pos_delta_m": 0.25},
    },
}


def _verified(_document):
    return True


def _state():
    return {"ee_pos": [0.1, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]}


def _chunk():
    return [{"ee_pos": [0.12, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}]


def _receipt_document():
    signer = Ed25519Signer.generate()
    gate = LokahiVLAGate.from_manifest(MANIFEST, verifier=_verified)
    receipt = RolloutReceipt("policy:fail-closed", digest(CANON_JCS, MANIFEST), "sync", signer=signer)
    for _ in range(2):
        decision = gate.evaluate_step(T0, T0, _state(), _chunk(), wrench=WRENCH)
        receipt.record_step(decision, T0, T0)
    return receipt.to_dict(), signer


def _resign(document, signer):
    """Recompute the hash chain and signature after a structural mutation."""
    document = copy.deepcopy(document)
    previous = "0" * 64
    for index, entry in enumerate(document["entries"]):
        entry["seq"] = index
        entry["prev"] = previous
        entry["hash"] = _entry_hash(entry)
        previous = entry["hash"]
    document["ledger_root"] = previous
    document["step_count"] = len(document["entries"])
    body = {key: value for key, value in document.items() if key != "signature"}
    document["signature"] = _signature_block(signer, document.get("canon", CANON_JCS), body)
    return document


@pytest.mark.parametrize("mutation", ["extra_str", "extra_list", "latency_str", "latency_list"])
def test_receipt_verifier_refuses_malformed_entries_without_raising(mutation):
    document, signer = _receipt_document()
    entry = document["entries"][0]
    if mutation == "extra_str":
        entry["extra"] = "nope"
    elif mutation == "extra_list":
        entry["extra"] = []
    elif mutation == "latency_str":
        entry["extra"]["obs_to_action_ms"] = "not-a-number"
    else:
        entry["extra"]["gate_eval_us"] = [1.0]
    report = verify_receipt(_resign(document, signer))
    assert report.ok is False
    assert report.status in ("tampered", "unverifiable")


def test_receipt_verifier_refuses_a_non_finite_latency_without_raising():
    document, _signer = _receipt_document()
    document["entries"][0]["extra"]["gate_eval_us"] = float("nan")
    report = verify_receipt(document)
    assert report.ok is False
    assert report.status in ("tampered", "unverifiable")


def test_receipt_verifier_refuses_a_non_string_signature_value():
    document, _signer = _receipt_document()
    for algorithm in ("ed25519", "hmac-sha256"):
        tampered = copy.deepcopy(document)
        tampered["signature"]["algorithm"] = algorithm
        tampered["signature"]["value"] = 123
        report = verify_receipt(tampered, key="a" * 32)
        assert report.ok is False
        assert "signature" in report.failed()


def test_verify_receipt_never_raises_for_arbitrary_documents():
    for document in (None, [], "x", 5, {}, {"format": "lokahi-vla-receipt/1", "entries": [1, 2]}):
        report = verify_receipt(document)
        assert report.ok is False


def test_load_receipt_maps_deeply_nested_json_to_receipt_error(tmp_path):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    with pytest.raises(ReceiptError):
        load_receipt(str(deep))


def test_cli_exit_code_for_deeply_nested_receipt_is_unverifiable(tmp_path, capsys):
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 5000 + "]" * 5000, encoding="utf-8")
    assert vla_verify_main([str(deep)]) == 2
    captured = capsys.readouterr()
    assert "RECEIPT UNVERIFIABLE" in captured.err
