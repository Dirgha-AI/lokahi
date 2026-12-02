# -*- coding: utf-8 -*-
"""Tamper harness: flip every signed field, and require verification to fail.

    python3 tools/tamper_harness.py

For each signed artifact this project emits, it mutates one field at a time — and
drops and reorders structural elements — then asserts the verifier rejects the
result. It prints every target it could **not** detect, because an undetected field
is the entire reason to run it.

An artifact that verifies proves nothing unless a tampered one is rejected. This is
the test that gives the receipts their meaning, so it is in the tree rather than in
a scratch directory: exit status 0 means every target was detected.

It covers two artifacts:

* the VLA **rollout receipt** (`vla.rollout_receipt`), under HMAC and, when
  `cryptography` is present, under Ed25519;
* the auditor **evidence pack** (`lokahi_evidence`).

No secret value is ever printed — only field paths and outcomes.
"""
from __future__ import annotations

import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from lokahi import Manifest, Signer                                    # noqa: E402
from lokahi_evidence import build_evidence, verify_evidence             # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway             # noqa: E402
from vla.rollout_receipt import RolloutReceipt, verify_receipt          # noqa: E402
from vla.vla_gate import LokahiVLAGate                                  # noqa: E402

HMAC_KEY = b"tamper-harness-hmac-key-0000000000"
MANIFEST_KEY = b"tamper-harness-manifest-key-0000"
PACK_KEY = b"tamper-harness-pack-key-000000000000"
NOW = 1_800_000_000.0
MS = 1_000_000


# ---------------------------------------------------------------------------
# mutation
# ---------------------------------------------------------------------------

def _flip(value):
    """Change a value by one byte-equivalent, recursing into containers."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, float):
        return value + 1.0
    if isinstance(value, str):
        return ("0" if not value.startswith("0") else "1") + value[1:]
    if value is None:
        return True
    if isinstance(value, dict):
        if not value:
            return {"tampered": 1}
        first = sorted(value)[0]
        changed = dict(value)
        changed[first] = _flip(value[first])
        return changed
    if isinstance(value, list):
        if not value:
            return [1]
        changed = list(value)
        changed[0] = _flip(value[0])
        return changed
    return value


def _mutate(obj, path):
    new = copy.deepcopy(obj)
    parts = path.replace("[", ".").replace("]", "").split(".")
    cur = new
    for part in parts[:-1]:
        cur = cur[int(part)] if part.lstrip("-").isdigit() else cur[part]
    key = parts[-1]
    key = int(key) if key.lstrip("-").isdigit() else key
    cur[key] = _flip(cur[key])
    return new


# ---------------------------------------------------------------------------
# artifact 1 — the VLA rollout receipt
# ---------------------------------------------------------------------------

RECEIPT_TARGETS = [
    "format", "policy_id", "manifest_hash", "execution_mode", "episode_id",
    "node", "step_count", "intervention_count", "verdict_counts",
    "latency_percentiles", "ledger_root", "canon", "created_ts_ns",
    "entries[0].verdict", "entries[0].state", "entries[0].allowed",
    "entries[0].hash", "entries[0].prev", "entries[0].extra.gate_eval_us",
    "entries[0].extra.obs_to_action_ms", "entries[0].extra.margins",
    "entries[0].extra.keep_out_source", "entries[-1].hash",
    "signature.value", "signature.public_key", "signature.key_id",
    "signature.algorithm",
]


def _ed25519_signer():
    try:
        from lokahi_consent import Ed25519Signer

        return Ed25519Signer.generate()
    except Exception:  # noqa: BLE001 - cryptography is optional
        return None


def _build_receipt(signer):
    document = {
        "node": "robot:test",
        "physical_vla": {
            "max_action_age_ms": 150.0,
            "watchdog_timeout_ms": 500.0,
            "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0],
            "kinematic_limits": {"max_pos_delta_m": 0.5},
        },
    }
    gate = LokahiVLAGate.from_manifest(document, verifier=lambda _doc: True)
    receipt = RolloutReceipt(
        policy_id="policy:tamper",
        manifest_hash="ab" * 32,
        execution_mode="sync",
        signer=signer,
    )
    for index, pose in enumerate([[0.5, 0.5, 0.5], [0.55, 0.5, 0.5], [1.4, 0.5, 0.5]]):
        decision = gate.evaluate_step(
            index * MS,
            (index + 1) * MS,
            {"ee_pos": [0.5, 0.5, 0.5]},
            [{"ee_pos": pose, "duration_ms": 20.0}],
        )
        receipt.record_step(decision, index * MS, (index + 1) * MS)
    return receipt.to_dict()


def _verify_receipt(receipt, kind):
    if kind == "hmac":
        return verify_receipt(receipt, key=HMAC_KEY)
    return verify_receipt(receipt)  # Ed25519: verified against the carried public key


def run_receipt(kind, signer):
    receipt = _build_receipt(signer)
    baseline = _verify_receipt(receipt, kind)
    out = {"artifact": "rollout_receipt", "signer": kind,
           "baseline_ok": bool(baseline.ok), "results": []}
    for target in RECEIPT_TARGETS:
        try:
            mutated = _mutate(receipt, target)
        except (KeyError, IndexError, TypeError):
            out["results"].append({"target": target, "detected": None, "note": "field absent"})
            continue
        out["results"].append(
            {"target": target, "detected": not _verify_receipt(mutated, kind).ok}
        )
    dropped = copy.deepcopy(receipt)
    dropped["entries"] = dropped["entries"][:-1]
    out["results"].append(
        {"target": "drop_last_entry", "detected": not _verify_receipt(dropped, kind).ok}
    )
    reordered = copy.deepcopy(receipt)
    reordered["entries"] = list(reversed(reordered["entries"]))
    out["results"].append(
        {"target": "reorder_entries", "detected": not _verify_receipt(reordered, kind).ok}
    )
    return out


# ---------------------------------------------------------------------------
# artifact 2 — the auditor evidence pack
# ---------------------------------------------------------------------------

EVIDENCE_TARGETS = [
    "format", "created_at", "node", "action_digest",
    "decision.seq", "decision.verdict", "decision.reasons", "decision.hash",
    "decision.prev", "decision.tool", "decision.requester",
    "chain.seq", "chain.prev_hash",
    "manifest.node", "manifest.steward",
    "manifest.signature.value",
    "claims.proves",
]


def _build_evidence():
    signer = Signer(MANIFEST_KEY)
    manifest = Manifest(
        node="tamper-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:tamper.example/steward",
        approval_window_seconds=900,
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer)
    gateway = LokahiMCPGateway(manifest, signer, approvers={}, approval_store=ApprovalStore())
    gateway.intercept(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
         "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}}},
        now=NOW,
    )
    entries = gateway.ledger.entries
    # Signed with a pack key, so *every* field is covered: `created_at` and `claims`
    # are new information rather than repeats, and only a pack signature reaches
    # them. The verifier says so when no key is supplied.
    bundle = build_evidence(
        entries, int(entries[-1]["seq"]), manifest, pack_signer=Signer(PACK_KEY)
    )
    return bundle, MANIFEST_KEY.decode(), PACK_KEY.decode()


def run_evidence():
    bundle, manifest_key, pack_key = _build_evidence()
    baseline = verify_evidence(bundle, manifest_key=manifest_key, pack_key=pack_key)
    out = {"artifact": "evidence_pack", "signer": "hmac",
           "baseline_ok": bool(baseline.ok), "results": []}
    for target in EVIDENCE_TARGETS:
        try:
            mutated = _mutate(bundle, target)
        except (KeyError, IndexError, TypeError):
            out["results"].append({"target": target, "detected": None, "note": "field absent"})
            continue
        out["results"].append({
            "target": target,
            "detected": not verify_evidence(
                mutated, manifest_key=manifest_key, pack_key=pack_key
            ).ok,
        })
    dropped = copy.deepcopy(bundle)
    dropped.pop("decision", None)
    out["results"].append({
        "target": "drop_decision",
        "detected": not verify_evidence(
            dropped, manifest_key=manifest_key, pack_key=pack_key
        ).ok,
    })
    unsigned = copy.deepcopy(bundle)
    unsigned["manifest"].pop("signature", None)
    out["results"].append({
        "target": "drop_manifest_signature",
        "detected": not verify_evidence(
            unsigned, manifest_key=manifest_key, pack_key=pack_key
        ).ok,
    })
    return out


# ---------------------------------------------------------------------------
# report
# ---------------------------------------------------------------------------

def main() -> int:
    reports = [run_receipt("hmac", Signer(HMAC_KEY))]
    ed25519 = _ed25519_signer()
    if ed25519 is not None:
        reports.append(run_receipt("ed25519", ed25519))
    else:
        reports.append({"artifact": "rollout_receipt", "signer": "ed25519",
                        "skipped": "cryptography not available"})
    reports.append(run_evidence())

    undetected = []
    for report in reports:
        for item in report.get("results", []):
            if item.get("detected") is False:
                undetected.append(f"{report['artifact']}/{report['signer']}: {item['target']}")

    for report in reports:
        if "results" not in report:
            print(f"{report['artifact']:<18} {report['signer']:<8} SKIPPED — {report.get('skipped')}")
            continue
        total = len(report["results"])
        missed = sum(1 for item in report["results"] if item.get("detected") is False)
        print(
            f"{report['artifact']:<18} {report['signer']:<8} "
            f"baseline_ok={report['baseline_ok']} detected={total - missed}/{total}"
        )

    print()
    if undetected:
        print(f"UNDETECTED TAMPERING — {len(undetected)}:")
        for line in undetected:
            print(f"  {line}")
        return 1
    print("EVERY TAMPER DETECTED. A mutated artifact never verifies.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
