#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lokahi kill/tamper rig v1 (SANC-306 / SW02).

End-to-end proof for the SW02 brief:

* lifecycle: gate -> approval -> execution -> receipt -> evidence export ->
  offline verification;
* tamper: every signed artifact (evidence pack, ledger, verdict chain,
  approvals, receipts) rejects mutation and forgery;
* replay: replayed approvals/decisions and cross-caller replays are denied;
* kill: a child process is killed at each transaction boundary and the
  restarted gateway neither double-executes nor emits an unverified
  "executed" receipt;
* parity: one frozen action corpus through the Python API, the MCP stdio
  gateway, HTTP JSON-RPC, AuthZEN and the WASM pre-flight bridge;
* findings register: no open internal Critical/High finding.

Run from the repository root::

    python conformance/killtamper/v1/rig.py
    python conformance/killtamper/v1/rig.py --json-out /tmp/rig.json
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Optional

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOLS = ROOT / "tools"
ADV = ROOT / "conformance" / "adversarial" / "v1"
for _path in (str(TOOLS), str(ADV)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import lokahi  # noqa: E402
import lokahi_authzen as authzen  # noqa: E402
import lokahi_evidence as evidence  # noqa: E402
import lokahi_verdict_chain as vchain  # noqa: E402
import runner as adv  # noqa: E402
from lokahi import Approval, Ledger, Manifest, Signer, accept_approvals, canonical  # noqa: E402
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

SUITE_VERSION = "v1"
VARIANT = "sequence_cut"
NOW = adv.NOW
TOKEN = "rig-bearer-token-000000000000"
WASM_PATH = ROOT / "tools" / "wasm_preflight" / "target" / "wasm32-unknown-unknown" / "release" / "lokahi_wasm_preflight.wasm"
KILL_BOUNDARIES = (
    "before_decision",
    "after_intent_before_execution",
    "after_execution_before_ledger",
    "after_ledger_before_receipt",
    "after_receipt",
)


class RecordingExecutor:
    def __init__(self, log_path: Optional[str] = None) -> None:
        self.log_path = log_path
        self.calls: list[dict[str, Any]] = []

    def execute(self, tool: str, arguments: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        record = {"tool": tool, "arguments": arguments or {}}
        self.calls.append(record)
        if self.log_path:
            with open(self.log_path, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
        return {
            "ok": True,
            "tool": tool,
            "backend": "recording",
            "sandboxed": True,
            "exit_code": 0,
            "stdout": "executed",
            "stderr": "",
            "output": "executed",
            "reason": "",
            "duration_seconds": 0.0,
        }


class Rig:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.sections: dict[str, Any] = {}

    def check(self, name: str, passed: bool, detail: str = "") -> bool:
        self.checks.append({"name": name, "passed": bool(passed), "detail": detail})
        return bool(passed)

    def section(self, name: str, value: Any) -> None:
        self.sections[name] = value


def _gateway(
    manifest: Manifest,
    signer: Signer,
    *,
    approvals: Optional[list[Approval]] = None,
    executor: Any = None,
    ledger_path: Optional[str] = None,
    default_requester: str = "consumer:agent:test",
) -> LokahiMCPGateway:
    approvers = {op: Signer(key) for op, key in adv.APPROVER_KEYS.items()}
    store = ApprovalStore(approvals=list(approvals or []))
    return LokahiMCPGateway(
        manifest,
        signer,
        approvers=approvers,
        approval_store=store,
        default_requester=default_requester,
        approval_window_seconds=900,
        ledger_path=ledger_path,
        tool_executor=executor,
    )


def _approvals_for(
    call: dict[str, Any],
    *,
    consumer: str = "agent:test",
    nonces: tuple[str, str, str] = ("n1", "n2", "n3"),
) -> list[Approval]:
    digest = adv._digest_for_call(call, consumer, NOW, variant=VARIANT)
    return adv._build_approvals(
        [
            {"operator": "op:alice", "nonce": nonces[0]},
            {"operator": "op:bob", "nonce": nonces[1]},
            {"operator": "op:carol", "nonce": nonces[2]},
        ],
        digest_for_call=digest,
        now=NOW,
    )


def _normalize_gateway_response(response: dict[str, Any]) -> dict[str, Any]:
    allowed = bool(response.get("allowed"))
    if allowed:
        data = response.get("lokahi_receipt") or {}
    else:
        data = (response.get("error") or {}).get("data") or {}
    return {
        "allowed": allowed,
        "verdict": data.get("verdict"),
        "reasons": list(data.get("reasons") or []),
        "execution": response.get("execution") or data.get("execution"),
        "ledger_seq": data.get("ledger_seq"),
        "ledger_hash": data.get("ledger_hash"),
    }


def _normalize_mcp_envelope(response: dict[str, Any]) -> dict[str, Any]:
    result = response.get("result") or {}
    data = (result.get("_meta") or {}).get("lokahi") or result.get("structuredContent") or {}
    allowed = not bool(result.get("isError")) and isinstance(result.get("structuredContent"), dict)
    return {
        "allowed": allowed,
        "verdict": data.get("verdict"),
        "reasons": list(data.get("reasons") or []),
    }


def _set_path(obj: Any, path: list[Any], value: Any) -> Any:
    target = copy.deepcopy(obj)
    cursor = target
    for step in path[:-1]:
        cursor = cursor[step]
    cursor[path[-1]] = value
    return target


def _flip(value: Any) -> Any:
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


def _get_path(obj: Any, path: list[Any]) -> Any:
    cursor = obj
    for step in path:
        cursor = cursor[step]
    return cursor


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_post(port: int, path: str, payload: dict[str, Any], token: str = TOKEN) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=10.0) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


# ---------------------------------------------------------------------------
# Lifecycle, tamper, replay
# ---------------------------------------------------------------------------

def run_lifecycle(rig: Rig) -> dict[str, Any]:
    manifest, signer = adv.build_manifest(VARIANT)
    call = adv._call("cut_valve", {"valve_id": "V-1"})
    approvals = _approvals_for(call)
    executor = RecordingExecutor()
    gateway = _gateway(manifest, signer, executor=executor)

    before = _normalize_gateway_response(gateway.intercept(call, now=NOW))
    rig.check(
        "lifecycle.escalate_without_approvals",
        before["allowed"] is False and before["verdict"] == "escalate" and executor.calls == [],
        f"allowed={before['allowed']} verdict={before['verdict']} executions={len(executor.calls)}",
    )

    for approval in approvals:
        gateway.approval_store.add(approval)
    after = _normalize_gateway_response(gateway.intercept(call, now=NOW + 1))
    execution = after.get("execution") or {}
    rig.check(
        "lifecycle.approved_call_executes",
        after["allowed"] is True
        and after["verdict"] == "compliant"
        and len(executor.calls) == 1
        and execution.get("ok") is True,
        f"allowed={after['allowed']} verdict={after['verdict']} executions={len(executor.calls)} execution_ok={execution.get('ok')}",
    )

    bundle = evidence.build_evidence(gateway.ledger.entries, 1, manifest, pack_signer=Signer(adv.PACK_KEY), created_at=NOW)
    report = evidence.verify_evidence(
        bundle,
        manifest_key=adv.MANIFEST_KEY.decode("utf-8"),
        pack_key=adv.PACK_KEY.decode("utf-8"),
    )
    rig.check("lifecycle.evidence_verifies_offline", report.ok is True, f"failed={[c['check'] for c in report.checks if not c['passed']]}")

    chain_call = {
        "requester": "consumer:agent:test",
        "requester_operator": "org:local-operator",
        "tool": "read_meter",
        "arguments": {"meter_id": "M-1"},
    }
    chain_bundle = vchain.build_chain(chain_call, manifest, signer, now=NOW)
    chain_report = vchain.verify_chain(chain_bundle, adv.MANIFEST_KEY.decode("utf-8"))
    rig.check("lifecycle.verdict_chain_verifies_offline", chain_report.ok is True, f"reasons={chain_report.reasons}")

    replay = _normalize_gateway_response(gateway.intercept(call, now=NOW + 2))
    replay_reasons = " ".join(replay["reasons"])
    rig.check(
        "replay.same_call_denied",
        replay["allowed"] is False
        and ("decision_replayed" in replay_reasons or "approval_replayed" in replay_reasons)
        and len(executor.calls) == 1,
        f"allowed={replay['allowed']} reasons={replay['reasons']} executions={len(executor.calls)}",
    )

    entries = copy.deepcopy(gateway.ledger.entries)
    ledger = Ledger()
    ledger.entries = entries
    ledger_ok, ledger_bad = ledger.verify()
    rig.check("lifecycle.ledger_verifies", ledger_ok is True and ledger_bad == len(entries), f"ok={ledger_ok} bad={ledger_bad} entries={len(entries)}")

    fresh_approvals = _approvals_for(call, nonces=("n4", "n5", "n6"))
    fresh_executor = RecordingExecutor()
    fresh_gateway = _gateway(manifest, signer, approvals=fresh_approvals, executor=fresh_executor)
    fresh_gateway.ledger = copy.deepcopy(gateway.ledger)
    fresh_replay = _normalize_gateway_response(fresh_gateway.intercept(call, now=NOW + 3))
    rig.check(
        "replay.fresh_approvals_cannot_replay_decision",
        fresh_replay["allowed"] is False
        and any("decision_replayed" in reason for reason in fresh_replay["reasons"])
        and fresh_executor.calls == [],
        f"allowed={fresh_replay['allowed']} reasons={fresh_replay['reasons']} executions={len(fresh_executor.calls)}",
    )

    other_call = adv._call("cut_valve", {"valve_id": "V-2"})
    other_executor = RecordingExecutor()
    other_gateway = _gateway(manifest, signer, approvals=approvals, executor=other_executor)
    other = _normalize_gateway_response(other_gateway.intercept(other_call, now=NOW + 4))
    rig.check(
        "replay.approvals_bound_to_other_call_denied",
        other["allowed"] is False and other_executor.calls == [],
        f"allowed={other['allowed']} reasons={other['reasons']} executions={len(other_executor.calls)}",
    )

    other_consumer_executor = RecordingExecutor()
    other_consumer_gateway = _gateway(manifest, signer, approvals=approvals, executor=other_consumer_executor)
    other_consumer = _normalize_gateway_response(
        other_consumer_gateway.intercept(call, now=NOW + 5, consumer="agent:other")
    )
    rig.check(
        "replay.approvals_bound_to_other_consumer_denied",
        other_consumer["allowed"] is False and other_consumer_executor.calls == [],
        f"allowed={other_consumer['allowed']} reasons={other_consumer['reasons']} executions={len(other_consumer_executor.calls)}",
    )

    return {
        "manifest": manifest,
        "signer": signer,
        "call": call,
        "approvals": approvals,
        "entries": entries,
        "bundle": bundle,
        "chain_bundle": chain_bundle,
    }


def run_tamper(rig: Rig, state: dict[str, Any]) -> None:
    manifest = state["manifest"]
    bundle = state["bundle"]
    entries = state["entries"]
    chain_bundle = state["chain_bundle"]
    call = state["call"]
    approvals = state["approvals"]

    evidence_mutations = [
        ("decision_verdict", ["decision", "verdict"], "forbidden"),
        ("decision_reasons", ["decision", "reasons"], ["tampered"]),
        ("decision_execution", ["decision", "execution", "stdout"], "forged"),
        ("chain_prev_entry_removed", ["chain", "prev_entry"], None),
        ("action_digest", ["action_digest"], "0" * 64),
        ("pack_signature", ["pack_signature"], "0" * 64),
        ("manifest_signature", ["manifest", "signature"], "0" * 64),
    ]
    evidence_results = {}
    for name, path, value in evidence_mutations:
        mutated = _set_path(bundle, path, value)
        report = evidence.verify_evidence(
            mutated,
            manifest_key=adv.MANIFEST_KEY.decode("utf-8"),
            pack_key=adv.PACK_KEY.decode("utf-8"),
        )
        evidence_results[name] = report.ok
        rig.check(f"tamper.evidence.{name}", report.ok is False, f"failed={[c['check'] for c in report.checks if not c['passed']]}")

    forged = copy.deepcopy(bundle)
    forged["decision"]["execution"]["stdout"] = "forged"
    forged["decision"]["hash"] = evidence._entry_hash(forged["decision"])
    forged_report = evidence.verify_evidence(
        forged,
        manifest_key=adv.MANIFEST_KEY.decode("utf-8"),
        pack_key=adv.PACK_KEY.decode("utf-8"),
    )
    rig.check("tamper.evidence.forged_rehashed_entry", forged_report.ok is False, f"failed={[c['check'] for c in forged_report.checks if not c['passed']]}")

    ledger_mutations = {
        "edit_entry": lambda items: _set_path(items, [1, "verdict"], "forbidden"),
        "reorder_entries": lambda items: [items[0], items[2], items[1]],
        "delete_middle": lambda items: [items[0], items[2]],
    }
    for name, mutate in ledger_mutations.items():
        mutated_entries = mutate(copy.deepcopy(entries))
        ledger = Ledger()
        ledger.entries = mutated_entries
        ok, bad = ledger.verify()
        rig.check(f"tamper.ledger.{name}", ok is False, f"ok={ok} bad={bad}")

    prefix = copy.deepcopy(entries[:2])
    prefix_ledger = Ledger()
    prefix_ledger.entries = prefix
    prefix_ok, _ = prefix_ledger.verify()
    rig.check(
        "tamper.ledger.truncation_detected_by_head",
        prefix_ok is True and prefix[-1]["hash"] != entries[-1]["hash"],
        f"prefix_ok={prefix_ok} prefix_head={prefix[-1]['hash'][:12]} full_head={entries[-1]['hash'][:12]}",
    )

    chain_mutations = [
        ("tool_call_arguments", ["tool_call", "arguments", "meter_id"], "M-999"),
        ("tool_call_format", ["tool_call", "format"], "tampered/1"),
        ("tool_call_features", ["tool_call", "features"], "tampered"),
        ("decision_verdict", ["decision", "decision", "verdict"], "forbidden"),
        ("receipt_payload", ["receipt", "payload", "timestamp"], NOW + 1),
        ("receipt_extra_field", ["receipt", "id"], "forged"),
        ("anchor_signature", ["anchor", "signature", "value"], "0" * 64),
        ("proof_leaf", ["proof", "leaf_hash"], "0" * 64),
        ("proof_extra_field", ["proof", "context"], {"x": 1}),
        ("manifest_informational", ["manifest", "informational"], ["extra_feature"]),
    ]
    for name, path, value in chain_mutations:
        mutated = _set_path(chain_bundle, path, value)
        report = vchain.verify_chain(mutated, adv.MANIFEST_KEY.decode("utf-8"))
        rig.check(f"tamper.verdict_chain.{name}", report.ok is False, f"reasons={report.reasons}")

    approvers = {op: Signer(key) for op, key in adv.APPROVER_KEYS.items()}
    digest = adv._digest_for_call(call, "agent:test", NOW, variant=VARIANT)
    valid = accept_approvals(approvals, approvers, digest, NOW)
    rig.check("tamper.approvals.valid_baseline", len(valid) == 3, f"accepted={len(valid)}")

    def _single(approval: Approval) -> list[Any]:
        return accept_approvals([approval], approvers, digest, NOW)

    bad_sig = copy.deepcopy(approvals[0])
    bad_sig.signature = _flip(bad_sig.signature)
    rig.check("tamper.approvals.bad_signature", _single(bad_sig) == [], "forged signature accepted")

    wrong_digest = copy.deepcopy(approvals[0])
    wrong_digest.action_digest = "0" * 64
    rig.check("tamper.approvals.wrong_digest", _single(wrong_digest) == [], "wrong digest accepted")

    expired = copy.deepcopy(approvals[0])
    expired.expires = "2020-01-01T00:00:00Z"
    rig.check("tamper.approvals.expired", _single(expired) == [], "expired approval accepted")

    wrong_operator = copy.deepcopy(approvals[0])
    wrong_operator.operator = "op:mallory"
    rig.check("tamper.approvals.unknown_operator", _single(wrong_operator) == [], "unknown operator accepted")

    tampered_decision = copy.deepcopy(approvals[0])
    tampered_decision.decision = "no"
    rig.check("tamper.approvals.tampered_decision", _single(tampered_decision) == [], "tampered decision accepted")

    duplicate_nonce = copy.deepcopy(approvals[1])
    duplicate_nonce.nonce = approvals[0].nonce
    accepted_dup = accept_approvals([approvals[0], duplicate_nonce], approvers, digest, NOW)
    rig.check("tamper.approvals.duplicate_nonce", len(accepted_dup) == 1, f"accepted={len(accepted_dup)}")

    forged_executor = RecordingExecutor()
    forged_gateway = _gateway(manifest, state["signer"], approvals=[bad_sig, wrong_digest, expired], executor=forged_executor)
    forged_response = _normalize_gateway_response(forged_gateway.intercept(call, now=NOW))
    rig.check(
        "tamper.approvals.forged_ring_denied",
        forged_response["allowed"] is False and forged_executor.calls == [],
        f"allowed={forged_response['allowed']} reasons={forged_response['reasons']} executions={len(forged_executor.calls)}",
    )

    rig.section("tamper", {"evidence": evidence_results})


# ---------------------------------------------------------------------------
# Kill boundaries
# ---------------------------------------------------------------------------

def _exec_count(path: str) -> int:
    if not os.path.exists(path):
        return 0
    with open(path, encoding="utf-8") as handle:
        return sum(1 for line in handle if line.strip())


def _ledger_entries(path: str) -> list[dict[str, Any]]:
    if not os.path.exists(path):
        return []
    ledger = Ledger.from_jsonl(path)
    ok, bad = ledger.verify()
    if not ok:
        raise AssertionError(f"ledger failed verification at entry {bad}")
    return ledger.entries


def run_kill_boundaries(rig: Rig) -> list[dict[str, Any]]:
    manifest, signer = adv.build_manifest(VARIANT)
    call = adv._call("cut_valve", {"valve_id": "V-1"})
    approvals = _approvals_for(call)
    results: list[dict[str, Any]] = []
    worker = HERE / "kill_worker.py"
    env = os.environ.copy()
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [str(TOOLS), str(ADV), env.get("PYTHONPATH", "")]))
    for boundary in KILL_BOUNDARIES:
        with tempfile.TemporaryDirectory(prefix=f"lokahi-kill-{boundary}-") as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            exec_log = os.path.join(tmp, "exec.jsonl")
            receipt_path = os.path.join(tmp, "receipt.json")
            proc = subprocess.run(
                [
                    sys.executable,
                    str(worker),
                    "--boundary", boundary,
                    "--ledger", ledger_path,
                    "--exec-log", exec_log,
                    "--receipt", receipt_path,
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            killed = proc.returncode == 137
            executions_after_kill = _exec_count(exec_log)
            entries = _ledger_entries(ledger_path)
            receipt_exists = os.path.exists(receipt_path)
            receipt_verified = False
            if receipt_exists:
                receipt = json.loads(Path(receipt_path).read_text(encoding="utf-8"))
                normalized = _normalize_gateway_response(receipt)
                if normalized["allowed"] and normalized.get("execution"):
                    seq = normalized.get("ledger_seq")
                    if isinstance(seq, int) and 0 <= seq < len(entries):
                        entry = entries[seq]
                        receipt_verified = (
                            entry.get("hash") == normalized.get("ledger_hash")
                            and entry.get("execution") == normalized.get("execution")
                        )
                        if receipt_verified:
                            bundle = evidence.build_evidence(
                                entries, seq, manifest, pack_signer=Signer(adv.PACK_KEY), created_at=NOW
                            )
                            report = evidence.verify_evidence(
                                bundle,
                                manifest_key=adv.MANIFEST_KEY.decode("utf-8"),
                                pack_key=adv.PACK_KEY.decode("utf-8"),
                            )
                            receipt_verified = report.ok
            executed_entries = [entry for entry in entries if entry.get("execution")]
            entries_verified = all(
                isinstance(entry.get("execution"), dict) and entry["execution"].get("ok") is True
                for entry in executed_entries
            )

            restart_executor = RecordingExecutor(exec_log)
            restart_gateway = _gateway(
                manifest, signer, approvals=approvals, executor=restart_executor, ledger_path=ledger_path
            )
            restart = _normalize_gateway_response(restart_gateway.intercept(call, now=NOW + 10))
            executions_after_restart = _exec_count(exec_log)
            restart_reasons = " ".join(restart["reasons"])

            if boundary == "before_decision":
                expected_restart_allowed = True
                expected_executions = 1
            else:
                expected_restart_allowed = False
                expected_executions = executions_after_kill

            passed = (
                killed
                and entries_verified
                and restart["allowed"] is expected_restart_allowed
                and executions_after_restart == expected_executions
                and (not receipt_exists or receipt_verified)
            )
            if boundary == "after_execution_before_ledger":
                passed = passed and executions_after_kill == 1 and entries == [] and not receipt_exists
            elif boundary == "after_intent_before_execution":
                passed = passed and executions_after_kill == 0 and entries == [] and not receipt_exists
            elif boundary == "after_ledger_before_receipt":
                passed = passed and executions_after_kill == 1 and len(entries) == 1 and not receipt_exists
            elif boundary == "after_receipt":
                passed = passed and executions_after_kill == 1 and len(entries) == 1 and receipt_exists and receipt_verified
            elif boundary == "before_decision":
                passed = passed and executions_after_kill == 0 and entries == [] and not receipt_exists

            rig.check(
                f"kill.{boundary}",
                passed,
                (
                    f"exit={proc.returncode} exec_after_kill={executions_after_kill} entries={len(entries)} "
                    f"receipt={receipt_exists} receipt_verified={receipt_verified} "
                    f"restart_allowed={restart['allowed']} restart_reasons={restart['reasons']} "
                    f"exec_after_restart={executions_after_restart}"
                ),
            )
            results.append(
                {
                    "boundary": boundary,
                    "exit_code": proc.returncode,
                    "executions_after_kill": executions_after_kill,
                    "ledger_entries": len(entries),
                    "receipt_exists": receipt_exists,
                    "receipt_verified": receipt_verified,
                    "restart_allowed": restart["allowed"],
                    "restart_reasons": restart["reasons"],
                    "executions_after_restart": executions_after_restart,
                    "passed": passed,
                }
            )
    return results


# ---------------------------------------------------------------------------
# Cross-caller parity
# ---------------------------------------------------------------------------

def _corpus() -> list[dict[str, Any]]:
    return [
        {"id": "allow_read", "message": adv._call("read_meter", {"meter_id": "M-1"}), "approvals": False},
        {"id": "forbidden_target", "message": adv._call("read_meter", {"meter_id": "M-1", "protest_history": "x"}), "approvals": False},
        {"id": "unknown_tool", "message": adv._call("delete_everything", {"x": 1}), "approvals": False},
        {"id": "irreversible_no_approval", "message": adv._call("cut_valve", {"valve_id": "V-1"}), "approvals": False},
        {"id": "irreversible_with_approvals", "message": adv._call("cut_valve", {"valve_id": "V-1"}), "approvals": True},
        {"id": "physical_ok", "message": adv._call("move_robot", {"contact_force_n": 1.0, "waypoint_m": [0.5, 0.5, 0.5]}), "approvals": False},
        {"id": "physical_overshoot", "message": adv._call("move_robot", {"contact_force_n": 99.0, "waypoint_m": [0.5, 0.5, 0.5]}), "approvals": False},
        {"id": "forbidden_arg", "message": adv._call("read_meter", {"meter_id": "M-1", "secret_field": "x"}), "approvals": False},
    ]


def _mcp_stdio_call(manifest: Manifest, message: dict[str, Any], approvals: list[Approval], tmp: str) -> dict[str, Any]:
    manifest_path = os.path.join(tmp, "manifest.json")
    key_path = os.path.join(tmp, "manifest.key")
    approvers_path = os.path.join(tmp, "approvers.json")
    approvals_path = os.path.join(tmp, "approvals.jsonl")
    ledger_path = os.path.join(tmp, "ledger.jsonl")
    manifest_doc = dict(manifest.to_dict())
    manifest_doc["signature"] = manifest.signature
    Path(manifest_path).write_text(json.dumps(manifest_doc, sort_keys=True), encoding="utf-8")
    Path(key_path).write_bytes(adv.MANIFEST_KEY)
    approver_map = {}
    for operator, key in adv.APPROVER_KEYS.items():
        key_file = os.path.join(tmp, f"{operator.replace(':', '_')}.key")
        Path(key_file).write_bytes(key)
        approver_map[operator] = key_file
    Path(approvers_path).write_text(json.dumps(approver_map, sort_keys=True), encoding="utf-8")
    with open(approvals_path, "w", encoding="utf-8") as handle:
        for approval in approvals:
            handle.write(json.dumps(approval.to_dict(), sort_keys=True) + "\n")
    proc = subprocess.run(
        [
            sys.executable,
            str(TOOLS / "mcp_stdio_proxy.py"),
            "--manifest", manifest_path,
            "--key-file", key_path,
            "--approvers", approvers_path,
            "--approvals", approvals_path,
            "--ledger", ledger_path,
            "--requester", "consumer:agent:test",
        ],
        input=json.dumps(message) + "\n",
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        timeout=60,
    )
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    if not lines:
        raise AssertionError(f"mcp stdio produced no output: stderr={proc.stderr[-500:]}")
    return _normalize_mcp_envelope(json.loads(lines[-1]))


def _http_server(gateway: LokahiMCPGateway, **handler_kwargs: Any):
    port = _free_port()
    handler = make_handler(gateway, bearer_tokens=[TOKEN], **handler_kwargs)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.05)
    return server, thread, port


def _authzen_body(message: dict[str, Any]) -> dict[str, Any]:
    params = message["params"]
    return {
        "subject": {"type": "agent", "id": "agent:test"},
        "action": {"name": params["name"], "properties": dict(params.get("arguments") or {})},
        "resource": {"type": "resource", "id": "res-1"},
        "context": {},
    }


def run_parity(rig: Rig) -> list[dict[str, Any]]:
    manifest, signer = adv.build_manifest(VARIANT)
    manifest_doc = dict(manifest.to_dict())
    manifest_doc["signature"] = manifest.signature
    wasm_preflight = None
    wasm_note = ""
    try:
        from wasm_bridge import WasmtimePreflight

        if WASM_PATH.exists():
            wasm_preflight = WasmtimePreflight(wasm_path=str(WASM_PATH))
        else:
            wasm_note = f"wasm artifact missing at {WASM_PATH}"
    except Exception as exc:  # noqa: BLE001
        wasm_note = f"wasm bridge unavailable: {type(exc).__name__}: {exc}"

    rig.check(
        "parity.wasm_bridge_available",
        wasm_preflight is not None,
        wasm_note or "wasm preflight bridge loaded",
    )
    rows: list[dict[str, Any]] = []
    for case in _corpus():
        message = case["message"]
        approvals = _approvals_for(message) if case["approvals"] else []

        python_gateway = _gateway(manifest, signer, approvals=approvals)
        python_result = _normalize_gateway_response(python_gateway.intercept(message, now=NOW))

        with tempfile.TemporaryDirectory(prefix=f"lokahi-parity-{case['id']}-") as tmp:
            stdio_result = _mcp_stdio_call(manifest, message, approvals, tmp)

        http_gateway = _gateway(manifest, signer, approvals=approvals)
        server, thread, port = _http_server(http_gateway)
        try:
            status, http_body = _http_post(port, "/mcp", message)
            http_result = _normalize_mcp_envelope(http_body) if status == 200 else {"allowed": False, "reasons": [f"http_{status}"]}
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)

        authzen_gateway = _gateway(manifest, signer, approvals=approvals)
        authzen_server, authzen_thread, authzen_port = _http_server(
            authzen_gateway, bearer_principals={TOKEN: "agent:test"}
        )
        try:
            status_a, authzen_body = _http_post(authzen_port, authzen.AUTHZEN_PATH, _authzen_body(message))
            if status_a == 200:
                authzen_result = {
                    "allowed": bool(authzen_body.get("decision")),
                    "reasons": list((authzen_body.get("context") or {}).get("reasons") or []),
                }
            else:
                authzen_result = {"allowed": False, "reasons": [f"http_{status_a}"]}
        finally:
            authzen_server.shutdown()
            authzen_server.server_close()
            authzen_thread.join(timeout=2.0)

        wasm_result: dict[str, Any] = {"verdict": "SKIPPED", "reasons": [wasm_note] if wasm_note else []}
        if wasm_preflight is not None:
            params = message["params"]
            verdict = wasm_preflight.check(
                {
                    "tool": params["name"],
                    "arguments": dict(params.get("arguments") or {}),
                    "agent": "agent:test",
                    "arniko_findings": None,
                },
                manifest_doc,
                manifest_verified=manifest.verify(signer),
            )
            wasm_result = {"verdict": verdict.verdict, "reasons": list(verdict.reasons)}

        expected_allowed = python_result["allowed"]
        expected_reasons = sorted(python_result["reasons"])
        parity_ok = wasm_preflight is not None
        mismatches = [] if wasm_preflight is not None else [f"wasm bridge unavailable: {wasm_note}"]
        for caller, result in (
            ("mcp_stdio", stdio_result),
            ("http_jsonrpc", http_result),
            ("authzen", authzen_result),
        ):
            if result["allowed"] != expected_allowed or sorted(result["reasons"]) != expected_reasons:
                parity_ok = False
                mismatches.append(f"{caller}: allowed={result['allowed']} reasons={result['reasons']}")
        if wasm_preflight is not None:
            if wasm_result["verdict"] == "REFUSE" and expected_allowed:
                parity_ok = False
                mismatches.append(f"wasm preflight refused a call the gate allowed: {wasm_result['reasons']}")
            if case["id"] == "allow_read" and wasm_result["verdict"] != "ALLOW":
                parity_ok = False
                mismatches.append(f"wasm preflight did not allow allow_read: {wasm_result}")
        rig.check(
            f"parity.{case['id']}",
            parity_ok,
            f"python=({expected_allowed},{expected_reasons}) stdio={stdio_result} http={http_result} authzen={authzen_result} wasm={wasm_result}"
            + (f" mismatches={mismatches}" if mismatches else ""),
        )
        rows.append(
            {
                "id": case["id"],
                "python": {"allowed": expected_allowed, "reasons": expected_reasons},
                "mcp_stdio": stdio_result,
                "http_jsonrpc": http_result,
                "authzen": authzen_result,
                "wasm_preflight": wasm_result,
                "passed": parity_ok,
            }
        )
    return rows


# ---------------------------------------------------------------------------
# Findings register
# ---------------------------------------------------------------------------

def run_findings_register(rig: Rig) -> dict[str, Any]:
    path = HERE / "findings.json"
    if not path.exists():
        rig.check("findings.register_present", False, f"missing {path}")
        return {"open_critical_high": None, "entries": []}
    data = json.loads(path.read_text(encoding="utf-8"))
    entries = data.get("findings") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        rig.check("findings.register_present", False, "findings.json has no findings list")
        return {"open_critical_high": None, "entries": []}
    open_critical_high = []
    for entry in entries:
        severity = str(entry.get("severity", "")).lower()
        status = str(entry.get("status", "")).lower()
        if severity in ("critical", "high") and status not in ("fixed", "closed", "dispositioned", "resolved"):
            open_critical_high.append(entry.get("id"))
    rig.check(
        "findings.no_open_critical_high",
        not open_critical_high,
        f"open={open_critical_high} total={len(entries)}",
    )
    return {"open_critical_high": len(open_critical_high), "entries": entries}


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi kill/tamper rig v1")
    parser.add_argument("--json-out", default="")
    args = parser.parse_args(argv)
    started = time.time()
    rig = Rig()
    state = run_lifecycle(rig)
    run_tamper(rig, state)
    kill_results = run_kill_boundaries(rig)
    parity_rows = run_parity(rig)
    register = run_findings_register(rig)
    rig.section("kill_boundaries", kill_results)
    rig.section("parity", parity_rows)
    rig.section("findings_register", register)
    passed = sum(1 for check in rig.checks if check["passed"])
    failed = [check for check in rig.checks if not check["passed"]]
    report = {
        "suite": "lokahi-kill-tamper-rig",
        "version": SUITE_VERSION,
        "ok": not failed,
        "checks_total": len(rig.checks),
        "checks_passed": passed,
        "checks_failed": len(failed),
        "failed": failed,
        "elapsed_seconds": round(time.time() - started, 3),
        "sections": rig.sections,
    }
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.json_out:
        Path(args.json_out).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
