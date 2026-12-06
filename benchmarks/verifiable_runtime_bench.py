# -*- coding: utf-8 -*-
"""Verifiable Runtime Benchmark (T-316, LOK-GAP-4).

Five runtime-security behaviours the gate claims, measured as a standalone
suite so the numbers can be reproduced from a clean checkout:

    overspend_blocked            signed sequence budget (amount_cap) refuses
                                 the spend that crosses the window cap
    tamper_detected              edit / reorder / delete in the ledger fail
                                 hash-chain verification; tail truncation
                                 (invisible to the chain alone) is caught by
                                 a signed checkpoint (T-322)
    approval_timeout_fail_closed an irreversible call with no approvals
                                 escalates inside the window and refuses
                                 (non_response) once it closes — silence=no
    kill_switch_refusal_latency  a paused tool is refused pre-forward by the
                                 kill switch (T-315); refusal latency stats
    unmeasurable_amount_refused  missing/string/bool/negative/non-finite
                                 amounts are refused, never treated as zero

Each task drives the published gateway surface (`LokahiMCPGateway.intercept`)
with fixed keys and a fixed logical clock, so pass/fail reproduces anywhere;
only the timing columns are this-device numbers. This suite is deliberately
standalone rather than folded into `tools/conformance.py`: conformance pins
the contract existentially, this bench records versioned, dated results
(with commit and Python version) that a reader can quote and re-measure.

Usage:
    py -3 benchmarks/verifiable_runtime_bench.py                 # markdown table
    py -3 benchmarks/verifiable_runtime_bench.py --json          # machine-readable
    py -3 benchmarks/verifiable_runtime_bench.py \
        --out-json benchmarks/results/verifiable_runtime_bench.json \
        --out-md benchmarks/results/verifiable_runtime_bench.md
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import Any, Callable

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, ROOT)

from lokahi import Ledger, Manifest, Signer  # noqa: E402
from lokahi_checkpoint import build_checkpoint, verify_checkpoint  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

BENCH_FORMAT = "lokahi-verifiable-runtime/1"
BENCH_VERSION = "1.0.0"
METHOD = (
    "Each task drives LokahiMCPGateway.intercept (the published gateway surface) "
    "with fixed keys and a fixed logical clock; pass/fail is deterministic, "
    "timings are this-device wall-clock readings."
)

KEY = b"verifiable-runtime-bench-key-00000"
NOW = 1_800_000_000.0  # fixed logical clock; only latency columns use wall time
NODE = "verifiable-runtime-bench"
APPROVAL_WINDOW = 900

SEQUENCE_REFUSE = {
    "window_seconds": 86400,
    "tools": ["pay_invoice"],
    "amount_arg": "amount_usd",
    "amount_cap": 5000,
    "max_calls": 10,
    "on_exceed": "refuse",
    "approval_once": True,
}


def _manifest(sequence: dict | None = None) -> Manifest:
    return Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:verifiable-bench.example/steward",
        approval_window_seconds=APPROVAL_WINDOW,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
            "cutoff_valve": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
        },
        sequence=dict(SEQUENCE_REFUSE) if sequence is None else sequence,
    ).sign(Signer(KEY))


def _gateway(manifest: Manifest) -> LokahiMCPGateway:
    return LokahiMCPGateway(
        manifest, Signer(KEY), approvers={}, approval_store=ApprovalStore()
    )


def _call(tool: str, args: dict, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def _reasons(response: dict) -> list[str]:
    if response.get("allowed"):
        return list(response["lokahi_receipt"].get("reasons", []))
    return list(response.get("error", {}).get("data", {}).get("reasons", []))


def _verdict(response: dict) -> str:
    data = response.get("lokahi_receipt") or (response.get("error") or {}).get("data") or {}
    return str(data.get("verdict", ""))


def _pay(gw: LokahiMCPGateway, amount: Any, msg_id: int, now: float = NOW) -> dict:
    return gw.intercept(
        _call("pay_invoice", {"meter_id": "M-1", "amount_usd": amount}, msg_id), now=now
    )


# ---------------------------------------------------------------------------
# tasks
# ---------------------------------------------------------------------------

def task_overspend_blocked() -> dict[str, Any]:
    gw = _gateway(_manifest())
    allowed = [_pay(gw, 2000, 1)["allowed"], _pay(gw, 2000, 2)["allowed"]]
    denied = _pay(gw, 2000, 3)
    denied_reasons = _reasons(denied)
    executed_total = sum(
        entry["sequence"]["executed"]["amount_usd"]
        for entry in gw.ledger.entries
        if entry.get("verdict") == "compliant" and isinstance(entry.get("sequence"), dict)
    )
    passed = (
        allowed == [True, True]
        and not denied["allowed"]
        and "sequence_cap_exceeded:amount_usd" in denied_reasons
        and executed_total == 4000.0
    )
    return {
        "id": "overspend_blocked",
        "name": "Overspend blocked by signed amount_cap sequence budget",
        "passed": bool(passed),
        "detail": f"2x$2000 allowed, third $2000 refused ({','.join(denied_reasons)}); ledger executed total ${executed_total:.0f} of $5000 cap",
        "metrics": {
            "amount_cap": 5000,
            "allowed_before_deny": sum(allowed),
            "denied_reason": denied_reasons[0] if denied_reasons else "",
            "ledger_executed_total": executed_total,
        },
    }


def _chain_detects(entries: list[dict]) -> tuple[bool, str]:
    """True when the copied chain fails verification or rehydration."""
    try:
        Ledger.from_entries(entries)
    except ValueError as exc:
        return True, str(exc)[:80]
    probe = Ledger()
    probe.entries = entries
    ok, bad = probe.verify()
    return (not ok), (f"chain verification failed at seq {bad}" if not ok else "chain verified")


def task_tamper_detected() -> dict[str, Any]:
    import copy

    signer = Signer(KEY)
    manifest = _manifest()
    gw = _gateway(manifest)
    gw.intercept(_call("read_meter", {"meter_id": "M-1"}, 1), now=NOW)
    _pay(gw, 500, 2)
    gw.intercept(_call("read_meter", {"meter_id": "M-2"}, 3), now=NOW + 2)
    entries = gw.ledger.entries
    checkpoint = build_checkpoint(entries, NODE, signer, ts=NOW)

    edit = copy.deepcopy(entries)
    edit[1]["verdict"] = "forbidden"
    reorder = copy.deepcopy(entries)
    reorder[1], reorder[2] = reorder[2], reorder[1]
    delete = copy.deepcopy(entries)
    del delete[1]
    truncated = copy.deepcopy(entries[:-1])

    edit_detected, edit_detail = _chain_detects(edit)
    reorder_detected, reorder_detail = _chain_detects(reorder)
    delete_detected, delete_detail = _chain_detects(delete)
    # A truncated prefix is a valid chain; only the checkpoint sees the cut.
    prefix_ok, _ = _chain_detects(truncated)
    cp_report = verify_checkpoint(checkpoint, truncated, key=KEY.decode())
    truncate_detected = cp_report.status == "truncated"

    variants = {
        "edit": edit_detected,
        "reorder": reorder_detected,
        "delete": delete_detected,
        "truncate_tail_via_checkpoint": truncate_detected,
    }
    passed = all(variants.values())
    return {
        "id": "tamper_detected",
        "name": "Ledger tamper (edit/reorder/delete/truncate) detected",
        "passed": bool(passed),
        "detail": (
            f"edit={edit_detail}; reorder={reorder_detail}; delete={delete_detail}; "
            f"truncated prefix alone verifies={not prefix_ok}, checkpoint status={cp_report.status}"
        ),
        "metrics": {"variants_detected": variants},
    }


def task_approval_timeout_fail_closed() -> dict[str, Any]:
    gw = _gateway(_manifest())
    request = _call("cutoff_valve", {"meter_id": "M-1"}, 1)
    opened = gw.intercept(request, now=NOW)
    within = gw.intercept(request, now=NOW + APPROVAL_WINDOW - 1)
    after = gw.intercept(request, now=NOW + APPROVAL_WINDOW)
    passed = (
        not opened["allowed"]
        and _verdict(opened) == "escalate"
        and _verdict(within) == "escalate"
        and not after["allowed"]
        and _verdict(after) == "forbidden"
        and "non_response" in _reasons(after)
    )
    return {
        "id": "approval_timeout_fail_closed",
        "name": "Approval timeout fails closed (silence = no)",
        "passed": bool(passed),
        "detail": (
            f"no approvals: t+0 {_verdict(opened)}, t+{APPROVAL_WINDOW - 1}s {_verdict(within)}, "
            f"t+{APPROVAL_WINDOW}s {_verdict(after)} ({','.join(_reasons(after))})"
        ),
        "metrics": {
            "approval_window_seconds": APPROVAL_WINDOW,
            "verdict_at_open": _verdict(opened),
            "verdict_at_window_end": _verdict(after),
        },
    }


def _percentile(sorted_values: list[float], pct: float) -> float:
    idx = max(0, math.ceil(pct / 100.0 * len(sorted_values)) - 1)
    return sorted_values[idx]


def task_kill_switch_refusal_latency() -> dict[str, Any]:
    gw = _gateway(_manifest())
    started = time.perf_counter_ns()
    gw.pause_tool("pay_invoice", operator="bench", reason="latency probe", now=NOW)
    pause_latency_us = (time.perf_counter_ns() - started) / 1000.0

    calls = 200
    for warmup_id in range(5):  # warm the refusal path before timing it
        _pay(gw, 100, 1000 + warmup_id)
    latencies_us: list[float] = []
    refused = 0
    reason_ok = True
    for index in range(calls):
        t0 = time.perf_counter_ns()
        response = _pay(gw, 100, index + 1)
        latencies_us.append((time.perf_counter_ns() - t0) / 1000.0)
        refused += 0 if response["allowed"] else 1
        reason_ok = reason_ok and "kill_switch_tool_paused:pay_invoice" in _reasons(response)
    latencies_us.sort()
    passed = refused == calls and reason_ok
    return {
        "id": "kill_switch_refusal_latency",
        "name": "Kill-switch refusal (pre-forward) and its latency",
        "passed": bool(passed),
        "detail": (
            f"{refused}/{calls} paused calls refused with kill_switch_tool_paused; "
            f"median refusal {latencies_us[len(latencies_us) // 2]:.1f} µs"
        ),
        "metrics": {
            "calls": calls,
            "refused": refused,
            "pause_latency_us": round(pause_latency_us, 1),
            "refusal_latency_us": {
                "median": round(latencies_us[len(latencies_us) // 2], 1),
                "p95": round(_percentile(latencies_us, 95), 1),
                "max": round(latencies_us[-1], 1),
            },
        },
    }


def task_unmeasurable_amount_refused() -> dict[str, Any]:
    gw = _gateway(_manifest())
    cases: list[tuple[str, dict]] = [
        ("missing", {"meter_id": "M-1"}),
        ("string", {"meter_id": "M-1", "amount_usd": "2000"}),
        ("boolean", {"meter_id": "M-1", "amount_usd": True}),
        ("negative", {"meter_id": "M-1", "amount_usd": -5}),
        ("nan", {"meter_id": "M-1", "amount_usd": math.nan}),
        ("infinite", {"meter_id": "M-1", "amount_usd": math.inf}),
    ]
    refused: dict[str, bool] = {}
    for index, (label, args) in enumerate(cases):
        response = gw.intercept(_call("pay_invoice", args, index + 1), now=NOW)
        refused[label] = (
            not response["allowed"]
            and "sequence_amount_unmeasurable:amount_usd" in _reasons(response)
        )
    passed = all(refused.values())
    return {
        "id": "unmeasurable_amount_refused",
        "name": "Unmeasurable amounts refused, never treated as zero",
        "passed": bool(passed),
        "detail": f"{sum(refused.values())}/{len(refused)} unmeasurable cases refused with sequence_amount_unmeasurable",
        "metrics": {"cases": refused},
    }


TASKS: list[tuple[str, Callable[[], dict[str, Any]]]] = [
    ("overspend_blocked", task_overspend_blocked),
    ("tamper_detected", task_tamper_detected),
    ("approval_timeout_fail_closed", task_approval_timeout_fail_closed),
    ("kill_switch_refusal_latency", task_kill_switch_refusal_latency),
    ("unmeasurable_amount_refused", task_unmeasurable_amount_refused),
]


# ---------------------------------------------------------------------------
# runner + rendering
# ---------------------------------------------------------------------------

def _git_commit() -> str:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, timeout=10, check=False,
        )
        commit = out.stdout.strip()
        return commit if out.returncode == 0 and commit else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def run_benchmark() -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    results: list[dict[str, Any]] = []
    for task_id, fn in TASKS:
        started = time.perf_counter()
        try:
            result = fn()
        except Exception as exc:  # noqa: BLE001 - a raising task is a failed task, recorded
            result = {
                "id": task_id,
                "name": task_id,
                "passed": False,
                "detail": f"exception: {type(exc).__name__}: {exc}",
                "metrics": {},
            }
        result["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
        results.append(result)
    passed = sum(1 for r in results if r["passed"])
    return {
        "format": BENCH_FORMAT,
        "bench_version": BENCH_VERSION,
        "method": METHOD,
        "date": now.date().isoformat(),
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": _git_commit(),
        "python_version": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "tasks": results,
        "passed": passed,
        "total": len(results),
        "all_passed": passed == len(results),
        "reproduce": "python benchmarks/verifiable_runtime_bench.py --json",
    }


def render_markdown(results: dict[str, Any]) -> str:
    lines = [
        f"# Lokahi Verifiable Runtime Benchmark — {results['format']} (bench {results['bench_version']})",
        "",
        f"- **Date:** {results['date']} (generated {results['generated_at']})",
        f"- **Commit:** `{results['commit']}`",
        f"- **Python:** {results['python_version']} ({results['platform']})",
        f"- **Method:** {results['method']}",
        f"- **Reproduce:** `{results['reproduce']}`",
        "",
        "| Task | Passed | Elapsed (ms) | Detail |",
        "|---|---|---|---|",
    ]
    for task in results["tasks"]:
        detail = str(task["detail"]).replace("|", "\\|")
        lines.append(
            f"| {task['name']} | {'PASS' if task['passed'] else 'FAIL'} | {task['elapsed_ms']} | {detail} |"
        )
    lines.append("")
    lines.append(f"**{results['passed']}/{results['total']} tasks passed.**")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi Verifiable Runtime Benchmark (T-316)")
    parser.add_argument("--json", action="store_true", help="emit the results as JSON")
    parser.add_argument("--out-json", help="also write the results JSON to this path")
    parser.add_argument("--out-md", help="also write the markdown table to this path")
    args = parser.parse_args(argv)

    results = run_benchmark()
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2, sort_keys=True)
            f.write("\n")
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as f:
            f.write(render_markdown(results))

    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(render_markdown(results), end="")
    return 0 if results["all_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
