#!/usr/bin/env python3
"""The canonical offline receipt: one command, one claim, proven and then broken.

    python3 demo/offline_receipt.py

Runs the whole chain in one process and asserts every step:

  1. a signed manifest;
  2. a tool call that MUST be refused — a contact force above the envelope;
  3. the refusal recorded in the hash-chained ledger;
  4. an evidence pack built for that refusal and written to a file;
  5. the pack re-read from disk and verified with the key, and nothing else;
  6. one byte of the pack changed, and verification now FAILS.

Step 6 is the point. A pack that verifies proves nothing unless a tampered one is
rejected, so the tamper is part of the demo rather than a footnote at the end of a
document.

No network, no server, no subprocess. Run it with the network off. Exit status 0
means every step held. The pack it leaves behind carries its own "what this does
not prove" list, so an auditor reads the limits from the artifact rather than from
this file.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Manifest, Signer                                  # noqa: E402
from lokahi_evidence import build_evidence, verify_evidence           # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway           # noqa: E402

MANIFEST_KEY = b"offline-receipt-demo-manifest-key"
NOW = 1_800_000_000.0  # fixed, so the demo is deterministic

FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    print(f"  [{'PASS' if condition else 'FAIL'}] {name}" + (f" — {detail}" if detail else ""))
    if not condition:
        FAILURES.append(name)


def manifest() -> Manifest:
    return Manifest(
        node="robot-cell-1",
        informational=["meter_id", "usage_liters"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:cell1.example/steward",
        approval_window_seconds=900,
        physical_envelope={
            "max_contact_force_n": 6.1,
            "max_cartesian_velocity_ms": 0.5,
            "max_decel_ms2": 1.0,
            "workspace_bounds_m": [0.0, 2.0, -1.0, 1.0, 0.2, 2.4],
        },
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "move_robot": {
                "class": "write",
                "physical": True,
                "args": {"contact_force_n": None, "waypoint_m": None},
            },
        },
    )


def call(tool: str, args: dict, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def reasons_of(response: dict) -> list[str]:
    if response.get("allowed"):
        return list(response.get("lokahi_receipt", {}).get("reasons", []))
    return list(response.get("error", {}).get("data", {}).get("reasons", []))


def failed_checks(report) -> list[str]:
    return [c["check"] for c in report.checks if not c["passed"]]


def main() -> int:
    print("OFFLINE RECEIPT — a refusal, and evidence that outlives us\n")

    signer = Signer(MANIFEST_KEY)
    signed = manifest().sign(signer)
    gateway = LokahiMCPGateway(signed, signer, approvers={}, approval_store=ApprovalStore())

    print("1. a call that must be refused")
    response = gateway.intercept(
        call("move_robot", {"contact_force_n": 18.0, "waypoint_m": [0.5, 0.5, 0.5]}), now=NOW
    )
    reasons = reasons_of(response)
    check("the call is refused", response.get("allowed") is False, "; ".join(reasons[:2]))
    check(
        "the refusal names the physical envelope it breached",
        any(("force" in r) or ("contact" in r) for r in reasons),
        "; ".join(reasons[:2]),
    )

    entries = gateway.ledger.entries
    refused = entries[-1]
    check(
        "the refusal is recorded in the ledger",
        refused.get("verdict") == "forbidden",
        f"verdict={refused.get('verdict')!r}",
    )
    check("the ledger hash chain verifies", gateway.ledger.verify()[0] is True)

    print("\n2. an evidence pack for that refusal")
    bundle = build_evidence(entries, int(refused["seq"]), signed)
    workdir = tempfile.mkdtemp(prefix="offline-receipt-")
    pack_path = os.path.join(workdir, "evidence.json")
    with open(pack_path, "w", encoding="utf-8") as handle:
        json.dump(bundle, handle, indent=2, sort_keys=True)
    check("the pack is written to a file", os.path.getsize(pack_path) > 0, pack_path)
    check(
        "the pack states what it does not prove",
        len(bundle.get("claims", {}).get("does_not_prove", [])) >= 3,
    )

    print("\n3. verified from the file, with the key and nothing else")
    with open(pack_path, encoding="utf-8") as handle:
        on_disk = json.load(handle)
    report = verify_evidence(on_disk, manifest_key=MANIFEST_KEY.decode())
    check("the pack verifies", report.ok, f"{len(report.checks)} checks")

    print("\n4. one byte changed, and it must not verify")
    tampered = copy.deepcopy(on_disk)
    original = tampered["decision"]["verdict"]
    tampered["decision"]["verdict"] = "compliant"
    with open(os.path.join(workdir, "evidence.tampered.json"), "w", encoding="utf-8") as handle:
        json.dump(tampered, handle, indent=2, sort_keys=True)
    tampered_report = verify_evidence(tampered, manifest_key=MANIFEST_KEY.decode())
    check("the tampered pack FAILS verification", tampered_report.ok is False)
    check(
        "and it says which check failed",
        bool(failed_checks(tampered_report)),
        ", ".join(failed_checks(tampered_report)) or "—",
    )
    print(f"     decision.verdict: {original!r} -> 'compliant'")

    print()
    if FAILURES:
        print(f"FAILED — {len(FAILURES)} step(s): {', '.join(FAILURES)}")
        return 1
    print("ALL STEPS HELD. The pack verifies offline; the tampered pack does not.")
    print(f"artifacts: {workdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
