#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Child process for the SANC-306 kill/tamper rig.

Runs one gateway transaction against a durable ledger and exits hard (137) at
the requested transaction boundary. The parent inspects the durable state and
restarts the gateway to prove no double execution and no unverified receipt.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TOOLS = ROOT / "tools"
ADV = ROOT / "conformance" / "adversarial" / "v1"
for _path in (str(TOOLS), str(ADV)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

import runner as adv  # noqa: E402
from lokahi import Signer  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

BOUNDARIES = (
    "before_decision",
    "after_intent_before_execution",
    "after_execution_before_ledger",
    "after_ledger_before_receipt",
    "after_receipt",
)


class RecordingExecutor:
    def __init__(self, log_path: str) -> None:
        self.log_path = log_path
        self.calls: list[dict[str, Any]] = []

    def execute(self, tool: str, arguments: dict[str, Any] | None = None, **kwargs: Any) -> dict[str, Any]:
        record = {"tool": tool, "arguments": arguments or {}}
        self.calls.append(record)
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--boundary", required=True, choices=BOUNDARIES)
    parser.add_argument("--ledger", required=True)
    parser.add_argument("--exec-log", required=True)
    parser.add_argument("--receipt", required=True)
    args = parser.parse_args(argv)

    manifest, signer = adv.build_manifest("sequence_cut")
    approvers = {op: Signer(key) for op, key in adv.APPROVER_KEYS.items()}
    call = adv._call("cut_valve", {"valve_id": "V-1"})
    digest = adv._digest_for_call(call, "agent:test", adv.NOW, variant="sequence_cut")
    approvals = adv._build_approvals(
        [
            {"operator": "op:alice", "nonce": "n1"},
            {"operator": "op:bob", "nonce": "n2"},
            {"operator": "op:carol", "nonce": "n3"},
        ],
        digest_for_call=digest,
        now=adv.NOW,
    )
    store = ApprovalStore(approvals=approvals)
    executor = RecordingExecutor(args.exec_log)
    gateway = LokahiMCPGateway(
        manifest,
        signer,
        approvers=approvers,
        approval_store=store,
        approval_window_seconds=900,
        ledger_path=args.ledger,
        tool_executor=executor,
    )

    if args.boundary == "before_decision":
        os._exit(137)

    if args.boundary == "after_intent_before_execution":
        def die_before_execution(*_args: Any, **_kwargs: Any) -> Any:
            os._exit(137)

        gateway._execute_via_executor = die_before_execution  # type: ignore[method-assign]
    elif args.boundary == "after_execution_before_ledger":
        def die_before_ledger(*_args: Any, **_kwargs: Any) -> Any:
            os._exit(137)

        gateway._record = die_before_ledger  # type: ignore[method-assign]
    elif args.boundary == "after_ledger_before_receipt":
        original_record = gateway._record

        def record_then_die(*call_args: Any, **call_kwargs: Any) -> Any:
            original_record(*call_args, **call_kwargs)
            os._exit(137)

        gateway._record = record_then_die  # type: ignore[method-assign]

    response = gateway.intercept(call, now=adv.NOW, consumer="agent:test")
    if args.boundary == "after_receipt":
        Path(args.receipt).write_text(json.dumps(response, sort_keys=True), encoding="utf-8")
        os._exit(137)
    print(json.dumps(response, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
