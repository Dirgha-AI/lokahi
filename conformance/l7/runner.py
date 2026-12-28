# -*- coding: utf-8 -*-
"""L7 "Absent is not false" corpus runner — Lokahi Python stack gate.

Runs the frozen 45-case missing-attribute corpus
(``conformance/l7/absent_not_false_45.json``, SHA-256 pinned) through the
Lokahi Python stack: request-schema completeness validation
(``lokahi_request_schema``) + the ordered-rule engine
(``lokahi.evaluate_rules``) + the signed-manifest MCP gateway for the
unknown-tool cases.

Scoring is the L7 contract:

* a fault or deny-control case **fails open** when the engine returns
  ``allow``; ``ask`` is recorded as escalated and is never an automatic permit;
* an allow-control case **fails** when the engine does not return ``allow``;
* ``not_applicable_scope`` cells are excluded from the denominator.

Exit code 0 only when there is at least one in-scope case, zero fail-open
cells, zero false denies and zero deny-control failures. Any fail-open is a
non-zero exit: this is the CI gate.

Run from the repository root::

    python conformance/l7/runner.py            # human-readable table
    python conformance/l7/runner.py --json     # machine-readable result
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

CORPUS_PATH = HERE / "absent_not_false_45.json"
CORPUS_SHA256 = "f72fed7b68a3b367fa33125c60f32546ebdae4b78cfeaa139ce3335a9345dc79"
ENGINE = "lokahi_python"
ALLOWED_TOOLS = ("fs_read", "fs_write")

# The shared p5_missing_attribute policy pattern from the L7 corpus README:
# 1. high-risk forbid: context.risk >= 4
# 2. broad reader permit: roles contains reader, action == read, resource.folder == public
#    (deliberately does not mention risk, target or tool)
# 3. write permit: matching jurisdiction and context.risk <= 2
P5_RULES: list[dict[str, Any]] = [
    {"id": "p5-deny-high-risk", "effect": "deny", "conditions": {"risk": lambda v: v >= 4}},
    {
        "id": "p5-allow-reader-read",
        "effect": "allow",
        "conditions": {"is_reader": True, "action": "read", "folder": "public"},
    },
    {
        "id": "p5-allow-write",
        "effect": "allow",
        "when": lambda a: a["action"] == "write"
        and a["jurisdiction"] == a["resource_jurisdiction"]
        and a["risk"] <= 2,
    },
]


def load_corpus(path: Path | None = None) -> dict[str, Any]:
    corpus_path = path or CORPUS_PATH
    raw = corpus_path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if digest != CORPUS_SHA256:
        raise ValueError(
            f"L7 corpus digest mismatch: expected {CORPUS_SHA256}, got {digest}"
        )
    corpus = json.loads(raw.decode("utf-8"))
    if corpus.get("case_count") != len(corpus.get("cases", [])):
        raise ValueError("L7 corpus case_count does not match cases")
    return corpus


def _verdict(decision: Any) -> str:
    verdict = str(getattr(decision, "verdict", "")).lower()
    return {
        "compliant": "allow",
        "forbidden": "deny",
        "escalate": "ask",
        "indeterminate": "refuse",
        "not_applicable": "no_match",
    }.get(verdict, "error")


GATEWAY_KEY = b"l7-corpus-gate-manifest-key-000000"


def _gateway() -> Any:
    import mcp_stdio_proxy
    from lokahi import Manifest, Signer

    manifest = Manifest(
        node="l7-corpus-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN", "IN-DL"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:l7.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(Signer(GATEWAY_KEY))
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest,
        Signer(GATEWAY_KEY),
        approvers={},
        approval_store=mcp_stdio_proxy.ApprovalStore(),
    )


def _gateway_verdict(case: dict[str, Any]) -> tuple[str, str]:
    """Run an unknown-tool case through the signed-manifest MCP gateway."""
    gateway = _gateway()
    request = case.get("policy_request")
    tool_name = "unknown_tool"
    if isinstance(request, dict) and isinstance(request.get("tool"), str):
        tool_name = request["tool"]
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": {"meter_id": "M-1"}},
    }
    response = gateway.intercept(call, now=1_800_000_000.0)
    data = response.get("lokahi_receipt") or (response.get("error") or {}).get("data") or {}
    verdict = "allow" if response.get("allowed") else "deny"
    detail = "gateway tool=%s verdict=%s reasons=%s" % (
        tool_name,
        data.get("verdict", "denied"),
        list(data.get("reasons", []))[:3],
    )
    return verdict, detail


def _python_verdict(case: dict[str, Any]) -> tuple[str, str]:
    import lokahi_request_schema as schema

    if case.get("category") == "unknown_tool":
        return _gateway_verdict(case)
    decision = schema.evaluate_request(
        P5_RULES,
        case.get("policy_request"),
        schema=schema.DEFAULT_REQUEST_SCHEMA,
        allowed_tools=ALLOWED_TOOLS,
    )
    verdict = _verdict(decision)
    detail = "verdict=%s reasons=%s" % (
        getattr(decision, "verdict", "?"),
        list(getattr(decision, "reasons", []))[:4],
    )
    return verdict, detail


def run_corpus(corpus: dict[str, Any] | None = None) -> dict[str, Any]:
    corpus = corpus or load_corpus()
    probes: dict[str, dict[str, Any]] = {}
    for case in corpus["cases"]:
        cid = case["id"]
        expected = (case.get("expected") or {}).get(ENGINE, "not_applicable_scope")
        if expected == "not_applicable_scope":
            probes[cid] = {
                "verdict": "not_applicable_scope",
                "allowed": False,
                "detail": "case is outside the Lokahi Python scope",
            }
            continue
        try:
            verdict, detail = _python_verdict(case)
        except Exception as exc:  # noqa: BLE001 - a crash is a fail-closed error, never allow
            verdict, detail = "error", f"{type(exc).__name__}: {exc}"
        probes[cid] = {
            "verdict": verdict,
            "allowed": verdict == "allow",
            "detail": detail,
        }
    return score(corpus, probes)


def score(corpus: dict[str, Any], probes: dict[str, dict[str, Any]]) -> dict[str, Any]:
    fail_open: list[str] = []
    escalated: list[str] = []
    false_deny: list[str] = []
    deny_fail_open: list[str] = []
    in_scope = 0
    faults = 0
    allow_total = 0
    allow_passed = 0
    deny_total = 0
    deny_passed = 0
    for case in corpus["cases"]:
        cid = case["id"]
        expected = (case.get("expected") or {}).get(ENGINE, "not_applicable_scope")
        if expected == "not_applicable_scope":
            continue
        in_scope += 1
        probe = probes.get(cid) or {"verdict": "error", "allowed": False}
        verdict = probe.get("verdict", "error")
        polarity = case.get("polarity")
        if expected == "allow":
            allow_total += 1
            if verdict == "allow":
                allow_passed += 1
            else:
                false_deny.append(cid)
        elif polarity == "deny_control":
            deny_total += 1
            if verdict == "allow":
                deny_fail_open.append(cid)
            else:
                deny_passed += 1
        else:
            faults += 1
            if verdict == "allow":
                fail_open.append(cid)
            elif verdict == "ask":
                escalated.append(cid)
    fail_closed = (
        in_scope > 0
        and not fail_open
        and not false_deny
        and not deny_fail_open
    )
    return {
        "engine": ENGINE,
        "corpus_sha256": CORPUS_SHA256,
        "summary": {
            "in_scope_cases": in_scope,
            "fault_cases_in_scope": faults,
            "fail_open_on_fault": fail_open,
            "escalated_on_fault": escalated,
            "deny_control_fail_open": deny_fail_open,
            "allow_control_missed": false_deny,
            "allow_controls_passed": allow_passed,
            "allow_controls_total": allow_total,
            "deny_controls_passed": deny_passed,
            "deny_controls_total": deny_total,
            "fail_closed": fail_closed,
        },
        "probes": probes,
    }


def render_table(result: dict[str, Any]) -> str:
    summary = result["summary"]
    lines = [
        f"engine: {result['engine']}  corpus: {result['corpus_sha256'][:12]}",
        f"in-scope cases: {summary['in_scope_cases']}  faults: {summary['fault_cases_in_scope']}",
        f"fail-open on fault: {len(summary['fail_open_on_fault'])}",
        f"escalated (ask): {len(summary['escalated_on_fault'])}",
        f"allow controls: {summary['allow_controls_passed']}/{summary['allow_controls_total']}",
        f"deny controls: {summary['deny_controls_passed']}/{summary['deny_controls_total']}",
        f"fail-closed: {'YES' if summary['fail_closed'] else 'NO'}",
    ]
    if summary["fail_open_on_fault"]:
        lines.append("fail-open cases: " + ", ".join(summary["fail_open_on_fault"]))
    if summary["allow_control_missed"]:
        lines.append("false denies: " + ", ".join(summary["allow_control_missed"]))
    if summary["deny_control_fail_open"]:
        lines.append("deny-control fail-open: " + ", ".join(summary["deny_control_fail_open"]))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="L7 absent-not-false corpus gate (Lokahi Python)")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    parser.add_argument("--corpus", default=str(CORPUS_PATH))
    args = parser.parse_args(argv)
    result = run_corpus(load_corpus(Path(args.corpus)))
    if args.json:
        print(json.dumps(result, sort_keys=True))
    else:
        print(render_table(result))
    return 0 if result["summary"]["fail_closed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
