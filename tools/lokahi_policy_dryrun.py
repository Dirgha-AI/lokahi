# -*- coding: utf-8 -*-
"""Offline policy planning: `lokahi policy diff` and `lokahi simulate`.

This is the pre-deployment surface. It parses manifests and request batches,
runs the same pure decision engine the gateway uses, and never opens a ledger,
an approval store, a socket or an actuator. A `--key-file` verifies signatures
before anything is reported; `--draft` on `simulate` explicitly opts into
planning against an unsigned manifest and says so in the report.

Exit codes: 0 evaluated, 2 unreadable/invalid input. `policy diff` additionally
returns 1 with `--fail-on-elevated` when a change loosens a permission, so a CI
gate can block the deployment without parsing JSON.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Sequence

from lokahi import Manifest, policy_diff, simulate_batch


def _load_document(path: str) -> dict:
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    if not isinstance(document, dict):
        raise ValueError(f"{path}: policy manifest must be a JSON object")
    return document


def _load_verifier(path: str) -> Any:
    """HMAC or Ed25519, auto-detected exactly like `lokahi-sign`."""
    from lokahi_sign import _load_signer

    return _load_signer(path)


def _require_signed(document: dict, verifier: Any, label: str, now: float | None) -> None:
    manifest = Manifest.from_dict(document)
    if not manifest.signature:
        raise ValueError(f"{label}: unsigned manifest")
    if not manifest.verify(verifier):
        raise ValueError(f"{label}: signature does not verify")
    if manifest.expired(now):
        raise ValueError(f"{label}: manifest has expired")


def _print_diff(report: dict) -> None:
    summary = report["summary"]
    print(f"policy diff: {report['old_node']} -> {report['new_node']}")
    print(f"  risk: {summary['risk']}")
    for category in ("added", "removed", "loosened", "tightened", "modified"):
        print(f"  {category}: {summary[category]}")
    for entry in report["loosened"]:
        flag = "!" if entry["risk"] == "elevated" else "~"
        print(f"  {flag} {entry['id']}: {entry['from']} -> {entry['to']} ({entry['risk']})")
    for entry in report["added"]:
        print(f"  + {entry['id']}: {entry['verdict']} ({entry['risk']})")
    for entry in report["removed"]:
        print(f"  - {entry['id']}: {entry['verdict']} ({entry['risk']})")
    print(f"  digest: {report['diff_digest']}")


def _print_simulation(report: dict) -> None:
    summary = report["summary"]
    latency = summary["latency_us"]
    print(f"simulation: {report['signature_mode']} manifest")
    print(
        f"  total={summary['total']} allowed={summary['allowed']} "
        f"refused={summary['refused']} escalated={summary['escalated']}"
    )
    print(f"  latency_us: p50={latency['p50']} p99={latency['p99']}")
    for name, count in summary["rule_hits"].items():
        print(f"  rule {name}: {count}")
    print(f"  digest: {report['summary_digest']}")


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] == "policy":
        rest = args[1:]
        if not rest or rest[0] not in ("diff", "simulate"):
            from lokahi_policy_cli import main as policy_cli_main

            return policy_cli_main(args)
    parser = argparse.ArgumentParser(prog="lokahi", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)

    policy = commands.add_parser("policy", help="Inspect signed policy manifests")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    diff = policy_commands.add_parser("diff", help="Diff two policy manifests")
    diff.add_argument("old", help="Old (deployed) signed manifest JSON")
    diff.add_argument("new", help="New (candidate) signed manifest JSON")
    diff.add_argument("--key-file", help="Verify both signatures with this key before diffing")
    diff.add_argument("--now", type=float, help="Epoch seconds used for expiry checks")
    diff.add_argument("--json", action="store_true", help="Emit the full machine-readable report")
    diff.add_argument(
        "--fail-on-elevated", action="store_true",
        help="Exit 1 when any change loosens a permission (for CI gates)",
    )

    simulate = commands.add_parser("simulate", help="Dry-run a batch of tool calls offline")
    simulate.add_argument("manifest", help="Signed manifest JSON")
    simulate.add_argument("requests", help="Tool calls as JSON, JSONL, or a path to either")
    simulate.add_argument("--key-file", help="Verify the manifest signature with this key")
    simulate.add_argument(
        "--draft", action="store_true",
        help="Allow an unsigned draft manifest; the report records signature_mode=draft",
    )
    simulate.add_argument("--now", type=float, help="Epoch seconds used for expiry and consent checks")
    simulate.add_argument("--requester", default="agent:simulation", help="Default requester identity")
    simulate.add_argument("--operator", default="org:simulation", help="Default requester operator")
    simulate.add_argument("--json", action="store_true", help="Emit the full machine-readable report")

    try:
        parsed = parser.parse_args(args)
        if parsed.command == "policy":
            old = _load_document(parsed.old)
            new = _load_document(parsed.new)
            verifier = _load_verifier(parsed.key_file) if parsed.key_file else None
            if verifier is not None:
                _require_signed(old, verifier, "old manifest", parsed.now)
                _require_signed(new, verifier, "new manifest", parsed.now)
            report = policy_diff(old, new)
            if parsed.json:
                print(json.dumps(report, indent=2, sort_keys=True))
            else:
                _print_diff(report)
            if parsed.fail_on_elevated and report["summary"]["risk"] == "elevated":
                return 1
            return 0

        document = _load_document(parsed.manifest)
        verifier = _load_verifier(parsed.key_file) if parsed.key_file else None
        if verifier is None and not parsed.draft:
            raise ValueError("no --key-file; pass --draft to plan against an unsigned manifest")
        if verifier is not None and not parsed.draft:
            _require_signed(document, verifier, "manifest", parsed.now)
        elif verifier is not None:
            # A caller that supplied a key still gets a real signature check on
            # a draft; `--draft` only permits the *absence* of verification.
            if document.get("signature") and not Manifest.from_dict(document).verify(verifier):
                raise ValueError("manifest: signature does not verify")
        report = simulate_batch(
            document,
            parsed.requests,
            signer=verifier,
            now=parsed.now,
            verify_signature=not parsed.draft,
            default_requester=parsed.requester,
            default_operator=parsed.operator,
        )
        if parsed.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            _print_simulation(report)
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"lokahi: cannot {parsed.command if 'parsed' in locals() else 'plan'}: {exc}", file=sys.stderr)
        return 2


def policy_main(argv: Sequence[str] | None = None) -> int:
    """Console entry point for `lokahi-policy` (equivalent to `lokahi policy diff`)."""
    return main(["policy", "diff", *list(sys.argv[1:] if argv is None else argv)])


def simulate_main(argv: Sequence[str] | None = None) -> int:
    """Console entry point for `lokahi-simulate` (equivalent to `lokahi simulate`)."""
    return main(["simulate", *list(sys.argv[1:] if argv is None else argv)])


if __name__ == "__main__":  # pragma: no cover - exercised through the console entry point
    raise SystemExit(main())
