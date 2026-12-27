# -*- coding: utf-8 -*-
"""Dry-run an exported OPA bundle against the real ``opa`` binary.

Exports a Rego/Cedar/IR policy to an OPA bundle (``lokahi_policy_export``),
runs ``opa check`` on the exported Rego, then evaluates every request in a
corpus with both engines:

* OPA: ``opa eval -b bundle.tar.gz --stdin-input 'data.<package>.allow'``
* Lokahi: ``lokahi_policy_frontends.evaluate_request`` (ALLOW == true)

Agreement is the share of requests where both engines return the same
allow boolean. Exit codes: 0 full agreement and ``opa check`` clean;
1 disagreement or ``opa check`` failure; 2 setup/input error.

Usage::

    python tools/verify_opa_export.py --policy p.rego --inputs requests.json \
        [--opa /path/to/opa] [--package lokahi.policy] [--json] [--keep DIR]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Mapping, Sequence

_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from lokahi_policy_cli import PolicyCliError, load_inputs, load_policy_ir  # noqa: E402
from lokahi_policy_export import export_ir_to_opa_bundle, export_ir_to_rego  # noqa: E402
from lokahi_policy_frontends import evaluate_request  # noqa: E402


def _run(cmd: Sequence[str], *, stdin: bytes | None = None,
         timeout: float = 60.0) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(cmd), input=stdin, capture_output=True, timeout=timeout)


def _opa_version(opa: str) -> str:
    try:
        result = _run([opa, "version"])
    except OSError as exc:
        raise PolicyCliError(f"cannot run opa binary {opa!r}: {exc}") from None
    if result.returncode != 0:
        raise PolicyCliError(
            f"opa version failed: {result.stderr.decode('utf-8', 'replace').strip()}")
    for line in result.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip()
    return "unknown"


def _opa_input(request: Mapping[str, Any]) -> dict:
    """The OPA input document for a request (unwraps OPA-style ``input``)."""
    if "input" in request and isinstance(request.get("input"), Mapping):
        doc = dict(request["input"])
        if isinstance(request.get("context"), Mapping) and "context" not in doc:
            doc["context"] = dict(request["context"])
        return doc
    return dict(request)


def _opa_allow(opa: str, bundle: str, package: str, request: Mapping[str, Any],
               timeout: float) -> tuple[bool, Any]:
    query = f"data.{package}.allow"
    result = _run(
        [opa, "eval", "-b", bundle, "--stdin-input", "--format=json", query],
        stdin=json.dumps(request).encode("utf-8"), timeout=timeout)
    if result.returncode != 0:
        raise PolicyCliError(
            f"opa eval failed for query {query}: "
            f"{result.stderr.decode('utf-8', 'replace').strip()}")
    try:
        payload = json.loads(result.stdout.decode("utf-8"))
    except ValueError as exc:
        raise PolicyCliError(f"opa eval returned invalid JSON: {exc}") from None
    rows = payload.get("result") or []
    if not rows:
        return False, None
    expressions = rows[0].get("expressions") or []
    if not expressions:
        return False, None
    value = expressions[0].get("value")
    return bool(value), value


def dry_run(policy_path: str, inputs_path: str, *, opa: str = "opa",
            package: str = "lokahi.policy", profile: str = "agent",
            timeout: float = 60.0, keep_dir: str | None = None) -> dict:
    """Export ``policy_path`` and compare OPA vs Lokahi over ``inputs_path``."""
    ir = load_policy_ir(policy_path, profile=profile)
    errors = ir.get("errors") or []
    if errors:
        first = errors[0].get("message") if isinstance(errors[0], Mapping) else errors[0]
        raise PolicyCliError(f"{policy_path}: policy has parse errors: {first}")
    inputs = load_inputs(inputs_path)
    version = _opa_version(opa)
    rego = export_ir_to_rego(ir, package=package)
    bundle = export_ir_to_opa_bundle(ir, package=package)
    workdir = keep_dir or tempfile.mkdtemp(prefix="lokahi-opa-dryrun-")
    os.makedirs(workdir, exist_ok=True)
    try:
        rego_path = os.path.join(workdir, "policy.rego")
        bundle_path = os.path.join(workdir, "bundle.tar.gz")
        with open(rego_path, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(rego)
        with open(bundle_path, "wb") as handle:
            handle.write(bundle)
        check = _run([opa, "check", rego_path], timeout=timeout)
        check_ok = check.returncode == 0
        check_output = (check.stdout + check.stderr).decode("utf-8", "replace").strip()
        rows: list[dict] = []
        agree = 0
        for index, request in enumerate(inputs):
            lokahi = evaluate_request(ir, request)
            lokahi_allow = lokahi["verdict"] == "ALLOW"
            opa_allow, opa_value = _opa_allow(
                opa, bundle_path, package, _opa_input(request), timeout)
            matched = lokahi_allow == opa_allow
            if matched:
                agree += 1
            rows.append({
                "index": index,
                "lokahi_verdict": lokahi["verdict"],
                "lokahi_allow": lokahi_allow,
                "opa_allow": opa_allow,
                "opa_value": opa_value,
                "agree": matched,
            })
        total = len(rows)
        return {
            "format": "lokahi-opa-parity-dryrun/1",
            "opa_version": version,
            "policy": policy_path,
            "package": package,
            "inputs": total,
            "agree": agree,
            "disagree": total - agree,
            "agreement": (agree / total) if total else 1.0,
            "opa_check": {"ok": check_ok, "output": check_output},
            "bundle_sha256": hashlib.sha256(bundle).hexdigest(),
            "bundle_bytes": len(bundle),
            "rego_sha256": hashlib.sha256(rego.encode("utf-8")).hexdigest(),
            "cases": rows,
        }
    finally:
        if keep_dir is None:
            shutil.rmtree(workdir, ignore_errors=True)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify_opa_export",
        description="Dry-run an exported OPA bundle against the real opa binary.")
    parser.add_argument("--policy", required=True, help="Policy file (.rego, .cedar, IR .json)")
    parser.add_argument("--inputs", required=True, help="Request corpus JSON/JSONL")
    parser.add_argument("--opa", default=os.environ.get("OPA_BIN", "opa"),
                        help="Path to the opa binary (default: $OPA_BIN or opa)")
    parser.add_argument("--package", default="lokahi.policy")
    parser.add_argument("--profile", choices=("robot", "agent"), default="agent")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--keep", help="Keep generated bundle/rego in this directory")
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    try:
        report = dry_run(
            args.policy, args.inputs, opa=args.opa, package=args.package,
            profile=args.profile, timeout=args.timeout, keep_dir=args.keep)
    except (PolicyCliError, OSError, ValueError) as exc:
        print(f"verify_opa_export: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(
            f"OPA {report['opa_version']} dry run: {report['agree']}/{report['inputs']} "
            f"agree ({report['agreement'] * 100:.1f}%), opa check "
            f"{'ok' if report['opa_check']['ok'] else 'FAILED'}")
        for case in report["cases"]:
            if not case["agree"]:
                print(
                    f"  MISMATCH #{case['index']}: lokahi={case['lokahi_verdict']} "
                    f"opa_allow={case['opa_allow']}")
    if report["agreement"] == 1.0 and report["opa_check"]["ok"]:
        return 0
    return 1


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    raise SystemExit(main())
