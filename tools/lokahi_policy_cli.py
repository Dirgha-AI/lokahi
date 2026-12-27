# -*- coding: utf-8 -*-
"""Unified offline policy CLI: ``lokahi policy <command>``.

Commands (all offline, no gateway, no ledger, no sockets):

    eval      evaluate one request against a Rego/Cedar/IR policy
    test      run a JSON case file against a policy (exit 1 on failure)
    check     parse + lint (+ optional --schema) Rego/Cedar/IR/manifest files
    inspect   print the compiled rule IR or a readable summary
    fmt       canonical JSON formatting / whitespace normalisation (--check)
    coverage  per-rule coverage over a corpus of request documents
    bench     evaluate_ir latency percentiles over a corpus
    export    export IR to Rego, Cedar or an OPA bundle (tar.gz)

``lokahi policy diff`` and ``lokahi policy simulate`` stay in
``lokahi_policy_dryrun`` (manifest diff/simulation); every other
subcommand is dispatched here from ``lokahi_policy_dryrun.main``.

Exit codes: 0 success; 1 gate failure (--fail, failing tests, check
errors, --check diff, --fail-under); 2 unreadable/invalid input.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Mapping, Optional, Sequence

from lokahi_policy_coverage import (
    benchmark_ir,
    coverage_report,
    render_coverage_report,
)
from lokahi_policy_export import (
    PolicyExportError,
    export_ir_to_cedar,
    export_ir_to_opa_bundle,
    export_ir_to_rego,
)
from lokahi_policy_frontends import (
    capabilities,
    evaluate_request,
    lint_rego,
    parse_cedar_to_ir,
    parse_rego_to_ir,
)
import lokahi_policy_lint as policy_lint
import lokahi_schema as policy_schema

__all__ = ["main", "load_policy_ir", "load_inputs", "load_cases"]

VERDICTS = ("ALLOW", "REFUSE", "INDETERMINATE")


class PolicyCliError(ValueError):
    """Invalid input for a policy CLI command (exit code 2)."""


def _read_text(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise PolicyCliError(f"cannot read {path}: {exc}") from None


def _load_json(path: str) -> Any:
    text = _read_text(path)
    try:
        return json.loads(text)
    except ValueError as exc:
        raise PolicyCliError(f"{path}: invalid JSON: {exc}") from None


def load_policy_ir(path: str, profile: str = "agent") -> dict:
    """Load a Rego, Cedar or IR JSON policy file into canonical rule IR."""
    text = _read_text(path)
    lower = path.lower()
    if lower.endswith(".rego"):
        return parse_rego_to_ir(text, profile=profile)
    if lower.endswith(".cedar"):
        return parse_cedar_to_ir(text, profile=profile)
    if lower.endswith(".json") or text.lstrip().startswith("{"):
        try:
            document = json.loads(text)
        except ValueError as exc:
            raise PolicyCliError(f"{path}: invalid JSON: {exc}") from None
        if not isinstance(document, dict):
            raise PolicyCliError(f"{path}: policy JSON must be an object")
        if isinstance(document.get("rules"), list):
            return document
        raise PolicyCliError(
            f"{path}: JSON document is not rule IR (no 'rules' list); "
            "manifests are checked with `lokahi policy check` or simulated "
            "with `lokahi simulate`")
    raise PolicyCliError(
        f"{path}: unsupported policy file type (expected .rego, .cedar or .json)")


def _require_clean(ir: Mapping[str, Any], path: str) -> None:
    errors = ir.get("errors") or []
    if errors:
        first = errors[0].get("message") if isinstance(errors[0], Mapping) else errors[0]
        raise PolicyCliError(
            f"{path}: policy has {len(errors)} parse error(s); first: {first}")


def load_inputs(path: str) -> list[dict]:
    """Load request documents from JSON (object/list) or JSONL."""
    text = _read_text(path)
    stripped = text.strip()
    if not stripped:
        return []
    try:
        document = json.loads(stripped)
    except ValueError:
        inputs: list[dict] = []
        for lineno, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except ValueError as exc:
                raise PolicyCliError(f"{path}:{lineno}: invalid JSON: {exc}") from None
            if not isinstance(item, dict):
                raise PolicyCliError(f"{path}:{lineno}: request must be an object")
            inputs.append(item)
        return inputs
    if isinstance(document, list):
        if not all(isinstance(item, dict) for item in document):
            raise PolicyCliError(f"{path}: every request must be an object")
        return list(document)
    if isinstance(document, dict):
        for key in ("inputs", "requests", "cases"):
            if isinstance(document.get(key), list):
                items = document[key]
                if not all(isinstance(item, dict) for item in items):
                    raise PolicyCliError(f"{path}: every entry in {key!r} must be an object")
                return list(items)
        return [document]
    raise PolicyCliError(f"{path}: expected a request object, a list or JSONL")


def load_cases(path: str) -> list[dict]:
    """Load test cases: ``[{"name", "input", "expect"}]`` or ``{"cases": [...]}``."""
    document = _load_json(path)
    if isinstance(document, dict) and isinstance(document.get("cases"), list):
        raw_cases = document["cases"]
    elif isinstance(document, list):
        raw_cases = document
    else:
        raise PolicyCliError(f"{path}: expected a list of cases or {{'cases': [...]}}")
    cases: list[dict] = []
    for index, raw in enumerate(raw_cases):
        if not isinstance(raw, dict):
            raise PolicyCliError(f"{path}: case {index} must be an object")
        expect = raw.get("expect")
        if not isinstance(expect, str) or expect.upper() not in VERDICTS:
            raise PolicyCliError(
                f"{path}: case {index} needs 'expect' in {list(VERDICTS)}")
        request = raw.get("input", raw.get("request", {}))
        if not isinstance(request, dict):
            raise PolicyCliError(f"{path}: case {index} 'input' must be an object")
        cases.append({
            "name": str(raw.get("name") or f"case-{index}"),
            "input": request,
            "expect": expect.upper(),
        })
    return cases


def _request_from_args(args: argparse.Namespace) -> dict:
    if getattr(args, "input", None):
        document = _load_json(args.input)
        if isinstance(document, list):
            if len(document) != 1 or not isinstance(document[0], dict):
                raise PolicyCliError("--input must hold one request object")
            return document[0]
        if not isinstance(document, dict):
            raise PolicyCliError("--input must hold a request object")
        return document
    request: dict[str, Any] = {}
    for name in ("principal", "action", "resource"):
        value = getattr(args, name, None)
        if value is not None:
            request[name] = value
    if getattr(args, "context", None):
        try:
            context = json.loads(args.context)
        except ValueError as exc:
            raise PolicyCliError(f"--context is not valid JSON: {exc}") from None
        if not isinstance(context, dict):
            raise PolicyCliError("--context must be a JSON object")
        request["context"] = context
    return request


def _emit(payload: Any, as_json: bool, text: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(text)


# ----------------------------------------------------------------------
# Commands
# ----------------------------------------------------------------------

def cmd_eval(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    _require_clean(ir, args.policy)
    request = _request_from_args(args)
    try:
        details = evaluate_request(ir, request)
    except ValueError as exc:
        raise PolicyCliError(str(exc)) from None
    verdict = details["verdict"]
    payload = {
        "format": "lokahi-policy-eval/1",
        "policy": args.policy,
        "profile": args.profile,
        "verdict": verdict,
        "allowed": verdict == "ALLOW",
        "matched_allow": details["matched_allow"],
        "matched_refuse": details["matched_refuse"],
        "indeterminate": details["indeterminate"],
        "malformed": details["malformed"],
    }
    lines = [verdict]
    if args.explain:
        if details["matched_allow"]:
            lines.append("  matched allow: " + ", ".join(details["matched_allow"]))
        if details["matched_refuse"]:
            lines.append("  matched refuse: " + ", ".join(details["matched_refuse"]))
        if details["indeterminate"]:
            lines.append("  indeterminate: " + ", ".join(details["indeterminate"]))
        if details["malformed"]:
            lines.append("  malformed policy IR")
    _emit(payload, args.json, "\n".join(lines))
    if args.fail and verdict != "ALLOW":
        return 1
    return 0


def cmd_test(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    _require_clean(ir, args.policy)
    cases = load_cases(args.cases)
    results: list[dict] = []
    failures = 0
    for case in cases:
        try:
            details = evaluate_request(ir, case["input"])
            verdict = details["verdict"]
        except ValueError as exc:
            details = {"verdict": "ERROR", "matched_allow": [], "matched_refuse": [],
                       "indeterminate": [], "malformed": True, "error": str(exc)}
            verdict = "ERROR"
        passed = verdict == case["expect"]
        if not passed:
            failures += 1
        results.append({
            "name": case["name"], "expect": case["expect"], "verdict": verdict,
            "passed": passed,
            "matched_allow": details.get("matched_allow", []),
            "matched_refuse": details.get("matched_refuse", []),
            "indeterminate": details.get("indeterminate", []),
        })
    payload = {
        "format": "lokahi-policy-test/1",
        "policy": args.policy,
        "profile": args.profile,
        "total": len(results),
        "passed": len(results) - failures,
        "failed": failures,
        "ok": failures == 0,
        "cases": results,
    }
    lines = [f"policy test: {len(results) - failures}/{len(results)} passed"]
    for result in results:
        marker = "ok" if result["passed"] else "FAIL"
        lines.append(
            f"  {marker} {result['name']}: expected {result['expect']}, got {result['verdict']}")
    _emit(payload, args.json, "\n".join(lines))
    return 0 if failures == 0 else 1


def _check_one(path: str, profile: str, schema: Optional[Mapping[str, Any]],
               strict: bool = False) -> dict:
    entry: dict[str, Any] = {
        "path": path, "ok": True, "errors": [], "lint": [], "schema": [],
    }
    lower = path.lower()
    if lower.endswith(".json"):
        document = _load_json(path)
        if not isinstance(document, dict):
            entry["errors"].append({"code": "invalid_policy",
                                    "message": "policy JSON must be an object"})
        elif isinstance(document.get("rules"), list):
            report = policy_lint.lint_policy(document)
            entry["lint"] = [finding.to_dict() for finding in report.findings]
            if schema is not None:
                findings = policy_schema.validate_policy(document, schema)
                entry["schema"] = [finding.to_dict() for finding in findings]
        elif "tools" in document or policy_schema.document_kind(document) == "pack":
            report = policy_lint.lint_policy(document)
            entry["lint"] = [finding.to_dict() for finding in report.findings]
        else:
            entry["errors"].append({
                "code": "invalid_policy",
                "message": "JSON document is neither rule IR ('rules') nor a manifest ('tools')",
            })
    elif lower.endswith(".rego"):
        source = _read_text(path)
        ir = parse_rego_to_ir(source, profile=profile)
        entry["errors"] = list(ir.get("errors") or [])
        entry["lint"] = [finding.to_dict() for finding in lint_rego(source)]
        if schema is not None and not entry["errors"]:
            findings = policy_schema.validate_policy(ir, schema)
            entry["schema"] = [finding.to_dict() for finding in findings]
    elif lower.endswith(".cedar"):
        source = _read_text(path)
        ir = parse_cedar_to_ir(source, profile=profile)
        entry["errors"] = list(ir.get("errors") or [])
        if not entry["errors"]:
            report = policy_lint.lint_policy(ir)
            entry["lint"] = [finding.to_dict() for finding in report.findings]
            if schema is not None:
                findings = policy_schema.validate_policy(ir, schema)
                entry["schema"] = [finding.to_dict() for finding in findings]
    else:
        raise PolicyCliError(
            f"{path}: unsupported policy file type (expected .rego, .cedar or .json)")
    entry["ok"] = not entry["errors"] and not any(
        finding.get("severity") == "error" for finding in entry["lint"] + entry["schema"])
    if strict:
        entry["ok"] = entry["ok"] and not entry["lint"] and not entry["schema"]
    return entry


def cmd_check(args: argparse.Namespace) -> int:
    schema = None
    if args.schema:
        schema = _load_json(args.schema)
        if not isinstance(schema, dict):
            raise PolicyCliError("--schema must be a JSON object")
    files = [_check_one(path, args.profile, schema, strict=args.strict)
             for path in args.paths]
    ok = all(entry["ok"] for entry in files)
    payload = {"format": "lokahi-policy-check/1", "ok": ok, "files": files}
    lines: list[str] = []
    for entry in files:
        status = "ok" if entry["ok"] else "FAIL"
        lines.append(
            f"{status} {entry['path']}: errors={len(entry['errors'])} "
            f"lint={len(entry['lint'])} schema={len(entry['schema'])}")
        for error in entry["errors"]:
            lines.append(f"  error: {error.get('message')}")
        for finding in entry["lint"]:
            label = finding.get("code") or finding.get("rule_id")
            lines.append(
                f"  lint[{finding.get('severity')}] {label}: "
                f"{finding.get('message')}")
        for finding in entry["schema"]:
            lines.append(
                f"  schema[{finding.get('severity')}] {finding.get('code')}: "
                f"{finding.get('message')}")
    _emit(payload, args.json, "\n".join(lines))
    return 0 if ok else 1


def cmd_inspect(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    if args.json:
        print(json.dumps(ir, indent=2, sort_keys=True, ensure_ascii=False))
        return 0
    summary = ir.get("summary") or {}
    lines = [
        f"policy: {args.policy}",
        f"  format: {ir.get('format')} source_format: {ir.get('source_format')} "
        f"profile: {ir.get('profile')}",
        f"  default: {ir.get('default')} fail_closed: {ir.get('fail_closed')}",
        f"  rules: {len(ir.get('rules') or [])} "
        f"(ALLOW={summary.get('ALLOW', 0)} REFUSE={summary.get('REFUSE', 0)} "
        f"errors={len(ir.get('errors') or [])})",
    ]
    for rule in ir.get("rules") or []:
        scopes = []
        for name in ("principal", "action", "resource"):
            scope = rule.get(name) or {}
            if scope.get("operator") not in (None, "any", "*"):
                scopes.append(f"{name} {scope.get('operator')} {scope.get('value')!r}")
        lines.append(
            f"  - {rule.get('id')}: {rule.get('verdict', rule.get('effect'))} "
            f"[{', '.join(scopes) or 'any scope'}] "
            f"conditions={len(rule.get('conditions') or [])}")
        for condition in rule.get("conditions") or []:
            negated = "not " if condition.get("negated") else ""
            lines.append(
                f"      {negated}{condition.get('operand')} "
                f"{condition.get('operator')} {condition.get('value')!r}")
    for error in ir.get("errors") or []:
        lines.append(f"  error: {error.get('message')}")
    print("\n".join(lines))
    return 0


def _canonical_json(document: Any) -> str:
    return json.dumps(document, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _normalize_text(text: str) -> str:
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    while lines and lines[-1] == "":
        lines.pop()
    return "\n".join(lines) + "\n"


def cmd_fmt(args: argparse.Namespace) -> int:
    changed: list[str] = []
    for path in args.paths:
        original = _read_text(path)
        if path.lower().endswith(".json"):
            try:
                document = json.loads(original)
            except ValueError as exc:
                raise PolicyCliError(f"{path}: invalid JSON: {exc}") from None
            formatted = _canonical_json(document)
        else:
            formatted = _normalize_text(original)
        if formatted != original:
            changed.append(path)
            if not args.check:
                if path == "-":
                    sys.stdout.write(formatted)
                else:
                    with open(path, "w", encoding="utf-8", newline="\n") as handle:
                        handle.write(formatted)
    if args.check:
        if changed:
            print("would reformat: " + ", ".join(changed))
            return 1
        print(f"policy fmt: {len(args.paths)} file(s) already formatted")
        return 0
    print(f"policy fmt: reformatted {len(changed)} of {len(args.paths)} file(s)")
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    _require_clean(ir, args.policy)
    inputs = load_inputs(args.inputs)
    report = coverage_report(ir, inputs)
    _emit(report, args.json, render_coverage_report(report))
    if args.fail_under is not None and report["rule_coverage"] < args.fail_under:
        return 1
    return 0


def cmd_bench(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    _require_clean(ir, args.policy)
    inputs = load_inputs(args.inputs)
    report = benchmark_ir(ir, inputs, iterations=args.iterations, warmup=args.warmup)
    latency = report["latency_us"]
    text = (
        f"policy bench: {report['iterations']} evaluations over {report['inputs']} input(s), "
        f"{report['rules']} rule(s)\n"
        f"  latency_us: p50={latency['p50']} p95={latency['p95']} "
        f"p99={latency['p99']} mean={latency['mean']}\n"
        f"  ops_per_sec: {report['ops_per_sec']}")
    _emit(report, args.json, text)
    return 0


def cmd_capabilities(args: argparse.Namespace) -> int:
    print(json.dumps(capabilities(), indent=2, sort_keys=True, ensure_ascii=False))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    _require_clean(ir, args.policy)
    try:
        if args.format == "rego":
            output = export_ir_to_rego(ir, package=args.package).encode("utf-8")
        elif args.format == "cedar":
            output = export_ir_to_cedar(ir).encode("utf-8")
        else:
            data = None
            if args.data:
                data = _load_json(args.data)
                if not isinstance(data, dict):
                    raise PolicyCliError("--data must be a JSON object")
            output = export_ir_to_opa_bundle(ir, package=args.package, data=data)
    except PolicyExportError as exc:
        raise PolicyCliError(f"export failed: {exc}") from None
    if args.output and args.output != "-":
        with open(args.output, "wb") as handle:
            handle.write(output)
        print(f"policy export: wrote {len(output)} bytes to {args.output}")
    else:
        sys.stdout.buffer.write(output)
        sys.stdout.buffer.flush()
    return 0


# ----------------------------------------------------------------------
# Argument parser
# ----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokahi policy",
        description="Offline policy tooling: eval, test, check, inspect, fmt, "
                    "coverage, bench, export (diff/simulate live in lokahi policy diff|simulate).")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_policy_arg(p: argparse.ArgumentParser) -> None:
        p.add_argument("policy", help="Policy file (.rego, .cedar or IR .json)")
        p.add_argument("--profile", choices=("robot", "agent"), default="agent",
                       help="Frontend profile for .rego/.cedar (default: agent)")

    eval_p = sub.add_parser("eval", help="Evaluate one request against a policy")
    add_policy_arg(eval_p)
    eval_p.add_argument("--input", help="Request JSON file (or - for stdin)")
    eval_p.add_argument("--principal")
    eval_p.add_argument("--action")
    eval_p.add_argument("--resource")
    eval_p.add_argument("--context", help="Context JSON object")
    eval_p.add_argument("--explain", action="store_true", help="Show matched rules")
    eval_p.add_argument("--fail", action="store_true",
                        help="Exit 1 unless the verdict is ALLOW")
    eval_p.add_argument("--json", action="store_true")
    eval_p.set_defaults(func=cmd_eval)

    test_p = sub.add_parser("test", help="Run a JSON case file against a policy")
    add_policy_arg(test_p)
    test_p.add_argument("--cases", required=True, help="Cases JSON file")
    test_p.add_argument("--json", action="store_true")
    test_p.set_defaults(func=cmd_test)

    check_p = sub.add_parser("check", help="Parse, lint and optionally schema-check policies")
    check_p.add_argument("paths", nargs="+", help="Policy files (.rego, .cedar, .json)")
    check_p.add_argument("--profile", choices=("robot", "agent"), default="agent")
    check_p.add_argument("--schema", help="Schema JSON for typed validation")
    check_p.add_argument("--strict", action="store_true",
                         help="Treat lint/schema warnings as failures")
    check_p.add_argument("--json", action="store_true")
    check_p.set_defaults(func=cmd_check)

    inspect_p = sub.add_parser("inspect", help="Show compiled IR or a summary")
    add_policy_arg(inspect_p)
    inspect_p.add_argument("--json", action="store_true")
    inspect_p.set_defaults(func=cmd_inspect)

    fmt_p = sub.add_parser("fmt", help="Canonical JSON / whitespace formatting")
    fmt_p.add_argument("paths", nargs="+", help="Policy files")
    fmt_p.add_argument("--check", action="store_true",
                       help="Do not write; exit 1 if any file would change")
    fmt_p.set_defaults(func=cmd_fmt)

    cov_p = sub.add_parser("coverage", help="Per-rule coverage over request inputs")
    add_policy_arg(cov_p)
    cov_p.add_argument("--inputs", required=True, help="Request JSON/JSONL file")
    cov_p.add_argument("--fail-under", type=float,
                       help="Exit 1 when rule coverage is below this fraction")
    cov_p.add_argument("--json", action="store_true")
    cov_p.set_defaults(func=cmd_coverage)

    bench_p = sub.add_parser("bench", help="Benchmark evaluate_ir latency")
    add_policy_arg(bench_p)
    bench_p.add_argument("--inputs", required=True, help="Request JSON/JSONL file")
    bench_p.add_argument("--iterations", type=int, default=1000)
    bench_p.add_argument("--warmup", type=int, default=50)
    bench_p.add_argument("--json", action="store_true")
    bench_p.set_defaults(func=cmd_bench)

    sub.add_parser("capabilities",
                   help="Print the supported policy subset as JSON").set_defaults(
        func=cmd_capabilities)

    export_p = sub.add_parser("export", help="Export IR to Rego, Cedar or an OPA bundle")
    add_policy_arg(export_p)
    export_p.add_argument("--format", choices=("rego", "cedar", "opa-bundle"),
                          default="rego")
    export_p.add_argument("--package", default="lokahi.policy",
                          help="Rego package / bundle root (default: lokahi.policy)")
    export_p.add_argument("--data", help="JSON object for bundle data.json")
    export_p.add_argument("--output", "-o", help="Output file (default: stdout)")
    export_p.set_defaults(func=cmd_export)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "policy":
        args_list = args_list[1:]
    parser = build_parser()
    try:
        parsed = parser.parse_args(args_list)
        return parsed.func(parsed)
    except PolicyCliError as exc:
        print(f"lokahi policy: {exc}", file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError) as exc:
        print(f"lokahi policy: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised through the console entry point
    raise SystemExit(main())
