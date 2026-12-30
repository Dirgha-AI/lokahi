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
    init      scaffold a starter policy and JSON case file
    why       explain a request verdict rule by rule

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
import lokahi_policy_frontends as policy_frontends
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


_INIT_TEMPLATES = {
    "rego": (
        "policy.rego",
        """package lokahi.policy

default allow = false

allow if {
    input.action == "read"
    context.role == "viewer"
}
""",
        [
            {"name": "allowed-read",
             "input": {"action": "read", "context": {"role": "viewer"}},
             "expect": "ALLOW"},
            {"name": "default-refuse",
             "input": {"action": "write", "context": {"role": "viewer"}},
             "expect": "REFUSE"},
        ],
    ),
    "cedar": (
        "policy.cedar",
        """permit(principal == User::"alice", action == Action::"read", resource)
  when { context.role == "viewer" };
forbid(principal, action == Action::"delete", resource);
""",
        [
            {"name": "allowed-read",
             "input": {"principal": "User::alice", "action": "Action::read",
                       "resource": "Doc::demo", "context": {"role": "viewer"}},
             "expect": "ALLOW"},
            {"name": "forbidden-delete",
             "input": {"principal": "User::alice", "action": "Action::delete",
                       "resource": "Doc::demo"},
             "expect": "REFUSE"},
        ],
    ),
    "json": (
        "policy.json",
        {
            "format": "lokahi-rule-ir/1",
            "source_format": "json",
            "profile": "agent",
            "default": "REFUSE",
            "fail_closed": False,
            "rules": [
                {"id": "allow-read", "kind": "allow", "effect": "ALLOW",
                 "verdict": "ALLOW",
                 "principal": {"operator": "any", "value": None},
                 "action": {"operator": "==", "value": "read"},
                 "resource": {"operator": "any", "value": None},
                 "conditions": [
                     {"operand": "context.role", "operator": "==",
                      "value": "viewer", "negated": False}]},
                {"id": "deny-delete", "kind": "deny", "effect": "REFUSE",
                 "verdict": "REFUSE",
                 "principal": {"operator": "any", "value": None},
                 "action": {"operator": "==", "value": "delete"},
                 "resource": {"operator": "any", "value": None},
                 "conditions": []},
            ],
            "errors": [],
            "summary": {"ALLOW": 1, "REFUSE": 1, "errors": 0},
        },
        [
            {"name": "allowed-read",
             "input": {"action": "read", "context": {"role": "viewer"}},
             "expect": "ALLOW"},
            {"name": "forbidden-delete",
             "input": {"action": "delete"},
             "expect": "REFUSE"},
        ],
    ),
}


def _init_target(args: argparse.Namespace) -> str:
    positional = getattr(args, "path", None)
    option = getattr(args, "dir_path", None)
    if positional and option and os.path.abspath(positional) != os.path.abspath(option):
        raise PolicyCliError("init: give the target directory once, not both PATH and --dir")
    return option or positional or "."


def cmd_init(args: argparse.Namespace) -> int:
    target = _init_target(args)
    lower = target.lower()
    file_target = lower.endswith((".rego", ".cedar", ".json"))
    policy_format = args.policy_format
    if policy_format is None:
        extension = os.path.splitext(lower)[1]
        policy_format = {".rego": "rego", ".cedar": "cedar",
                         ".json": "json"}.get(extension, "rego")
    if policy_format == "ir":
        policy_format = "json"
    filename, content, cases = _INIT_TEMPLATES[policy_format]
    if file_target:
        parent = os.path.dirname(target) or "."
        if os.path.exists(target) and not os.path.isfile(target):
            raise PolicyCliError(f"init: {target}: exists and is not a file")
        if os.path.exists(parent) and not os.path.isdir(parent):
            raise PolicyCliError(f"init: {parent}: exists and is not a directory")
        os.makedirs(parent, exist_ok=True)
        policy_path = target
        cases_path = os.path.join(parent, "cases.json")
        filename = os.path.basename(target)
    else:
        if os.path.exists(target) and not os.path.isdir(target):
            raise PolicyCliError(f"init: {target}: exists and is not a directory")
        os.makedirs(target, exist_ok=True)
        policy_path = os.path.join(target, filename)
        cases_path = os.path.join(target, "cases.json")
    existing = [path for path in (policy_path, cases_path) if os.path.exists(path)]
    if existing and not args.force:
        raise PolicyCliError(
            f"init: refusing to overwrite existing file(s): "
            f"{', '.join(existing)} (use --force to replace)")
    for path, body in ((policy_path, content), (cases_path, {"cases": cases})):
        if isinstance(body, str):
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(body)
        else:
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    created = [os.path.basename(policy_path), os.path.basename(cases_path)]
    payload = {
        "format": "lokahi-policy-init/1",
        "path": target,
        "policy": policy_path,
        "policy_format": policy_format,
        "profile": args.profile,
        "files": created,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(f"policy init: wrote {', '.join(created)} in {os.path.dirname(policy_path) or '.'}")
    return 0


def _why_values(request: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Mirror ``evaluate_request`` / ``evaluate_ir_explain`` value resolution."""
    if "input" in request and isinstance(request.get("input"), Mapping):
        doc = dict(request["input"])
        ctx = request.get("context")
        if not isinstance(ctx, Mapping):
            ctx = doc.get("context") if isinstance(doc.get("context"), Mapping) else None
    else:
        doc = dict(request)
        ctx = doc.get("context") if isinstance(doc.get("context"), Mapping) else None
    context: dict[str, Any] = {"input": doc}
    if isinstance(ctx, Mapping):
        context["context"] = dict(ctx)
    input_ctx = dict(context.get("input") or {})
    nested_context = context.get("context")
    context_values: dict[str, Any] = (
        dict(nested_context) if isinstance(nested_context, Mapping) else {
            key: value for key, value in context.items()
            if key not in ("input", "context")})
    supplied_principal = input_ctx.get(
        "principal", context_values.get("principal"))
    supplied_action = input_ctx.get("action", context_values.get("action"))
    supplied_resource = input_ctx.get("resource", context_values.get("resource"))
    supplied = {
        "principal": supplied_principal,
        "action": supplied_action,
        "resource": supplied_resource,
    }
    for name, value in supplied.items():
        if value is not None:
            input_ctx.setdefault(name, value)
            context_values.setdefault(name, value)
    values = {
        "principal": supplied_principal,
        "action": supplied_action,
        "resource": supplied_resource,
        "input": input_ctx,
        "context": context_values,
    }
    return supplied, values


def _why_rule_trace(rule: Mapping[str, Any], index: int, supplied: Mapping[str, Any],
                    values: Mapping[str, Any]) -> dict[str, Any]:
    raw_id = rule.get("id")
    label = raw_id if isinstance(raw_id, str) and raw_id else f"rule:{index}"
    verdict = rule.get("verdict", rule.get("effect"))
    entry: dict[str, Any] = {
        "id": label,
        "verdict": verdict,
        "kind": rule.get("kind"),
        "scope": {},
        "conditions": [],
    }
    conditions = rule.get("conditions")
    if conditions is None:
        conditions = []
    malformed: Optional[str] = None
    if verdict not in ("ALLOW", "REFUSE"):
        malformed = f"unknown verdict {verdict!r}"
    elif not isinstance(conditions, Sequence) or isinstance(conditions, (str, bytes)):
        malformed = "conditions must be a list"
    else:
        for condition in conditions:
            if not isinstance(condition, Mapping):
                malformed = "condition must be an object"
                break
            operand = condition.get("operand")
            operator = condition.get("operator")
            if not isinstance(operand, str) or not operand:
                malformed = "condition operand must be a non-empty string"
                break
            if not isinstance(operator, str) or operator not in policy_frontends._CONDITION_OPS:
                malformed = f"unsupported condition operator {operator!r}"
                break
    if malformed is not None:
        entry["status"] = "malformed"
        entry["reason"] = malformed
        return entry
    scope_ok = True
    mismatched: list[str] = []
    for name in ("principal", "action", "resource"):
        scope = rule.get(name)
        matched = policy_frontends._scope_matches(scope, supplied.get(name))
        entry["scope"][name] = {"scope": scope, "match": matched}
        if not matched:
            scope_ok = False
            mismatched.append(name)
    if not scope_ok:
        entry["status"] = "skipped"
        entry["reason"] = "scope mismatch: " + ", ".join(mismatched)
        for condition in conditions:
            entry["conditions"].append({
                "operand": condition.get("operand"),
                "operator": condition.get("operator"),
                "value": condition.get("value"),
                "negated": bool(condition.get("negated")),
                "result": "skipped",
            })
        return entry
    indeterminate = False
    failed = False
    for condition in conditions:
        matched = policy_frontends._condition_matches(condition, values)
        actual = policy_frontends._resolve_operand(condition.get("operand"), values)
        if matched is None:
            result = "indeterminate"
            indeterminate = True
        elif matched:
            result = "pass"
        else:
            result = "fail"
            failed = True
        item: dict[str, Any] = {
            "operand": condition.get("operand"),
            "operator": condition.get("operator"),
            "value": condition.get("value"),
            "negated": bool(condition.get("negated")),
            "result": result,
        }
        if actual is policy_frontends._MISSING:
            item["actual"] = None
            item["missing"] = True
        else:
            item["actual"] = actual
        entry["conditions"].append(item)
    if indeterminate:
        entry["status"] = "indeterminate"
    elif failed:
        entry["status"] = "not_matched"
    else:
        entry["status"] = "matched"
    return entry


def _why_request(args: argparse.Namespace) -> dict:
    positional = getattr(args, "request", None)
    if positional and not getattr(args, "input", None):
        stripped = positional.lstrip()
        if stripped.startswith("{"):
            try:
                document = json.loads(positional)
            except ValueError as exc:
                raise PolicyCliError(f"request is not valid JSON: {exc}") from None
            if not isinstance(document, dict):
                raise PolicyCliError("request must be a JSON object")
            return document
        args.input = positional
    return _request_from_args(args)


def _why_explanation(verdict: str, result: Mapping[str, Any],
                     malformed: bool) -> list[str]:
    if malformed:
        return ["malformed policy IR; verdict is INDETERMINATE (fail-closed)"]
    if verdict == "ALLOW":
        matched = ", ".join(result.get("matched_allow") or []) or "none"
        return [f"allowed by rule {matched}"]
    if verdict == "INDETERMINATE":
        labels = ", ".join(result.get("indeterminate") or []) or "unknown"
        return [f"indeterminate rule(s): {labels}; missing or malformed condition (fail-closed)"]
    if result.get("matched_refuse"):
        return [f"refused by rule {label}" for label in result["matched_refuse"]]
    return ["no allow rule matched; default is REFUSE"]


def cmd_why(args: argparse.Namespace) -> int:
    ir = load_policy_ir(args.policy, profile=args.profile)
    _require_clean(ir, args.policy)
    request = _why_request(args)
    try:
        result = evaluate_request(ir, request)
    except ValueError as exc:
        raise PolicyCliError(str(exc)) from None
    supplied, values = _why_values(request)
    trace: list[dict[str, Any]] = []
    rules = ir.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        rules = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            trace.append({
                "id": f"rule:{index}", "verdict": None, "kind": None,
                "scope": {}, "conditions": [], "status": "malformed",
                "reason": "rule must be an object",
            })
            continue
        trace.append(_why_rule_trace(rule, index, supplied, values))
    decisive_labels = {
        label for key in ("matched_refuse", "matched_allow", "indeterminate")
        for label in (result.get(key) or [])
    }
    for entry in trace:
        entry["decisive"] = entry.get("id") in decisive_labels
    explanations = _why_explanation(
        result["verdict"], result, bool(result.get("malformed")))
    payload = {
        "format": "lokahi-policy-why/1",
        "policy": args.policy,
        "profile": args.profile,
        "verdict": result["verdict"],
        "allowed": result["verdict"] == "ALLOW",
        "matched_allow": result["matched_allow"],
        "matched_refuse": result["matched_refuse"],
        "indeterminate": result["indeterminate"],
        "malformed": result["malformed"],
        "default": ir.get("default", "REFUSE"),
        "explanation": explanations[0],
        "reasons": explanations,
        "decisive_rule": next(
            (entry["id"] for entry in trace if entry.get("decisive")), None),
        "rules": trace,
        "steps": trace,
    }
    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False))
    else:
        lines = [result["verdict"]]
        for explanation in explanations:
            lines.append(f"  reason: {explanation}")
        lines.append(f"  default: {payload['default']}")
        for entry in trace:
            marker = " (decisive)" if entry.get("decisive") else ""
            line = f"  rule {entry['id']} [{entry['verdict']}]: {entry['status']}{marker}"
            if entry.get("reason") and entry["status"] in ("skipped", "malformed"):
                line += f" ({entry['reason']})"
            lines.append(line)
            for condition in entry.get("conditions") or []:
                negated = "not " if condition.get("negated") else ""
                prefix = (
                    f"      {negated}{condition.get('operand')} "
                    f"{condition.get('operator')} {condition.get('value')!r}: "
                    f"{condition.get('result')}")
                if condition.get("result") == "skipped":
                    lines.append(prefix)
                else:
                    actual = condition.get("actual")
                    detail = "missing" if condition.get("missing") else repr(actual)
                    lines.append(f"{prefix} (actual: {detail})")
        print("\n".join(lines))
    if args.fail and result["verdict"] != "ALLOW":
        return 1
    return 0


# ----------------------------------------------------------------------
# Argument parser
# ----------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokahi policy",
        description="Offline policy tooling: eval, test, check, inspect, fmt, "
                    "coverage, bench, export, init, why "
                    "(diff/simulate live in lokahi policy diff|simulate).")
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

    init_p = sub.add_parser("init", help="Scaffold a starter policy and case file")
    init_p.add_argument("path", nargs="?", default=None,
                        help="Target directory (default: current directory)")
    init_p.add_argument("--dir", dest="dir_path", help="Target directory (alias for PATH)")
    init_p.add_argument("--format", dest="policy_format",
                        choices=("rego", "cedar", "json", "ir"), default=None,
                        help="Starter policy format (default: inferred from extension, else rego)")
    init_p.add_argument("--profile", choices=("robot", "agent"), default="agent",
                        help="Profile recorded in the starter (default: agent)")
    init_p.add_argument("--force", "--overwrite", dest="force", action="store_true",
                        help="Replace existing starter files instead of refusing")
    init_p.add_argument("--json", action="store_true")
    init_p.set_defaults(func=cmd_init)

    why_p = sub.add_parser("why", help="Explain a request verdict rule by rule")
    add_policy_arg(why_p)
    why_p.add_argument("request", nargs="?", default=None,
                       help="Request JSON file (or inline JSON object)")
    why_p.add_argument("--input", help="Request JSON file (or - for stdin)")
    why_p.add_argument("--principal")
    why_p.add_argument("--action")
    why_p.add_argument("--resource")
    why_p.add_argument("--context", help="Context JSON object")
    why_p.add_argument("--fail", action="store_true",
                       help="Exit 1 unless the verdict is ALLOW")
    why_p.add_argument("--json", action="store_true")
    why_p.set_defaults(func=cmd_why)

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
