# -*- coding: utf-8 -*-
"""Unified `lokahi policy` CLI: eval, test, check, inspect, fmt, coverage,
bench, export (and dispatch through the `lokahi` entry point).

Run: python -m pytest tests/test_policy_cli.py -q
"""
import io
import json
import os
import sys
import tarfile

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_policy_cli as cli  # noqa: E402
import mcp_stdio_proxy as proxy  # noqa: E402

REGO = (
    "package lokahi\n"
    "default allow = false\n"
    "allow if {\n"
    '    input.action == "read"\n'
    '    context.role == "crew"\n'
    "}\n"
    "deny if {\n"
    '    input.action == "cutoff"\n'
    "}\n"
)

CEDAR = (
    'permit(principal == User::"alice", action == Action::"read", resource)\n'
    '  when { context.region == "eu" };\n'
    'forbid(principal, action == Action::"cutoff", resource);\n'
)

IR = {
    "format": "lokahi-rule-ir/1",
    "source_format": "rego",
    "profile": "agent",
    "default": "REFUSE",
    "fail_closed": False,
    "rules": [
        {"id": "deny-cutoff", "kind": "deny", "effect": "REFUSE", "verdict": "REFUSE",
         "principal": {"operator": "any", "value": None},
         "action": {"operator": "==", "value": "Action::cutoff"},
         "resource": {"operator": "any", "value": None},
         "conditions": []},
        {"id": "allow-read", "kind": "allow", "effect": "ALLOW", "verdict": "ALLOW",
         "principal": {"operator": "any", "value": None},
         "action": {"operator": "==", "value": "Action::read"},
         "resource": {"operator": "any", "value": None},
         "conditions": [{"operand": "context.region", "operator": "==",
                         "value": "eu", "negated": False}]},
    ],
    "errors": [],
    "summary": {"ALLOW": 1, "REFUSE": 1, "errors": 0},
}


def write(tmp_path, name, content):
    path = tmp_path / name
    if isinstance(content, (dict, list)):
        path.write_text(json.dumps(content), encoding="utf-8")
    else:
        path.write_text(content, encoding="utf-8")
    return str(path)


# ----------------------------------------------------------------------
# eval
# ----------------------------------------------------------------------

def test_eval_rego_allow_refuse_and_fail_flag(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    request = write(tmp_path, "req.json", {
        "action": "read", "context": {"role": "crew"}})
    assert cli.main(["policy", "eval", policy, "--input", request]) == 0
    assert capsys.readouterr().out.strip() == "ALLOW"
    refused = write(tmp_path, "req2.json", {
        "action": "read", "context": {"role": "guest"}})
    assert cli.main(["policy", "eval", policy, "--input", refused]) == 0
    assert capsys.readouterr().out.strip() == "REFUSE"
    assert cli.main(["policy", "eval", policy, "--input", refused, "--fail"]) == 1
    capsys.readouterr()


def test_eval_flags_and_json_explain(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    code = cli.main([
        "policy", "eval", policy, "--action", "read",
        "--context", '{"role": "crew"}', "--explain", "--json"])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "lokahi-policy-eval/1"
    assert payload["verdict"] == "ALLOW"
    assert payload["allowed"] is True
    assert payload["matched_allow"] == ["rego:0"]
    assert cli.main(["policy", "eval", policy, "--action", "cutoff",
                     "--explain"]) == 0
    text = capsys.readouterr().out
    assert "REFUSE" in text and "matched refuse: rego:1" in text


def test_eval_cedar_and_ir_json(tmp_path, capsys):
    cedar = write(tmp_path, "p.cedar", CEDAR)
    request = write(tmp_path, "req.json", {
        "principal": "User::alice", "action": "Action::read",
        "context": {"region": "eu"}})
    assert cli.main(["policy", "eval", cedar, "--input", request]) == 0
    assert capsys.readouterr().out.strip() == "ALLOW"
    ir_path = write(tmp_path, "p.json", IR)
    assert cli.main(["policy", "eval", ir_path, "--input", request]) == 0
    assert capsys.readouterr().out.strip() == "ALLOW"


def test_eval_parse_error_is_exit_2(tmp_path, capsys):
    policy = write(tmp_path, "bad.rego", "package lokahi\nallow if { every x in input.xs { x > 1 } }\n")
    assert cli.main(["policy", "eval", policy]) == 2
    assert "parse error" in capsys.readouterr().err


def test_eval_manifest_json_is_refused_with_hint(tmp_path, capsys):
    manifest = write(tmp_path, "m.json", {"node": "n", "tools": {}})
    assert cli.main(["policy", "eval", manifest]) == 2
    assert "not rule IR" in capsys.readouterr().err


# ----------------------------------------------------------------------
# test
# ----------------------------------------------------------------------

def test_policy_test_cases_pass_and_fail(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    cases = write(tmp_path, "cases.json", {"cases": [
        {"name": "crew-read", "input": {"action": "read", "context": {"role": "crew"}},
         "expect": "ALLOW"},
        {"name": "guest-read", "input": {"action": "read", "context": {"role": "guest"}},
         "expect": "REFUSE"},
        {"name": "cutoff", "input": {"action": "cutoff"}, "expect": "REFUSE"},
    ]})
    assert cli.main(["policy", "test", policy, "--cases", cases]) == 0
    out = capsys.readouterr().out
    assert "3/3 passed" in out
    bad = write(tmp_path, "bad.json", [
        {"name": "wrong", "input": {"action": "read", "context": {"role": "crew"}},
         "expect": "REFUSE"}])
    assert cli.main(["policy", "test", policy, "--cases", bad, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False and payload["failed"] == 1
    assert payload["cases"][0]["verdict"] == "ALLOW"


def test_policy_test_invalid_cases_is_exit_2(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    bad = write(tmp_path, "bad.json", [{"name": "x", "input": {}, "expect": "MAYBE"}])
    assert cli.main(["policy", "test", policy, "--cases", bad]) == 2
    assert "expect" in capsys.readouterr().err


# ----------------------------------------------------------------------
# check / inspect
# ----------------------------------------------------------------------

def test_check_valid_and_invalid_rego(tmp_path, capsys):
    good = write(tmp_path, "good.rego", REGO)
    assert cli.main(["policy", "check", good]) == 0
    assert "ok " in capsys.readouterr().out
    bad = write(tmp_path, "bad.rego", "package lokahi\nallow if { every x in input.xs { x > 1 } }\n")
    assert cli.main(["policy", "check", bad, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["files"][0]["errors"]


def test_check_shipped_manifests_are_clean(capsys):
    paths = [
        os.path.join(ROOT, "policies", "editorial", "editorial-desk.manifest.json"),
        os.path.join(ROOT, "policies", "hospital", "clinical-board.manifest.json"),
        os.path.join(ROOT, "policies", "utility", "water-board.manifest.json"),
        os.path.join(ROOT, "policies", "dak-coding-agent-mcp.json"),
    ]
    assert cli.main(["policy", "check", *paths, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert all(entry["ok"] for entry in payload["files"])


def test_check_schema_validation(tmp_path, capsys):
    schema = write(tmp_path, "schema.json", {
        "format": "lokahi-policy-schema/1",
        "namespaces": {"context": {"attributes": {
            "region": {"type": "string", "required": True}}}},
    })
    ir_path = write(tmp_path, "p.json", IR)
    assert cli.main(["policy", "check", ir_path, "--schema", schema]) == 0
    capsys.readouterr()
    bad_ir = json.loads(json.dumps(IR))
    bad_ir["rules"][1]["conditions"][0]["value"] = 5
    bad_path = write(tmp_path, "bad.json", bad_ir)
    assert cli.main(["policy", "check", bad_path, "--schema", schema, "--json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["files"][0]["schema"]


def test_check_strict_treats_warnings_as_failures(capsys):
    example = os.path.join(ROOT, "examples", "opa-parity", "water-board.rego")
    assert cli.main(["policy", "check", example]) == 0
    capsys.readouterr()
    assert cli.main(["policy", "check", example, "--strict"]) == 1
    assert "FAIL" in capsys.readouterr().out
    manifest = os.path.join(ROOT, "policies", "editorial", "editorial-desk.manifest.json")
    assert cli.main(["policy", "check", manifest, "--strict"]) == 0
    capsys.readouterr()


def test_capabilities_lists_supported_subset(capsys):
    assert cli.main(["policy", "capabilities"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "lokahi-policy-capabilities/1"
    assert payload["ir_format"] == "lokahi-rule-ir/1"
    assert "startswith" in payload["condition_operators"]
    assert "count_ge" in payload["condition_operators"]
    assert "matches" in payload["export"]["cedar_unsupported_operators"]
    assert payload["rego"]["limits"]["helper_depth"] == 8


def test_inspect_text_and_json(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    assert cli.main(["policy", "inspect", policy]) == 0
    text = capsys.readouterr().out
    assert "rego:0" in text and "rego:1" in text
    assert "default: REFUSE" in text
    assert cli.main(["policy", "inspect", policy, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "lokahi-rule-ir/1"
    assert len(payload["rules"]) == 2


# ----------------------------------------------------------------------
# fmt
# ----------------------------------------------------------------------

def test_fmt_json_and_text(tmp_path, capsys):
    messy = tmp_path / "p.json"
    messy.write_text('{"b":1,"a":2}', encoding="utf-8")
    rego = tmp_path / "p.rego"
    rego.write_text("package lokahi  \r\nallow if { true }\r\n\r\n", encoding="utf-8")
    assert cli.main(["policy", "fmt", "--check", str(messy), str(rego)]) == 1
    assert "would reformat" in capsys.readouterr().out
    assert cli.main(["policy", "fmt", str(messy), str(rego)]) == 0
    capsys.readouterr()
    assert messy.read_text(encoding="utf-8") == '{\n  "a": 2,\n  "b": 1\n}\n'
    assert rego.read_text(encoding="utf-8") == "package lokahi\nallow if { true }\n"
    assert cli.main(["policy", "fmt", "--check", str(messy), str(rego)]) == 0
    assert "already formatted" in capsys.readouterr().out


# ----------------------------------------------------------------------
# coverage / bench
# ----------------------------------------------------------------------

def test_coverage_and_bench_commands(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    inputs = write(tmp_path, "inputs.json", [
        {"action": "read", "context": {"role": "crew"}},
        {"action": "read", "context": {"role": "guest"}},
        {"action": "cutoff"},
    ])
    assert cli.main(["policy", "coverage", policy, "--inputs", inputs, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == "lokahi-policy-coverage/1"
    assert report["rule_coverage"] == 1.0
    assert report["verdicts"] == {"ALLOW": 1, "REFUSE": 2, "INDETERMINATE": 0}
    assert cli.main(["policy", "coverage", policy, "--inputs", inputs,
                     "--fail-under", "1.01"]) == 1
    capsys.readouterr()
    assert cli.main(["policy", "bench", policy, "--inputs", inputs,
                     "--iterations", "20", "--warmup", "2", "--json"]) == 0
    bench = json.loads(capsys.readouterr().out)
    assert bench["format"] == "lokahi-policy-bench/1"
    assert bench["iterations"] == 20
    assert bench["latency_us"]["p50"] > 0


# ----------------------------------------------------------------------
# export
# ----------------------------------------------------------------------

def test_export_rego_cedar_and_bundle(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    assert cli.main(["policy", "export", policy, "--format", "rego"]) == 0
    rego_out = capsys.readouterr().out
    assert rego_out.startswith("package lokahi.policy\n")
    assert "allow if {" in rego_out
    assert cli.main(["policy", "export", policy, "--format", "cedar"]) == 0
    cedar_out = capsys.readouterr().out
    assert "permit(" in cedar_out and "forbid(" in cedar_out
    bundle_path = tmp_path / "bundle.tar.gz"
    assert cli.main(["policy", "export", policy, "--format", "opa-bundle",
                     "--output", str(bundle_path)]) == 0
    assert "wrote" in capsys.readouterr().out
    with tarfile.open(bundle_path, mode="r:gz") as tar:
        assert sorted(tar.getnames()) == [".manifest", "policy.rego"]
        manifest = json.loads(tar.extractfile(".manifest").read().decode())
        assert manifest["roots"] == ["lokahi"]


def test_export_unrepresentable_cedar_is_exit_2(tmp_path, capsys):
    ir = json.loads(json.dumps(IR))
    ir["rules"][1]["conditions"].append({
        "operand": "context.path", "operator": "matches", "value": "^/a",
        "negated": False})
    path = write(tmp_path, "p.json", ir)
    assert cli.main(["policy", "export", path, "--format", "cedar"]) == 2
    assert "Cedar" in capsys.readouterr().err


# ----------------------------------------------------------------------
# init / why
# ----------------------------------------------------------------------

def test_policy_init_scaffolds_runnable_policy_and_refuses_overwrite(tmp_path, capsys):
    target = tmp_path / "starter"
    assert cli.main(["policy", "init", str(target)]) == 0
    out = capsys.readouterr().out
    assert "policy.rego" in out and "cases.json" in out
    policy_path = target / "policy.rego"
    cases_path = target / "cases.json"
    assert policy_path.exists() and cases_path.exists()
    assert cli.main(["policy", "test", str(policy_path),
                     "--cases", str(cases_path)]) == 0
    assert "2/2 passed" in capsys.readouterr().out
    policy_path.write_text("package custom\n", encoding="utf-8")
    assert cli.main(["policy", "init", str(target)]) == 2
    assert "refusing to overwrite" in capsys.readouterr().err
    assert policy_path.read_text(encoding="utf-8") == "package custom\n"
    assert cli.main(["policy", "init", "--dir", str(target), "--force", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "lokahi-policy-init/1"
    assert payload["files"] == ["policy.rego", "cases.json"]
    assert "package lokahi.policy" in policy_path.read_text(encoding="utf-8")


def test_policy_init_other_formats_are_runnable(tmp_path, capsys):
    cedar_dir = tmp_path / "cedar"
    assert cli.main(["policy", "init", str(cedar_dir), "--format", "cedar"]) == 0
    capsys.readouterr()
    assert cli.main(["policy", "test", str(cedar_dir / "policy.cedar"),
                     "--cases", str(cedar_dir / "cases.json")]) == 0
    assert "2/2 passed" in capsys.readouterr().out
    ir_dir = tmp_path / "ir"
    assert cli.main(["policy", "init", str(ir_dir), "--format", "ir"]) == 0
    capsys.readouterr()
    assert cli.main(["policy", "test", str(ir_dir / "policy.json"),
                     "--cases", str(ir_dir / "cases.json")]) == 0
    assert "2/2 passed" in capsys.readouterr().out
    bad_file = write(tmp_path, "not-a-dir", "x")
    assert cli.main(["policy", "init", bad_file]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_policy_why_explains_allow_refuse_default_and_indeterminate(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    assert cli.main(["policy", "why", policy, "--action", "read",
                     "--context", '{"role": "crew"}', "--json"]) == 0
    allowed = json.loads(capsys.readouterr().out)
    assert allowed["format"] == "lokahi-policy-why/1"
    assert allowed["verdict"] == "ALLOW"
    assert allowed["matched_allow"] == ["rego:0"]
    assert allowed["decisive_rule"] == "rego:0"
    allow_step = next(step for step in allowed["rules"] if step["id"] == "rego:0")
    assert allow_step["status"] == "matched"
    assert allow_step["decisive"] is True
    assert [c["result"] for c in allow_step["conditions"]] == ["pass", "pass"]

    assert cli.main(["policy", "why", policy, "--action", "cutoff"]) == 0
    refused_text = capsys.readouterr().out
    assert refused_text.splitlines()[0] == "REFUSE"
    assert "refused by rule rego:1" in refused_text
    assert "rule rego:1 [REFUSE]: matched (decisive)" in refused_text

    assert cli.main(["policy", "why", policy, "--action", "read",
                     "--context", '{"role": "guest"}', "--json"]) == 0
    default_refuse = json.loads(capsys.readouterr().out)
    assert default_refuse["verdict"] == "REFUSE"
    assert default_refuse["matched_refuse"] == []
    assert "default is REFUSE" in default_refuse["explanation"]
    allow_step = next(step for step in default_refuse["rules"]
                      if step["id"] == "rego:0")
    assert allow_step["status"] == "not_matched"
    assert [c["result"] for c in allow_step["conditions"]] == ["pass", "fail"]

    request = write(tmp_path, "req.json", {"action": "read"})
    assert cli.main(["policy", "why", policy, request, "--json"]) == 0
    indeterminate = json.loads(capsys.readouterr().out)
    assert indeterminate["verdict"] == "INDETERMINATE"
    assert indeterminate["matched_allow"] == []
    assert indeterminate["indeterminate"] == ["rego:0"]
    allow_step = next(step for step in indeterminate["rules"]
                      if step["id"] == "rego:0")
    assert allow_step["status"] == "indeterminate"
    assert allow_step["conditions"][1]["result"] == "indeterminate"
    assert allow_step["conditions"][1]["missing"] is True

    assert cli.main(["policy", "why", policy, "--action", "read",
                     "--context", '{"role": "guest"}', "--fail"]) == 1
    capsys.readouterr()


def test_policy_why_rejects_bad_policy_and_request(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    bad = write(tmp_path, "bad.json", [1, 2, 3])
    assert cli.main(["policy", "why", policy, "--input", bad]) == 2
    assert "request" in capsys.readouterr().err
    parse_bad = write(tmp_path, "bad.rego", "package lokahi\nallow if { every x in xs { x } }\n")
    assert cli.main(["policy", "why", parse_bad]) == 2
    assert "parse error" in capsys.readouterr().err


# ----------------------------------------------------------------------
# Dispatch through the `lokahi` entry point
# ----------------------------------------------------------------------

def test_proxy_dispatches_policy_subcommands(tmp_path, capsys):
    policy = write(tmp_path, "p.rego", REGO)
    assert proxy.main(["policy", "eval", policy, "--action", "cutoff"]) == 0
    assert capsys.readouterr().out.strip() == "REFUSE"
    assert proxy.main(["policy", "inspect", policy, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["format"] == "lokahi-rule-ir/1"
