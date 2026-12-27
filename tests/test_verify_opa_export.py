# -*- coding: utf-8 -*-
"""OPA export dry-run harness (fake opa binary; the real binary is used in
the release dry run, not in unit tests).

Run: python -m pytest tests/test_verify_opa_export.py -q
"""
import json
import os
import stat
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import verify_opa_export as dryrun  # noqa: E402

REGO = (
    "package lokahi\n"
    "default allow = false\n"
    'allow if { input.action == "read" }\n'
)

FAKE_OPA = """#!{python}
import json, sys
args = sys.argv[1:]
if args and args[0] == "version":
    print("Version: 9.9.9")
    sys.exit(0)
if args and args[0] == "check":
    sys.exit(0)
if args and args[0] == "eval":
    data = json.loads(sys.stdin.read() or "{{}}")
    if data.get("action") == "read":
        print(json.dumps({{"result": [{{"expressions": [{{"value": True}}]}}]}}))
    else:
        print(json.dumps({{}}))
    sys.exit(0)
sys.exit(2)
"""


def make_fake_opa(tmp_path, body=FAKE_OPA):
    path = tmp_path / "fake-opa"
    path.write_text(body.format(python=sys.executable), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return str(path)


def test_dry_run_full_agreement(tmp_path, capsys):
    policy = tmp_path / "p.rego"
    policy.write_text(REGO, encoding="utf-8")
    inputs = tmp_path / "inputs.json"
    inputs.write_text(json.dumps([
        {"action": "read"}, {"action": "write"}]), encoding="utf-8")
    opa = make_fake_opa(tmp_path)
    assert dryrun.main(["--policy", str(policy), "--inputs", str(inputs),
                        "--opa", opa, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["format"] == "lokahi-opa-parity-dryrun/1"
    assert report["opa_version"] == "9.9.9"
    assert report["inputs"] == 2
    assert report["agree"] == 2
    assert report["agreement"] == 1.0
    assert report["opa_check"]["ok"] is True
    assert all(case["agree"] for case in report["cases"])
    assert len(report["bundle_sha256"]) == 64


def test_dry_run_accepts_opa_style_inputs(tmp_path, capsys):
    policy = tmp_path / "p.rego"
    policy.write_text(REGO, encoding="utf-8")
    inputs = tmp_path / "inputs.json"
    inputs.write_text(json.dumps([
        {"input": {"action": "read"}},
        {"input": {"action": "write"}},
    ]), encoding="utf-8")
    opa = make_fake_opa(tmp_path)
    assert dryrun.main(["--policy", str(policy), "--inputs", str(inputs),
                        "--opa", opa, "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["agree"] == 2
    assert report["agreement"] == 1.0


def test_dry_run_reports_disagreement(tmp_path, capsys):
    policy = tmp_path / "p.rego"
    policy.write_text(REGO, encoding="utf-8")
    inputs = tmp_path / "inputs.json"
    inputs.write_text(json.dumps([{"action": "read"}]), encoding="utf-8")
    always_false = FAKE_OPA.replace(
        'if data.get("action") == "read":', 'if False:')
    opa = make_fake_opa(tmp_path, always_false)
    assert dryrun.main(["--policy", str(policy), "--inputs", str(inputs),
                        "--opa", opa]) == 1
    out = capsys.readouterr().out
    assert "0/1 agree" in out
    assert "MISMATCH #0" in out


def test_dry_run_missing_opa_is_exit_2(tmp_path, capsys):
    policy = tmp_path / "p.rego"
    policy.write_text(REGO, encoding="utf-8")
    inputs = tmp_path / "inputs.json"
    inputs.write_text(json.dumps([{"action": "read"}]), encoding="utf-8")
    assert dryrun.main(["--policy", str(policy), "--inputs", str(inputs),
                        "--opa", str(tmp_path / "nope")]) == 2
    assert "cannot run opa" in capsys.readouterr().err


def test_dry_run_keeps_artifacts_when_asked(tmp_path, capsys):
    policy = tmp_path / "p.rego"
    policy.write_text(REGO, encoding="utf-8")
    inputs = tmp_path / "inputs.json"
    inputs.write_text(json.dumps([{"action": "read"}]), encoding="utf-8")
    opa = make_fake_opa(tmp_path)
    keep = tmp_path / "kept"
    assert dryrun.main(["--policy", str(policy), "--inputs", str(inputs),
                        "--opa", opa, "--keep", str(keep)]) == 0
    assert (keep / "policy.rego").exists()
    assert (keep / "bundle.tar.gz").exists()
    assert "package lokahi.policy" in (keep / "policy.rego").read_text(encoding="utf-8")
