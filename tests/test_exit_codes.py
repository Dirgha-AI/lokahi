# -*- coding: utf-8 -*-
"""Exit-code contract for Lokahi verify CLIs (Wave 5A-1, Tear parity pilot 1).

Contract: 0 = pass, 1 = fail / counterexample / tamper,
2 = bounded / inconclusive (the check could not establish a verdict),
3 = usage / infra error (bad invocation, unreadable auxiliary input).

One test per code path per verify CLI. Fixtures are built through the
repo's own APIs (Ledger, Manifest/Signer, build_evidence,
build_checkpoint, create_bundle, build_pin_set) in tmp dirs.

Run: python -m pytest tests/test_exit_codes.py -q
"""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import lokahi  # noqa: E402
import verify_ledger  # noqa: E402
from lokahi_bundle import create_bundle  # noqa: E402
from lokahi_checkpoint import build_checkpoint, write_checkpoint  # noqa: E402
from lokahi_evidence import build_evidence  # noqa: E402
from lokahi_toolpin import build_pin_set  # noqa: E402

PY = sys.executable
NOW = 1_800_000_000.0
KEY = b"exit-codes-manifest-key-00000000"
HMAC_KEY = b"exit-codes-bundle-key-0000000000"
NODE = "exit-codes-node"


def run_cli(script, *args, module=False):
    cmd = [PY, "-m", script, *args] if module else [PY, str(ROOT / "tools" / script), *args]
    return subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT), timeout=120)


def write_json(path, doc):
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def make_entries(count=3):
    ledger = lokahi.Ledger()
    for i in range(count):
        ledger.append_event("compliant", ["within_manifest"], "node:test", ts=NOW + i)
    assert ledger.verify() == (True, count)
    return [dict(e) for e in ledger.entries]


def ledger_entries_via_manifest(count=4):
    manifest = make_manifest()
    ledger = lokahi.Ledger()
    for index in range(count):
        action = lokahi.Action(
            requester="agent:mcp-client", tool="read_meter", features=["meter_id"],
            jurisdiction="IN-DL", requester_operator="org:local-operator",
            purpose="mcp:read_meter",
        )
        ledger.append(lokahi.Decision("compliant", ["within_manifest"]), action,
                      manifest, ts=NOW + index)
    return manifest, ledger.entries


def make_manifest(signer=None):
    return lokahi.Manifest(
        node=NODE, informational=["meter_id"], forbidden_targets=[],
        jurisdiction="IN-DL", residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:exit-codes.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer or lokahi.Signer(KEY))


def write_ledger(path, entries):
    path.write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in entries), encoding="utf-8")
    return path


# ----------------------------------------------------------------------
# tools/verify_ledger.py
# ----------------------------------------------------------------------

def test_verify_ledger_pass_0(tmp_path):
    path = write_ledger(tmp_path / "l.jsonl", make_entries(3))
    r = run_cli("tools.verify_ledger", "--ledger", str(path), module=True)
    assert r.returncode == 0, r.stdout + r.stderr
    rj = run_cli("tools.verify_ledger", "--ledger", str(path), "--json", module=True)
    assert rj.returncode == 0 and json.loads(rj.stdout)["valid"] is True


def test_verify_ledger_tamper_1(tmp_path):
    entries = make_entries(3)
    entries[1]["node"] = "node:evil"
    path = write_ledger(tmp_path / "l.jsonl", entries)
    r = run_cli("tools.verify_ledger", "--ledger", str(path), "--json", module=True)
    assert r.returncode == 1, r.stdout + r.stderr
    assert json.loads(r.stdout)["reason"] == "hash-mismatch"


def test_verify_ledger_missing_file_inconclusive_2(tmp_path):
    missing = tmp_path / "nope.jsonl"
    r = run_cli("tools.verify_ledger", "--ledger", str(missing), module=True)
    assert r.returncode == 2, r.stdout + r.stderr
    assert "unreadable" in r.stdout + r.stderr
    rj = run_cli("tools.verify_ledger", "--ledger", str(missing), "--json", module=True)
    assert rj.returncode == 2
    assert json.loads(rj.stdout)["reason"] == "unreadable"


def test_verify_ledger_empty_file_pass_0(tmp_path):
    # A present, empty file is defined valid (0 entries) by the module
    # contract; an absent file (above) is the inconclusive case.
    path = tmp_path / "empty.jsonl"
    path.write_text("", encoding="utf-8")
    r = run_cli("tools.verify_ledger", "--ledger", str(path), module=True)
    assert r.returncode == 0, r.stdout + r.stderr


def test_verify_ledger_bad_key_3(tmp_path):
    path = write_ledger(tmp_path / "l.jsonl", make_entries(1))
    key = tmp_path / "bad.key"
    key.write_text("not-a-key\n", encoding="utf-8")
    r = run_cli("tools.verify_ledger", "--ledger", str(path), "--key", str(key), module=True)
    assert r.returncode == 3, r.stdout + r.stderr


def test_verify_ledger_usage_3():
    r = run_cli("tools.verify_ledger", module=True)
    assert r.returncode == 3, r.stdout + r.stderr


def test_verify_ledger_signatures_not_checked_inconclusive_2(tmp_path, monkeypatch, capsys):
    # --key requested but no verifier available (cryptography missing):
    # the chain alone must not read as a pass.
    path = write_ledger(tmp_path / "l.jsonl", make_entries(2))
    key = tmp_path / "k.pub"
    key.write_text("ab" * 32 + "\n", encoding="ascii")

    def no_verifier(_text):
        raise ImportError("no cryptography")

    monkeypatch.setattr(verify_ledger, "_load_ed25519_verifier", no_verifier)
    assert verify_ledger.main(["--ledger", str(path), "--key", str(key)]) == 2
    out = capsys.readouterr().out
    assert "signatures NOT checked" in out


# ----------------------------------------------------------------------
# tools/lokahi_verify.py
# ----------------------------------------------------------------------

def _rule(rule_id, kind, verdict, conditions=()):
    return {
        "id": rule_id, "kind": kind, "effect": verdict, "verdict": verdict,
        "principal": {"operator": "any", "value": None},
        "action": {"operator": "any", "value": None},
        "resource": {"operator": "any", "value": None},
        "conditions": list(conditions),
    }


def _cond(operand, operator="==", value=None):
    return {"operand": operand, "operator": operator, "value": value, "negated": False}


def test_lokahi_verify_pass_0(tmp_path):
    policy = {"format": "lokahi-rule-ir/1", "rules": [
        _rule("forbid-big", "forbid", "REFUSE", [_cond("context.amount", ">", 1000)]),
        _rule("permit-small", "permit", "ALLOW", [_cond("context.amount", "<=", 1000)]),
    ]}
    domain = {"attributes": {"context.amount": [0, 2000]}}
    r = run_cli("lokahi_verify.py", "check", str(write_json(tmp_path / "p.json", policy)),
                "--domain", str(write_json(tmp_path / "d.json", domain)), "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(r.stdout)["valid"] is True


def test_lokahi_verify_counterexample_1(tmp_path):
    policy = {"format": "lokahi-rule-ir/1", "rules": [
        _rule("bad", "forbid", "ALLOW", [_cond("context.emergency", "==", True)]),
    ]}
    domain = {"attributes": {"context.emergency": [True, False]}}
    r = run_cli("lokahi_verify.py", "check", str(write_json(tmp_path / "p.json", policy)),
                "--domain", str(write_json(tmp_path / "d.json", domain)))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "counterexample" in r.stdout


def test_lokahi_verify_bound_exceeded_inconclusive_2(tmp_path):
    policy = {"format": "lokahi-rule-ir/1", "rules": [_rule("p", "permit", "ALLOW")]}
    domain = {"attributes": {"context.amount": [0, 1, 2, 3]}}
    r = run_cli("lokahi_verify.py", "check", str(write_json(tmp_path / "p.json", policy)),
                "--domain", str(write_json(tmp_path / "d.json", domain)),
                "--max-combinations", "2", "--json")
    assert r.returncode == 2, r.stdout + r.stderr
    assert json.loads(r.stdout)["error_code"] == "bound_exceeded"


def test_lokahi_verify_missing_input_3(tmp_path):
    policy = write_json(tmp_path / "p.json", {"format": "lokahi-rule-ir/1", "rules": []})
    r = run_cli("lokahi_verify.py", "check", str(policy),
                "--domain", str(tmp_path / "missing-domain.json"))
    assert r.returncode == 3, r.stdout + r.stderr


def test_lokahi_verify_usage_3(tmp_path):
    policy = write_json(tmp_path / "p.json", {"format": "lokahi-rule-ir/1", "rules": []})
    r = run_cli("lokahi_verify.py", "check", str(policy))  # --domain is required
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/lokahi_receipt_compat.py verify (lokahi-receipt)
# ----------------------------------------------------------------------

TRACE = ROOT / "tests" / "fixtures" / "receipt_compat" / "dirgha-trace-demo.json"
TRACE_PUB = ROOT / "tests" / "fixtures" / "receipt_compat" / "dirgha-trace-demo.pub.pem"


def test_receipt_pass_0():
    r = run_cli("lokahi_receipt_compat.py", "verify", str(TRACE), "--pubkey", str(TRACE_PUB))
    assert r.returncode == 0, r.stdout + r.stderr


def test_receipt_tamper_1(tmp_path):
    doc = json.loads(TRACE.read_text(encoding="utf-8"))
    doc["entries"][0]["verdict"] = "ALLOW"  # was INFO; entry hash no longer recomputes
    r = run_cli("lokahi_receipt_compat.py", "verify", str(write_json(tmp_path / "t.json", doc)),
                "--pubkey", str(TRACE_PUB))
    assert r.returncode == 1, r.stdout + r.stderr


def test_receipt_insufficient_inconclusive_2():
    # No --pubkey: signature not checked -> insufficient provenance.
    # Was exit 3 under the old (mirrored teleop) mapping.
    r = run_cli("lokahi_receipt_compat.py", "verify", str(TRACE))
    assert r.returncode == 2, r.stdout + r.stderr
    assert "INSUFFICIENT" in r.stdout


def test_receipt_missing_file_inconclusive_2(tmp_path):
    r = run_cli("lokahi_receipt_compat.py", "verify", str(tmp_path / "missing.json"))
    assert r.returncode == 2, r.stdout + r.stderr


def test_receipt_bad_pubkey_3():
    r = run_cli("lokahi_receipt_compat.py", "verify", str(TRACE), "--pubkey", "not-a-key")
    assert r.returncode == 3, r.stdout + r.stderr


def test_receipt_usage_3():
    r = run_cli("lokahi_receipt_compat.py", "verify")
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/lokahi_checkpoint.py verify
# ----------------------------------------------------------------------

def _checkpoint_fixture(tmp_path, sign=True):
    manifest, entries = ledger_entries_via_manifest(4)
    ledger = write_ledger(tmp_path / "ledger.jsonl", entries)
    signer = lokahi.Signer(KEY) if sign else None
    cp = build_checkpoint(entries, NODE, signer, ts=NOW)
    cp_path = tmp_path / "checkpoint.json"
    write_checkpoint(cp, str(cp_path))
    key_path = tmp_path / "ck.key"
    key_path.write_text(KEY.decode(), encoding="ascii")
    return entries, ledger, cp_path, key_path


def test_checkpoint_signed_pass_0_and_json(tmp_path):
    _entries, ledger, cp_path, key_path = _checkpoint_fixture(tmp_path, sign=True)
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path), "--ledger", str(ledger),
                "--key-file", str(key_path), "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads(r.stdout)
    assert report["ok"] is True and report["status"] == "current"


def test_checkpoint_truncated_1(tmp_path):
    _entries, ledger, cp_path, key_path = _checkpoint_fixture(tmp_path, sign=True)
    lines = ledger.read_text(encoding="utf-8").splitlines()
    ledger.write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path), "--ledger", str(ledger),
                "--key-file", str(key_path))
    assert r.returncode == 1, r.stdout + r.stderr
    assert "TRUNCATED" in r.stdout


def test_checkpoint_unsigned_inconclusive_2(tmp_path):
    _entries, ledger, cp_path, _key = _checkpoint_fixture(tmp_path, sign=False)
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path), "--ledger", str(ledger))
    assert r.returncode == 2, r.stdout + r.stderr


def test_checkpoint_signed_no_key_inconclusive_2(tmp_path):
    _entries, ledger, cp_path, _key = _checkpoint_fixture(tmp_path, sign=True)
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path), "--ledger", str(ledger))
    assert r.returncode == 2, r.stdout + r.stderr


def test_checkpoint_missing_ledger_inconclusive_2(tmp_path):
    _entries, _ledger, cp_path, key_path = _checkpoint_fixture(tmp_path, sign=True)
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path), "--ledger",
                str(tmp_path / "missing.jsonl"), "--key-file", str(key_path))
    assert r.returncode == 2, r.stdout + r.stderr


def test_checkpoint_bad_key_file_3(tmp_path):
    _entries, ledger, cp_path, _key = _checkpoint_fixture(tmp_path, sign=True)
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path), "--ledger", str(ledger),
                "--key-file", str(tmp_path / "missing.key"))
    assert r.returncode == 3, r.stdout + r.stderr


def test_checkpoint_usage_3(tmp_path):
    _entries, _ledger, cp_path, _key = _checkpoint_fixture(tmp_path, sign=True)
    r = run_cli("lokahi_checkpoint.py", "verify", str(cp_path))  # --ledger required
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/lokahi_evidence.py verify / verify-range
# ----------------------------------------------------------------------

def _evidence_fixture(tmp_path):
    manifest, entries = ledger_entries_via_manifest(3)
    pack = build_evidence(entries, 2, manifest)
    pack_path = write_json(tmp_path / "pack.json", pack)
    key_path = tmp_path / "manifest.key"
    key_path.write_text(KEY.decode(), encoding="ascii")
    return pack, pack_path, key_path


def test_evidence_pass_0_and_json(tmp_path):
    _pack, pack_path, key_path = _evidence_fixture(tmp_path)
    r = run_cli("lokahi_evidence.py", "verify", str(pack_path),
                "--manifest-key-file", str(key_path), "--json")
    assert r.returncode == 0, r.stdout + r.stderr
    assert json.loads(r.stdout)["ok"] is True


def test_evidence_tamper_1(tmp_path):
    pack, pack_path, key_path = _evidence_fixture(tmp_path)
    pack["decision"] = dict(pack["decision"], verdict="forbidden")
    write_json(pack_path, pack)
    r = run_cli("lokahi_evidence.py", "verify", str(pack_path),
                "--manifest-key-file", str(key_path))
    assert r.returncode == 1, r.stdout + r.stderr


def test_evidence_missing_pack_inconclusive_2(tmp_path):
    _pack, _pack_path, key_path = _evidence_fixture(tmp_path)
    r = run_cli("lokahi_evidence.py", "verify", str(tmp_path / "missing.json"),
                "--manifest-key-file", str(key_path))
    assert r.returncode == 2, r.stdout + r.stderr


def test_evidence_missing_key_file_3(tmp_path):
    _pack, pack_path, _key = _evidence_fixture(tmp_path)
    r = run_cli("lokahi_evidence.py", "verify", str(pack_path),
                "--manifest-key-file", str(tmp_path / "missing.key"))
    assert r.returncode == 3, r.stdout + r.stderr


def test_evidence_usage_3():
    r = run_cli("lokahi_evidence.py", "verify")
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/lokahi_bundle.py verify
# ----------------------------------------------------------------------

def _bundle_fixture(tmp_path):
    src = tmp_path / "src"
    (src / "policy").mkdir(parents=True)
    (src / "policy" / "pack.json").write_text(json.dumps({"pack_id": "x"}), encoding="utf-8")
    (src / "README.txt").write_bytes(b"bundle me\n")
    key_path = tmp_path / "hmac.key"
    key_path.write_text(HMAC_KEY.decode() + "\n", encoding="utf-8")
    bundle = tmp_path / "bundle-dir"
    create_bundle(src, HMAC_KEY, bundle)
    return bundle, key_path


def test_bundle_pass_0(tmp_path):
    bundle, key_path = _bundle_fixture(tmp_path)
    r = run_cli("lokahi_bundle.py", "verify", str(bundle), "--key", str(key_path))
    assert r.returncode == 0, r.stdout + r.stderr


def test_bundle_tamper_1(tmp_path):
    bundle, key_path = _bundle_fixture(tmp_path)
    (bundle / "README.txt").write_text("tampered\n", encoding="utf-8")
    r = run_cli("lokahi_bundle.py", "verify", str(bundle), "--key", str(key_path))
    assert r.returncode == 1, r.stdout + r.stderr


def test_bundle_wrong_key_1(tmp_path):
    bundle, _key = _bundle_fixture(tmp_path)
    other = tmp_path / "other.key"
    other.write_text(b"exit-codes-other-key-00000000000".decode(), encoding="utf-8")
    r = run_cli("lokahi_bundle.py", "verify", str(bundle), "--key", str(other))
    assert r.returncode == 1, r.stdout + r.stderr


def test_bundle_missing_key_file_3(tmp_path):
    bundle, _key = _bundle_fixture(tmp_path)
    r = run_cli("lokahi_bundle.py", "verify", str(bundle), "--key", str(tmp_path / "missing.key"))
    assert r.returncode == 3, r.stdout + r.stderr


def test_bundle_usage_3(tmp_path):
    bundle, _key = _bundle_fixture(tmp_path)
    r = run_cli("lokahi_bundle.py", "verify", str(bundle))  # --key required
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/lokahi_schema.py validate-schema (findings 1, load errors 3)
# ----------------------------------------------------------------------

SCHEMA = {
    "format": "lokahi-policy-schema/1",
    "entity_types": {"User": {"attributes": {
        "department": {"type": "string", "required": True}}}},
    "namespaces": {"context": {"attributes": {
        "meter_id": {"type": "string", "required": True}}}},
}


def test_schema_pass_0(tmp_path):
    r = run_cli("lokahi_schema.py", "validate-schema", str(write_json(tmp_path / "s.json", SCHEMA)))
    assert r.returncode == 0, r.stdout + r.stderr


def test_schema_findings_1(tmp_path):
    bad = write_json(tmp_path / "s.json", {"format": "lokahi-policy-schema/1", "entty_types": {}})
    r = run_cli("lokahi_schema.py", "validate-schema", str(bad))
    assert r.returncode == 1, r.stdout + r.stderr


def test_schema_missing_file_3(tmp_path):
    r = run_cli("lokahi_schema.py", "validate-schema", str(tmp_path / "missing.json"))
    assert r.returncode == 3, r.stdout + r.stderr


def test_schema_usage_3():
    r = run_cli("lokahi_schema.py", "validate-schema")
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/lokahi_toolpin.py verify
# ----------------------------------------------------------------------

def _toolpin_fixture(tmp_path):
    manifest = make_manifest()
    signer = lokahi.Signer(KEY)
    tools = [{"name": "read_meter", "description": "read the meter"}]
    pins = build_pin_set(tools, manifest, "alice", signer)
    pins_path = write_json(tmp_path / "pins.json", pins)
    tools_path = write_json(tmp_path / "tools.json", tools)
    key_path = tmp_path / "pin.key"
    key_path.write_text(KEY.decode(), encoding="ascii")
    return pins_path, tools_path, key_path


def test_toolpin_pass_0(tmp_path):
    pins, tools, key = _toolpin_fixture(tmp_path)
    r = run_cli("lokahi_toolpin.py", "verify", "--pins", str(pins),
                "--tools-list", str(tools), "--key-file", str(key))
    assert r.returncode == 0, r.stdout + r.stderr


def test_toolpin_drift_1(tmp_path):
    pins, _tools, key = _toolpin_fixture(tmp_path)
    drifted = write_json(tmp_path / "tools.json",
                         [{"name": "read_meter", "description": "read the meter"},
                          {"name": "extra_tool", "description": "appeared"}])
    r = run_cli("lokahi_toolpin.py", "verify", "--pins", str(pins),
                "--tools-list", str(drifted), "--key-file", str(key))
    assert r.returncode == 1, r.stdout + r.stderr


def test_toolpin_bad_signature_1(tmp_path):
    pins, tools, key = _toolpin_fixture(tmp_path)
    doc = json.loads(pins.read_text(encoding="utf-8"))
    doc["signature"] = "00" * 32
    write_json(pins, doc)
    r = run_cli("lokahi_toolpin.py", "verify", "--pins", str(pins),
                "--tools-list", str(tools), "--key-file", str(key))
    assert r.returncode == 1, r.stdout + r.stderr


def test_toolpin_missing_pins_3(tmp_path):
    _pins, tools, key = _toolpin_fixture(tmp_path)
    r = run_cli("lokahi_toolpin.py", "verify", "--pins", str(tmp_path / "missing.json"),
                "--tools-list", str(tools), "--key-file", str(key))
    assert r.returncode == 3, r.stdout + r.stderr


def test_toolpin_usage_3():
    r = run_cli("lokahi_toolpin.py", "verify")
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/vla/rollout_receipt.py (lokahi-vla-verify) — pass/tamper/
# missing-key paths are pinned in tests/test_vla_verify_cli.py; here the
# load-failure (2) and usage (3) edges of the same main().
# ----------------------------------------------------------------------

def test_vla_missing_receipt_inconclusive_2(tmp_path):
    bootstrap = (
        "import sys; sys.path.insert(0, {tools!r}); "
        "from vla.rollout_receipt import main; raise SystemExit(main(sys.argv[1:]))"
    ).format(tools=str(ROOT / "tools"))
    r = subprocess.run([PY, "-c", bootstrap, str(tmp_path / "missing.json")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2, r.stdout + r.stderr


def test_vla_usage_3():
    bootstrap = (
        "import sys; sys.path.insert(0, {tools!r}); "
        "from vla.rollout_receipt import main; raise SystemExit(main(sys.argv[1:]))"
    ).format(tools=str(ROOT / "tools"))
    r = subprocess.run([PY, "-c", bootstrap], capture_output=True, text=True, timeout=60)
    assert r.returncode == 3, r.stdout + r.stderr


# ----------------------------------------------------------------------
# tools/conformance.py / tools/status_report.py usage edges
# (conformance pass/fail 0/1 and the status gate 0/1 are unchanged;
#  only usage/infra move to 3)
# ----------------------------------------------------------------------

def test_conformance_usage_3():
    r = run_cli("conformance.py", "--definitely-not-a-flag")
    assert r.returncode == 3, r.stdout + r.stderr


def test_status_report_no_junit_infra_3(tmp_path, monkeypatch):
    import status_report

    monkeypatch.setattr(status_report, "_run",
                        lambda argv, repo: SimpleNamespace(stdout="", stderr="", returncode=5))
    rc = status_report.main(["--repo", str(tmp_path), "--out", str(tmp_path / "STATUS.md")])
    assert rc == 3


def test_status_report_usage_3():
    r = run_cli("status_report.py", "--definitely-not-a-flag")
    assert r.returncode == 3, r.stdout + r.stderr


def test_fastmcp_modules_skip_without_dep():
    # The mcp extra (fastmcp) is not installed in a bare checkout; the
    # fastmcp server modules are expected to skip there, not pass.
    # This pins honesty about local coverage, not a verify exit code.
    if importlib.util.find_spec("fastmcp") is None:
        pytest.skip("fastmcp extra not installed locally; fastmcp modules skip")
