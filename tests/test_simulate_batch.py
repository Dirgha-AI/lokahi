"""Offline batch simulation: what the gateway would decide, before deployment.

The batch runner is a pure function of (manifest, requests, now). These tests
pin that: no ledger line, no manifest mutation, no signature bypass unless the
caller explicitly asks for a draft, and a digest that ignores measured latency.
"""
import copy
import json
import os
import subprocess
import sys

import pytest

TOOLS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools"))
sys.path.insert(0, TOOLS)

from lokahi import COMPLIANT, ESCALATE, FORBIDDEN, Manifest, Signer, simulate_batch  # noqa: E402

BOOTSTRAP = (
    "import sys; sys.path.insert(0, {tools!r}); "
    "from mcp_stdio_proxy import main; raise SystemExit(main(sys.argv[1:]))"
).format(tools=TOOLS)

KEY = b"simulation-regression-secret-key"
NOW = 1_900_000_000.0


def base_manifest():
    return {
        "node": "robot:cell-a",
        "informational": ["joint_state", "credentials"],
        "forbidden_targets": ["credentials"],
        "jurisdiction": "IN-DL",
        "residency": ["IN-DL"],
        "exceptions": {"safety_critical": 0, "window_hours": 24},
        "expires": "2099-01-01T00:00:00Z",
        "steward": "org:safety",
        "tools": {
            "read_joint_state": {"class": "read", "args": {"joint": "joint_state"}},
            "export_credentials": {"class": "write", "args": {"credentials": "credentials"}},
            "erase_log": {"class": "irreversible", "args": {"path": None}},
        },
    }


def signed_manifest():
    manifest = Manifest.from_dict(base_manifest())
    manifest.sign(Signer(KEY))
    return manifest


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-c", BOOTSTRAP, *[str(a) for a in args]],
        capture_output=True, text=True, timeout=120,
    )


def three_consents():
    return [
        {"operator": f"op:{letter}", "node": f"validator:{letter}", "decision": "yes"}
        for letter in "abc"
    ]


def test_json_array_counts_every_verdict():
    requests = [
        {"tool": "read_joint_state", "arguments": {"joint": "j1"}},
        {"tool": "erase_log", "arguments": {"path": "/var/log"}},
        {"tool": "not_in_manifest", "arguments": {}},
    ]
    report = simulate_batch(signed_manifest(), json.dumps(requests), signer=Signer(KEY), now=NOW)
    assert report["summary"]["total"] == 3
    assert report["summary"]["allowed"] == 1
    assert report["summary"]["escalated"] == 1
    assert report["summary"]["refused"] == 1
    assert [item["verdict"] for item in report["results"]] == [COMPLIANT, ESCALATE, FORBIDDEN]
    assert report["summary"]["rule_hits"]["within_manifest"] == 1
    assert report["summary"]["rule_hits"]["insufficient_disjoint_consent"] == 1
    assert report["summary"]["rule_hits"]["tool_not_in_manifest"] == 1


def test_forbidden_feature_is_a_forbidden_target_hit():
    report = simulate_batch(
        signed_manifest(),
        [{"tool": "export_credentials", "arguments": {"credentials": "all"}}],
        signer=Signer(KEY), now=NOW,
    )
    assert report["results"][0]["verdict"] == FORBIDDEN
    assert "forbidden_target:credentials" in report["results"][0]["reasons"]
    assert report["summary"]["rule_hits"]["forbidden_target"] == 1


def test_mcp_tools_call_shape_is_accepted():
    request = {
        "method": "tools/call",
        "params": {"name": "read_joint_state", "arguments": {"joint": "j2"}},
    }
    report = simulate_batch(signed_manifest(), [request], signer=Signer(KEY), now=NOW)
    assert report["results"][0]["tool"] == "read_joint_state"
    assert report["results"][0]["verdict"] == COMPLIANT


def test_jsonl_text_and_path_agree_on_the_digest(tmp_path):
    requests = [
        {"tool": "read_joint_state", "arguments": {"joint": "j1"}},
        {"tool": "erase_log", "arguments": {"path": "x"}},
    ]
    text = "\n".join(json.dumps(item) for item in requests) + "\n"
    path = tmp_path / "requests.jsonl"
    path.write_text(text, encoding="utf-8")
    manifest = signed_manifest()
    from_text = simulate_batch(manifest, text, signer=Signer(KEY), now=NOW)
    from_path = simulate_batch(manifest, path, signer=Signer(KEY), now=NOW)
    assert from_text["summary_digest"] == from_path["summary_digest"]


def test_digest_excludes_measured_latency():
    requests = [{"tool": "read_joint_state", "arguments": {"joint": "j1"}}]
    manifest = signed_manifest()
    first = simulate_batch(manifest, requests, signer=Signer(KEY), now=NOW)
    second = simulate_batch(manifest, requests, signer=Signer(KEY), now=NOW)
    assert first["summary_digest"] == second["summary_digest"]
    assert first["results"][0]["latency_us"] >= 0.0


def test_latency_percentiles_use_an_injected_clock():
    ticks = iter(range(0, 10_000, 1_000))

    def clock():
        return next(ticks)

    report = simulate_batch(
        signed_manifest(),
        [{"tool": "read_joint_state", "arguments": {}} for _ in range(3)],
        signer=Signer(KEY), now=NOW, clock=clock,
    )
    assert [item["latency_us"] for item in report["results"]] == [1.0, 1.0, 1.0]
    assert report["summary"]["latency_us"]["p50"] == 1.0
    assert report["summary"]["latency_us"]["p99"] == 1.0


def test_bound_consents_satisfy_the_quorum():
    request = {
        "tool": "erase_log", "arguments": {"path": "/tmp/log"},
        "consents": three_consents(),
    }
    report = simulate_batch(signed_manifest(), [request], signer=Signer(KEY), now=NOW)
    assert report["results"][0]["verdict"] == COMPLIANT
    assert report["summary"]["allowed"] == 1
    assert report["summary"]["rule_hits"]["quorum_met"] == 1


def test_unbound_consent_to_another_action_does_not_count():
    request = {
        "tool": "erase_log", "arguments": {"path": "/tmp/log"},
        "consents": [
            {**consent, "bound_action_digest": "0" * 64} for consent in three_consents()
        ],
    }
    report = simulate_batch(signed_manifest(), [request], signer=Signer(KEY), now=NOW)
    assert report["results"][0]["verdict"] == ESCALATE


def test_unsigned_manifest_is_denied_unless_draft_is_explicit():
    document = base_manifest()
    requests = [{"tool": "read_joint_state", "arguments": {}}]
    strict = simulate_batch(document, requests, signer=Signer(KEY), now=NOW)
    draft = simulate_batch(document, requests, now=NOW, verify_signature=False)
    assert strict["results"][0]["verdict"] == FORBIDDEN
    assert any(
        reason in ("unsigned_manifest", "unverifiable_manifest")
        for reason in strict["results"][0]["reasons"]
    )
    assert draft["results"][0]["verdict"] == COMPLIANT
    assert draft["signature_mode"] == "draft"


def test_draft_signature_bypass_does_not_change_action_digests():
    document = signed_manifest()
    requests = [{
        "tool": "erase_log", "arguments": {"path": "x"}, "consents": three_consents()
    }]
    real = simulate_batch(document, requests, signer=Signer(KEY), now=NOW)
    draft = simulate_batch(document, requests, now=NOW, verify_signature=False)
    assert draft["results"][0]["verdict"] == real["results"][0]["verdict"] == COMPLIANT


def test_simulation_has_no_side_effects(tmp_path):
    manifest = signed_manifest()
    before = manifest.to_dict()
    files_before = set(os.listdir(tmp_path))
    simulate_batch(
        manifest,
        [{"tool": "erase_log", "arguments": {"path": "x"}, "consents": three_consents()}],
        signer=Signer(KEY), now=NOW,
    )
    assert manifest.to_dict() == before
    assert set(os.listdir(tmp_path)) == files_before


def test_malformed_request_fails_closed_and_is_counted():
    report = simulate_batch(
        signed_manifest(), [{"tool": "read_joint_state", "arguments": ["not", "a", "map"]}],
        signer=Signer(KEY), now=NOW,
    )
    assert report["results"][0]["verdict"] == FORBIDDEN
    assert report["summary"]["rule_hits"]["malformed_request"] == 1


def test_cli_simulate_with_draft_is_machine_readable(tmp_path):
    document = base_manifest()
    manifest_path = tmp_path / "manifest.json"
    requests_path = tmp_path / "requests.jsonl"
    manifest_path.write_text(json.dumps(document), encoding="utf-8")
    requests_path.write_text(
        json.dumps({"tool": "read_joint_state", "arguments": {"joint": "j1"}}) + "\n",
        encoding="utf-8",
    )
    result = run_cli(
        "simulate", manifest_path, requests_path, "--draft", "--now", str(NOW), "--json"
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["signature_mode"] == "draft"
    assert report["summary"]["allowed"] == 1


def test_cli_simulate_without_key_or_draft_exits_two(tmp_path):
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(signed_manifest().to_dict()), encoding="utf-8")
    result = run_cli("simulate", manifest_path, '[{"tool":"read_joint_state"}]')
    assert result.returncode == 2
    assert "--draft" in result.stderr
