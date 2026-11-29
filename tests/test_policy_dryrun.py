"""Pre-deployment policy diff: the OPA/Terraform-style review surface.

The diff is a review artifact, so three properties matter more than prettiness:
it is stable under manifest reordering, it names the exact rule that changed,
and a change that grants more permission cannot hide among harmless edits.
"""
import copy
import json
import os
import subprocess
import sys

import pytest

TOOLS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools"))
sys.path.insert(0, TOOLS)

from lokahi import CANON_JCS, Manifest, Signer, digest, policy_diff  # noqa: E402
from lokahi_policy_dryrun import main as dryrun_main  # noqa: E402

BOOTSTRAP = (
    "import sys; sys.path.insert(0, {tools!r}); "
    "from mcp_stdio_proxy import main; raise SystemExit(main(sys.argv[1:]))"
).format(tools=TOOLS)

KEY = b"policy-diff-regression-secret-key"


def base_manifest():
    return {
        "node": "robot:cell-a",
        "informational": ["telemetry", "joint_state"],
        "forbidden_targets": ["credentials"],
        "jurisdiction": "IN-DL",
        "residency": ["IN-DL"],
        "exceptions": {"safety_critical": 0, "window_hours": 24},
        "expires": "2099-01-01T00:00:00Z",
        "steward": "org:safety",
        "tools": {
            "read_joint_state": {"class": "read", "args": {"joint": "joint_state"}},
            "deploy_policy": {"class": "write", "args": {"path": None}},
            "erase_log": {"class": "irreversible", "args": {"path": None}},
        },
        "physical_envelope": {"max_joint_torque_nm": 12.0},
    }


def signed(document):
    manifest = Manifest.from_dict(copy.deepcopy(document))
    manifest.sign(Signer(KEY))
    result = manifest.to_dict()
    result["signature"] = manifest.signature
    return result


def run_cli(*args):
    return subprocess.run(
        [sys.executable, "-c", BOOTSTRAP, *[str(a) for a in args]],
        capture_output=True, text=True, timeout=120,
    )


def write_manifests(tmp_path, old, new):
    old_path = tmp_path / "old.json"
    new_path = tmp_path / "new.json"
    key_path = tmp_path / "key.txt"
    old_path.write_text(json.dumps(old), encoding="utf-8")
    new_path.write_text(json.dumps(new), encoding="utf-8")
    key_path.write_text(KEY.decode(), encoding="utf-8")
    return old_path, new_path, key_path


def test_identical_manifests_have_no_changes_and_a_stable_digest():
    document = base_manifest()
    report = policy_diff(document, copy.deepcopy(document))
    assert report["summary"] == {
        "added": 0, "removed": 0, "loosened": 0, "tightened": 0,
        "modified": 0, "unchanged": report["summary"]["unchanged"], "risk": "info",
    }
    body = {key: value for key, value in report.items() if key != "diff_digest"}
    assert report["diff_digest"] == digest(CANON_JCS, body)
    assert policy_diff(document, copy.deepcopy(document)) == report


def test_diff_is_independent_of_serialisation_order():
    old = base_manifest()
    reordered = copy.deepcopy(old)
    reordered["informational"] = list(reversed(reordered["informational"]))
    reordered["tools"] = dict(reversed(list(reordered["tools"].items())))
    reordered["exceptions"] = dict(reversed(list(reordered["exceptions"].items())))
    assert policy_diff(old, old)["diff_digest"] == policy_diff(old, reordered)["diff_digest"]


def test_added_and_removed_rules_are_named():
    old = base_manifest()
    new = copy.deepcopy(old)
    new["informational"].append("camera_feed")
    new["forbidden_targets"].remove("credentials")
    report = policy_diff(old, new)
    assert [entry["id"] for entry in report["added"]] == ["feature:camera_feed"]
    assert [entry["id"] for entry in report["removed"]] == ["forbidden:credentials"]
    # Removing a refusal is a loosening, not a tidy-up.
    assert report["removed"][0]["risk"] == "elevated"


def test_refuse_to_allow_is_elevated():
    old = base_manifest()
    new = copy.deepcopy(old)
    new["exceptions"]["safety_critical"] = 3
    report = policy_diff(old, new)
    loosened = [entry for entry in report["loosened"] if entry["id"] == "exceptions.safety_critical"]
    assert loosened == [{
        "id": "exceptions.safety_critical", "kind": "exceptions",
        "from": "REFUSE", "to": "ALLOW", "old_detail": 0, "new_detail": 3,
        "risk": "elevated",
    }]
    assert report["summary"]["risk"] == "elevated"


def test_tightening_a_tool_from_allow_to_escalate_is_safe():
    old = base_manifest()
    new = copy.deepcopy(old)
    new["tools"]["deploy_policy"]["class"] = "irreversible"
    report = policy_diff(old, new)
    entry = next(item for item in report["tightened"] if item["id"] == "tool:deploy_policy")
    assert (entry["from"], entry["to"], entry["risk"]) == ("ALLOW", "ESCALATE", "safe")


def test_allow_to_refuse_when_physical_authority_has_no_envelope():
    old = base_manifest()
    new = copy.deepcopy(old)
    new["tools"]["deploy_policy"]["physical"] = True
    new.pop("physical_envelope")
    report = policy_diff(old, new)
    entry = next(item for item in report["tightened"] if item["id"] == "tool:deploy_policy")
    assert (entry["from"], entry["to"]) == ("ALLOW", "REFUSE")
    # Removing the envelope itself is also visible and never quiet.
    assert any(item["id"] == "envelope.max_joint_torque_nm" for item in report["removed"])


def test_numeric_limit_direction_sets_risk():
    old = base_manifest()
    looser = copy.deepcopy(old)
    looser["physical_envelope"]["max_joint_torque_nm"] = 20.0
    tighter = copy.deepcopy(old)
    tighter["physical_envelope"]["max_joint_torque_nm"] = 4.0
    up = next(e for e in policy_diff(old, looser)["modified"] if e["id"] == "envelope.max_joint_torque_nm")
    down = next(e for e in policy_diff(old, tighter)["modified"] if e["id"] == "envelope.max_joint_torque_nm")
    assert (up["risk"], down["risk"]) == ("elevated", "safe")


def test_diff_accepts_manifest_objects():
    old = Manifest.from_dict(base_manifest())
    new = Manifest.from_dict(base_manifest())
    new.informational = new.informational + ["camera_feed"]
    assert [e["id"] for e in policy_diff(old, new)["added"]] == ["feature:camera_feed"]


def test_non_finite_limits_fail_closed():
    new = base_manifest()
    new["physical_envelope"]["max_joint_torque_nm"] = float("nan")
    with pytest.raises(ValueError, match="NaN"):
        policy_diff(base_manifest(), new)


def test_cli_diff_json_is_machine_readable(tmp_path):
    old = signed(base_manifest())
    candidate = base_manifest()
    candidate["exceptions"]["safety_critical"] = 2
    new = signed(candidate)
    old_path, new_path, key_path = write_manifests(tmp_path, old, new)
    result = run_cli("policy", "diff", old_path, new_path, "--key-file", key_path, "--json")
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["summary"]["risk"] == "elevated"
    assert report["summary"]["loosened"] == 1


def test_cli_fail_on_elevated_returns_one(tmp_path):
    old = signed(base_manifest())
    candidate = base_manifest()
    candidate["forbidden_targets"] = []
    new = signed(candidate)
    old_path, new_path, key_path = write_manifests(tmp_path, old, new)
    result = run_cli(
        "policy", "diff", old_path, new_path, "--key-file", key_path, "--fail-on-elevated"
    )
    assert result.returncode == 1, result.stdout + result.stderr
    assert "elevated" in result.stdout


def test_cli_refuses_manifest_without_a_key(tmp_path):
    old = signed(base_manifest())
    old_path, new_path, key_path = write_manifests(tmp_path, old, old)
    other_key = tmp_path / "other.txt"
    other_key.write_text("n" * 32, encoding="utf-8")
    result = run_cli("policy", "diff", old_path, new_path, "--key-file", other_key)
    assert result.returncode == 2
    assert "signature does not verify" in result.stderr


def test_policy_main_entry_point_prefills_subcommand(tmp_path):
    old = signed(base_manifest())
    candidate = base_manifest()
    candidate["informational"].append("camera_feed")
    new = signed(candidate)
    old_path, new_path, key_path = write_manifests(tmp_path, old, new)
    from lokahi_policy_dryrun import policy_main

    assert policy_main([
        str(old_path), str(new_path), "--key-file", str(key_path), "--json"
    ]) == 0
