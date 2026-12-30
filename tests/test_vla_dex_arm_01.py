"""Tests for the DEX ARM 01 27-DoF ACT boundary, Rule 14 and the WASM fast path."""
import json
import math
import os
import statistics
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla.adapters.dex_arm_01 import (
    ACT_CHUNK_HORIZON,
    ARM_JOINT_NAMES,
    DOF,
    JOINT_LIMITS_RAD,
    DexArmActBoundary,
    dex_arm_01_manifest,
    forward_kinematics,
)
from vla.physical_manifest import VLAManifestError, load_physical_vla
from vla.rule14 import check_steward_approval, safe_hold_profile
from vla.wasm_gate import default_vla_check, default_wasm_path

NOW = 1_000_000_000_000_000
WRENCH = {"force_n": 0.0, "torque_nm": 0.0}
ALLOW = {"available": True, "verdict": "ALLOW", "reasons": [], "gate_eval_us": 12.0, "layer": "fake"}


def verified(_document):
    return True


def boundary(wasm_check=lambda *a, **k: dict(ALLOW), **kwargs):
    return DexArmActBoundary.from_manifest(dex_arm_01_manifest(), verifier=verified, wasm_check=wasm_check, **kwargs)


def state(**overrides):
    values = [0.0] * DOF
    for index, value in overrides.items():
        values[int(index[1:])] = value
    return values


def chunk(value=0.0, steps=ACT_CHUNK_HORIZON):
    return [[value] * DOF for _ in range(steps)]


def test_forward_kinematics_zero_pose_and_j2_rotation():
    assert [round(v, 6) for v in forward_kinematics([0.0] * 7)] == [0.0, 0.76, 0.0]
    bent = forward_kinematics([0.0, math.radians(90.0), 0.0, 0.0, 0.0, 0.0, 0.0])
    assert bent[0] == pytest.approx(-0.59, abs=1e-6)
    assert bent[1] == pytest.approx(0.17, abs=1e-6)
    assert bent[2] == pytest.approx(0.0, abs=1e-6)


def test_manifest_loads_with_27_dof_bounds_and_refuses_unverified():
    config = load_physical_vla(dex_arm_01_manifest(), verifier=verified)
    assert len(config.joint_limits) == DOF == 27
    assert config.max_force_n == 80.0 and config.max_torque_nm == 120.0
    assert config.joint_limits[0] == pytest.approx((-math.pi, math.pi))
    with pytest.raises(VLAManifestError, match="unverified_manifest"):
        DexArmActBoundary.from_manifest(dex_arm_01_manifest(), wasm_check=lambda *a, **k: dict(ALLOW))


def test_100_step_chunk_is_compliant_and_allowed_rows_stay_in_degrees():
    result = boundary().evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] == "COMPLIANT"
    assert result["state"] == "ARMED"
    assert len(result["allowed_rows_deg"]) == ACT_CHUNK_HORIZON
    assert result["safe_hold"] is None and result["rule14"] is None
    assert result["wasm"]["verdict"] == "ALLOW"
    assert result["gate_result"].allowed is True


def test_wasm_refusal_and_unavailability_fail_closed():
    refusing = lambda *a, **k: {"available": True, "verdict": "REFUSE", "reasons": ["vla:joint_limit:0:0"], "gate_eval_us": 9.0}
    result = boundary(wasm_check=refusing).evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] == "FORBIDDEN" and result["allowed_rows_deg"] == []
    assert result["reasons"] == ["wasm:vla:joint_limit:0:0"]
    assert result["safe_hold"]["zero_velocity"] is True
    unavailable = lambda *a, **k: {"available": False, "verdict": "UNAVAILABLE", "reasons": ["wasm_unavailable"], "gate_eval_us": None}
    result = boundary(wasm_check=unavailable).evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] == "FORBIDDEN"
    assert result["reasons"] == ["wasm:wasm_unavailable"]


def test_gate_clamps_an_out_of_limit_chunk_and_returns_safe_hold():
    bad = chunk()
    bad[5][0] = 200.0
    result = boundary().evaluate(bad, state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] == "CLAMPED"
    assert len(result["allowed_rows_deg"]) == 5
    assert any(r.startswith("kinematic:joint_limit:5:0") for r in result["reasons"])
    assert result["safe_hold"]["zero_velocity"] is True


def test_missing_wrench_is_refused_by_the_envelope():
    result = boundary().evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=None)
    assert result["verdict"] == "FORBIDDEN"
    assert any(r.startswith("wrench:wrench_unverifiable") for r in result["reasons"])


def test_rule14_missing_expired_and_window_exceeded_hold_safely():
    for approval, expected in (
        (None, "rule14:approval_missing"),
        ({"approval_id": "a1", "operator": "salik", "issued_ns": NOW - 60_000_000_000, "expires_ns": NOW - 15_000_000_000}, "rule14:approval_expired"),
        ({"approval_id": "a1", "operator": "salik", "issued_ns": NOW - 1_000_000_000, "expires_ns": NOW + 60_000_000_000}, "rule14:approval_window_exceeded"),
        ({"approval_id": "a1", "operator": "salik", "issued_ns": NOW + 1, "expires_ns": NOW + 2_000_000_000}, "rule14:approval_not_yet_valid"),
        ({"approval_id": "", "operator": "salik", "issued_ns": NOW - 1, "expires_ns": NOW + 1}, "rule14:approval_invalid"),
    ):
        result = boundary().evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH, high_risk=True, approval=approval)
        assert result["verdict"] == "FORBIDDEN", approval
        assert result["reasons"] == [expected]
        assert result["safe_hold"]["zero_velocity"] is True
    ok = {"approval_id": "a1", "operator": "salik", "issued_ns": NOW - 1_000_000_000, "expires_ns": NOW + 44_000_000_000}
    result = boundary().evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH, high_risk=True, approval=ok)
    assert result["verdict"] == "COMPLIANT"
    assert result["rule14"] == {"required": True, "ok": True, "reason": None}
    assert check_steward_approval(ok, NOW)[0] is True


def test_safe_hold_decelerates_to_zero_velocity_deterministically():
    profile = safe_hold_profile([0.0, 0.1, -0.2], [0.6, -0.3, 0.0], max_accel_rad_s2=8.0, control_period_ms=1000.0 / 30.0)
    assert profile["zero_velocity"] is True and profile["truncated"] is False
    assert profile["steps"] > 1 and profile["final_velocity"] == [0.0, 0.0, 0.0]
    dt = profile["control_period_ms"] / 1000.0
    positions = [[0.0, 0.1, -0.2]] + profile["setpoints"]
    velocities = [[(b[i] - a[i]) / dt for i in range(3)] for a, b in zip(positions, positions[1:])]
    assert abs(velocities[0][0]) < 0.6 and abs(velocities[-1][0]) < 1e-9
    assert abs(velocities[0][1]) < 0.3 and abs(velocities[-1][1]) < 1e-9
    assert velocities[-1] == pytest.approx([0.0, 0.0, 0.0], abs=1e-9)
    assert profile == safe_hold_profile([0.0, 0.1, -0.2], [0.6, -0.3, 0.0], max_accel_rad_s2=8.0, control_period_ms=1000.0 / 30.0)
    with pytest.raises(ValueError):
        safe_hold_profile([0.0], [0.0, 0.0])


def test_safe_hold_reports_truncation_honestly():
    truncated = safe_hold_profile([0.0], [1000.0], max_accel_rad_s2=8.0, control_period_ms=1000.0 / 30.0, max_steps=60)
    assert truncated["truncated"] is True and truncated["zero_velocity"] is False
    assert truncated["steps"] == 61 and truncated["final_velocity"][0] > 0.0


def test_nan_state_returns_a_refusal_and_safe_hold_instead_of_raising():
    result = boundary().evaluate(chunk(), state(j3=float("nan")), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] == "FORBIDDEN" and result["state"] == "SOFT_STOP"
    assert result["allowed_rows_deg"] == []
    assert result["safe_hold"]["zero_velocity"] is True
    assert all(math.isfinite(v) for row in result["safe_hold"]["setpoints"] for v in row)


def _wasm_ready():
    if not os.path.exists(default_wasm_path()):
        return False
    try:
        import wasmtime  # noqa: F401
    except ImportError:
        return False
    return True


@pytest.mark.skipif(not _wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")
def test_wasm_gate_is_sub_millisecond_and_refuses_bad_chunks():
    good = chunk()
    for _ in range(2):
        default_vla_check(state(), good, JOINT_LIMITS_RAD, 0.21, max_gate_eval_us=50_000.0)
    timings = []
    for _ in range(7):
        result = default_vla_check(state(), good, JOINT_LIMITS_RAD, 0.21, max_gate_eval_us=50_000.0)
        assert result["verdict"] == "ALLOW"
        timings.append(result["gate_eval_us"])
    assert statistics.median(timings) < 1000.0, timings
    over = chunk()
    over[5][0] = 200.0
    assert default_vla_check(state(), over, JOINT_LIMITS_RAD, 0.21, max_gate_eval_us=50_000.0)["reasons"] == ["vla:joint_limit:5:0"]
    nan_row = chunk()
    nan_row[0][0] = float("nan")
    assert default_vla_check(state(), nan_row, JOINT_LIMITS_RAD, 0.21, max_gate_eval_us=50_000.0)["verdict"] == "REFUSE"
    jump = chunk()
    jump[1][0] = 0.5
    assert default_vla_check(state(), jump, JOINT_LIMITS_RAD, 0.21, max_gate_eval_us=50_000.0)["reasons"] == ["vla:delta:1:0"]
    budget = default_vla_check(state(), good, JOINT_LIMITS_RAD, 0.21, max_gate_eval_us=0.001)
    assert budget["verdict"] == "REFUSE"
    assert any(reason.startswith("vla:budget_exceeded") for reason in budget["reasons"])


COLD_START_SCRIPT = """
import json
from vla.adapters.dex_arm_01 import ACT_CHUNK_HORIZON, DOF, DexArmActBoundary, dex_arm_01_manifest

boundary = DexArmActBoundary.from_manifest(dex_arm_01_manifest(), verifier=lambda _document: True)
now = 1_000_000_000_000_000
chunk = [[0.0] * DOF for _ in range(ACT_CHUNK_HORIZON)]
result = boundary.evaluate(
    chunk, [0.0] * DOF,
    obs_ts_ns=now - 5_000_000, now_ts_ns=now,
    wrench={"force_n": 0.0, "torque_nm": 0.0},
)
print(json.dumps({"verdict": result["verdict"], "reasons": result["reasons"], "wasm": result["wasm"]}))
"""


@pytest.mark.skipif(not _wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")
def test_first_boundary_call_after_boot_fits_the_default_budget():
    root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    completed = subprocess.run(
        [sys.executable, "-c", COLD_START_SCRIPT],
        cwd=root,
        env={**os.environ, "PYTHONPATH": os.path.join(root, "tools")},
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout.strip().splitlines()[-1])
    assert result["verdict"] == "COMPLIANT", result
    assert result["wasm"]["verdict"] == "ALLOW"
    assert result["wasm"]["gate_eval_us"] < 2000.0
    assert not any("budget_exceeded" in reason for reason in result["reasons"])
    warmup = result["wasm"]["warmup"]
    assert warmup["performed"] is True
    assert warmup["charged_to_budget"] is False
    assert warmup["elapsed_us"] > 0.0


@pytest.mark.skipif(not _wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")
def test_boundary_with_real_wasm_refuses_out_of_limit_and_runs_compliant():
    live = DexArmActBoundary.from_manifest(dex_arm_01_manifest(), verifier=verified)
    assert live.evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)["verdict"] == "COMPLIANT"
    bad = chunk()
    bad[5][0] = 200.0
    result = live.evaluate(bad, state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] == "FORBIDDEN"
    assert result["reasons"] == ["wasm:vla:joint_limit:5:0"]
    assert len(ARM_JOINT_NAMES) == 7
