"""Fail-closed completeness: every gate path refuses on error, never raises.

The gate is the last check between a learned policy and an actuator. An
exception escaping `evaluate_step`, the 27-DoF boundary or the WASM host is a
crash with no verdict attached; every malformed input and every internal fault
must come back as a refusal with a named reason and a safe hold.
"""
import math
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla import recovery, replanning, vla_gate
from vla.adapters.dex_arm_01 import DOF, DexArmActBoundary, dex_arm_01_manifest
from vla.vla_gate import LokahiVLAGate
from vla.wasm_gate import VlaWasmGate, default_vla_check, default_wasm_path, parse_wasm_result

T0 = 1_000_000_000_000
WRENCH = {"force_n": 0.0, "torque_nm": 0.0}
ALLOW = {"available": True, "verdict": "ALLOW", "reasons": [], "gate_eval_us": 1.0, "layer": "fake"}


def verified(_document):
    return True


def gate_manifest(**extra):
    section = {
        "max_action_age_ms": 150.0, "watchdog_timeout_ms": 500.0, "control_period_ms": 20.0,
        "workspace_aabb": [0.0, 0.0, 0.0, 1.0, 1.0, 1.0], "kinematic_limits": {"max_pos_delta_m": 0.25},
    }
    section.update(extra)
    return {
        "node": "robot:fail-closed",
        "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
        "physical_vla": section,
    }


def make_gate(**extra):
    return LokahiVLAGate.from_manifest(gate_manifest(**extra), verifier=verified)


def state(x=0.1):
    return {"ee_pos": [x, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]}


def chunk(*xs):
    return [
        {"ee_pos": [x, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}
        for x in xs
    ]


def boundary(wasm_check=None, **kwargs):
    checker = wasm_check or (lambda *a, **k: dict(ALLOW))
    return DexArmActBoundary.from_manifest(dex_arm_01_manifest(), verifier=verified, wasm_check=checker, **kwargs)


def dstate():
    return [0.0] * DOF


def dchunk(value=0.0, steps=1):
    return [[value] * DOF for _ in range(steps)]


def exploding(*_args, **_kwargs):
    raise RuntimeError("boom")


@pytest.mark.parametrize("bad", [None, "123", True, float("nan")])
def test_gate_refuses_unreadable_timestamps_instead_of_raising(bad):
    result = make_gate().evaluate_step(bad, T0, state(), chunk(0.12), wrench=WRENCH)
    assert result.verdict == "FORBIDDEN" and result.allowed is False
    assert "structural:invalid_timestamp" in result.violated_invariants
    assert result.safe_action["mode"] == "safe_mechanical_hold"


def test_gate_internal_error_is_a_refusal_with_a_hold(monkeypatch):
    monkeypatch.setattr(vla_gate, "_kinematics_cbf_certificate", exploding)
    result = make_gate().evaluate_step(T0, T0, state(), chunk(0.12), wrench=WRENCH)
    assert result.verdict == "FORBIDDEN" and result.allowed is False and result.state == "SOFT_STOP"
    assert result.violated_invariants[0].startswith("gate_error:RuntimeError:")
    assert result.safe_action["mode"] == "safe_mechanical_hold"
    assert result.safe_action["hold_pose"] == [0.1, 0.1, 0.1]


def test_gate_internal_error_never_softens_a_latched_e_stop(monkeypatch):
    gate = make_gate(keep_out_aabbs=[[0.2, 0.0, 0.0, 0.4, 0.5, 0.5]], policy_on_violation={"workspace_keep_out": "E_STOP"})
    assert gate.evaluate_step(T0, T0, state(0.1), chunk(0.25), wrench=WRENCH).state == "E_STOP"
    monkeypatch.setattr(vla_gate, "_kinematics_cbf_certificate", exploding)
    result = gate.evaluate_step(T0, T0, state(0.1), chunk(0.12), wrench=WRENCH)
    assert result.verdict == "FORBIDDEN" and result.state == "E_STOP"
    assert result.interlock == "normal_retract"


def test_gate_refuses_huge_integer_values_instead_of_raising():
    gate = make_gate()
    huge = 10 ** 400
    for bad_state, bad_chunk in (
        (state(), [{"ee_pos": [huge, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}]),
        (state(), [{"ee_pos": [0.12, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": huge}]),
        ({"ee_pos": [huge, 0.1, 0.1], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]}, chunk(0.12)),
    ):
        result = gate.evaluate_step(T0, T0, bad_state, bad_chunk, wrench=WRENCH)
        assert result.verdict == "FORBIDDEN" and result.allowed is False


def test_replanning_fault_falls_back_to_the_clamped_prefix(monkeypatch):
    monkeypatch.setattr(replanning, "stop_profile", exploding)
    gate = make_gate(clamp_strategy="replan", replan_limits={"max_acceleration_m_s2": 2.0})
    result = gate.evaluate_step(T0, T0, state(0.1), chunk(0.15, 0.2, 0.6), wrench=WRENCH)
    assert result.verdict == "CLAMPED" and result.allowed is True
    assert result.safe_action["mode"] == "clamped_chunk"
    assert "stop_profile" not in result.safe_action
    assert result.safe_action["replan_refused"].startswith("replan_error:RuntimeError:")


def test_escape_planner_fault_leaves_the_refusal_with_no_path(monkeypatch):
    monkeypatch.setattr(recovery, "escape_path", exploding)
    gate = make_gate(keep_out_aabbs=[[0.2, 0.0, 0.0, 0.4, 0.5, 0.5]], recovery_planning=True)
    inside = {"ee_pos": [0.3, 0.05, 0.05], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0, 0.0]}
    deeper = [{"ee_pos": [0.3, 0.10, 0.10], "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": 20.0}]
    result = gate.evaluate_step(T0, T0, inside, deeper, wrench=WRENCH)
    assert result.verdict == "FORBIDDEN" and result.escape_path == []
    assert result.safe_action is None or result.safe_action.get("mode") != "escape"


def test_human_reset_requires_a_named_string_operator():
    for bad in (None, "", "   ", 123, ["op"]):
        with pytest.raises(ValueError):
            make_gate().human_reset(bad)


@pytest.mark.parametrize(
    "args,kwargs,prefix",
    [
        (([[0.0] * 5], dstate()), {}, "input:invalid_action_chunk"),
        (("not-a-chunk", dstate()), {}, "input:invalid_action_chunk"),
        ((dchunk(), [0.0] * 3), {}, "input:invalid_observation_state"),
        ((dchunk(), dstate()), {"joint_velocities_deg_s": [1.0, 2.0]}, "input:invalid_joint_velocities"),
        ((dchunk(), dstate()), {"joint_velocities_deg_s": [float("nan")] * DOF}, "input:invalid_joint_velocities"),
        ((dchunk(), dstate()), {"now_ts_ns": "later"}, "input:invalid_timestamp"),
        ((dchunk(), dstate()), {"control_period_ms": float("nan")}, "input:invalid_control_period"),
    ],
)
def test_boundary_refuses_malformed_input_with_a_safe_hold(args, kwargs, prefix):
    call = {"obs_ts_ns": T0 - 1_000_000, "now_ts_ns": T0, "wrench": WRENCH}
    call.update(kwargs)
    result = boundary().evaluate(*args, **call)
    assert result["verdict"] == "FORBIDDEN" and result["state"] == "SOFT_STOP"
    assert result["allowed_rows_deg"] == []
    assert result["reasons"][0].startswith(prefix)
    assert result["safe_hold"]["zero_velocity"] is True
    assert all(math.isfinite(v) for row in result["safe_hold"]["setpoints"] for v in row)


def test_boundary_refuses_huge_integer_inputs_instead_of_raising():
    huge = 10 ** 400
    call = {"obs_ts_ns": T0 - 1_000_000, "now_ts_ns": T0, "wrench": WRENCH}
    for args, kwargs in (
        (([[huge] * DOF], dstate()), {}),
        (([[0.0] * DOF], [huge] * DOF), {}),
        ((dchunk(), dstate()), {"joint_velocities_deg_s": [huge] * DOF}),
        ((dchunk(), dstate()), {"control_period_ms": huge}),
    ):
        extra = dict(call, **kwargs)
        result = boundary().evaluate(*args, **extra)
        assert result["verdict"] == "FORBIDDEN" and result["allowed_rows_deg"] == []
        assert result["reasons"][0].startswith("input:")
        assert result["safe_hold"]["zero_velocity"] is True
    real = DexArmActBoundary.from_manifest(dex_arm_01_manifest(), verifier=verified, wasm_check=lambda *a, **k: dict(ALLOW))
    result = real.evaluate(dchunk(), dstate(), obs_ts_ns=T0 - 1_000_000, now_ts_ns=T0, wrench={"force_n": huge})
    assert result["verdict"] == "FORBIDDEN" and result["allowed_rows_deg"] == []


@pytest.mark.parametrize(
    "checker",
    [exploding, lambda *a, **k: None, lambda *a, **k: {"verdict": "ALLOW"}],
)
def test_boundary_refuses_a_wasm_checker_fault_or_junk(checker):
    result = boundary(wasm_check=checker).evaluate(
        dchunk(), dstate(), obs_ts_ns=T0 - 1_000_000, now_ts_ns=T0, wrench=WRENCH
    )
    assert result["verdict"] == "FORBIDDEN" and result["allowed_rows_deg"] == []
    assert result["reasons"][0].startswith("wasm:")
    assert result["safe_hold"]["zero_velocity"] is True


def test_boundary_refuses_when_the_gate_raises():
    class ExplodingGate:
        def evaluate_step(self, **_kwargs):
            raise RuntimeError("gate exploded")

    b = DexArmActBoundary(ExplodingGate(), wasm_check=lambda *a, **k: dict(ALLOW))
    result = b.evaluate(dchunk(), dstate(), obs_ts_ns=T0 - 1_000_000, now_ts_ns=T0, wrench=WRENCH)
    assert result["verdict"] == "FORBIDDEN" and result["allowed_rows_deg"] == []
    assert result["reasons"][0].startswith("gate_error:RuntimeError:") and result["safe_hold"]["zero_velocity"] is True


def test_boundary_reports_a_latched_e_stop_in_early_refusals():
    class LatchedGate:
        state = "E_STOP"

    b = DexArmActBoundary(LatchedGate(), wasm_check=lambda *a, **k: dict(ALLOW))
    result = b.evaluate("bad-chunk", dstate(), obs_ts_ns=T0 - 1_000_000, now_ts_ns=T0, wrench=WRENCH)
    assert result["verdict"] == "FORBIDDEN" and result["state"] == "E_STOP"


def test_boundary_refuses_when_the_rule14_check_raises():
    class BadApproval(dict):
        def get(self, *_args, **_kwargs):
            raise RuntimeError("bad approval object")

    result = boundary().evaluate(
        dchunk(), dstate(), obs_ts_ns=T0 - 1_000_000, now_ts_ns=T0, wrench=WRENCH,
        high_risk=True, approval=BadApproval(),
    )
    assert result["verdict"] == "FORBIDDEN"
    assert result["reasons"][0].startswith("rule14:approval_invalid:RuntimeError")
    assert result["safe_hold"]["zero_velocity"] is True


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_gate_eval_us": float("nan")},
        {"max_gate_eval_us": 0.0},
        {"control_period_ms": float("inf")},
        {"steward_timeout_ms": True},
        {"max_accel_rad_s2": 0.0},
    ],
)
def test_boundary_refuses_invalid_configuration_at_construction(kwargs):
    with pytest.raises(ValueError):
        boundary(**kwargs)


def test_parse_wasm_result_refuses_garbage_and_out_of_contract_results():
    assert parse_wasm_result(b"not json", 1.0, 100.0)["reasons"][0].startswith("vla:wasm_result_unreadable")
    assert parse_wasm_result(b"[]", 1.0, 100.0)["reasons"] == ["vla:wasm_result_not_an_object"]
    assert parse_wasm_result(b'{"verdict":"MAYBE"}', 1.0, 100.0)["reasons"][0].startswith("vla:invalid_verdict")
    assert parse_wasm_result(b'{"verdict":"ALLOW","reasons":"x"}', 1.0, 100.0)["reasons"] == ["vla:wasm_reasons_invalid"]
    allow = parse_wasm_result(b'{"verdict":"ALLOW","reasons":[]}', 1.0, 100.0)
    assert allow["verdict"] == "ALLOW" and allow["layer"] == "layer1_wasm_vla"
    over = parse_wasm_result(b'{"verdict":"ALLOW","reasons":[]}', 200.0, 100.0)
    assert over["verdict"] == "REFUSE" and over["reasons"][-1].startswith("vla:budget_exceeded")
    invalid = parse_wasm_result(b'{"verdict":"ALLOW","reasons":[]}', 1.0, float("nan"))
    assert invalid["verdict"] == "REFUSE" and "vla:budget_invalid" in invalid["reasons"]


def test_wasm_corrupt_module_is_unavailable_not_an_exception(tmp_path):
    pytest.importorskip("wasmtime")
    corrupt = tmp_path / "corrupt.wasm"
    corrupt.write_text("definitely not wasm", encoding="utf-8")
    result = default_vla_check([0.0], [[0.0]], [[-1.0, 1.0]], 0.5, wasm_path=str(corrupt))
    assert result["available"] is False and result["verdict"] == "UNAVAILABLE"
    assert result["reasons"] == ["wasm_unavailable"]


def _wasm_ready():
    if not os.path.exists(default_wasm_path()):
        return False
    try:
        import wasmtime  # noqa: F401
    except ImportError:
        return False
    return True


@pytest.mark.skipif(not _wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")
def test_wasm_non_finite_budget_refuses_instead_of_allowing():
    for budget in (float("nan"), float("inf")):
        result = default_vla_check([0.0], [[0.0]], [[-1.0, 1.0]], 0.5, max_gate_eval_us=budget)
        assert result["verdict"] == "REFUSE" and "vla:budget_invalid" in result["reasons"]


@pytest.mark.skipif(not _wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")
def test_wasm_trap_is_refused_not_raised():
    gate = VlaWasmGate()
    gate._vla_check = exploding
    result = gate.check([0.0], [[0.0]], [[-1.0, 1.0]], 0.5)
    assert result["verdict"] == "REFUSE"
    assert result["reasons"][0].startswith("vla:wasm_error:RuntimeError:")
