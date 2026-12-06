"""Tests for the CPU-only MuJoCo rig in front of the VLA gate (T-169).

MuJoCo is a test-only optional dependency: when it is not installed in the
interpreter running pytest, the physics tests skip with a reason naming the
install command — they never pass silently and never fail the suite. The
pure-Python parts (forward kinematics, the rig manifest, chunk building and
the stopping-distance refusal, which is decided by the gate's own replan
path) run everywhere.

Everything here is CPU-only and fast: `mj_step` on a two-link arm, no viewer,
no renderer, well under a second per seeded run.
"""
import math
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla.adapters import mujoco_rig
from vla.adapters.mujoco_rig import (
    JOINT_LIMITS,
    MUJOCO_INSTALL_HINT,
    MujocoArmRig,
    build_gate,
    forward_kinematics,
    gate_chunk,
    mujoco_available,
    rig_manifest,
)

T0 = 1_700_000_000_000_000_000
MUJOCO_PRESENT = mujoco_available()
needs_mujoco = pytest.mark.skipif(
    not MUJOCO_PRESENT, reason=f"MuJoCo rig skipped: {MUJOCO_INSTALL_HINT}"
)


# ---------------------------------------------------------------------------
# pure-Python rig surface (no MuJoCo needed)
# ---------------------------------------------------------------------------

def test_forward_kinematics_straight_and_folded():
    assert forward_kinematics([0.0, 0.0]) == pytest.approx([0.7, 0.0, 0.5])
    folded = forward_kinematics([math.pi / 2, 0.0])
    assert folded == pytest.approx([0.0, 0.7, 0.5], abs=1e-12)


def test_rig_manifest_builds_a_gate_with_the_rig_limits():
    gate = build_gate()
    assert gate.config.joint_limits == JOINT_LIMITS
    assert gate.config.workspace_aabb is not None
    # The rig constructs its manifest in code; the opt-out is explicit.
    assert rig_manifest()["physical_vla"]["control_period_ms"] == 20.0


def test_gate_chunk_carries_fk_pose_and_joint_target():
    chunk = gate_chunk([(0.1, -0.2)])
    assert chunk[0]["ee_pos"] == pytest.approx(forward_kinematics([0.1, -0.2]))
    assert chunk[0]["joint_pos"] == [0.1, -0.2]
    assert chunk[0]["duration_ms"] == 20.0


def test_without_mujoco_the_rig_names_the_missing_package():
    if MUJOCO_PRESENT:  # pragma: no cover - environment dependent
        pytest.skip("mujoco is installed here; the missing-package path needs it absent")
    with pytest.raises(RuntimeError, match="pip install mujoco"):
        MujocoArmRig()
    assert mujoco_rig.main() == 2


def test_stopping_distance_violation_refuses_the_replanned_stop():
    """A clamped chunk whose stopping profile leaves the workspace gets no stop.

    The first two setpoints are legal and fast (the arm is swung from
    shoulder -0.2 to 0.0 in two control periods); the third breaks the joint
    limit, so the gate clamps and tries to replan a stop from the velocity of
    the last legal interval. That stop cannot stay inside the workspace, so
    the gate refuses the profile itself — the truncated chunk is handed back
    with `replan_refused`, and no stop path is offered for execution.
    """
    gate = build_gate(
        clamp_strategy="replan",
        replan_limits={"max_acceleration_m_s2": 1.0, "max_jerk_m_s3": 10.0},
        kinematic_limits={"max_joint_vel_rad_s": 20.0, "max_pos_delta_m": 0.25},
    )
    state = {"ee_pos": forward_kinematics([-0.2, 0.0]), "joint_pos": [-0.2, 0.0]}
    chunk = gate_chunk([[-0.1, 0.0], [0.0, 0.0], [JOINT_LIMITS[0][1] + 0.2, 0.0]])
    result = gate.evaluate_step(T0, T0, state, chunk)
    assert result.verdict == "CLAMPED"
    assert any("joint_limit" in reason for reason in result.violated_invariants)
    assert result.replanned_path == []
    assert result.safe_action is not None
    assert result.safe_action["mode"] == "clamped_chunk"
    assert result.safe_action["replan_refused"].startswith(
        "replanned_stop:unsafe:workspace_keep_in"
    )


# ---------------------------------------------------------------------------
# MuJoCo physics (skipped, with the reason, when mujoco is absent)
# ---------------------------------------------------------------------------

@needs_mujoco
def test_allowed_seeded_run_executes_every_step_and_tracks():
    started = time.perf_counter()
    run = MujocoArmRig().run_seeded(seed=7)
    assert time.perf_counter() - started < 30.0  # the rig's whole-point budget
    assert run.steps_executed == 24
    assert run.steps_refused == 0
    assert run.verdicts == ["COMPLIANT"] * 24
    assert len(run.trajectory) == 24
    # The position actuators track the final target closely (measured lag is
    # ~0.02 rad on the shoulder); a loose bound keeps this about the gate
    # wiring, not actuator tuning.
    assert run.final_qpos == pytest.approx([0.7, 0.3], abs=0.05)
    # MuJoCo's own site position agrees with the analytic FK the gate saw.
    ee = run.trajectory[-1]["ee_pos"]
    assert ee == pytest.approx(forward_kinematics(run.final_qpos), abs=1e-9)


@needs_mujoco
def test_same_seed_reproduces_the_trajectory_hash_and_a_different_seed_does_not():
    first = MujocoArmRig().run_seeded(seed=11)
    second = MujocoArmRig().run_seeded(seed=11)
    other = MujocoArmRig().run_seeded(seed=12)
    assert first.trajectory_hash == second.trajectory_hash
    assert first.trajectory_hash != other.trajectory_hash
    assert first.trajectory == second.trajectory


@needs_mujoco
def test_joint_limit_violation_refuses_and_the_model_is_not_stepped():
    rig = MujocoArmRig()
    rig.reset(seed=0)
    qpos_before = rig.qpos
    ctrl_before = [float(value) for value in rig.data.ctrl]
    result = rig.step_to([JOINT_LIMITS[0][1] + 0.2, 0.0])
    assert result.allowed is False
    assert result.verdict == "FORBIDDEN"
    assert any("kinematic:joint_limit" in reason for reason in result.violated_invariants)
    # A refusal is not a step: no ctrl write, no physics, no trajectory entry.
    assert rig.qpos == qpos_before
    assert [float(value) for value in rig.data.ctrl] == ctrl_before
    assert rig.trajectory == []
