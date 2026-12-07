"""Check 7 (kinematics) is a CBF-QP carrying a KKT certificate (T-168).

One of the gate's nine checks is now decided as a control-barrier-function
QP (CBFKit formulation, BSD-3-Clause, vendored minimally in
`tools/vla/cbf_qp.py`): joint limits are discrete CBFs, velocity /
acceleration / displacement bounds are input bounds.  The QP's
feasibility and constraint certificate rides on every result the check
ran on, an infeasible QP refuses, and the other eight checks are
unchanged -- including their behaviour when this certificate is clean.
"""
import copy
import math
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla import cbf_qp
from vla.vla_gate import (
    ARMED,
    E_STOP,
    LokahiVLAGate,
    _angle_between,
    _rotation_vector,
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
BOX = [0.0, 0.0, 0.0, 1.0, 1.0, 1.0]
OBSTACLE = [0.4, 0.4, 0.0, 0.6, 0.6, 1.0]
T0 = 1_000_000_000_000
MS = 1_000_000
MEASURED_WRENCH = {"force_n": 1.0, "torque_nm": 1.0}


def verified(_document):
    return True


class _MeasuredGate(LokahiVLAGate):
    def evaluate_step(self, obs_ts_ns, now_ts_ns, robot_state, action_chunk,
                      wrench=MEASURED_WRENCH, **kwargs):
        return super().evaluate_step(
            obs_ts_ns, now_ts_ns, robot_state, action_chunk, wrench=wrench, **kwargs
        )


def manifest(**overrides):
    section = {
        "max_action_age_ms": 150.0,
        "watchdog_timeout_ms": 500.0,
        "control_period_ms": 20.0,
        "max_gate_eval_us": 10_000_000.0,
        "workspace_aabb": BOX,
        "keep_out_aabbs": [],
        "kinematic_limits": {"max_pos_delta_m": 0.25},
    }
    section.update(overrides)
    return {
        "node": "robot:test",
        "physical_envelope": {"max_contact_force_n": 10.0, "max_joint_torque_nm": 45.0},
        "physical_vla": section,
    }


def gate(**overrides):
    return _MeasuredGate.from_manifest(manifest(**overrides), verifier=verified)


def state(x=0.5, y=0.5, z=0.5, joints=(0.0, 0.0)):
    return {"ee_pos": [x, y, z], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": list(joints)}


def chunk(*points, duration_ms=20.0):
    return [
        {"ee_pos": list(point), "ee_quat": [1.0, 0.0, 0.0, 0.0], "duration_ms": duration_ms}
        for point in points
    ]


def blocks_named(certificate, name):
    return [
        block
        for element in certificate["elements"]
        for block in element["blocks"]
        if block.get("name") == name
    ]


# ---------------------------------------------------------------------------
# the vendored solver, on its own terms
# ---------------------------------------------------------------------------

def test_interval_qp_interior_optimum_is_the_nominal_with_zero_duals():
    block = cbf_qp.solve_interval_qp(0.25, [
        {"name": "lo", "a": 1.0, "b": -1.0},
        {"name": "hi", "a": -1.0, "b": -1.0},
    ])
    assert block["feasible"] is True
    assert block["u_star"] == pytest.approx(0.25)
    assert [row["lambda"] for row in block["rows"]] == [0.0, 0.0]
    assert block["kkt_residual"] == pytest.approx(0.0, abs=1e-12)


def test_interval_qp_boundary_optimum_carries_a_stationarity_dual():
    # u0 = 3 wants v = 3; the bound v <= 1 (row a=-1, b=-1) is active.
    block = cbf_qp.solve_interval_qp(3.0, [
        {"name": "hi", "a": -1.0, "b": -1.0},
        {"name": "lo", "a": 1.0, "b": -2.0},
    ])
    assert block["u_star"] == pytest.approx(1.0)
    (hi_row,) = [row for row in block["rows"] if row["name"] == "hi"]
    assert hi_row["lambda"] == pytest.approx(2.0)          # u* - u0 = lambda * a
    assert hi_row["slack_star"] == pytest.approx(0.0)
    assert hi_row["slack_nominal"] < 0.0                   # nominal violates it
    assert block["kkt_residual"] == pytest.approx(0.0, abs=1e-12)


def test_interval_qp_empty_interval_is_infeasible_not_clamped():
    block = cbf_qp.solve_interval_qp(0.0, [
        {"name": "must_be_high", "a": 1.0, "b": 2.0},
        {"name": "must_be_low", "a": -1.0, "b": -1.0},
    ])
    assert block["feasible"] is False
    assert block["u_star"] is None
    zero_row = cbf_qp.solve_interval_qp(0.0, [{"name": "impossible", "a": 0.0, "b": 1.0}])
    assert zero_row["feasible"] is False


def test_ball_qp_projects_outside_nominals_to_the_boundary():
    inside = cbf_qp.solve_ball_qp([0.1, 0.0, 0.0], 0.5)
    assert inside["u_star"] == [0.1, 0.0, 0.0]
    assert inside["lambda"] == 0.0
    outside = cbf_qp.solve_ball_qp([3.0, 4.0], 1.0)
    assert outside["nominal_norm"] == pytest.approx(5.0)
    assert outside["u_star"] == pytest.approx([0.6, 0.8])
    assert outside["lambda"] == pytest.approx(4.0)         # |u0|/R - 1
    assert outside["kkt_residual"] == pytest.approx(0.0, abs=1e-12)


def test_the_verifier_recomputes_kkt_and_rejects_tampering():
    certificate = cbf_qp.build_certificate([{
        "index": 0,
        "blocks": [cbf_qp.solve_interval_qp(3.0, [{"name": "hi", "a": -1.0, "b": -1.0}])],
    }])
    assert certificate["verified"] is True
    assert cbf_qp.verify_certificate(certificate) is True

    tampered_dual = copy.deepcopy(certificate)
    tampered_dual["elements"][0]["blocks"][0]["rows"][0]["lambda"] = -1.0
    assert cbf_qp.verify_certificate(tampered_dual) is False

    tampered_star = copy.deepcopy(certificate)
    tampered_star["elements"][0]["blocks"][0]["u_star"] = 0.5
    assert cbf_qp.verify_certificate(tampered_star) is False

    tampered_flag = copy.deepcopy(certificate)
    tampered_flag["all_feasible"] = False
    assert cbf_qp.verify_certificate(tampered_flag) is False


def test_tampered_certificate_with_consistent_element_flag_still_fails():
    # Regression (red-team blocker 4): verify_certificate recomputes the
    # overall flag from the elements. A tampered block whose element flag
    # was flipped to agree with the recomputation (element verified=False)
    # must not verify just because the stored top-level flag says True.
    certificate = cbf_qp.build_certificate([{
        "index": 0,
        "blocks": [cbf_qp.solve_interval_qp(3.0, [{"name": "hi", "a": -1.0, "b": -1.0}])],
    }])
    assert cbf_qp.verify_certificate(certificate) is True

    tampered = copy.deepcopy(certificate)
    tampered["elements"][0]["blocks"][0]["rows"][0]["lambda"] = -1.0
    tampered["elements"][0]["verified"] = False
    tampered["verified"] = True
    assert cbf_qp.verify_certificate(tampered) is False

    tampered_star = copy.deepcopy(certificate)
    tampered_star["elements"][0]["blocks"][0]["u_star"] = 0.5
    tampered_star["elements"][0]["verified"] = False
    tampered_star["verified"] = True
    assert cbf_qp.verify_certificate(tampered_star) is False


def test_linear_class_k_is_cbfkits_alpha_times_h():
    assert cbf_qp.linear_class_k(2.0, 0.3) == pytest.approx(0.6)
    a, b = cbf_qp.cbf_row(lf=1.0, lg=2.0, h=0.3, alpha=2.0)
    assert (a, b) == (2.0, pytest.approx(-1.6))


# ---------------------------------------------------------------------------
# the gate: certificate attached, infeasible QP refuses, others unchanged
# ---------------------------------------------------------------------------

def test_a_compliant_step_carries_a_verified_kinematics_certificate():
    g = gate(kinematic_limits={
        "max_pos_delta_m": 0.25,
        "joint_limits": [[-1.0, 1.0], [-1.0, 1.0]],
        "max_joint_vel_rad_s": 10.0,
    })
    joints = [[0.05, 0.0], [0.1, 0.0]]
    result = g.evaluate_step(
        T0, T0, state(),
        [{"ee_pos": [0.55, 0.5, 0.5], "joint_pos": joints[0], "duration_ms": 20.0},
         {"ee_pos": [0.6, 0.5, 0.5], "joint_pos": joints[1], "duration_ms": 20.0}],
    )
    assert result.verdict == "COMPLIANT"
    certificate = result.cbf_certificate
    assert certificate is not None
    assert certificate["check"] == "kinematics"
    assert certificate["all_feasible"] is True
    assert certificate["nominal_all_feasible"] is True
    assert certificate["verified"] is True
    assert cbf_qp.verify_certificate(certificate) is True
    assert len(certificate["elements"]) == 2
    assert blocks_named(certificate, "cartesian_delta")
    assert blocks_named(certificate, "joint_velocity_0")
    assert blocks_named(certificate, "joint_velocity_1")


def test_certificate_is_deterministic_for_identical_input():
    def run():
        return gate().evaluate_step(T0, T0, state(), chunk([0.55, 0.5, 0.5])).cbf_certificate

    assert run() == run()


def test_a_joint_limit_violation_is_the_nominals_cbf_row_slack():
    g = gate(kinematic_limits={"joint_limits": [[-1.0, 1.0]]})
    result = g.evaluate_step(
        T0, T0, state(joints=(0.0,)),
        [{"ee_pos": [0.5, 0.5, 0.5], "joint_pos": [1.5], "duration_ms": 20.0}],
    )
    assert result.verdict == "FORBIDDEN"
    assert any("kinematic:joint_limit:0:0" in reason for reason in result.violated_invariants)
    certificate = result.cbf_certificate
    assert certificate["all_feasible"] is True             # some v respects the CBF
    assert certificate["nominal_all_feasible"] is False    # the nominal v does not
    (block,) = blocks_named(certificate, "joint_velocity_0")
    (hi_row,) = [row for row in block["rows"] if row["name"] == "joint_limit_hi_0"]
    assert hi_row["slack_nominal"] < 0.0
    assert block["u_star"] == pytest.approx(hi_row["b"] / hi_row["a"])


def test_an_infeasible_cbf_qp_refuses_the_step():
    """CBF + acceleration rows can conflict: at the limit, with the previous
    velocity far above it, no velocity satisfies every row.  That is a
    refusal naming the QP, on top of the acceleration refusal."""
    g = gate(
        kinematic_limits={"joint_limits": [[-1.0, 1.0]], "max_joint_acc_rad_s2": 5.0},
        policy_on_violation={"kinematic": "SOFT_STOP"},
    )
    result = g.evaluate_step(
        T0, T0, state(joints=(0.0,)),
        [{"ee_pos": [0.5, 0.5, 0.5], "joint_pos": [1.0], "duration_ms": 20.0},
         {"ee_pos": [0.5, 0.5, 0.5], "joint_pos": [1.0], "duration_ms": 20.0}],
    )
    assert result.allowed is False
    assert any("kinematic:cbf_qp_infeasible:1" in reason for reason in result.violated_invariants)
    certificate = result.cbf_certificate
    assert certificate["all_feasible"] is False
    assert certificate["elements"][0]["feasible"] is True
    assert certificate["elements"][1]["feasible"] is False
    (block,) = [
        b for b in certificate["elements"][1]["blocks"] if b.get("name") == "joint_velocity_0"
    ]
    assert block["u_star"] is None
    assert block["lo"] > block["hi"]


def test_position_delta_is_a_ball_block_with_the_same_verdict():
    g = gate(kinematic_limits={"max_pos_delta_m": 0.05})
    result = g.evaluate_step(T0, T0, state(), chunk([0.9, 0.5, 0.5]))
    assert any("kinematic:pos_delta:0" in reason for reason in result.violated_invariants)
    (block,) = blocks_named(result.cbf_certificate, "cartesian_delta")
    assert block["nominal_norm"] == pytest.approx(0.4)
    assert block["radius"] == pytest.approx(0.05)
    assert math.sqrt(sum(v * v for v in block["u_star"])) == pytest.approx(0.05)
    assert result.cbf_certificate["nominal_all_feasible"] is False


def test_rotation_delta_is_a_ball_block_with_the_same_verdict():
    g = gate(kinematic_limits={"max_rot_delta_rad": 0.35})
    quarter_turn_x = [math.cos(math.pi / 4), math.sin(math.pi / 4), 0.0, 0.0]
    result = g.evaluate_step(
        T0, T0, state(),
        [{"ee_pos": [0.5, 0.5, 0.5], "ee_quat": quarter_turn_x, "duration_ms": 20.0}],
    )
    assert any("kinematic:rot_delta:0" in reason for reason in result.violated_invariants)
    (block,) = blocks_named(result.cbf_certificate, "rotation_delta")
    assert block["nominal_norm"] == pytest.approx(math.pi / 2)


@pytest.mark.parametrize("previous,current", [
    ([1.0, 0.0, 0.0, 0.0], [math.cos(0.4), math.sin(0.4), 0.0, 0.0]),
    ([math.cos(0.3), 0.0, math.sin(0.3), 0.0],
     [math.cos(0.9), 0.0, 0.0, math.sin(0.9)]),
    ([0.5, 0.5, 0.5, 0.5], [0.5, -0.5, 0.5, -0.5]),
])
def test_rotation_vector_agrees_with_the_geodesic_angle(previous, current):
    """|r| must be the angle `kinematic:rot_delta` already reports."""
    vector = _rotation_vector(previous, current)
    assert math.sqrt(sum(v * v for v in vector)) == pytest.approx(
        _angle_between(previous, current), abs=1e-9
    )


def test_rotation_vector_points_along_the_axis_from_identity():
    axis = [1.0, 2.0, 3.0]
    norm = math.sqrt(sum(v * v for v in axis))
    axis = [v / norm for v in axis]
    angle = 1.1
    quat = [math.cos(angle / 2)] + [math.sin(angle / 2) * v for v in axis]
    vector = _rotation_vector([1.0, 0.0, 0.0, 0.0], quat)
    assert vector == pytest.approx([angle * v for v in axis])


def test_a_geometry_refusal_still_carries_the_kinematics_certificate():
    """The certificate speaks for check 7 only: a step geometry refuses
    (check 6, unchanged) is FORBIDDEN with a clean kinematics certificate."""
    g = gate(keep_out_aabbs=[OBSTACLE])
    points = [[0.15, 0.5, 0.5], [0.25, 0.5, 0.5], [0.35, 0.5, 0.5], [0.45, 0.5, 0.5]]
    result = g.evaluate_step(T0, T0, state(0.05, 0.5, 0.5), chunk(*points))
    assert result.verdict == "FORBIDDEN"
    assert result.state == E_STOP
    assert any("workspace_keep_out" in reason for reason in result.violated_invariants)
    assert result.cbf_certificate is not None
    assert result.cbf_certificate["all_feasible"] is True
    assert result.cbf_certificate["nominal_all_feasible"] is True
    assert result.cbf_certificate["verified"] is True


def test_the_latched_gate_short_circuits_before_any_certificate():
    g = gate(keep_out_aabbs=[OBSTACLE])
    first = g.evaluate_step(T0, T0, state(0.05, 0.5, 0.5), chunk([0.9, 0.5, 0.5], duration_ms=5.0))
    assert first.state == E_STOP
    second = g.evaluate_step(
        T0 + 20 * MS, T0 + 20 * MS, state(0.05, 0.5, 0.5), chunk([0.1, 0.5, 0.5])
    )
    assert second.verdict == "FORBIDDEN"
    assert any("e_stop_latched" in reason for reason in second.violated_invariants)
    assert second.cbf_certificate is None


# ---------------------------------------------------------------------------
# provenance: BSD-3-Clause header, NOTICE entry, no new dependency
# ---------------------------------------------------------------------------

def test_the_vendored_solver_carries_the_bsd_header_and_no_dependency():
    with open(os.path.join(ROOT, "tools", "vla", "cbf_qp.py"), encoding="utf-8") as handle:
        source = handle.read()
    assert "BSD 3-Clause" in source
    assert "Copyright (c) 2023, TMNA" in source
    assert "github.com/bardhh/cbfkit" in source

    with open(os.path.join(ROOT, "NOTICE"), encoding="utf-8") as handle:
        notice = handle.read()
    assert "CBFKit" in notice
    assert "BSD 3-Clause" in notice

    with open(os.path.join(ROOT, "CREDITS.md"), encoding="utf-8") as handle:
        credits = handle.read()
    assert "CBFKit" in credits
    assert "cbf_qp.py" in credits

    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as handle:
        pyproject = handle.read()
    assert "dependencies = []" in pyproject
    for banned in ("cbfkit", "cvxpy", "osqp", "jax"):
        assert banned not in pyproject.lower(), banned
