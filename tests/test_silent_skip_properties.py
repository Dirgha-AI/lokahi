"""Property tests that pin the silent-skip invariants (task T-08).

`docs/AUDIT-FINDINGS-2026-11-27.md` records 16 findings. Their shared failure
mode is the one this file exists to rule out: *a check that is configured but
cannot run reads as "passed"*. Example-level regressions live in
`tests/test_vla_fail_closed.py`; they pin the individual triggers. Nothing pinned
the invariant across generated inputs, so a new input shape could reopen a
silent skip without failing any example.

These five properties are the invariant, stated over generated manifests and
chunks:

  P1  an input that is missing or non-finite where a configured check needs it
      produces FORBIDDEN, never COMPLIANT (audit F1, F2, F3, F4, F14);
  P2  a manifest with no geometric bound cannot construct a gate (audit F6);
  P3  a manifest with no verifier cannot construct a gate (audit F6);
  P4  an overrun always yields a hold payload, never a motion profile (audit F8);
  P5  every verdict is a known word and `allowed` agrees with it.

The strategies are deliberately small: a handful of shapes, one to four
setpoints, bounded floats. The point is coverage of the *shape* of the input,
not of the real line, and the whole file has to stay inside the suite's budget.
"""
from __future__ import annotations

import os
import sys

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla.physical_manifest import VLAManifestError  # noqa: E402
from vla.vla_gate import (  # noqa: E402
    ARMED,
    CLAMPED,
    E_STOP,
    HUMAN_RESET,
    SOFT_STOP,
    STATE_INTERLOCK,
    VERDICT_CLAMPED,
    VERDICT_COMPLIANT,
    VERDICT_FORBIDDEN,
    LokahiVLAGate,
)

T0 = 1_000_000_000_000

KNOWN_VERDICTS = (VERDICT_COMPLIANT, VERDICT_CLAMPED, VERDICT_FORBIDDEN)
KNOWN_STATES = (ARMED, CLAMPED, SOFT_STOP, E_STOP, HUMAN_RESET)

# One timing block every generated section starts from. The gate budget is
# generous on purpose: these tests are about the checks, not about this machine's
# scheduling noise, and P4 configures an impossible budget explicitly.
TIMING = {
    "max_action_age_ms": 150.0,
    "watchdog_timeout_ms": 500.0,
    "control_period_ms": 20.0,
    "max_gate_eval_us": 10_000_000.0,
}

# Small and fast. `database=None` keeps hypothesis from writing `.hypothesis/`
# into the working tree; `deadline=None` keeps a loaded CI box from turning a
# slow example into a flaky failure.
FAST = settings(
    max_examples=30,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much],
)


def verified(_document):
    """A verifier that accepts: the gate's own refusal is what P2/P3 are about."""
    return True


# ---------------------------------------------------------------------------
# strategies
# ---------------------------------------------------------------------------

_axis = st.floats(min_value=-1.0, max_value=2.0, allow_nan=False, allow_infinity=False)
_half_extent = st.floats(min_value=0.05, max_value=0.4, allow_nan=False, allow_infinity=False)
_radius = st.floats(min_value=0.01, max_value=0.4, allow_nan=False, allow_infinity=False)
_height = st.floats(min_value=0.05, max_value=1.0, allow_nan=False, allow_infinity=False)


@st.composite
def aabb(draw):
    """A valid axis-aligned box: min < max on every axis, by construction."""
    centre = [draw(_axis) for _ in range(3)]
    half = [draw(_half_extent) for _ in range(3)]
    return [
        centre[0] - half[0], centre[1] - half[1], centre[2] - half[2],
        centre[0] + half[0], centre[1] + half[1], centre[2] + half[2],
    ]


@st.composite
def keep_out_shape(draw):
    """One of the four shapes the loader accepts (mesh is refused, audit F11)."""
    kind = draw(st.sampled_from(["circle", "sphere", "cylinder", "capsule"]))
    radius = draw(_radius)
    if kind == "circle":
        return {"kind": "circle", "centre": [draw(_axis), draw(_axis)], "radius": radius}
    if kind == "sphere":
        return {"kind": "sphere", "centre": [draw(_axis), draw(_axis), draw(_axis)],
                "radius": radius}
    if kind == "cylinder":
        return {"kind": "cylinder", "centre": [draw(_axis), draw(_axis), draw(_axis)],
                "radius": radius, "height": draw(_height)}
    return {"kind": "capsule", "start": [draw(_axis), draw(_axis), draw(_axis)],
            "end": [draw(_axis), draw(_axis), draw(_axis)], "radius": radius}


@st.composite
def silent_skip_case(draw):
    """One case for P1: a configured check and an input it cannot measure.

    The `expected` prefix is the named refusal the gate must emit. Each family
    configures exactly one check and supplies everything the others would need,
    so the refusal can only come from the check under test.
    """
    family = draw(st.sampled_from(["ee_pos", "joint_pos", "ee_quat", "wrench", "duration_ms"]))
    section: dict = dict(TIMING)
    envelope: dict = {}
    wrench = None
    unbounded = False
    chunk = [{"ee_pos": [0.5, 0.5, 0.5], "duration_ms": 20.0}]

    if family == "ee_pos":
        source = draw(st.sampled_from(["workspace_aabb", "keep_out_aabbs", "keep_out_shapes"]))
        if source == "workspace_aabb":
            section["workspace_aabb"] = draw(aabb())
        elif source == "keep_out_aabbs":
            section["keep_out_aabbs"] = draw(st.lists(aabb(), min_size=1, max_size=2))
        else:
            section["keep_out_shapes"] = draw(st.lists(keep_out_shape(), min_size=1, max_size=2))
        style = draw(st.sampled_from(["absent", "nan", "inf"]))
        if style == "absent":
            robot_state = {}
        elif style == "nan":
            robot_state = {"ee_pos": [float("nan"), 0.5, 0.5]}
        else:
            robot_state = {"ee_pos": [0.5, 0.5, float("inf")]}
        expected = "structural:robot_state_missing_ee_pos"

    elif family == "joint_pos":
        limits: dict = {}
        if draw(st.booleans()):
            limits["joint_limits"] = [[-1.0, 1.0]] * 6
        if draw(st.booleans()):
            limits["max_joint_vel_rad_s"] = 1.0
        if draw(st.booleans()):
            limits["max_joint_acc_rad_s2"] = 5.0
        if not limits:
            limits["joint_limits"] = [[-1.0, 1.0]] * 6
        section["kinematic_limits"] = limits
        robot_state = {"ee_pos": [0.5, 0.5, 0.5]}
        chunk = [{"ee_pos": [0.5, 0.5, 0.5], "joint_pos": [0.0] * 6, "duration_ms": 20.0}]
        unbounded = True
        expected = "structural:robot_state_missing_joint_pos"

    elif family == "ee_quat":
        section["kinematic_limits"] = {"max_rot_delta_rad": 0.1}
        robot_state = {"ee_pos": [0.5, 0.5, 0.5]}
        chunk = [{"ee_pos": [0.5, 0.5, 0.5], "ee_quat": [1.0, 0.0, 0.0, 0.0],
                  "duration_ms": 20.0}]
        unbounded = True
        expected = "structural:robot_state_missing_ee_quat"

    elif family == "wrench":
        if draw(st.booleans()):
            envelope["max_contact_force_n"] = draw(
                st.floats(min_value=1.0, max_value=200.0, allow_nan=False, allow_infinity=False)
            )
        if draw(st.booleans()):
            envelope["max_joint_torque_nm"] = draw(
                st.floats(min_value=1.0, max_value=200.0, allow_nan=False, allow_infinity=False)
            )
        if not envelope:
            envelope["max_contact_force_n"] = 10.0
        style = draw(st.sampled_from(["absent", "all_nan", "inf_force", "not_an_object"]))
        if style == "absent":
            wrench = None
        elif style == "all_nan":
            wrench = {"force_n": float("nan"), "torque_nm": float("nan")}
        elif style == "inf_force":
            wrench = {"force_n": float("inf")}
        else:
            wrench = "12N"
        robot_state = {"ee_pos": [0.5, 0.5, 0.5], "ee_quat": [1.0, 0.0, 0.0, 0.0],
                       "joint_pos": [0.0] * 6}
        unbounded = True
        expected = "wrench:wrench_unverifiable"

    else:  # duration_ms
        style = draw(st.sampled_from(
            ["missing", "nan", "inf", "negative", "zero", "not_a_number", "bool"]
        ))
        element = {"ee_pos": [0.5, 0.5, 0.5]}
        if style == "nan":
            element["duration_ms"] = float("nan")
        elif style == "inf":
            element["duration_ms"] = float("inf")
        elif style == "negative":
            element["duration_ms"] = -20.0
        elif style == "zero":
            element["duration_ms"] = 0.0
        elif style == "not_a_number":
            element["duration_ms"] = "20"
        elif style == "bool":
            element["duration_ms"] = True
        chunk = [element]
        robot_state = {"ee_pos": [0.5, 0.5, 0.5], "ee_quat": [1.0, 0.0, 0.0, 0.0],
                       "joint_pos": [0.0] * 6}
        unbounded = True
        expected = "structural:chunk[0]:duration_ms"

    return {
        "family": family,
        "section": section,
        "envelope": envelope,
        "robot_state": robot_state,
        "chunk": chunk,
        "wrench": wrench,
        "unbounded": unbounded,
        "expected": expected,
    }


@st.composite
def bounds_free_section(draw):
    """Timing keys plus non-geometric options only: nothing constrains space."""
    section: dict = dict(TIMING)
    if draw(st.booleans()):
        section["kinematic_limits"] = {"max_pos_delta_m": 0.1}
    if draw(st.booleans()):
        section["tool_radius_m"] = draw(
            st.floats(min_value=0.0, max_value=0.1, allow_nan=False, allow_infinity=False)
        )
    if draw(st.booleans()):
        section["policy_on_violation"] = {
            "stale_action": draw(st.sampled_from(["CLAMP", "SOFT_STOP", "E_STOP"]))
        }
    return section


@st.composite
def bounded_section(draw):
    """At least one geometric bound, so only the verifier can be the refusal."""
    section: dict = dict(TIMING)
    source = draw(st.sampled_from(["workspace_aabb", "keep_out_aabbs", "keep_out_shapes"]))
    if source == "workspace_aabb":
        section["workspace_aabb"] = draw(aabb())
    elif source == "keep_out_aabbs":
        section["keep_out_aabbs"] = draw(st.lists(aabb(), min_size=1, max_size=2))
    else:
        section["keep_out_shapes"] = draw(st.lists(keep_out_shape(), min_size=1, max_size=2))
    return section


@st.composite
def overrun_case(draw):
    """A step whose gate deadline is unmeetable, with a chunk that can clamp."""
    section: dict = dict(TIMING)
    section["max_gate_eval_us"] = 0.0001  # any elapsed time overruns it
    section["workspace_aabb"] = [0.0, 0.0, 0.0, 1.0, 1.0, 1.0]
    section["kinematic_limits"] = {
        "max_pos_delta_m": draw(
            st.floats(min_value=0.001, max_value=0.05, allow_nan=False, allow_infinity=False)
        )
    }
    section["clamp_strategy"] = "replan"
    section["replan_limits"] = {
        "max_acceleration_m_s2": draw(
            st.floats(min_value=0.5, max_value=5.0, allow_nan=False, allow_infinity=False)
        )
    }
    points = [
        [
            draw(st.floats(min_value=0.0, max_value=1.0, allow_nan=False, allow_infinity=False))
            for _ in range(3)
        ]
        for _ in range(draw(st.integers(min_value=1, max_value=5)))
    ]
    chunk = [
        {
            "ee_pos": point,
            "duration_ms": draw(
                st.floats(min_value=5.0, max_value=50.0, allow_nan=False, allow_infinity=False)
            ),
        }
        for point in points
    ]
    robot_state = {"ee_pos": [0.5, 0.5, 0.5], "ee_quat": [1.0, 0.0, 0.0, 0.0],
                   "joint_pos": [0.0, 0.0]}
    return {"section": section, "robot_state": robot_state, "chunk": chunk}


@st.composite
def arbitrary_step(draw):
    """A broad, valid-shaped manifest and step, for the vocabulary property."""
    section: dict = dict(TIMING)
    geometry = draw(st.sampled_from(["none", "workspace", "boxes", "shapes"]))
    if geometry == "workspace":
        section["workspace_aabb"] = draw(aabb())
    elif geometry == "boxes":
        section["keep_out_aabbs"] = draw(st.lists(aabb(), min_size=1, max_size=2))
    elif geometry == "shapes":
        section["keep_out_shapes"] = draw(st.lists(keep_out_shape(), min_size=1, max_size=2))

    limits: dict = {}
    if draw(st.booleans()):
        limits["max_pos_delta_m"] = draw(
            st.floats(min_value=0.01, max_value=0.5, allow_nan=False, allow_infinity=False)
        )
    if draw(st.booleans()):
        limits["max_rot_delta_rad"] = draw(
            st.floats(min_value=0.01, max_value=1.0, allow_nan=False, allow_infinity=False)
        )
    if draw(st.booleans()):
        limits["joint_limits"] = [[-1.5, 1.5]] * 6
    if draw(st.booleans()):
        limits["max_joint_vel_rad_s"] = draw(
            st.floats(min_value=0.1, max_value=10.0, allow_nan=False, allow_infinity=False)
        )
    if limits:
        section["kinematic_limits"] = limits
    section["tool_radius_m"] = draw(
        st.floats(min_value=0.0, max_value=0.1, allow_nan=False, allow_infinity=False)
    )
    strategy = draw(st.sampled_from(["truncate", "replan"]))
    section["clamp_strategy"] = strategy
    if strategy == "replan":
        section["replan_limits"] = {
            "max_acceleration_m_s2": draw(
                st.floats(min_value=0.1, max_value=5.0, allow_nan=False, allow_infinity=False)
            )
        }

    envelope: dict = {}
    if draw(st.booleans()):
        envelope["max_contact_force_n"] = draw(
            st.floats(min_value=1.0, max_value=200.0, allow_nan=False, allow_infinity=False)
        )
    if draw(st.booleans()):
        envelope["max_joint_torque_nm"] = draw(
            st.floats(min_value=1.0, max_value=200.0, allow_nan=False, allow_infinity=False)
        )

    robot_state: dict = {}
    if draw(st.booleans()):
        robot_state["ee_pos"] = [draw(_axis) for _ in range(3)]
    if draw(st.booleans()):
        robot_state["ee_quat"] = [1.0, 0.0, 0.0, 0.0]
    if draw(st.booleans()):
        robot_state["joint_pos"] = [0.0] * 6

    chunk = []
    for _ in range(draw(st.integers(min_value=1, max_value=4))):
        element = {
            "ee_pos": [draw(_axis) for _ in range(3)],
            "duration_ms": draw(
                st.floats(min_value=1.0, max_value=100.0, allow_nan=False, allow_infinity=False)
            ),
        }
        if draw(st.booleans()):
            element["ee_quat"] = [1.0, 0.0, 0.0, 0.0]
        if draw(st.booleans()):
            element["joint_pos"] = [0.0] * 6
        chunk.append(element)

    wrench = None
    if envelope and draw(st.booleans()):
        wrench = {
            "force_n": draw(
                st.floats(min_value=0.0, max_value=300.0, allow_nan=False, allow_infinity=False)
            ),
            "torque_nm": draw(
                st.floats(min_value=0.0, max_value=300.0, allow_nan=False, allow_infinity=False)
            ),
        }

    return {
        "section": section,
        "envelope": envelope,
        "robot_state": robot_state,
        "chunk": chunk,
        "wrench": wrench,
    }


def build_gate(section, envelope=None, *, unbounded=False):
    return LokahiVLAGate.from_manifest(
        {"node": "robot:test", "physical_envelope": envelope or {}, "physical_vla": section},
        verifier=verified,
        allow_unbounded_manifest=unbounded,
    )


# ---------------------------------------------------------------------------
# P1 — a configured check never silently skips
# ---------------------------------------------------------------------------

@given(silent_skip_case())
@FAST
def test_p1_a_configured_check_never_silently_skips(case):
    """The invariant every audit finding broke: an unmeasurable input is a refusal."""
    gate = build_gate(case["section"], case["envelope"], unbounded=case["unbounded"])
    result = gate.evaluate_step(T0, T0, case["robot_state"], case["chunk"], wrench=case["wrench"])
    assert result.verdict == VERDICT_FORBIDDEN, (case, result.verdict, result.violated_invariants)
    assert result.allowed is False, (case, result.violated_invariants)
    assert any(
        reason.startswith(case["expected"]) for reason in result.violated_invariants
    ), (case, result.violated_invariants)


# ---------------------------------------------------------------------------
# P2 / P3 — a gate cannot be built without a bound or without a verifier
# ---------------------------------------------------------------------------

@given(bounds_free_section())
@FAST
def test_p2_a_manifest_with_no_geometric_bound_cannot_construct_a_gate(section):
    with pytest.raises(VLAManifestError, match="no_bounds"):
        build_gate(section)


@given(bounded_section())
@FAST
def test_p3_a_manifest_with_no_verifier_cannot_construct_a_gate(section):
    document = {"node": "robot:test", "physical_vla": section}
    with pytest.raises(VLAManifestError, match="unverified_manifest"):
        LokahiVLAGate.from_manifest(document)


# ---------------------------------------------------------------------------
# P4 — an overrun always yields a hold, never a motion profile
# ---------------------------------------------------------------------------

@given(overrun_case())
@FAST
def test_p4_an_overrun_always_yields_a_hold_payload(case):
    gate = build_gate(case["section"])
    result = gate.evaluate_step(T0, T0, case["robot_state"], case["chunk"])
    assert any(
        "budget_exceeded" in reason for reason in result.violated_invariants
    ), (case, result.violated_invariants)
    assert result.verdict == VERDICT_FORBIDDEN, (case, result.verdict, result.violated_invariants)
    assert result.safe_action is not None, case
    assert result.safe_action["mode"] == "safe_mechanical_hold", result.safe_action
    # No motion payload survives: neither a replanned profile nor a clamped prefix.
    assert "stop_profile" not in result.safe_action, result.safe_action
    assert "actions" not in result.safe_action, result.safe_action


# ---------------------------------------------------------------------------
# P5 — the verdict vocabulary, and `allowed` agrees with it
# ---------------------------------------------------------------------------

@given(arbitrary_step())
@FAST
def test_p5_every_verdict_is_known_and_allowed_agrees(case):
    gate = build_gate(case["section"], case["envelope"], unbounded=True)
    result = gate.evaluate_step(T0, T0, case["robot_state"], case["chunk"], wrench=case["wrench"])

    assert result.verdict in KNOWN_VERDICTS, (case, result.verdict)
    assert result.allowed == (result.verdict in (VERDICT_COMPLIANT, VERDICT_CLAMPED)), (
        case, result.verdict, result.allowed,
    )
    assert result.state in KNOWN_STATES, (case, result.state)
    assert result.interlock == STATE_INTERLOCK.get(result.state, "safe_mechanical_hold")

    # The ledger projection cannot disagree with the gate's own answer.
    decision = result.to_decision()
    assert decision.allowed == result.allowed, (case, result.verdict, decision.verdict)
