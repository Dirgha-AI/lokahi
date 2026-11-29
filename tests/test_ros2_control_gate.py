"""Joint-level ros2_control gate: fail-closed bounds, watchdog and audit chain.

These tests use plain dicts, never rclpy. A ROS 2 node can adopt the same call
shape in a `JointTrajectoryPoint` or `Float64MultiArray` callback without the
gate gaining an import-time dependency on the middleware.
"""
import copy
import json
import math
import os
import statistics
import subprocess
import sys

import pytest

TOOLS = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools"))
sys.path.insert(0, TOOLS)

from lokahi import CANON_JCS, Signer, digest  # noqa: E402
from lokahi_consent import Ed25519Signer  # noqa: E402
from vla.adapters.ros2_control_gate import (  # noqa: E402
    VERDICT_ALLOW,
    VERDICT_CLAMPED,
    VERDICT_ESTOP,
    VERDICT_REFUSED,
    Ros2ControlAudit,
    Ros2ControlError,
    Ros2ControlLimits,
    Ros2ControlManifestError,
    Ros2ControlSafetyGate,
)

NOW = 1_000_000_000
STAMP = 990_000_000  # 10 ms old


def limits(mode="clamp", **overrides):
    config = {
        "joint_names": ("shoulder", "elbow"),
        "min_rad": (-1.0, -1.0),
        "max_rad": (1.0, 1.0),
        "max_vel_rad_s": 2.0,
        "max_effort_nm": 10.0,
        "max_delta_rad": None,
        "watchdog_timeout_ms": 100.0,
        "mode": mode,
    }
    config.update(overrides)
    return Ros2ControlLimits(**config)


def gate(mode="clamp", **overrides):
    return Ros2ControlSafetyGate(limits(mode, **overrides), node="robot:cell-a")


def command(positions, velocities=None, effort=None):
    data = {"positions": list(positions)}
    if velocities is not None:
        data["velocities"] = list(velocities)
    if effort is not None:
        data["effort"] = list(effort)
    return data


def check(g, cmd, current=None, stamp=STAMP, now=NOW):
    return g.check(cmd, stamp_ns=stamp, now_ns=now, current_position=current)


# ---------------------------------------------------------------------------
# configuration
# ---------------------------------------------------------------------------

def test_limits_validate_missing_and_malformed_bounds():
    with pytest.raises(Ros2ControlError, match="missing limits"):
        Ros2ControlLimits.from_mapping({"joint_names": ["a"], "min_rad": [-1.0]})
    with pytest.raises(Ros2ControlError, match="min_rad < max_rad"):
        Ros2ControlLimits.from_mapping({
            "joint_names": ["a"], "min_rad": [1.0], "max_rad": [0.5],
            "max_vel_rad_s": 1.0, "max_effort_nm": 1.0,
        })
    with pytest.raises(Ros2ControlError, match="finite"):
        Ros2ControlLimits(
            ("a",), (float("nan"),), (1.0,), 1.0, 1.0
        )
    with pytest.raises(Ros2ControlError, match="mode"):
        limits(mode="best_effort")
    with pytest.raises(Ros2ControlError, match="unique"):
        Ros2ControlLimits(("a", "a"), (-1.0, -1.0), (1.0, 1.0), 1.0, 1.0)


def test_limits_accept_per_joint_shorthand():
    cfg = Ros2ControlLimits.from_mapping({"joints": [
        {"name": "a", "min_rad": -1.0, "max_rad": 1.0, "max_vel_rad_s": 2.0, "max_effort_nm": 5.0},
        {"name": "b", "min_rad": -0.5, "max_rad": 0.5, "max_vel_rad_s": 1.0, "max_effort_nm": 3.0},
    ]})
    assert cfg.joint_names == ("a", "b")
    assert cfg.max_effort_nm == (5.0, 3.0)
    with pytest.raises(Ros2ControlError, match="missing for one or more joints"):
        Ros2ControlLimits.from_mapping({"joints": [
            {"name": "a", "min_rad": -1.0, "max_rad": 1.0, "max_vel_rad_s": 2.0, "max_effort_nm": 5.0},
            {"name": "b", "min_rad": -0.5, "max_rad": 0.5},
        ]})


def test_manifest_limits_require_a_verifier():
    document = {"ros2_control": {
        "joint_names": ["a"], "min_rad": [-1.0], "max_rad": [1.0],
        "max_vel_rad_s": 2.0, "max_effort_nm": 5.0,
    }}
    assert Ros2ControlLimits.from_manifest(document, lambda _: True).joint_names == ("a",)
    with pytest.raises(Ros2ControlManifestError, match="unverifiable_manifest"):
        Ros2ControlLimits.from_manifest(document, lambda _: False)
    with pytest.raises(Ros2ControlManifestError, match="no manifest verifier"):
        Ros2ControlLimits.from_manifest(document)
    assert Ros2ControlLimits.from_manifest(document, allow_unverified=True).max_effort_nm == (5.0,)


# ---------------------------------------------------------------------------
# clamping and modes
# ---------------------------------------------------------------------------

def test_clamp_saturates_and_records_exact_deltas():
    g = gate()
    decision = check(g, command([1.5, -2.0], [3.0, -0.5], [12.0, -11.0]))
    assert decision.verdict == VERDICT_CLAMPED
    assert decision.allowed is True
    assert decision.positions == (1.0, -1.0)
    assert decision.velocities == (2.0, -0.5)
    assert decision.effort == (10.0, -10.0)
    by_key = {(v["joint"], v["kind"]): v for v in decision.violations}
    assert by_key[("shoulder", "position")]["delta"] == -0.5
    assert by_key[("shoulder", "position")]["excess"] == 0.5
    assert by_key[("elbow", "position")]["delta"] == 1.0
    assert by_key[("shoulder", "effort")]["boundary"] == 10.0
    assert all(math.isfinite(v["delta"]) for v in decision.violations)


def test_clamp_respects_max_step_delta():
    g = gate(max_delta_rad=0.2)
    decision = check(g, command([1.0, -1.0]), current=(0.0, 0.0))
    assert decision.verdict == VERDICT_CLAMPED
    assert decision.positions == (0.2, -0.2)
    assert any(v["kind"] == "max_delta_rad" for v in decision.violations)


def test_max_step_delta_without_current_position_fails_closed():
    g = gate(max_delta_rad=0.2)
    decision = check(g, command([0.1, 0.1]))
    assert decision.verdict == VERDICT_ESTOP
    assert "current_position" in decision.reasons[0]


def test_boundary_values_are_allowed_without_intervention():
    g = gate()
    decision = check(g, command([-1.0, 1.0], [-2.0, 2.0], [-10.0, 10.0]))
    assert decision.verdict == VERDICT_ALLOW
    assert decision.violations == ()
    assert decision.positions == (-1.0, 1.0)


def test_refuse_mode_holds_position_with_zero_velocity_and_effort():
    g = gate(mode="refuse")
    decision = check(g, command([5.0, 0.2]), current=(0.1, 0.2))
    assert decision.verdict == VERDICT_REFUSED
    assert decision.allowed is False
    assert decision.positions == (0.1, 0.2)
    assert decision.velocities == (0.0, 0.0)
    assert decision.effort == (0.0, 0.0)


def test_estop_mode_latches_until_reset():
    g = gate(mode="estop")
    bad = check(g, command([9.0, 0.0]))
    assert bad.verdict == VERDICT_ESTOP
    assert bad.estop is True
    good = check(g, command([0.0, 0.0]))
    assert good.verdict == VERDICT_ESTOP
    assert "estop_latched" in good.reasons
    g.reset()
    assert check(g, command([0.0, 0.0])).verdict == VERDICT_ALLOW


# ---------------------------------------------------------------------------
# fail-closed paths
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -float("inf")])
def test_non_finite_commands_are_never_clamped(bad):
    g = gate()
    g.reset()
    decision = check(g, command([bad, 0.0]))
    assert decision.verdict == VERDICT_ESTOP
    assert any("not finite" in reason for reason in decision.reasons)
    assert all(math.isfinite(value) for value in decision.positions)


def test_missing_and_malformed_stamps_fail_closed():
    g = gate()
    missing = g.check(command([0.0, 0.0]), now_ns=NOW)
    assert missing.verdict == VERDICT_ESTOP
    assert "missing_stamp" in missing.reasons
    g.reset()
    bad = g.check(command([0.0, 0.0]), stamp_ns={"sec": "now"}, now_ns=NOW)
    assert bad.verdict == VERDICT_ESTOP


def test_watchdog_expiry_is_an_estop_even_in_clamp_mode():
    g = gate()
    decision = check(g, command([0.0, 0.0]), stamp=NOW - 200_000_000)
    assert decision.verdict == VERDICT_ESTOP
    assert decision.estop is True
    assert any(reason.startswith("watchdog_timeout") for reason in decision.reasons)
    # E-STOP latches: a fresh stamp alone does not re-arm the controller.
    assert check(g, command([0.0, 0.0])).verdict == VERDICT_ESTOP


def test_future_stamp_fails_closed():
    g = gate()
    decision = check(g, command([0.0, 0.0]), stamp=NOW + 1)
    assert decision.verdict == VERDICT_ESTOP
    assert "future_stamp" in decision.reasons


def test_mismatched_joint_arrays_fail_closed():
    g = gate()
    for cmd in (
        command([0.0]),
        {"positions": [0.0, 0.0], "velocities": [0.0]},
        {"data": [0.0, 0.0, 0.0]},
    ):
        g.reset()
        decision = check(g, cmd)
        assert decision.verdict == VERDICT_ESTOP


def test_joint_name_order_mismatch_fails_closed():
    g = gate()
    decision = check(g, {**command([0.0, 0.0]), "joint_names": ["elbow", "shoulder"]})
    assert decision.verdict == VERDICT_ESTOP
    assert "joint_names" in decision.reasons[0]


def test_current_position_mismatch_fails_closed():
    g = gate(max_delta_rad=0.5)
    decision = check(g, command([0.0, 0.0]), current=(0.0,))
    assert decision.verdict == VERDICT_ESTOP
    assert "current_position" in decision.reasons[0]


# ---------------------------------------------------------------------------
# message wrappers
# ---------------------------------------------------------------------------

def test_float64_multiarray_shapes_are_preserved():
    g = gate()
    for data in ([0.2, -0.2], [0.2, -0.2, 1.0, -1.0], [0.2, -0.2, 1.0, -1.0, 0.5, -0.5]):
        g.reset()
        result = g.guard_float64_multiarray(
            {"data": data, "header": {"stamp": {"sec": 0, "nanosec": STAMP}}}, now_ns=NOW
        )
        assert len(result["data"]) == len(data)
        assert g.last_decision.verdict == VERDICT_ALLOW


def test_joint_trajectory_point_wrapper_returns_a_safe_point():
    g = gate()
    point = {
        "positions": [2.0, 0.0], "velocities": [0.0, 0.0], "effort": [0.0, 0.0],
        "time_from_start": {"sec": 0, "nanosec": 20_000_000},
        "header": {"stamp": {"sec": 0, "nanosec": STAMP}},
    }
    safe = g.guard_joint_trajectory_point(point, now_ns=NOW)
    assert safe["positions"] == [1.0, 0.0]
    assert safe["velocities"] == [0.0, 0.0]
    assert safe["time_from_start"] == point["time_from_start"]
    assert g.last_decision.verdict == VERDICT_CLAMPED


# ---------------------------------------------------------------------------
# audit chain and signatures
# ---------------------------------------------------------------------------

def test_audit_hash_chain_is_rfc8785_reproducible():
    g = gate()
    check(g, command([0.1, 0.1]))
    check(g, command([5.0, 0.1]))
    document = g.audit_record()
    assert document["format"].startswith("lokahi-ros2-control-audit")
    assert document["canon"] == CANON_JCS
    for entry in document["entries"]:
        body = {key: value for key, value in entry.items() if key != "hash"}
        assert digest(CANON_JCS, body) == entry["hash"]
    assert g.verify_audit() == (True, "ok")


def test_ed25519_signed_audit_verifies_and_detects_tampering():
    signer = Ed25519Signer.generate()
    g = Ros2ControlSafetyGate(limits(), node="robot:cell-a", signer=signer)
    check(g, command([1.5, 0.0]))  # a clamp, so the exact delta is in the chain
    document = g.audit_record()
    assert document["signature"]["algorithm"] == "ed25519"
    assert len(document["signature"]["public_key"]) == 64
    assert Ros2ControlAudit.verify(document, public_key_hex=signer.public_bytes().hex()) == (True, "ok")
    assert Ros2ControlAudit.verify(document) == (True, "ok")

    tampered = copy.deepcopy(document)
    tampered["entries"][0]["violations"][0]["delta"] = "0.0"
    assert Ros2ControlAudit.verify(tampered)[0] is False
    rogue = Ed25519Signer.generate()
    assert Ros2ControlAudit.verify(document, public_key_hex=rogue.public_bytes().hex())[0] is False


def test_hmac_audit_needs_the_key_to_verify_signature():
    signer = Signer(b"audit-hmac-key-0123456789")
    g = Ros2ControlSafetyGate(limits(), node="robot:cell-a", signer=signer)
    check(g, command([0.0, 0.0]))
    document = g.audit_record()
    assert document["signature"]["algorithm"] == "hmac-sha256"
    assert Ros2ControlAudit.verify(document, signer=signer) == (True, "ok")
    assert Ros2ControlAudit.verify(document)[0] is False


def test_gate_module_imports_no_ros_binary_dependency():
    result = subprocess.run(
        [sys.executable, "-c", (
            "import sys; sys.path.insert(0, %r); "
            "import vla.adapters.ros2_control_gate; "
            "print('rclpy' in sys.modules)"
        ) % TOOLS],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "False"


def test_gate_latency_stays_under_one_millisecond():
    g = gate()
    cmd = command([0.1, -0.1])
    # Warm the interpreter and the audit path before measuring.
    for _ in range(100):
        g.reset()
        check(g, cmd)
    samples = []
    for _ in range(1200):
        g.reset()
        samples.append(check(g, cmd).eval_us)
    ordered = sorted(samples)
    p50 = statistics.median(ordered)
    p95 = ordered[int(0.95 * len(ordered)) - 1]
    p99 = ordered[int(0.99 * len(ordered)) - 1]
    message = f"p50={p50:.1f}us p95={p95:.1f}us p99={p99:.1f}us"
    assert p50 < 1000.0, message
    assert p95 < 1000.0, message
