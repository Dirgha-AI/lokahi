"""Rule 14 at the actuation boundary: silence is refusal, refusal is a safe hold.

The engine's Rule 14 (``docs/SPEC.md``) refuses when a steward approval window
expires without an affirmative response. This module applies the same rule to a
robot action chunk and supplies the deterministic fallback: a zero-velocity
deceleration profile that brings every joint to rest inside its acceleration
bound. Nothing here reads a clock or a random source.
"""
from __future__ import annotations

import math
from typing import Any, Mapping, Sequence

STEWARD_APPROVAL_TIMEOUT_MS = 45_000
DEFAULT_CONTROL_PERIOD_MS = 1000.0 / 30.0
DEFAULT_MAX_ACCEL_RAD_S2 = 8.0
DEFAULT_MAX_HOLD_STEPS = 60


def _finite(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(float(value))


def check_steward_approval(
    approval: Any,
    now_ns: int,
    *,
    timeout_ms: int = STEWARD_APPROVAL_TIMEOUT_MS,
) -> tuple[bool, str | None]:
    """Return ``(ok, reason)`` for a steward approval at ``now_ns``; fail closed."""
    if not isinstance(approval, Mapping):
        return False, "rule14:approval_missing"
    for key in ("approval_id", "operator"):
        value = approval.get(key)
        if not isinstance(value, str) or not value.strip():
            return False, "rule14:approval_invalid"
    issued, expires = approval.get("issued_ns"), approval.get("expires_ns")
    if isinstance(issued, bool) or isinstance(expires, bool) or not isinstance(issued, int) or not isinstance(expires, int):
        return False, "rule14:approval_invalid"
    if expires <= issued or (expires - issued) > int(timeout_ms) * 1_000_000:
        return False, "rule14:approval_window_exceeded"
    if now_ns < issued:
        return False, "rule14:approval_not_yet_valid"
    if now_ns >= expires:
        return False, "rule14:approval_expired"
    return True, None


def safe_hold_profile(
    joint_positions: Sequence[float],
    joint_velocities: Sequence[float],
    *,
    max_accel_rad_s2: float = DEFAULT_MAX_ACCEL_RAD_S2,
    control_period_ms: float = DEFAULT_CONTROL_PERIOD_MS,
    max_steps: int = DEFAULT_MAX_HOLD_STEPS,
) -> dict:
    """Zero-velocity deceleration: setpoints from the current state to rest.

    Velocity shrinks by at most ``max_accel * dt`` per step and positions are
    integrated from the decelerating velocity, so every setpoint is reachable
    inside the acceleration bound. ``zero_velocity`` is true only when the
    deceleration reached rest inside ``max_steps``; a truncated profile reports
    ``truncated: True``, ``zero_velocity: False`` and the remaining velocity.
    Deterministic: no clock, no randomness.
    """
    if not isinstance(joint_positions, Sequence) or not joint_positions or not all(_finite(v) for v in joint_positions):
        raise ValueError("joint_positions must be a non-empty list of finite numbers")
    if not isinstance(joint_velocities, Sequence) or len(joint_velocities) != len(joint_positions) or not all(_finite(v) for v in joint_velocities):
        raise ValueError("joint_velocities must match joint_positions and be finite")
    if not _finite(max_accel_rad_s2) or float(max_accel_rad_s2) <= 0.0:
        raise ValueError("max_accel_rad_s2 must be positive")
    if not _finite(control_period_ms) or float(control_period_ms) <= 0.0:
        raise ValueError("control_period_ms must be positive")
    if isinstance(max_steps, bool) or not isinstance(max_steps, int) or max_steps < 1:
        raise ValueError("max_steps must be a positive integer")
    dt = float(control_period_ms) / 1000.0
    max_dv = float(max_accel_rad_s2) * dt
    positions = [float(v) for v in joint_positions]
    velocities = [float(v) for v in joint_velocities]
    moved = any(abs(v) > 0.0 for v in velocities)
    setpoints: list[list[float]] = []
    steps = 0
    while any(abs(v) > 0.0 for v in velocities) and steps < max_steps:
        next_positions = []
        next_velocities = []
        for position, velocity in zip(positions, velocities):
            target = velocity - math.copysign(min(abs(velocity), max_dv), velocity)
            next_velocities.append(target)
            next_positions.append(position + 0.5 * (velocity + target) * dt)
        positions, velocities = next_positions, next_velocities
        setpoints.append([round(value, 12) for value in positions])
        steps += 1
    hold = [round(value, 12) for value in positions]
    if moved:
        setpoints.append(hold)
    else:
        setpoints = [hold]
    remaining = any(abs(v) > 0.0 for v in velocities)
    return {
        "setpoints": setpoints,
        "steps": len(setpoints),
        "final_velocity": [round(v, 12) for v in velocities],
        "zero_velocity": not remaining,
        "truncated": remaining,
        "control_period_ms": float(control_period_ms),
        "max_accel_rad_s2": float(max_accel_rad_s2),
    }
