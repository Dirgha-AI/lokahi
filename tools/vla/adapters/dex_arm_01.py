"""DEX ARM 01 27-DoF ACT action-chunk boundary.

Maps a LeRobot ACT chunk (``observation.state`` -> ``action``, 27 DoF, up to
100 steps at 30 Hz, in degrees per the dex-arm-01 convention) onto the existing
``LokahiVLAGate``: forward kinematics supplies the end-effector position for the
gate's geometry checks, joint limits and velocity/acceleration bounds are
expressed in radians, and a sub-millisecond WASM check screens the whole chunk
before the gate runs. High-risk chunks need a fresh steward approval (Rule 14,
45 s); a refusal returns a zero-velocity safe-hold profile.
"""
from __future__ import annotations

import math
from typing import Any, Callable, Mapping, Sequence

from ..rule14 import (
    DEFAULT_CONTROL_PERIOD_MS,
    DEFAULT_MAX_ACCEL_RAD_S2,
    STEWARD_APPROVAL_TIMEOUT_MS,
    check_steward_approval,
    safe_hold_profile,
)
from ..vla_gate import LokahiVLAGate
from ..wasm_gate import DEFAULT_MAX_GATE_EVAL_US, default_vla_check

ARM_JOINT_NAMES = ("J1", "J2", "J3", "J4", "J5", "J6", "J7")
HAND_JOINT_NAMES = (
    "index_abd", "index_mcp", "index_pip", "index_dip",
    "middle_abd", "middle_mcp", "middle_pip", "middle_dip",
    "ring_abd", "ring_mcp", "ring_pip", "ring_dip",
    "little_abd", "little_mcp", "little_pip", "little_dip",
    "thumb_abd", "thumb_cmc", "thumb_mcp", "thumb_ip",
)
JOINT_NAMES = ARM_JOINT_NAMES + HAND_JOINT_NAMES
DOF = 27
ACT_CHUNK_HORIZON = 100
ACT_CONTROL_HZ = 30.0
ACT_CONTROL_PERIOD_MS = 1000.0 / ACT_CONTROL_HZ

ARM_LIMITS_DEG = (
    (-180.0, 180.0), (-120.0, 120.0), (-170.0, 170.0), (-150.0, 150.0),
    (-170.0, 170.0), (-110.0, 110.0), (-180.0, 180.0),
)
HAND_LIMITS_DEG = (
    (-25.0, 25.0), (-10.0, 95.0), (0.0, 100.0), (0.0, 80.0),
    (-25.0, 25.0), (-10.0, 95.0), (0.0, 100.0), (0.0, 80.0),
    (-25.0, 25.0), (-10.0, 95.0), (0.0, 100.0), (0.0, 80.0),
    (-30.0, 30.0), (-10.0, 95.0), (0.0, 100.0), (0.0, 80.0),
    (-35.0, 40.0), (-20.0, 60.0), (-15.0, 80.0), (-10.0, 70.0),
)
JOINT_LIMITS_DEG = ARM_LIMITS_DEG + HAND_LIMITS_DEG
JOINT_LIMITS_RAD = tuple((math.radians(lo), math.radians(hi)) for lo, hi in JOINT_LIMITS_DEG)
ARM_AXES = ((0.0, 1.0, 0.0), (0.0, 0.0, 1.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0), (0.0, 1.0, 0.0), (0.0, 0.0, 1.0), (0.0, 1.0, 0.0))
ARM_OFFSETS_M = (0.08, 0.09, 0.12, 0.14, 0.11, 0.09, 0.07)
PALM_OFFSET_M = 0.06
ARM_REACH_M = sum(ARM_OFFSETS_M) + PALM_OFFSET_M
MAX_JOINT_VEL_RAD_S = 6.3
MAX_JOINT_ACC_RAD_S2 = 60.0
MAX_POS_DELTA_M = 0.08
MAX_DELTA_RAD = MAX_JOINT_VEL_RAD_S * (ACT_CONTROL_PERIOD_MS / 1000.0)
WORKSPACE_AABB = (-0.8, -0.8, -0.8, 0.8, 0.8, 0.8)
MAX_CONTACT_FORCE_N = 80.0
MAX_JOINT_TORQUE_NM = 120.0


def _matmul(a: list[list[float]], b: list[list[float]]) -> list[list[float]]:
    return [[sum(a[i][k] * b[k][j] for k in range(3)) for j in range(3)] for i in range(3)]


def _axis_rotation(axis: Sequence[float], angle: float) -> list[list[float]]:
    x, y, z = axis
    c, s, t = math.cos(angle), math.sin(angle), 1.0 - math.cos(angle)
    return [
        [t * x * x + c, t * x * y - s * z, t * x * z + s * y],
        [t * x * y + s * z, t * y * y + c, t * y * z - s * x],
        [t * x * z - s * y, t * y * z + s * x, t * z * z + c],
    ]


def forward_kinematics(joint_rad: Sequence[float]) -> list[float]:
    """Palm position (metres) for the seven arm joints in radians.

    Follows the dex-arm-01 MJCF chain: each link is translated along its parent
    +Y by the link offset, then rotated about the joint axis; the palm sits
    ``PALM_OFFSET_M`` further along the last link's +Y.
    """
    if len(joint_rad) < len(ARM_JOINT_NAMES):
        raise ValueError("forward_kinematics needs the seven arm joint angles")
    pos = [0.0, 0.0, 0.0]
    rot = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]]
    for index, axis in enumerate(ARM_AXES):
        offset = [rot[0][1] * ARM_OFFSETS_M[index], rot[1][1] * ARM_OFFSETS_M[index], rot[2][1] * ARM_OFFSETS_M[index]]
        pos = [pos[i] + offset[i] for i in range(3)]
        rot = _matmul(rot, _axis_rotation(axis, float(joint_rad[index])))
    palm = [rot[0][1] * PALM_OFFSET_M, rot[1][1] * PALM_OFFSET_M, rot[2][1] * PALM_OFFSET_M]
    return [pos[i] + palm[i] for i in range(3)]


def dex_arm_01_manifest() -> dict[str, Any]:
    """A verified-shape manifest for the 27-DoF DEX ARM 01 ACT boundary."""
    return {
        "node": "robot:dex-arm-01",
        "physical_envelope": {"max_contact_force_n": MAX_CONTACT_FORCE_N, "max_joint_torque_nm": MAX_JOINT_TORQUE_NM},
        "physical_vla": {
            "max_action_age_ms": ACT_CONTROL_PERIOD_MS * ACT_CHUNK_HORIZON + 300.0,
            "watchdog_timeout_ms": 500.0,
            "max_gate_eval_us": 400_000.0,
            "control_period_ms": ACT_CONTROL_PERIOD_MS,
            "workspace_aabb": list(WORKSPACE_AABB),
            "keep_out_aabbs": [],
            "kinematic_limits": {
                "max_pos_delta_m": MAX_POS_DELTA_M,
                "max_joint_vel_rad_s": MAX_JOINT_VEL_RAD_S,
                "max_joint_acc_rad_s2": MAX_JOINT_ACC_RAD_S2,
                "joint_limits": [[lo, hi] for lo, hi in JOINT_LIMITS_RAD],
            },
        },
    }


def _rows(chunk: Any) -> list[list[float]]:
    value = chunk.tolist() if callable(getattr(chunk, "tolist", None)) else chunk
    if not isinstance(value, (list, tuple)) or not value:
        raise ValueError("action chunk must be a non-empty list of rows")
    rows = list(value)
    if len(rows) == 1 and isinstance(rows[0], (list, tuple)) and rows[0] and isinstance(rows[0][0], (list, tuple)):
        rows = list(rows[0])
    out: list[list[float]] = []
    for index, row in enumerate(rows):
        values = row.tolist() if callable(getattr(row, "tolist", None)) else row
        if not isinstance(values, (list, tuple)) or len(values) != DOF:
            raise ValueError(f"chunk[{index}] must have {DOF} values")
        out.append([float(v) for v in values])
    return out


def _vector(values: Any, label: str) -> list[float]:
    raw = values.tolist() if callable(getattr(values, "tolist", None)) else values
    if not isinstance(raw, (list, tuple)) or len(raw) != DOF:
        raise ValueError(f"{label} must have {DOF} values")
    return [float(v) for v in raw]


class DexArmActBoundary:
    """Gate for 27-DoF ACT chunks; fail closed on WASM, Rule 14 and gate refusals."""

    def __init__(
        self,
        gate: LokahiVLAGate,
        *,
        wasm_check: Callable[..., dict] | None = None,
        max_gate_eval_us: float = DEFAULT_MAX_GATE_EVAL_US,
        control_period_ms: float = ACT_CONTROL_PERIOD_MS,
        steward_timeout_ms: int = STEWARD_APPROVAL_TIMEOUT_MS,
        max_accel_rad_s2: float = DEFAULT_MAX_ACCEL_RAD_S2,
    ) -> None:
        self.gate = gate
        self.wasm_check = wasm_check
        self.max_gate_eval_us = float(max_gate_eval_us)
        self.control_period_ms = float(control_period_ms)
        self.steward_timeout_ms = int(steward_timeout_ms)
        self.max_accel_rad_s2 = float(max_accel_rad_s2)

    @classmethod
    def from_manifest(cls, manifest: Mapping[str, Any], *, verifier: Any = None, allow_unverified_manifest: bool = False, **kwargs: Any) -> "DexArmActBoundary":
        gate = LokahiVLAGate.from_manifest(manifest, verifier=verifier, allow_unverified_manifest=allow_unverified_manifest)
        return cls(gate, **kwargs)

    def _wasm(self, state: list[float], chunk: list[list[float]], max_delta_rad: float) -> dict:
        checker = self.wasm_check or default_vla_check
        return checker(state, chunk, JOINT_LIMITS_RAD, max_delta_rad, max_gate_eval_us=self.max_gate_eval_us)

    def evaluate(
        self,
        action_chunk_deg: Any,
        observation_state_deg: Any,
        *,
        obs_ts_ns: int,
        now_ts_ns: int,
        wrench: Mapping[str, Any] | None = None,
        high_risk: bool = False,
        approval: Mapping[str, Any] | None = None,
        joint_velocities_deg_s: Sequence[float] | None = None,
        control_period_ms: float | None = None,
    ) -> dict[str, Any]:
        duration_ms = float(control_period_ms if control_period_ms is not None else self.control_period_ms)
        state_deg = _vector(observation_state_deg, "observation.state")
        chunk_deg = _rows(action_chunk_deg)
        state_rad = [math.radians(v) for v in state_deg]
        chunk_rad = [[math.radians(v) for v in row] for row in chunk_deg]
        velocities = [math.radians(v) for v in joint_velocities_deg_s] if joint_velocities_deg_s is not None else [0.0] * DOF
        hold_state = [v if math.isfinite(v) else 0.0 for v in state_rad]
        hold_velocities = [v if math.isfinite(v) else 0.0 for v in velocities]

        def refused(reasons: list[str], wasm: dict, rule14: dict | None = None) -> dict[str, Any]:
            return {
                "verdict": "FORBIDDEN",
                "state": "SOFT_STOP",
                "allowed_rows_deg": [],
                "gate_result": None,
                "wasm": wasm,
                "rule14": rule14,
                "safe_hold": safe_hold_profile(hold_state, hold_velocities, max_accel_rad_s2=self.max_accel_rad_s2, control_period_ms=duration_ms),
                "reasons": reasons,
            }

        wasm = self._wasm(state_rad, chunk_rad, MAX_JOINT_VEL_RAD_S * (duration_ms / 1000.0))
        if not wasm.get("available") or wasm.get("verdict") != "ALLOW":
            reasons = [f"wasm:{reason}" for reason in (wasm.get("reasons") or ["unavailable"])]
            return refused(reasons, wasm)

        rule14: dict | None = None
        if high_risk:
            ok, reason = check_steward_approval(approval, int(now_ts_ns), timeout_ms=self.steward_timeout_ms)
            rule14 = {"required": True, "ok": ok, "reason": reason}
            if not ok:
                return refused([reason or "rule14:approval_missing"], wasm, rule14)

        elements = [
            {"ee_pos": forward_kinematics(row[: len(ARM_JOINT_NAMES)]), "joint_pos": row, "duration_ms": duration_ms}
            for row in chunk_rad
        ]
        robot_state = {"ee_pos": forward_kinematics(state_rad[: len(ARM_JOINT_NAMES)]), "joint_pos": state_rad}
        result = self.gate.evaluate_step(
            obs_ts_ns=int(obs_ts_ns),
            now_ts_ns=int(now_ts_ns),
            robot_state=robot_state,
            action_chunk=elements,
            wrench=wrench,
            source="dex_arm_01_act",
        )
        if result.verdict == "COMPLIANT":
            allowed = chunk_deg
        elif result.allowed and result.clamped_from_index is not None:
            allowed = chunk_deg[: int(result.clamped_from_index)]
        else:
            allowed = []
        safe_hold = None
        if result.verdict != "COMPLIANT":
            safe_hold = safe_hold_profile(hold_state, hold_velocities, max_accel_rad_s2=self.max_accel_rad_s2, control_period_ms=duration_ms)
        return {
            "verdict": result.verdict,
            "state": result.state,
            "allowed_rows_deg": allowed,
            "gate_result": result,
            "wasm": wasm,
            "rule14": rule14,
            "safe_hold": safe_hold,
            "reasons": list(result.violated_invariants),
        }
