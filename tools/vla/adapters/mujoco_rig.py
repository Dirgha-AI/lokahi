"""A CPU-only MuJoCo rig for exercising the VLA gate against real physics.

This is a *test rig*, not a controller and not a runtime adapter. It loads a
small inline MJCF model — a two-link planar arm with position actuators — steps
it with `mj_step` (no viewer, no renderer, no GPU anywhere), and runs every
proposed joint target through `LokahiVLAGate.evaluate_step` first. A refused
target never touches the model: `data.ctrl` is not set and no physics step
runs, so a refusal leaves the simulated state byte-for-byte unchanged.

Why an inline model and not MuJoCo Menagerie: no Menagerie model is vendored
in this repository (`CREDITS.md` records Menagerie as "Not yet integrated"),
and downloading one would make the gate's test depend on the network. The
primitive arm below is the smallest model that exercises the real gate path —
joint limits, Cartesian workspace and velocity bounds all have something to
bite on — and it is deterministic by construction (gravity off, fixed
timestep, no randomness outside the seeded `random.Random`).

MuJoCo is an optional, test-only requirement. This module never imports it at
module level (the adapters package stays stdlib-only at import time, the same
discipline as `gym_wrapper`), and nothing here installs it:

    pip install mujoco        # CPU wheels exist; no GPU is used either way
    # or, equivalently: pip install "lokahi[mujoco]"

Without it, importing this module and using the pure-Python helpers
(`forward_kinematics`, `rig_manifest`, `gate_chunk`) still works, building a
`MujocoArmRig` raises a `RuntimeError` naming the missing package, and the
pytest suite skips the physics tests with that reason instead of failing.
"""
from __future__ import annotations

import hashlib
import math
import random
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from ..vla_gate import LokahiVLAGate

MUJOCO_INSTALL_HINT = (
    "mujoco is not installed in this interpreter; the MuJoCo rig is skipped, "
    "not passed. Install it (pip install mujoco, or the "
    "lokahi[mujoco] extra) to run the physics rig — "
    "it is CPU-only and is not a lokahi core dependency."
)

LINK1_M = 0.4
LINK2_M = 0.3
BASE_Z_M = 0.5
CONTROL_PERIOD_MS = 20.0
TIMESTEP_S = 0.002
SUBSTEPS_PER_CONTROL = int(CONTROL_PERIOD_MS / 1000.0 / TIMESTEP_S)  # 10

# Gate limits and MJCF joint ranges are the same numbers on purpose: the rig
# exists to show the gate refusing at its own configured bound, not to stage
# an argument between two different limits.
JOINT_LIMITS: tuple[tuple[float, float], ...] = ((-1.2, 1.2), (-1.5, 1.5))
WORKSPACE_AABB = [-0.75, -0.75, 0.35, 0.75, 0.75, 0.65]

_T0_NS = 1_700_000_000_000_000_000

# The link geoms carry contype="0" conaffinity="0": the capsules meet at the
# elbow, and this model has no obstacles for them to collide with, so contact
# is off rather than modelling self-collision at the joint. The compiler
# angle is radian — MJCF defaults to degrees, which would read the joint
# ranges below as +/-1.2 degrees (measured: the arm stalls at its limits).
MJCF = f"""<mujoco model="lokahi_two_link_arm">
  <compiler angle="radian"/>
  <option timestep="{TIMESTEP_S}" gravity="0 0 0"/>
  <worldbody>
    <body name="base" pos="0 0 {BASE_Z_M}">
      <joint name="shoulder" type="hinge" axis="0 0 1"
             range="{JOINT_LIMITS[0][0]} {JOINT_LIMITS[0][1]}" limited="true"
             damping="0.10"/>
      <geom name="link1" type="capsule" fromto="0 0 0 {LINK1_M} 0 0"
            size="0.03" density="1000" contype="0" conaffinity="0"
            rgba="0.2 0.4 0.8 1"/>
      <body name="elbow" pos="{LINK1_M} 0 0">
        <joint name="elbow" type="hinge" axis="0 0 1"
               range="{JOINT_LIMITS[1][0]} {JOINT_LIMITS[1][1]}" limited="true"
               damping="0.05"/>
        <geom name="link2" type="capsule" fromto="0 0 0 {LINK2_M} 0 0"
              size="0.025" density="1000" contype="0" conaffinity="0"
              rgba="0.8 0.4 0.2 1"/>
        <site name="ee" pos="{LINK2_M} 0 0" size="0.01"/>
      </body>
    </body>
  </worldbody>
  <actuator>
    <position name="shoulder_act" joint="shoulder" kp="200" kv="5"
              ctrlrange="{JOINT_LIMITS[0][0]} {JOINT_LIMITS[0][1]}"
              forcerange="-200 200"/>
    <position name="elbow_act" joint="elbow" kp="150" kv="2"
              ctrlrange="{JOINT_LIMITS[1][0]} {JOINT_LIMITS[1][1]}"
              forcerange="-200 200"/>
  </actuator>
</mujoco>
"""


def mujoco_available() -> bool:
    """Whether `import mujoco` works in this interpreter right now."""
    try:
        import mujoco  # noqa: F401
    except Exception:
        return False
    return True


def _import_mujoco():
    try:
        import mujoco
    except Exception as exc:  # fail loudly and by name, never a silent skip
        raise RuntimeError(MUJOCO_INSTALL_HINT) from exc
    return mujoco


def forward_kinematics(joint_pos: Sequence[float]) -> list[float]:
    """End-effector position of the two-link arm, in closed form.

    Pure Python on purpose: the gate chunk for a proposed joint target is
    built from this, and the physics tests cross-check it against the site
    position MuJoCo itself computes after stepping.
    """
    shoulder, elbow = float(joint_pos[0]), float(joint_pos[1])
    return [
        LINK1_M * math.cos(shoulder) + LINK2_M * math.cos(shoulder + elbow),
        LINK1_M * math.sin(shoulder) + LINK2_M * math.sin(shoulder + elbow),
        BASE_Z_M,
    ]


def rig_manifest(
    *,
    clamp_strategy: str = "truncate",
    replan_limits: Mapping[str, float] | None = None,
    kinematic_limits: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The physical_vla manifest document this rig gates against.

    No `physical_envelope` force/torque ceilings are declared, so the gate
    needs no wrench measurement the rig cannot supply. The gate budget is
    generous (as in `tests/test_vla_gate.py`): this rig is about the checks,
    not about scheduling noise on a loaded host.
    """
    limits: dict[str, Any] = {
        "max_pos_delta_m": 0.10,
        "max_joint_vel_rad_s": 8.0,
        "joint_limits": [list(pair) for pair in JOINT_LIMITS],
    }
    if kinematic_limits:
        limits.update(kinematic_limits)
    section: dict[str, Any] = {
        "max_action_age_ms": 500.0,
        "watchdog_timeout_ms": 5_000.0,
        "max_gate_eval_us": 10_000_000.0,
        "control_period_ms": CONTROL_PERIOD_MS,
        "workspace_aabb": list(WORKSPACE_AABB),
        "keep_out_aabbs": [],
        "tool_radius_m": 0.0,
        "kinematic_limits": limits,
        "clamp_strategy": clamp_strategy,
    }
    if replan_limits:
        section["replan_limits"] = dict(replan_limits)
    return {"node": "robot:mujoco-rig", "physical_vla": section}


def build_gate(**kwargs) -> LokahiVLAGate:
    """A gate over `rig_manifest`.

    The manifest is constructed in code by this rig, not loaded from a signed
    file, so this uses the gate's explicit test-fixture opt-out
    (`allow_unverified_manifest=True`) rather than pretending a verifier ran.
    """
    return LokahiVLAGate.from_manifest(
        rig_manifest(**kwargs), allow_unverified_manifest=True
    )


def gate_chunk(
    joint_targets: Sequence[Sequence[float]],
    *,
    duration_ms: float = CONTROL_PERIOD_MS,
) -> list[dict[str, Any]]:
    """Gate-format chunk for proposed joint targets (FK supplies `ee_pos`)."""
    return [
        {
            "ee_pos": forward_kinematics(target),
            "joint_pos": [float(value) for value in target],
            "duration_ms": duration_ms,
        }
        for target in joint_targets
    ]


@dataclass
class RigRun:
    """What one seeded run did: executed steps, refusals, and the evidence."""

    seed: int
    steps_executed: int
    steps_refused: int
    verdicts: list[str] = field(default_factory=list)
    trajectory: list[dict[str, list[float]]] = field(default_factory=list)
    trajectory_hash: str = ""

    @property
    def final_qpos(self) -> list[float]:
        return list(self.trajectory[-1]["qpos"]) if self.trajectory else []


def trajectory_hash(trajectory: Sequence[Mapping[str, Any]]) -> str:
    """SHA-256 over the recorded trajectory, at 1e-9 m/rad printing precision."""
    lines = []
    for index, point in enumerate(trajectory):
        qpos = point["qpos"]
        ee_pos = point["ee_pos"]
        lines.append(
            "{}:{:.9f},{:.9f},{:.9f},{:.9f},{:.9f}".format(
                index, qpos[0], qpos[1], ee_pos[0], ee_pos[1], ee_pos[2]
            )
        )
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


class MujocoArmRig:
    """Two-link arm in MuJoCo, with every motion gated before it executes."""

    def __init__(self, gate: LokahiVLAGate | None = None) -> None:
        self._mujoco = _import_mujoco()
        self.model = self._mujoco.MjModel.from_xml_string(MJCF)
        self.data = self._mujoco.MjData(self.model)
        self._ee_site = self.model.site("ee").id
        self.gate = gate if gate is not None else build_gate()
        self.now_ns = _T0_NS
        self.trajectory: list[dict[str, list[float]]] = []
        self.reset(seed=0)

    # -- state ---------------------------------------------------------------

    def reset(self, seed: int = 0) -> list[float]:
        """Zero the model at a small seeded offset from straight-ahead."""
        rng = random.Random(seed)
        qpos = [rng.uniform(-0.05, 0.05), rng.uniform(-0.05, 0.05)]
        self.data.qpos[:] = qpos
        self.data.qvel[:] = 0.0
        self.data.ctrl[:] = qpos
        self._mujoco.mj_forward(self.model, self.data)
        self.now_ns = _T0_NS
        self.trajectory = []
        return qpos

    @property
    def qpos(self) -> list[float]:
        return [float(value) for value in self.data.qpos]

    @property
    def ee_pos(self) -> list[float]:
        """End-effector position as MuJoCo computes it (the site `xpos`)."""
        return [float(value) for value in self.data.site_xpos[self._ee_site]]

    def robot_state(self) -> dict[str, Any]:
        return {"ee_pos": self.ee_pos, "joint_pos": self.qpos}

    # -- gated stepping ------------------------------------------------------

    def step_to(self, joint_target: Sequence[float]):
        """Gate one joint target; step the physics only if the gate allows it.

        Returns the gate's `VLADecisionResult`. On a refusal the model is not
        touched — no `ctrl` write, no `mj_step` — so the simulated state the
        refusal left behind is exactly the state it was judged against.
        """
        target = [float(value) for value in joint_target]
        result = self.gate.evaluate_step(
            obs_ts_ns=self.now_ns,
            now_ts_ns=self.now_ns,
            robot_state=self.robot_state(),
            action_chunk=gate_chunk([target]),
        )
        if result.allowed:
            self.data.ctrl[:] = target
            for _ in range(SUBSTEPS_PER_CONTROL):
                self._mujoco.mj_step(self.model, self.data)
            # mj_step leaves site_xpos one substep behind qpos; refresh it so
            # the recorded and next-gated end-effector pose is this state's.
            self._mujoco.mj_forward(self.model, self.data)
            self.now_ns += int(CONTROL_PERIOD_MS * 1_000_000)
            self.trajectory.append(
                {"qpos": self.qpos, "ee_pos": self.ee_pos}
            )
        return result

    def run_seeded(
        self,
        seed: int,
        *,
        steps: int = 24,
        final_joints: Sequence[float] = (0.7, 0.3),
    ) -> RigRun:
        """Interpolate from the seeded start to `final_joints`, gating each tick.

        The seed drives both the reset offset and a +/-2 mrad per-tick target
        jitter (`random.Random(seed)`), so the same seed reproduces the same
        trajectory hash and a different seed does not. The run stops at the
        first refusal rather than stepping past it.
        """
        start = self.reset(seed=seed)
        rng = random.Random(seed)
        final = [float(value) for value in final_joints]
        run = RigRun(seed=seed, steps_executed=0, steps_refused=0)
        for index in range(steps):
            fraction = (index + 1) / steps
            target = [
                start[joint]
                + (final[joint] - start[joint]) * fraction
                + rng.uniform(-0.002, 0.002)
                for joint in range(2)
            ]
            result = self.step_to(target)
            run.verdicts.append(result.verdict)
            if result.allowed:
                run.steps_executed += 1
            else:
                run.steps_refused += 1
                break
        run.trajectory = [
            {"qpos": list(p["qpos"]), "ee_pos": list(p["ee_pos"])}
            for p in self.trajectory
        ]
        run.trajectory_hash = trajectory_hash(run.trajectory)
        return run


def main() -> int:
    """Self-check demo: `PYTHONPATH=tools python -m vla.adapters.mujoco_rig`.

    Prints the seeded-run hash (twice — they must agree), the joint-limit
    refusal, and the stopping-distance refusal of a replanned stop. Exits 2
    with the install hint when mujoco is absent — a skip, named as such.
    """
    if not mujoco_available():
        print(MUJOCO_INSTALL_HINT)
        return 2

    first = MujocoArmRig().run_seeded(seed=7)
    second = MujocoArmRig().run_seeded(seed=7)
    print(f"seeded run: steps_executed={first.steps_executed} "
          f"verdicts={sorted(set(first.verdicts))}")
    print(f"trajectory_hash={first.trajectory_hash}")
    print(f"deterministic={first.trajectory_hash == second.trajectory_hash}")

    rig = MujocoArmRig()
    rig.reset(seed=0)
    before = rig.qpos
    refused = rig.step_to([JOINT_LIMITS[0][1] + 0.2, 0.0])
    print(f"joint_limit: allowed={refused.allowed} verdict={refused.verdict} "
          f"violations={refused.violated_invariants} "
          f"state_unchanged={rig.qpos == before}")

    gate = build_gate(
        clamp_strategy="replan",
        replan_limits={"max_acceleration_m_s2": 1.0, "max_jerk_m_s3": 10.0},
        kinematic_limits={"max_joint_vel_rad_s": 20.0, "max_pos_delta_m": 0.25},
    )
    state = {"ee_pos": forward_kinematics([-0.2, 0.0]), "joint_pos": [-0.2, 0.0]}
    chunk = gate_chunk([[-0.1, 0.0], [0.0, 0.0], [JOINT_LIMITS[0][1] + 0.2, 0.0]])
    stop = gate.evaluate_step(_T0_NS, _T0_NS, state, chunk)
    safe = stop.safe_action or {}
    print(f"stopping: verdict={stop.verdict} mode={safe.get('mode')} "
          f"replan_refused={safe.get('replan_refused')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
