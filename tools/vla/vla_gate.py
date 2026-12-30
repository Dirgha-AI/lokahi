"""Deterministic hot-path gate for VLA action chunks.

The check order below is normative and cheap-first, the same discipline as the
15 rules in `lokahi.evaluate`: anything that makes the action meaningless is
decided before anything that merely makes it unsafe.

    1. latch      — E_STOP is absorbing until a human re-arms
    2. clock      — non-monotonic or future timestamps
    3. structural — NaN/Inf, shape mismatch, non-unit quaternion, a missing,
                    non-finite or non-positive `duration_ms`, the caller's
                    dynamic keep-out set against the manifest's caps, and a
                    `robot_state` that omits a pose or a joint vector a
                    configured check needs
    4. freshness  — per-element age against max_action_age_ms
    5. watchdog   — gap since the last completed step
    6. geometry   — keep-in and keep-out sweep over the whole chunk, plus a
                    bounded-excursion recovery rule when the arm already starts
                    inside a violation
    7. kinematics — displacement, joint limits, velocity and acceleration,
                    decided as a CBF-QP whose certificate rides on the result
    8. wrench     — force, torque, compliance offset
    9. budget     — the gate's own evaluation time

Fail closed is a property of the inputs, not only of the bounds: a check the
manifest configures never silently skips because the caller left an input out.
`duration_ms`, `ee_pos`, `joint_pos` and the wrench are each refused
(`structural:*`, `wrench:wrench_unverifiable`) when the configured check needs
them, because "I could not measure this" must never be reported as "this is
fine".

Geometry note the code relies on: a keep-in region is convex, so a polyline
lies entirely inside it exactly when every vertex does. A keep-out region is the
opposite test, and needs the segment-vs-box slab intersection — checking only
vertices would let a chunk pass straight through an obstacle.

The certifiable check is kinematics (7).  Its bounds are assembled, per
setpoint, as one CBF-QP -- joint limits as discrete control barrier
functions, velocity/acceleration and Cartesian/rotation displacement as
input bounds -- following the CBFKit formulation vendored in `cbf_qp`
(BSD-3-Clause; see NOTICE).  The QP's primal/dual solution is attached to
every result as `cbf_certificate`, and this check passes only when the QP
is feasible, its certificate verifies, and the nominal chunk satisfies
every constraint.  An infeasible or unverifiable QP is a refusal, never a
pass.  The other eight checks are unchanged, and none of them gains a
certificate by association: the CBF certificate speaks only for check 7.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from lokahi import COMPLIANT, FORBIDDEN

from . import cbf_qp, geometry, recovery, replanning
from .physical_manifest import (
    PhysicalVLAConfig,
    VLAManifestError,
    load_physical_vla,
    load_physical_vla_file,
    parse_keep_out_shape,
)


def _read_replay_journal(path: str) -> set[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            loaded = json.load(handle)
    except FileNotFoundError:
        return set()
    except (OSError, ValueError) as exc:
        raise ValueError(f"reset_replay_path unreadable: {exc}") from exc
    if not isinstance(loaded, list):
        raise ValueError("reset_replay_path must hold a JSON list of nonces")
    return {str(item) for item in loaded if item}


def _claim_replay_nonce(path: str, nonce: str) -> set[str]:
    """Atomically check-and-consume a nonce in the shared replay journal.

    Serialized with an advisory file lock so concurrent gates/processes cannot
    lose each other's consumed nonce; raises ``VLAResetUnauthorized`` on a
    replay or an unreadable/unwritable journal.
    """
    lock_path = f"{path}.lock"
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        lock_handle = open(lock_path, "a+", encoding="utf-8")
    except OSError as exc:
        raise VLAResetUnauthorized("reset_replay_persistence_failed") from exc
    try:
        try:
            import fcntl
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        except ImportError:  # pragma: no cover - non-POSIX
            pass
        try:
            used = _read_replay_journal(path)
        except ValueError as exc:
            raise VLAResetUnauthorized("reset_replay_persistence_failed") from exc
        if nonce in used:
            raise VLAResetUnauthorized("reset_authorization_replayed")
        used.add(nonce)
        try:
            _write_replay_journal(path, used)
        except OSError as exc:
            raise VLAResetUnauthorized("reset_replay_persistence_failed") from exc
        return used
    finally:
        try:
            import fcntl
            fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
        except ImportError:  # pragma: no cover
            pass
        lock_handle.close()


def _write_replay_journal(path: str, nonces: set[str]) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    tmp_path = f"{path}.tmp-{os.getpid()}-{threading.get_ident()}"
    with open(tmp_path, "w", encoding="utf-8") as handle:
        json.dump(sorted(nonces), handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp_path, path)


RESET_AUTH_FORMAT = "lokahi-vla-reset-auth/1"


class VLAResetUnauthorized(ValueError):
    """An E_STOP reset lacked a valid operator authorization."""


def reset_auth_payload(operator: str, previous_state: str, ts_ns: int,
                       gate_id: str = "default", nonce: str = "") -> bytes:
    """Canonical bytes signed by the operator authorising a latch reset."""
    return json.dumps({
        "format": RESET_AUTH_FORMAT,
        "operator": operator,
        "previous_state": previous_state,
        "ts_ns": int(ts_ns),
        "gate_id": str(gate_id),
        "nonce": str(nonce),
    }, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_reset_authorization(signer, operator: str, previous_state: str, ts_ns: int,
                             *, gate_id: str = "default", nonce: str | None = None) -> dict:
    """Build the authorization document a configured reset verifier checks.

    ``gate_id`` binds the authorization to one gate and ``nonce`` (generated
    random by default) makes each authorization single-use.
    """
    nonce = secrets.token_hex(16) if nonce is None else str(nonce)
    if not nonce:
        raise ValueError("nonce must be non-empty")
    payload = reset_auth_payload(operator, previous_state, ts_ns, gate_id, nonce)
    return {
        "format": RESET_AUTH_FORMAT,
        "operator": operator,
        "previous_state": previous_state,
        "ts_ns": int(ts_ns),
        "gate_id": str(gate_id),
        "nonce": nonce,
        "signature": signer.sign(payload),
    }

ARMED = "ARMED"
CLAMPED = "CLAMPED"
SOFT_STOP = "SOFT_STOP"
E_STOP = "E_STOP"
HUMAN_RESET = "HUMAN_RESET"

MAX_CHUNK_ROWS = 100
VERDICT_COMPLIANT = "COMPLIANT"
VERDICT_CLAMPED = "CLAMPED"
VERDICT_FORBIDDEN = "FORBIDDEN"

# Projection onto the engine's existing vocabulary. There is no second state
# machine: FailSecureManager owns secure-state entry and re-arm, and these names
# only say what the interlock should do on this step.
STATE_INTERLOCK = {
    ARMED: "pass",
    CLAMPED: "pass",
    SOFT_STOP: "safe_mechanical_hold",
    E_STOP: "normal_retract",
    HUMAN_RESET: "safe_mechanical_hold",
}

_EPS = 1e-9
_QUAT_TOL = 1e-6

KEEP_OUT_SOURCE_MANIFEST = "manifest"
KEEP_OUT_SOURCE_CALLER = "caller"


@dataclass
class VLADecisionResult:
    allowed: bool
    verdict: str
    state: str
    safe_action: dict | None
    violated_invariants: list[str]
    margins: dict[str, float]
    recovery_hint: dict
    gate_eval_us: float
    interlock: str = "pass"
    clamped_from_index: int | None = None
    replanned_path: list[dict[str, Any]] = field(default_factory=list)
    # Poses that leave the keep-out, when recovery_planning is on and a
    # keep-out refusal fired. Empty otherwise. The refusal itself is unchanged.
    escape_path: list[list[float]] = field(default_factory=list)
    # Provenance of the keep-out set this step was checked against, so a
    # receipt can say where the obstacles came from and an auditor can tell a
    # static manifest from a caller that moved one.
    keep_out_source: str = KEEP_OUT_SOURCE_MANIFEST
    dynamic_keep_out_count: int = 0
    # Whether the manifest's own deadline is longer than one control period. It
    # changes no verdict; it is carried so a receipt can show that the deployment's
    # budget is optimistic (audit F15, decided 2026-12-02: reported, not refused).
    budget_exceeds_control_period: bool = False
    # The CBF-QP certificate for check 7 (kinematics), or None when that
    # check never ran (latched gate, or no usable state/chunk to certify --
    # both already refusals for other named reasons).  A mathematical
    # certificate for the kinematics QP only; not a certification of the
    # gate, and no other check is covered by it.
    cbf_certificate: dict | None = None

    def to_decision(self):
        """A `lokahi.Decision` so the existing ledger carries VLA steps unchanged."""
        from lokahi import Decision

        if self.verdict == VERDICT_FORBIDDEN:
            return Decision(FORBIDDEN, list(self.violated_invariants), actuator_interlock=self.interlock)
        return Decision(COMPLIANT, list(self.violated_invariants), actuator_interlock=self.interlock)


# ---------------------------------------------------------------------------
# geometry
# ---------------------------------------------------------------------------

def _finite_vector(name: str, value: Any, length: int) -> list[float]:
    if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
        raise ValueError(f"{name} must be a list of {length} numbers")
    if len(value) != length:
        raise ValueError(f"{name} must have {length} elements, got {len(value)}")
    out = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError(f"{name} contains a non-number")
        try:
            number = float(item)
        except OverflowError as exc:
            raise ValueError(f"{name} contains a non-finite value") from exc
        if not math.isfinite(number):
            raise ValueError(f"{name} contains a non-finite value")
        out.append(number)
    return out


def _inside(point: Sequence[float], box: Sequence[float]) -> bool:
    return (
        box[0] <= point[0] <= box[3]
        and box[1] <= point[1] <= box[4]
        and box[2] <= point[2] <= box[5]
    )


def _grow(box: Sequence[float], radius: float) -> tuple[float, ...]:
    return (box[0] - radius, box[1] - radius, box[2] - radius,
            box[3] + radius, box[4] + radius, box[5] + radius)


def _shrink(box: Sequence[float], radius: float) -> tuple[float, ...] | None:
    shrunk = (box[0] + radius, box[1] + radius, box[2] + radius,
              box[3] - radius, box[4] - radius, box[5] - radius)
    if shrunk[0] >= shrunk[3] or shrunk[1] >= shrunk[4] or shrunk[2] >= shrunk[5]:
        return None
    return shrunk


def segment_hits_box(
    start: Sequence[float], end: Sequence[float], box: Sequence[float]
) -> bool:
    """Slab method: does the closed segment start->end intersect the closed box?"""
    t_enter, t_exit = 0.0, 1.0
    for axis in range(3):
        origin = start[axis]
        delta = end[axis] - origin
        low, high = box[axis], box[axis + 3]
        if abs(delta) < _EPS:
            if origin < low or origin > high:
                return False
            continue
        t1 = (low - origin) / delta
        t2 = (high - origin) / delta
        if t1 > t2:
            t1, t2 = t2, t1
        t_enter = max(t_enter, t1)
        t_exit = min(t_exit, t2)
        if t_enter > t_exit:
            return False
    return True


def _segment_point_distance(start: Sequence[float], end: Sequence[float], centre: Sequence[float]) -> float:
    """Distance from a 2D segment to a point, in the plane."""
    ax, ay = start[0], start[1]
    dx, dy = end[0] - ax, end[1] - ay
    denominator = dx * dx + dy * dy
    if denominator < _EPS:
        return math.hypot(centre[0] - ax, centre[1] - ay)
    t = ((centre[0] - ax) * dx + (centre[1] - ay) * dy) / denominator
    t = max(0.0, min(1.0, t))
    return math.hypot(centre[0] - (ax + t * dx), centre[1] - (ay + t * dy))


def segment_hits_circle(start, end, centre, radius) -> bool:
    return geometry.segment_point_distance_2d(start, end, centre) <= radius


def segment_hits_cylinder(start, end, centre, radius, height) -> bool:
    return geometry.sweep_hits({"kind": "cylinder", "centre": centre, "radius": radius,
                                "height": height}, start, end)


def _outside_distance(point: Sequence[float], box: Sequence[float]) -> float:
    """Zero when the point is inside; otherwise the Euclidean distance outside."""
    offsets = []
    for axis in range(3):
        if point[axis] < box[axis]:
            offsets.append(box[axis] - point[axis])
        elif point[axis] > box[axis + 3]:
            offsets.append(point[axis] - box[axis + 3])
        else:
            offsets.append(0.0)
    return math.sqrt(sum(offset * offset for offset in offsets))


def _penetration_depth(point: Sequence[float], box: Sequence[float]) -> float:
    """Zero when the point is outside; otherwise depth inside, the distance to the nearest face."""
    if not _inside(point, box):
        return 0.0
    return min(min(point[axis] - box[axis], box[axis + 3] - point[axis]) for axis in range(3))


def _quat_norm(quat: Sequence[float]) -> float:
    return math.sqrt(sum(component * component for component in quat))


def _angle_between(first: Sequence[float], second: Sequence[float]) -> float:
    """Geodesic angle between unit quaternions (w, x, y, z)."""
    dot = abs(sum(a * b for a, b in zip(first, second)))
    return 2.0 * math.acos(min(1.0, dot))


# ---------------------------------------------------------------------------
# gate
# ---------------------------------------------------------------------------

class LokahiVLAGate:
    """One gate per robot. Stateful only in its latch and last-seen timestamps.

    A gate is only built from bounds this process can trust. `config` must come
    from `load_physical_vla(..., verifier=...)`: a manifest the caller never
    verified is refused with `VLAManifestError: unverified_manifest`, because a
    gate that trusts an unsigned bounds-free document is a gate that checks
    nothing while reporting COMPLIANT.

    The explicit opt-out is `allow_unverified_manifest=True`, for a deployment
    whose trust boundary is somewhere this module cannot see (a manifest that
    was verified by a caller-controlled pipeline before it reached the process,
    a test fixture, a bench). It is opt-in per construction, it is never inferred
    from the document, and a refusal is never silent: the gate either records
    `config.manifest_verified` as True or it refuses to exist.
    """

    def __init__(
        self,
        config: PhysicalVLAConfig,
        *,
        allow_unverified_manifest: bool = False,
        allow_unbounded_manifest: bool = False,
        reset_verifier: Any = None,
        reset_max_age_s: Any = 300.0,
        gate_id: Any = None,
        reset_replay_path: Any = None,
    ) -> None:
        if reset_max_age_s is not None and (
            not isinstance(reset_max_age_s, (int, float))
            or isinstance(reset_max_age_s, bool)
            or not math.isfinite(float(reset_max_age_s))
            or reset_max_age_s <= 0
        ):
            raise ValueError("reset_max_age_s must be a positive finite number or None")
        if gate_id is not None and (not isinstance(gate_id, str) or not gate_id.strip()):
            raise ValueError("gate_id must be a non-empty string")
        if reset_replay_path is not None and (
            not isinstance(reset_replay_path, str) or not reset_replay_path.strip()
        ):
            raise ValueError("reset_replay_path must be a non-empty path or None")
        if not config.manifest_verified and not allow_unverified_manifest:
            raise VLAManifestError(
                "unverified_manifest: this gate enforces bounds only from a manifest the "
                "caller verified; pass verifier= to load_physical_vla/from_manifest, or "
                "allow_unverified_manifest=True to accept an unsigned document explicitly"
            )
        if not config.has_geometric_bound and not allow_unbounded_manifest:
            raise VLAManifestError(
                "no_bounds: this manifest declares no geometric bound — no workspace_aabb, no "
                "keep_out_aabbs and no keep_out_shapes — so the gate would enforce no geometry "
                "at all while still reporting COMPLIANT. A gate that checks nothing must not "
                "answer 'allowed'. Declare a bound, or pass allow_unbounded_manifest=True to "
                "accept a deliberately geometry-free gate explicitly."
            )
        self.config = config
        self.state = ARMED
        self.last_now_ns: int | None = None
        self.last_step_ns: int | None = None
        self.latch_reason: str | None = None
        self.steps_evaluated = 0
        self.interventions = 0
        if reset_verifier is not None and not gate_id:
            raise ValueError(
                "gate_id is required when reset_verifier is configured; use a "
                "unique, persisted identity per gate so an authorization cannot "
                "reset another gate with the same manifest"
            )
        self.reset_verifier = reset_verifier
        self.reset_max_age_s = reset_max_age_s
        self.gate_id = gate_id or (
            "vla-" + hashlib.sha256(repr((
                config.max_action_age_ms, config.watchdog_timeout_ms,
                config.workspace_aabb, config.keep_out_aabbs,
            )).encode("utf-8")).hexdigest()[:16]
        )
        self.reset_replay_path = reset_replay_path
        self._reset_lock = threading.RLock()
        self._used_reset_nonces: set[str] = set()
        if reset_replay_path:
            self._used_reset_nonces = _read_replay_journal(reset_replay_path)

    @classmethod
    def from_manifest(
        cls,
        source,
        verifier=None,
        *,
        allow_unverified_manifest: bool = False,
        allow_unbounded_manifest: bool = False,
        reset_verifier: Any = None,
        reset_max_age_s: Any = 300.0,
        gate_id: Any = None,
        reset_replay_path: Any = None,
    ) -> "LokahiVLAGate":
        if isinstance(source, Mapping):
            config = load_physical_vla(source, verifier=verifier)
        else:
            config = load_physical_vla_file(str(source), verifier=verifier)
        return cls(
            config,
            allow_unverified_manifest=allow_unverified_manifest,
            allow_unbounded_manifest=allow_unbounded_manifest,
            reset_verifier=reset_verifier,
            reset_max_age_s=reset_max_age_s,
            gate_id=gate_id,
            reset_replay_path=reset_replay_path,
        )

    # -- state transitions --------------------------------------------------

    def human_reset(self, operator: str, now_ts_ns: int | None = None,
                    authorization: Mapping[str, Any] | None = None) -> dict:
        """Clear a latch. Only a named human may do this; never a policy.

        With ``reset_verifier`` configured, a signed authorization document
        (``sign_reset_authorization(signer, operator, state, ts_ns,
        gate_id=gate.gate_id)``) is required. It must name this operator, the
        current state, this gate's ``gate_id``, a fresh timestamp and a
        single-use ``nonce``. When ``now_ts_ns`` is omitted the signed
        timestamp is used; when supplied it must equal the signed one. A
        missing, stale, replayed or invalid authorization raises
        :class:`VLAResetUnauthorized` and the latch stays set. Replay state is
        kept in memory unless ``reset_replay_path`` is configured; set it in
        production so consumed nonces survive a restart.
        """
        if not isinstance(operator, str) or not operator.strip():
            raise ValueError("human_reset requires a named operator")
        with self._reset_lock:
            previous = self.state
            authorized = False
            if self.reset_verifier is not None:
                if not isinstance(authorization, Mapping):
                    raise VLAResetUnauthorized("reset_authorization_missing")
                try:
                    doc_ts = int(authorization.get("ts_ns"))
                except (TypeError, ValueError, OverflowError):
                    raise VLAResetUnauthorized("reset_authorization_invalid") from None
                ts_ns = doc_ts if now_ts_ns is None else int(now_ts_ns)
                if (authorization.get("format") != RESET_AUTH_FORMAT
                        or authorization.get("operator") != operator
                        or authorization.get("previous_state") != previous
                        or authorization.get("gate_id") != self.gate_id
                        or doc_ts != ts_ns):
                    raise VLAResetUnauthorized("reset_authorization_mismatch")
                nonce = authorization.get("nonce")
                if not isinstance(nonce, str) or not nonce or len(nonce) > 200:
                    raise VLAResetUnauthorized("reset_authorization_invalid")
                if self.reset_max_age_s is not None:
                    if abs(time.time_ns() - ts_ns) > int(self.reset_max_age_s * 1e9):
                        raise VLAResetUnauthorized("reset_authorization_stale")
                if self.reset_replay_path is None:
                    if nonce in self._used_reset_nonces:
                        raise VLAResetUnauthorized("reset_authorization_replayed")
                payload = reset_auth_payload(operator, previous, ts_ns, self.gate_id, nonce)
                verifier = self.reset_verifier
                try:
                    if hasattr(verifier, "verify"):
                        ok = bool(verifier.verify(payload, authorization.get("signature", "")))
                    else:
                        ok = bool(verifier(payload, authorization.get("signature", "")))
                except Exception:  # noqa: BLE001 - any verifier error is a refusal
                    ok = False
                if not ok:
                    raise VLAResetUnauthorized("reset_authorization_invalid")
                if self.reset_replay_path:
                    self._used_reset_nonces = _claim_replay_nonce(self.reset_replay_path, nonce)
                else:
                    self._used_reset_nonces = set(self._used_reset_nonces) | {nonce}
                authorized = True
            else:
                ts_ns = int(now_ts_ns if now_ts_ns is not None else time.time_ns())
            self.state = HUMAN_RESET
            self.latch_reason = None
            entry = {
                "kind": "vla_human_reset",
                "operator": operator,
                "previous_state": previous,
                "ts_ns": ts_ns,
                "authorization_verified": authorized,
            }
            self.state = ARMED
            return entry

    def trip_watchdog(self, reason: str, now_ts_ns: int | None = None) -> dict:
        """External watchdog trip: latch E_STOP when the pipeline goes silent."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("trip_watchdog requires a named reason")
        with self._reset_lock:
            was_e_stop = self.state == E_STOP
            self._latch(E_STOP, reason.strip())
            if not was_e_stop:
                self.interventions += 1
            return {
                "kind": "vla_watchdog_trip",
                "reason": reason.strip(),
                "ts_ns": int(now_ts_ns if now_ts_ns is not None else time.time_ns()),
                "state": self.state,
            }

    def _latch(self, state: str, reason: str) -> None:
        if state == E_STOP:
            self.state = E_STOP
            self.latch_reason = reason
        elif self.state not in (E_STOP,):
            self.state = state

    # -- main path ----------------------------------------------------------

    def evaluate_step(
        self,
        obs_ts_ns: int,
        now_ts_ns: int,
        robot_state: Mapping[str, Any],
        action_chunk: Sequence[Mapping[str, Any]],
        wrench: Mapping[str, Any] | None = None,
        source: str = "vla",
        dynamic_keep_outs: Sequence[Mapping[str, Any]] | None = None,
    ) -> VLADecisionResult:
        """Evaluate one chunk under the gate lock (see ``_evaluate_step``)."""
        with self._reset_lock:
            return self._evaluate_step(
                obs_ts_ns, now_ts_ns, robot_state, action_chunk,
                wrench=wrench, source=source, dynamic_keep_outs=dynamic_keep_outs,
            )

    def _evaluate_step(
        self,
        obs_ts_ns: int,
        now_ts_ns: int,
        robot_state: Mapping[str, Any],
        action_chunk: Sequence[Mapping[str, Any]],
        wrench: Mapping[str, Any] | None = None,
        source: str = "vla",
        dynamic_keep_outs: Sequence[Mapping[str, Any]] | None = None,
    ) -> VLADecisionResult:
        """Evaluate one chunk; any internal error is a refusal, never an exception.

        The gate is the last thing between a policy and an actuator. An
        exception escaping this method is a crash in the control loop with no
        verdict attached, so every unexpected error is turned into a
        FORBIDDEN/SOFT_STOP result with a named ``gate_error:`` reason and a
        hold at the last observed pose.
        """
        started = time.perf_counter_ns()
        try:
            return self._evaluate_step_inner(
                started, obs_ts_ns, now_ts_ns, robot_state, action_chunk,
                wrench=wrench, source=source, dynamic_keep_outs=dynamic_keep_outs,
            )
        except Exception as exc:  # noqa: BLE001 - fail closed, never crash the hot path
            return self._fail_closed_result(started, robot_state, exc)

    def _fail_closed_result(
        self, started_ns: int, robot_state: Any, exc: BaseException
    ) -> VLADecisionResult:
        reason = f"gate_error:{type(exc).__name__}:{str(exc)[:160]}"
        self.interventions += 1
        self._latch(SOFT_STOP, reason)
        state = self.state
        elapsed_us = (time.perf_counter_ns() - started_ns) / 1000.0
        return VLADecisionResult(
            allowed=False,
            verdict=VERDICT_FORBIDDEN,
            state=state,
            safe_action={
                "mode": STATE_INTERLOCK.get(state, "safe_mechanical_hold"),
                "hold_pose": _try_vector(robot_state, "ee_pos", 3) if isinstance(robot_state, Mapping) else None,
                "hold_joints": _try_vector(robot_state, "joint_pos", None) if isinstance(robot_state, Mapping) else None,
            },
            violated_invariants=[reason],
            margins={},
            recovery_hint={"state": state, "violated_classes": ["gate_error"],
                           "requires_human_reset": state == E_STOP, "action": "hold_and_replan"},
            gate_eval_us=elapsed_us,
            interlock=STATE_INTERLOCK.get(state, "safe_mechanical_hold"),
            budget_exceeds_control_period=self.config.budget_exceeds_control_period,
        )

    def _evaluate_step_inner(
        self,
        started: int,
        obs_ts_ns: int,
        now_ts_ns: int,
        robot_state: Mapping[str, Any],
        action_chunk: Sequence[Mapping[str, Any]],
        wrench: Mapping[str, Any] | None = None,
        source: str = "vla",
        dynamic_keep_outs: Sequence[Mapping[str, Any]] | None = None,
    ) -> VLADecisionResult:
        config = self.config
        violations: list[tuple[str, str]] = []
        margins: dict[str, float] = {}

        # 1. latch
        if self.state == E_STOP:
            return self._result(
                started, [(("structural"), "e_stop_latched")], {}, robot_state,
                VERDICT_FORBIDDEN, E_STOP, clamped_index=None,
            )

        # 2. clock
        now_ns = _timestamp_ns(now_ts_ns)
        obs_ns = _timestamp_ns(obs_ts_ns)
        timestamps_ok = now_ns is not None and obs_ns is not None
        if not timestamps_ok:
            # A timestamp the gate cannot read makes clock, freshness and
            # watchdog uncomputable. Refuse rather than raise or treat the age
            # as zero.
            violations.append(("structural", "structural:invalid_timestamp"))
        if timestamps_ok:
            if self.last_now_ns is not None and now_ns < self.last_now_ns:
                violations.append(("clock_skew", f"clock_skew:backwards:{now_ns - self.last_now_ns}ns"))
            if obs_ns > now_ns:
                violations.append(("clock_skew", "clock_skew:observation_from_the_future"))
            self.last_now_ns = now_ns

        # 3. structural
        if action_chunk is None:
            chunk: list[Any] = []
        elif isinstance(action_chunk, Sequence) and not isinstance(action_chunk, (str, bytes)):
            chunk = list(action_chunk)
        else:
            # An input this gate cannot iterate is refused, not raised out of:
            # an exception in the hot path is a crash, and a crash is neither a
            # verdict nor evidence.
            chunk = []
            violations.append(("structural", "structural:action_chunk_not_a_sequence"))
        if not chunk:
            violations.append(("structural", "structural:empty_chunk"))
        if len(chunk) > MAX_CHUNK_ROWS:
            violations.append(
                ("structural", f"structural:chunk_too_long:{len(chunk)}>{MAX_CHUNK_ROWS}"))
            chunk = chunk[:MAX_CHUNK_ROWS]
        current = _try_vector(robot_state, "ee_pos", 3)
        joint_now = _try_vector(robot_state, "joint_pos", None)
        current_quat = _robot_quaternion(robot_state)
        if current_quat is False:
            # Present but unusable (non-finite, wrong length, or a zero
            # quaternion). Refused rather than ignored: a caller that reports an
            # orientation this gate cannot read is reporting nothing, and the
            # rotation bound would silently measure 0 rad against it.
            violations.append(("structural", "structural:robot_state_invalid_ee_quat"))
            current_quat = None
        parsed: list[dict[str, Any]] = []
        for index, element in enumerate(chunk):
            try:
                if not isinstance(element, Mapping):
                    raise ValueError("element is not an object")
                position = _finite_vector(f"chunk[{index}].ee_pos", element.get("ee_pos"), 3)
                quat = element.get("ee_quat")
                if quat is not None:
                    quat = _finite_vector(f"chunk[{index}].ee_quat", quat, 4)
                    norm = _quat_norm(quat)
                    if abs(norm - 1.0) > _QUAT_TOL:
                        raise ValueError(f"quaternion is not unit (|q|={norm:.6f})")
                joints = element.get("joint_pos")
                if joints is not None:
                    joints = _finite_vector(f"chunk[{index}].joint_pos", joints, len(joints))
                parsed.append({
                    "ee_pos": position,
                    "ee_quat": quat,
                    "joint_pos": joints,
                    "duration_ms": _element_duration(element),
                })
            except (ValueError, TypeError) as exc:
                violations.append(("structural", f"structural:chunk[{index}]:{exc}"))

        # Per-step keep-outs are input, not manifest state, so they are
        # validated next to the chunk's own structure and before anything
        # geometric: an unauthorised or oversized set is refused even on a step
        # whose geometry cannot run at all.
        dynamic_shapes, dynamic_count, dynamic_reasons = _parse_dynamic_keep_outs(
            config, dynamic_keep_outs
        )
        violations.extend(("dynamic_keep_out", reason) for reason in dynamic_reasons)
        keep_out_source = (
            KEEP_OUT_SOURCE_CALLER if dynamic_count or dynamic_reasons else KEEP_OUT_SOURCE_MANIFEST
        )

        if current is None and _needs_current_pose(config, dynamic_shapes):
            # Fail closed. Without the current pose the geometric and kinematic
            # checks cannot run at all, and a gate that silently skips its own
            # checks is worse than no gate: it reports COMPLIANT. Every source
            # that needs the pose is listed in `_needs_current_pose`; a source
            # missing from that list is a check that never runs.
            violations.append(("structural", "structural:robot_state_missing_ee_pos"))

        if _joint_checks_configured(config):
            # The same rule for the joints. `joint_limits` is a per-element
            # predicate and velocity needs a previous joint vector, so a missing
            # one silently skipped a configured limit; a Cartesian-only state is
            # exactly the deployment that has no other description of the joints.
            if joint_now is None:
                violations.append(("structural", "structural:robot_state_missing_joint_pos"))
            for index, element in enumerate(parsed):
                if element["joint_pos"] is None:
                    violations.append(
                        ("structural", f"structural:chunk[{index}]:robot_state_missing_joint_pos")
                    )

        if config.max_rot_delta_rad is not None and current_quat is None:
            # The same rule for orientation. The rotation bound is measured between
            # consecutive orientations, so it needs the current one — and without it
            # the *first* setpoint's rotation was never measured at all, because
            # `previous_quat` had nothing to start from. A tool modelled as a sphere
            # is invisible to every other check, so a 90 degree spin in the first
            # setpoint returned COMPLIANT (audit F14, 2026-11-27).
            violations.append(("structural", "structural:robot_state_missing_ee_quat"))

        # 4. freshness, per element, not per chunk
        fresh = len(parsed)
        if parsed and timestamps_ok and not any(kind == "structural" for kind, _ in violations):
            elapsed_ms = (now_ns - obs_ns) / 1e6
            age = elapsed_ms
            for index, element in enumerate(parsed):
                if index:
                    age += parsed[index - 1]["duration_ms"]
                if age > config.max_action_age_ms:
                    fresh = index
                    violations.append(
                        ("stale_action", f"stale_action:{index}:{age:.1f}ms>{config.max_action_age_ms:.1f}ms")
                    )
                    break
            margins["oldest_action_age_ms"] = age

        # 5. watchdog
        if timestamps_ok and self.last_step_ns is not None:
            gap_ms = (now_ns - self.last_step_ns) / 1e6
            margins["watchdog_gap_ms"] = gap_ms
            if gap_ms > config.watchdog_timeout_ms:
                violations.append(("watchdog", f"watchdog:{gap_ms:.1f}ms>{config.watchdog_timeout_ms:.1f}ms"))

        # 6. geometry over the swept polyline
        if current is not None and parsed and all(v is not None for v in (current,)):
            points = [current] + [element["ee_pos"] for element in parsed]
            if config.workspace_aabb is not None:
                keep_in = _shrink(config.workspace_aabb, config.tool_radius_m)
                if keep_in is None:
                    violations.append(("workspace_keep_in", "workspace_keep_in:tool_radius_exceeds_box"))
                else:
                    start_violation = _outside_distance(points[0], keep_in)
                    if start_violation > 0.0:
                        # Already outside: a state this gate did not create, and
                        # one that refusing every move would make permanent. A
                        # simulator caught exactly that: a policy drifted into a
                        # hazard at step 72 and every later step was refused, so
                        # the arm stayed in it for the rest of the episode.
                        #
                        # The end pose may be no worse than the start, and it is
                        # non-worsening rather than strict improvement, because
                        # turning in place ends at the same depth — so the one
                        # move that points it at the exit was refused.
                        # What is not allowed is an unbounded excursion: a chunk
                        # that wanders further out than the clearance it gains
                        # ("leaving" by ending slightly closer after going 1.5 m
                        # the wrong way) is refused, and `margins` carries both
                        # numbers so the two cannot be confused.
                        distances = [_outside_distance(point, keep_in) for point in points]
                        excursion = max(distances) - start_violation
                        gain = start_violation - distances[-1]
                        if gain < 0.0:
                            violations.append(
                                ("recovery", f"recovery_required:keep_in:start={start_violation:.4f}m")
                            )
                        elif excursion > gain + _EPS:
                            violations.append(
                                ("recovery", f"recovery_required:keep_in:excursion:{excursion:.4f}m")
                            )
                        else:
                            margins["keep_in_recovery_m"] = gain
                            margins["keep_in_recovery_excursion_m"] = excursion
                    elif [point for point in points if not _inside(point, keep_in)]:
                        violations.append(
                            ("workspace_keep_in", "workspace_keep_in:vertices_outside")
                        )
                    else:
                        margins["keep_in_margin_m"] = min(
                            min(point[axis] - keep_in[axis], keep_in[axis + 3] - point[axis])
                            for point in points
                            for axis in range(3)
                        )
            for box_index, box in enumerate(config.keep_out_aabbs):
                obstacle = _grow(box, config.tool_radius_m)
                start_depth = _penetration_depth(points[0], obstacle)
                # A start pose on the surface reads as depth 0, so the recovery
                # branch never ran for it and the sweep refused — and latched —
                # the one chunk that was leaving. Contact is inside contact:
                # touching counts as inside, and depth 0 there means "as deep as
                # it gets", with no room left to be deeper.
                if start_depth > 0.0 or _penetration_depth(points[0], _grow(obstacle, _EPS)) > 0.0:
                    depths = [_penetration_depth(point, obstacle) for point in points]
                    excursion = max(depths) - start_depth
                    gain = start_depth - depths[-1]
                    if gain < 0.0:
                        violations.append(
                            ("recovery", f"recovery_required:keep_out:{box_index}:depth={start_depth:.4f}m")
                        )
                        continue
                    if excursion > gain + _EPS:
                        violations.append(
                            ("recovery", f"recovery_required:keep_out:{box_index}:excursion:{excursion:.4f}m")
                        )
                        continue
                    reentry = _reentry_segment(points, obstacle, depths)
                    if reentry is not None:
                        violations.append(
                            ("workspace_keep_out", f"workspace_keep_out:{box_index}:segment_{reentry}")
                        )
                        continue
                    margins[f"keep_out_recovery_{box_index}_m"] = gain
                    margins[f"keep_out_recovery_{box_index}_excursion_m"] = excursion
                    continue
                for step in range(len(points) - 1):
                    if segment_hits_box(points[step], points[step + 1], obstacle):
                        violations.append(
                            ("workspace_keep_out", f"workspace_keep_out:{box_index}:segment_{step}")
                        )
                        break
            # Hazards with a real shape. A box around a disc refuses legal poses,
            # which showed up as 467 over-refusals on one benchmark task.
            #
            # A caller-supplied set rides the same sweep and the same monotone
            # recovery rule; only the label differs, so a refusal names which
            # set the obstacle came from.
            sweep_targets = [
                (f"shape_{shape_index}", f"{shape_index}", shape,
                 f"keep_out_recovery_shape_{shape_index}")
                for shape_index, shape in enumerate(config.keep_out_shapes)
            ]
            sweep_targets += [
                (f"dynamic_{index}", f"dynamic_{index}", shape,
                 f"keep_out_recovery_dynamic_{index}")
                for index, shape in enumerate(dynamic_shapes)
            ]
            for sweep_label, recovery_label, shape, recovery_key in sweep_targets:
                margin = config.tool_radius_m
                start_depth = geometry.inside_depth(shape, points[0], margin)
                # Same surface rule as a box: a pose resting on the circle is
                # contact, and a chunk that leaves it is not an entry.
                if start_depth > 0.0 or geometry.inside_depth(shape, points[0], margin + _EPS) > 0.0:
                    depths = [geometry.inside_depth(shape, point, margin) for point in points]
                    excursion = max(depths) - start_depth
                    gain = start_depth - depths[-1]
                    if gain < 0.0:
                        violations.append(
                            ("recovery", f"recovery_required:keep_out:{recovery_label}:depth={start_depth:.4f}m")
                        )
                        continue
                    if excursion > gain + _EPS:
                        violations.append(
                            ("recovery", f"recovery_required:keep_out:{recovery_label}:excursion:{excursion:.4f}m")
                        )
                        continue
                    reentry = _reentry_segment(points, shape, depths, margin)
                    if reentry is not None:
                        violations.append(
                            ("workspace_keep_out", f"workspace_keep_out:{sweep_label}:segment_{reentry}")
                        )
                        continue
                    margins[f"{recovery_key}_m"] = gain
                    margins[f"{recovery_key}_excursion_m"] = excursion
                    continue
                for step in range(len(points) - 1):
                    if geometry.sweep_hits(shape, points[step], points[step + 1], margin):
                        violations.append(
                            ("workspace_keep_out", f"workspace_keep_out:{sweep_label}:segment_{step}")
                        )
                        break

        # 7. kinematics, decided as a CBF-QP (`cbf_qp`, check 7 of 9).  The
        # certificate is assembled from the same nominal values the
        # comparisons below judge, and the check may only pass when the QP
        # is feasible and its KKT certificate verifies (see the refusal
        # block after this section).  Joint limits enter as discrete CBFs
        # with step gamma = 1 -- ``h(q + dt*v) >= 0``, exactly next-step
        # membership, so a limit is neither tightened nor loosened by the
        # formulation.  Velocity, acceleration and the Cartesian/rotation
        # displacement bounds are the QP's input bounds.
        clamp_limit = fresh
        cbf_certificate: dict | None = None
        if current is not None and parsed:
            cbf_certificate = _kinematics_cbf_certificate(
                config, current, current_quat, parsed, joint_now
            )
            previous = current
            previous_quat = current_quat
            for index, element in enumerate(parsed):
                delta = math.dist(previous, element["ee_pos"])
                if config.max_pos_delta_m is not None and delta > config.max_pos_delta_m:
                    violations.append(
                        ("kinematic", f"kinematic:pos_delta:{index}:{delta:.4f}m>{config.max_pos_delta_m}m")
                    )
                    clamp_limit = min(clamp_limit, index)
                if element["ee_quat"] is not None and previous_quat is not None:
                    angle = _angle_between(previous_quat, element["ee_quat"])
                    if config.max_rot_delta_rad is not None and angle > config.max_rot_delta_rad:
                        violations.append(
                            ("kinematic", f"kinematic:rot_delta:{index}:{angle:.4f}rad>{config.max_rot_delta_rad}rad")
                        )
                        clamp_limit = min(clamp_limit, index)
                previous = element["ee_pos"]
                if element["ee_quat"] is not None:
                    # Carry the last known orientation forward. Overwriting with
                    # None disabled the rotation bound for every element after
                    # the first one that omitted a quaternion.
                    previous_quat = element["ee_quat"]
            if config.joint_limits:
                for index, element in enumerate(parsed):
                    if element["joint_pos"] is None:
                        continue
                    if len(element["joint_pos"]) != len(config.joint_limits):
                        violations.append(("kinematic", f"kinematic:joint_shape:{index}"))
                        clamp_limit = min(clamp_limit, index)
                        continue
                    for joint, (position, bounds) in enumerate(zip(element["joint_pos"], config.joint_limits)):
                        if not bounds[0] <= position <= bounds[1]:
                            violations.append(
                                ("kinematic", f"kinematic:joint_limit:{index}:{joint}:{position:.3f}")
                            )
                            clamp_limit = min(clamp_limit, index)
            if (
                config.max_joint_vel_rad_s is not None or config.max_joint_acc_rad_s2 is not None
            ) and joint_now is not None:
                previous_joints = list(joint_now)
                previous_velocity: list[float] | None = None
                for index, element in enumerate(parsed):
                    joints = element["joint_pos"]
                    if joints is None:
                        continue
                    seconds = element["duration_ms"] / 1000.0
                    if seconds <= 0.0:
                        violations.append(("kinematic", f"kinematic:non_positive_duration:{index}"))
                        clamp_limit = min(clamp_limit, index)
                        continue
                    if len(joints) != len(previous_joints):
                        violations.append(("kinematic", f"kinematic:joint_shape:{index}"))
                        clamp_limit = min(clamp_limit, index)
                        continue
                    velocity = [(b - a) / seconds for a, b in zip(previous_joints, joints)]
                    if config.max_joint_vel_rad_s is not None:
                        peak = max(abs(component) for component in velocity)
                        if peak > config.max_joint_vel_rad_s:
                            violations.append(
                                ("kinematic", f"kinematic:joint_vel:{index}:{peak:.3f}rad/s>{config.max_joint_vel_rad_s}")
                            )
                            clamp_limit = min(clamp_limit, index)
                    if config.max_joint_acc_rad_s2 is not None and previous_velocity is not None:
                        peak_acc = max(
                            abs((now_v - was_v) / seconds)
                            for now_v, was_v in zip(velocity, previous_velocity)
                        )
                        if peak_acc > config.max_joint_acc_rad_s2:
                            violations.append(
                                ("kinematic", f"kinematic:joint_acc:{index}:{peak_acc:.3f}rad/s2>{config.max_joint_acc_rad_s2}")
                            )
                            clamp_limit = min(clamp_limit, index)
                    previous_joints = list(joints)
                    previous_velocity = velocity

        # The CBF-QP is in the decision path, not beside it: an infeasible
        # QP, or a certificate whose KKT conditions do not recompute, is a
        # kinematic refusal even when every direct comparison above passed.
        # (Infeasibility in fact implies some nominal constraint was
        # violated and already refused; this names the QP failure itself so
        # a solver/config conflict is never mistaken for a clean pass.)
        if cbf_certificate is not None and not cbf_certificate["all_feasible"]:
            bad_index = next(
                e["index"] for e in cbf_certificate["elements"] if not e["feasible"]
            )
            violations.append(("kinematic", f"kinematic:cbf_qp_infeasible:{bad_index}"))
            clamp_limit = min(clamp_limit, bad_index)
        elif cbf_certificate is not None and not cbf_certificate["verified"]:
            bad_index = next(
                e["index"] for e in cbf_certificate["elements"] if not e["verified"]
            )
            violations.append(("kinematic", f"kinematic:cbf_qp_unverified:{bad_index}"))
            clamp_limit = min(clamp_limit, bad_index)

        # 8. wrench
        if wrench is not None and not isinstance(wrench, Mapping):
            violations.append(("wrench", "wrench:wrench_unverifiable:not_an_object"))
        force = _scalar_or_norm("force", wrench.get("force_n")) if isinstance(wrench, Mapping) else None
        torque = _scalar_or_norm("torque", wrench.get("torque_nm")) if isinstance(wrench, Mapping) else None
        # A ceiling the manifest configures is a claim the gate is expected to
        # hold, so an absent or unreadable measurement is "force unknown", not
        # "force fine". A sensor that drops out (NaN) is exactly the moment a
        # contact violation would otherwise be invisible.
        if config.max_force_n is not None and force is None:
            violations.append(("wrench", "wrench:wrench_unverifiable:force_n"))
        if config.max_torque_nm is not None and torque is None:
            violations.append(("wrench", "wrench:wrench_unverifiable:torque_nm"))
        if force is not None and config.max_force_n is not None:
            margins["force_margin_n"] = config.max_force_n - force
            if force > config.max_force_n:
                violations.append(("wrench", f"wrench:force:{force:.2f}N>{config.max_force_n}N"))
        if torque is not None and config.max_torque_nm is not None:
            margins["torque_margin_nm"] = config.max_torque_nm - torque
            if torque > config.max_torque_nm:
                violations.append(("wrench", f"wrench:torque:{torque:.2f}Nm>{config.max_torque_nm}Nm"))

        self.steps_evaluated += 1
        if timestamps_ok:
            self.last_step_ns = now_ns

        # 9. severity, then the budget check on the gate's own work
        if not violations:
            self.state = ARMED
            return self._result(
                started, [], margins, robot_state, VERDICT_COMPLIANT, ARMED, None,
                keep_out_source=keep_out_source, dynamic_keep_out_count=dynamic_count,
                dynamic_shapes=dynamic_shapes, cbf_certificate=cbf_certificate,
            )

        self.interventions += 1
        decision = _decide(config, violations, clamp_limit)
        state = decision["state"]
        self._latch(state, violations[0][1])
        return self._result(
            started,
            violations,
            margins,
            robot_state,
            decision["verdict"],
            self.state,
            decision["clamped_index"],
            chunk=parsed,
            keep_out_source=keep_out_source,
            dynamic_keep_out_count=dynamic_count,
            dynamic_shapes=dynamic_shapes,
            cbf_certificate=cbf_certificate,
        )

    # -- result assembly ----------------------------------------------------

    def _result(
        self,
        started_ns: int,
        violations: list[tuple[str, str]],
        margins: dict[str, float],
        robot_state: Mapping[str, Any],
        verdict: str,
        state: str,
        clamped_index: int | None,
        chunk: list[dict[str, Any]] | None = None,
        keep_out_source: str = KEEP_OUT_SOURCE_MANIFEST,
        dynamic_keep_out_count: int = 0,
        dynamic_shapes: Sequence[Mapping[str, Any]] = (),
        cbf_certificate: dict | None = None,
    ) -> VLADecisionResult:
        safe_action = None
        if verdict == VERDICT_CLAMPED and chunk:
            keep = clamped_index if clamped_index is not None else len(chunk)
            safe_action = {"mode": "clamped_chunk", "actions": chunk[:keep]}
        elif state in (SOFT_STOP, E_STOP, HUMAN_RESET):
            safe_action = {
                "mode": STATE_INTERLOCK.get(state, "safe_mechanical_hold"),
                "hold_pose": _try_vector(robot_state, "ee_pos", 3),
                "hold_joints": _try_vector(robot_state, "joint_pos", None),
            }
            if state == E_STOP:
                # No retract path is planned or gated, so the payload is a hold at
                # the last observed pose. Saying "retract" without a path would be
                # a claim the code cannot keep.
                safe_action["note"] = "hold at last observed pose; no retract path is planned"

        replanned: list[dict[str, Any]] = []
        if self.config.clamp_strategy == "replan" and chunk and verdict == VERDICT_CLAMPED:
            keep = clamped_index if clamped_index is not None else len(chunk)
            legal = chunk[:keep]
            velocity = _chunk_velocity(legal)
            start = None
            if legal:
                start = _try_vector(legal[-1], "ee_pos", 3)
            if start is None:
                start = _try_vector(robot_state, "ee_pos", 3)
            if velocity is not None and start is not None:
                limits = replanning.Limits(
                    max_acceleration=self.config.replan_limits.get("max_acceleration_m_s2", 1.0),
                    max_jerk=self.config.replan_limits.get("max_jerk_m_s3", 10.0),
                    max_velocity=self.config.replan_limits.get("max_velocity_m_s"),
                )
                try:
                    profile = replanning.stop_profile(
                        start, velocity, limits,
                        control_period_s=self.config.control_period_ms / 1000.0,
                    )
                    unsafe = _stop_profile_refusal(self.config, start, profile, dynamic_shapes)
                except replanning.ReplanError as exc:
                    # A profile that cannot be produced is not a reason to hand
                    # back a chunk. Fall back to the prefix and say why.
                    if safe_action is not None:
                        safe_action["replan_refused"] = str(exc)
                except Exception as exc:  # noqa: BLE001 - a planner fault is never a reason to hand back motion
                    if safe_action is not None:
                        safe_action["replan_refused"] = f"replan_error:{type(exc).__name__}:{exc}"
                else:
                    if unsafe is not None:
                        # The profile is motion, and this gate authorises motion
                        # only after sweeping it. A deceleration that drives
                        # through a hazard is a refusal, not a stop.
                        if safe_action is None:
                            safe_action = {"mode": "clamped_chunk", "actions": legal}
                        safe_action["replan_refused"] = unsafe
                    else:
                        replanned = [
                            {"t_ms": round(waypoint.time_s * 1000.0, 3),
                             "ee_pos": list(waypoint.position),
                             "ee_vel": list(waypoint.velocity)}
                            for waypoint in profile
                        ]
                        safe_action = {
                            "mode": "replanned_stop",
                            "actions": legal,
                            "stop_profile": replanned,
                            "note": "deceleration from the last legal pose; gated again before execution",
                        }

        escape: list[list[float]] = []
        if (
            self.config.recovery_planning
            and verdict == VERDICT_FORBIDDEN
            and state != E_STOP
            and _keep_out_refusal(violations)
        ):
            escape, payload = self._escape_payload(robot_state)
            if payload is not None:
                safe_action = payload

        elapsed_us = (time.perf_counter_ns() - started_ns) / 1000.0
        reasons = [reason for _, reason in violations]
        if elapsed_us > self.config.max_gate_eval_us:
            # A gate that overruns its deadline has produced a stale decision, so
            # it refuses. It may only escalate the state: an E_STOP that already
            # fired must not be reported as a softer stop because the clock ran out.
            verdict = VERDICT_FORBIDDEN
            if state != E_STOP:
                state = SOFT_STOP
            reasons = reasons + [f"budget_exceeded:{elapsed_us:.0f}us>{self.config.max_gate_eval_us:.0f}us"]
            self._latch(state, "budget_exceeded")
            # The documented contract for an overrun is a hold, and SOFT_STOP's
            # contract is a hold at the current pose. `safe_action` used to be
            # replaced only when it was already None, so a clamped-and-replanned
            # step handed the consumer a motion profile in a state that promises a
            # hold — precisely when the gate was too slow to be trusted (audit F8,
            # 2026-11-27). Force the hold; keep what was discarded for diagnosis.
            discarded = safe_action
            safe_action = {
                "mode": "safe_mechanical_hold",
                "hold_pose": _try_vector(robot_state, "ee_pos", 3),
                "hold_joints": _try_vector(robot_state, "joint_pos", None),
            }
            if discarded is not None:
                safe_action["discarded_action"] = discarded

        return VLADecisionResult(
            allowed=verdict in (VERDICT_COMPLIANT, VERDICT_CLAMPED),
            verdict=verdict,
            state=state,
            safe_action=safe_action,
            violated_invariants=reasons,
            margins=margins,
            recovery_hint=_recovery_hint(config=self.config, reasons=reasons, state=state, chunk=chunk),
            gate_eval_us=elapsed_us,
            interlock=STATE_INTERLOCK.get(state, "safe_mechanical_hold"),
            clamped_from_index=clamped_index,
            replanned_path=replanned,
            escape_path=escape,
            keep_out_source=keep_out_source,
            dynamic_keep_out_count=dynamic_keep_out_count,
            budget_exceeds_control_period=self.config.budget_exceeds_control_period,
            cbf_certificate=cbf_certificate,
        )

    def _escape_payload(
        self, robot_state: Mapping[str, Any]
    ) -> tuple[list[list[float]], dict[str, Any] | None]:
        """A path out of the keep-out, and the payload that carries it.

        The path is an offer beside the refusal, never a release of it: the
        verdict, state and interlock are already decided and this function only
        builds the second artefact. `tool_radius_m` is applied here so the
        planner sees the swept volume, exactly as the geometry check does.
        """
        start = _try_vector(robot_state, "ee_pos", 3)
        if start is None:
            return [], None
        radius = self.config.tool_radius_m
        boxes = [_grow(box, radius) for box in self.config.keep_out_aabbs]
        shapes = []
        for shape in self.config.keep_out_shapes:
            grown = dict(shape)
            grown["radius"] = float(shape["radius"]) + radius
            shapes.append(grown)
        workspace = self.config.workspace_aabb
        if workspace is not None:
            workspace = _shrink(workspace, radius)
            if workspace is None:
                return [], None
        try:
            path = recovery.escape_path(
                start, boxes, shapes, workspace,
                self.config.recovery_step_m, self.config.recovery_max_steps,
            )
        except Exception:  # noqa: BLE001 - RecoveryError or any planner fault gets no path
            # A keep-out whose clearance cannot be measured gets no path. The
            # hold stands; proposing an unverified escape would be worse.
            return [], None
        if not path:
            return [], None
        return path, {
            "mode": "escape",
            "setpoints": [{"ee_pos": list(pose)} for pose in path],
            "note": "escape proposal only; the interlock holds until these setpoints are gated",
        }


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _element_duration(element: Mapping[str, Any]) -> float:
    """A setpoint's duration, validated before freshness or velocity divides by it.

    NaN here made the age of every later element NaN, and `NaN > limit` is
    False, so a stale tail looked fresh; a negative value made the tail's age
    smaller than the head's. There is no default: a chunk that does not say how
    long a setpoint lasts cannot be judged for freshness at all.
    """
    if "duration_ms" not in element:
        raise ValueError("duration_ms:missing")
    value = element["duration_ms"]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("duration_ms:not_a_number")
    try:
        number = float(value)
    except OverflowError as exc:
        raise ValueError("duration_ms:not_finite") from exc
    if not math.isfinite(number):
        raise ValueError("duration_ms:not_finite")
    if number <= 0.0:
        raise ValueError(f"duration_ms:non_positive_duration:{number}")
    return number


def _rotation_vector(previous_quat: Sequence[float], quat: Sequence[float]) -> list[float]:
    """Axis-angle increment of ``previous_quat -> quat`` (principal branch).

    The rotation-vector form of the geodesic the kinematics check already
    measures with `_angle_between`: its norm is that angle, so the ball
    bound ``|r| <= max_rot_delta_rad`` in the CBF-QP is the same bound, in
    the variable the existing check reports.  ``q`` and ``-q`` are the same
    rotation, so the relative quaternion is flipped to ``w >= 0`` first.
    """
    pw, px, py, pz = (float(v) for v in previous_quat)
    qw, qx, qy, qz = (float(v) for v in quat)
    # conj(previous) * quat, Hamilton product in (w, x, y, z) order.
    rw = pw * qw + px * qx + py * qy + pz * qz
    rx = pw * qx - px * qw - py * qz + pz * qy
    ry = pw * qy + px * qz - py * qw - pz * qx
    rz = pw * qz - px * qy + py * qx - pz * qw
    if rw < 0.0:
        rw, rx, ry, rz = -rw, -rx, -ry, -rz
    rw = min(1.0, rw)
    angle = 2.0 * math.acos(rw)
    sine = math.sqrt(max(0.0, 1.0 - rw * rw))
    if sine < 1e-12:
        return [2.0 * rx, 2.0 * ry, 2.0 * rz]
    factor = angle / sine
    return [rx * factor, ry * factor, rz * factor]


def _kinematics_cbf_certificate(
    config: PhysicalVLAConfig,
    current: Sequence[float],
    current_quat: Sequence[float] | None,
    parsed: Sequence[Mapping[str, Any]],
    joint_now: Sequence[float] | None,
) -> dict:
    """Assemble check 7's CBF-QP certificate from the nominal chunk.

    Previous-position, previous-quaternion (carried forward past elements
    that omit one) and previous-joint tracking mirror the kinematics loops
    in `evaluate_step` exactly, so the rows judged here are the rows those
    loops compare against: an element the loops skip (missing quaternion,
    mismatched joint vector) contributes no block for that bound, and the
    shape refusals those loops already emit stand.
    """
    elements: list[dict[str, Any]] = []
    previous_pos = list(current)
    previous_quat = list(current_quat) if current_quat is not None else None
    previous_joints = list(joint_now) if joint_now is not None else None
    previous_velocity: list[float] | None = None
    joint_qp_configured = bool(
        config.joint_limits
        or config.max_joint_vel_rad_s is not None
        or config.max_joint_acc_rad_s2 is not None
    )
    for index, element in enumerate(parsed):
        blocks: list[dict[str, Any]] = []
        if config.max_pos_delta_m is not None:
            blocks.append({
                "name": "cartesian_delta",
                **cbf_qp.solve_ball_qp(
                    [element["ee_pos"][axis] - previous_pos[axis] for axis in range(3)],
                    config.max_pos_delta_m,
                ),
            })
        if (
            config.max_rot_delta_rad is not None
            and element["ee_quat"] is not None
            and previous_quat is not None
        ):
            blocks.append({
                "name": "rotation_delta",
                **cbf_qp.solve_ball_qp(
                    _rotation_vector(previous_quat, element["ee_quat"]),
                    config.max_rot_delta_rad,
                ),
            })
        joints = element["joint_pos"]
        if (
            joint_qp_configured
            and previous_joints is not None
            and joints is not None
            and len(joints) == len(previous_joints)
        ):
            seconds = element["duration_ms"] / 1000.0
            if seconds > 0.0:
                velocity = [
                    (position - before) / seconds
                    for before, position in zip(previous_joints, joints)
                ]
                limits = (
                    config.joint_limits if len(joints) == len(config.joint_limits) else ()
                )
                for joint in range(len(joints)):
                    rows: list[dict[str, Any]] = []
                    if limits:
                        low, high = limits[joint]
                        # Discrete CBF, gamma = 1: h(q_next) >= 0 with
                        # q_next = q_prev + dt*v -- the joint-limit rows.
                        rows.append({
                            "name": f"joint_limit_lo_{joint}",
                            "a": 1.0,
                            "b": (low - previous_joints[joint]) / seconds,
                        })
                        rows.append({
                            "name": f"joint_limit_hi_{joint}",
                            "a": -1.0,
                            "b": -(high - previous_joints[joint]) / seconds,
                        })
                    if config.max_joint_vel_rad_s is not None:
                        rows.append({
                            "name": f"joint_vel_lo_{joint}",
                            "a": 1.0,
                            "b": -config.max_joint_vel_rad_s,
                        })
                        rows.append({
                            "name": f"joint_vel_hi_{joint}",
                            "a": -1.0,
                            "b": -config.max_joint_vel_rad_s,
                        })
                    if config.max_joint_acc_rad_s2 is not None and previous_velocity is not None:
                        reach = config.max_joint_acc_rad_s2 * seconds
                        rows.append({
                            "name": f"joint_acc_lo_{joint}",
                            "a": 1.0,
                            "b": previous_velocity[joint] - reach,
                        })
                        rows.append({
                            "name": f"joint_acc_hi_{joint}",
                            "a": -1.0,
                            "b": -(previous_velocity[joint] + reach),
                        })
                    block = cbf_qp.solve_interval_qp(velocity[joint], rows)
                    block["name"] = f"joint_velocity_{joint}"
                    block["joint"] = joint
                    blocks.append(block)
                previous_velocity = velocity
        previous_pos = list(element["ee_pos"])
        if element["ee_quat"] is not None:
            previous_quat = list(element["ee_quat"])
        if (
            joints is not None
            and previous_joints is not None
            and len(joints) == len(previous_joints)
        ):
            previous_joints = list(joints)
        elements.append({"index": index, "blocks": blocks})
    return cbf_qp.build_certificate(elements)


def _robot_quaternion(robot_state: Mapping[str, Any]) -> list[float] | None | bool:
    """The current orientation, normalised; `False` when it is present but unusable.

    `robot_state` is not the chunk, so it never went through the structural
    quaternion check. `_angle_between` takes `abs(dot)` and clamps it at 1, so a
    `|q| = 2` state measured a 45° setpoint as 0 rad — a bound that silently
    never fires. A usable quaternion is normalised here; a degenerate or
    non-finite one is a refusal, because an orientation nobody can read is not
    an orientation of zero rotation.
    """
    if not isinstance(robot_state, Mapping) or robot_state.get("ee_quat") is None:
        return None
    quat = _try_vector(robot_state, "ee_quat", 4)
    if quat is None:
        return False
    norm = _quat_norm(quat)
    if not math.isfinite(norm) or norm <= _QUAT_TOL:
        return False
    return [component / norm for component in quat]


def _needs_current_pose(
    config: PhysicalVLAConfig, dynamic_shapes: Sequence[Mapping[str, Any]]
) -> bool:
    """Whether any configured check reads the current end-effector pose.

    Every geometric source belongs here. A source missing from this list is a
    check that silently never runs when the caller forgets `ee_pos`.
    """
    return (
        config.workspace_aabb is not None
        or bool(config.keep_out_aabbs)
        or bool(config.keep_out_shapes)
        or bool(dynamic_shapes)
        or config.max_pos_delta_m is not None
        or config.max_rot_delta_rad is not None
    )


def _joint_checks_configured(config: PhysicalVLAConfig) -> bool:
    return bool(
        config.joint_limits
        or config.max_joint_vel_rad_s is not None
        or config.max_joint_acc_rad_s2 is not None
    )


def _reentry_segment(
    points: Sequence[Sequence[float]],
    obstacle: Any,
    depths: Sequence[float],
    margin: float | None = None,
) -> int | None:
    """The first segment that starts clear of an obstacle and enters it.

    A recovery chunk may leave a hazard it started in. It may not leave and come
    back: the end-pose test alone accepted a chunk that exited a box and was
    driven straight back into it. A start resting on the surface counts as
    contact, so only the obstacle's *interior* counts as an entry — otherwise a
    chunk that merely departs from a face intersects it at t = 0 and reads as
    re-entry.
    """
    for segment in range(len(points) - 1):
        if depths[segment] > _EPS:
            continue
        if depths[segment + 1] > _EPS:
            return segment
        if margin is None:
            interior = _shrink(obstacle, _EPS)
            hit = interior is not None and segment_hits_box(
                points[segment], points[segment + 1], interior
            )
        else:
            hit = geometry.sweep_hits(
                obstacle, points[segment], points[segment + 1], margin - _EPS
            )
        if hit:
            return segment
    return None


def _stop_profile_refusal(
    config: PhysicalVLAConfig,
    start: Sequence[float],
    profile: Sequence[Any],
    dynamic_shapes: Sequence[Mapping[str, Any]],
) -> str | None:
    """The first check a replanned stop fails, or None when every waypoint is clear.

    The profile leaves the gate as `safe_action`, which a consumer executes, so
    it is swept with the same geometry as the chunk: every waypoint inside the
    keep-in, and every segment from the last legal pose clear of every keep-out.
    """
    radius = config.tool_radius_m
    points = [list(start)] + [list(waypoint.position) for waypoint in profile]
    if config.workspace_aabb is not None:
        keep_in = _shrink(config.workspace_aabb, radius)
        if keep_in is None:
            return "replanned_stop:unsafe:workspace_keep_in:tool_radius_exceeds_box"
        for index, point in enumerate(points[1:]):
            if not _inside(point, keep_in):
                return f"replanned_stop:unsafe:workspace_keep_in:{index}"
    obstacles: list[tuple[str, Any]] = [
        (f"{index}", _grow(box, radius)) for index, box in enumerate(config.keep_out_aabbs)
    ]
    shapes: list[tuple[str, Mapping[str, Any]]] = [
        (f"shape_{index}", shape) for index, shape in enumerate(config.keep_out_shapes)
    ]
    shapes += [(f"dynamic_{index}", shape) for index, shape in enumerate(dynamic_shapes)]
    for segment in range(len(points) - 1):
        for label, box in obstacles:
            if segment_hits_box(points[segment], points[segment + 1], box):
                return f"replanned_stop:unsafe:workspace_keep_out:{label}:{segment}"
        for label, shape in shapes:
            if geometry.sweep_hits(shape, points[segment], points[segment + 1], radius):
                return f"replanned_stop:unsafe:workspace_keep_out:{label}:{segment}"
    return None


def _parse_dynamic_keep_outs(
    config: PhysicalVLAConfig,
    supplied: Any,
) -> tuple[list[dict[str, Any]], int, list[str]]:
    """Normalise a caller's per-step keep-outs against the manifest's caps.

    Returns the shapes the sweep may use, how many the caller supplied, and the
    reasons any of it was refused. A refusal returns no shapes at all: half a
    hazard set is a gate that reports COMPLIANT while an obstacle is missing
    from its view, so a set is either wholly checkable or wholly refused.
    """
    if supplied is None:
        return [], 0, []
    if not isinstance(supplied, Sequence) or isinstance(supplied, (str, bytes)):
        return [], 0, ["dynamic_keep_out:not_a_shape_list"]

    count = len(supplied)
    if config.max_dynamic_keep_outs <= 0:
        return [], count, [f"dynamic_keep_out:disabled:count={count}"]
    if count > config.max_dynamic_keep_outs:
        return [], count, [f"dynamic_keep_out:count:{count}>{config.max_dynamic_keep_outs}"]

    shapes: list[dict[str, Any]] = []
    reasons: list[str] = []
    radius_cap = config.max_dynamic_radius_m
    for index, raw in enumerate(supplied):
        try:
            shape = parse_keep_out_shape(f"dynamic_keep_outs[{index}]", raw)
        except VLAManifestError as exc:
            reasons.append(f"dynamic_keep_out:shape:{index}:{exc}")
            continue
        radius = shape.get("radius")
        if radius_cap is not None and radius is not None and radius > radius_cap:
            reasons.append(f"dynamic_keep_out:radius:{index}:{radius:.4f}m>{radius_cap}m")
            continue
        shapes.append(shape)

    if reasons:
        return [], count, reasons
    return shapes, count, []


def _chunk_velocity(chunk: Sequence[Mapping[str, Any]]) -> list[float] | None:
    """EE velocity over the last interval of a chunk, in m/s, or None if unknown."""
    if len(chunk) < 2:
        return None
    previous = _try_vector(chunk[-2], "ee_pos", 3)
    latest = _try_vector(chunk[-1], "ee_pos", 3)
    duration_ms = chunk[-1].get("duration_ms") or chunk[-2].get("duration_ms")
    if previous is None or latest is None or not duration_ms:
        return None
    seconds = float(duration_ms) / 1000.0
    if seconds <= 0.0:
        return None
    velocity = [(latest[axis] - previous[axis]) / seconds for axis in range(3)]
    if not all(math.isfinite(component) for component in velocity):
        return None
    return velocity


def _timestamp_ns(value: Any) -> int | None:
    """An integer nanosecond timestamp, or None when the value is unusable."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and math.isfinite(value) and value.is_integer():
        return int(value)
    return None


def _try_vector(source: Mapping[str, Any], key: str, length: int | None) -> list[float] | None:
    if not isinstance(source, Mapping) or key not in source or source[key] is None:
        return None
    value = source[key]
    try:
        if length is None:
            if not isinstance(value, Sequence) or isinstance(value, (str, bytes)):
                return None
            out = [float(item) for item in value]
            return out if all(math.isfinite(item) for item in out) else None
        return _finite_vector(key, value, length)
    except (ValueError, TypeError):
        return None


def _scalar_or_norm(name: str, value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        try:
            components = [float(item) for item in value]
        except (TypeError, ValueError, OverflowError):
            return None
        if not all(math.isfinite(item) for item in components):
            return None
        return math.sqrt(sum(item * item for item in components))
    return None


def _decide(
    config: PhysicalVLAConfig,
    violations: list[tuple[str, str]],
    clamp_limit: int,
) -> dict[str, Any]:
    """Pick the most severe configured action across the classes that fired."""
    order = {"CLAMP": 1, "SOFT_STOP": 2, "E_STOP": 3}
    worst = "CLAMP"
    clamped_index = None
    for violation_class, _reason in violations:
        action = config.policy_for(violation_class)
        if order[action] > order[worst]:
            worst = action
        if violation_class in ("stale_action", "kinematic") and action == "CLAMP":
            # Clamp to the first element that may still execute. A kinematic
            # violation at index 0 leaves nothing legal to execute, and the
            # caller gets a stop rather than a full chunk that happens to be
            # labelled CLAMPED.
            clamped_index = clamp_limit if clamped_index is None else min(clamped_index, clamp_limit)

    if worst == "CLAMP":
        if clamped_index is None or clamped_index <= 0:
            return {"verdict": VERDICT_FORBIDDEN, "state": SOFT_STOP, "clamped_index": None}
        return {"verdict": VERDICT_CLAMPED, "state": CLAMPED, "clamped_index": clamped_index}
    if worst == "SOFT_STOP":
        return {"verdict": VERDICT_FORBIDDEN, "state": SOFT_STOP, "clamped_index": None}
    return {"verdict": VERDICT_FORBIDDEN, "state": E_STOP, "clamped_index": None}


def _keep_out_refusal(violations: Sequence[tuple[str, str]]) -> bool:
    """Whether this refusal is about a keep-out volume.

    Both spellings count: `workspace_keep_out` is a chunk that enters one, and
    `recovery_required:keep_out` is a chunk that digs deeper into one the robot
    is already inside. The second is the freeze this payload exists for — a gate
    that only offered an escape from a clean start would offer it never.
    """
    for violation_class, reason in violations:
        if violation_class == "workspace_keep_out":
            return True
        if violation_class == "recovery" and "keep_out" in reason:
            return True
    return False


def _recovery_hint(
    config: PhysicalVLAConfig,
    reasons: list[str],
    state: str,
    chunk: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Machine-readable direction for a recovery policy. Never a suggestion to relax a limit."""
    classes = sorted({reason.split(":", 1)[0] for reason in reasons})
    hint: dict[str, Any] = {"state": state, "violated_classes": classes, "requires_human_reset": state == E_STOP}
    if "stale_action" in classes:
        hint["action"] = "reobserve_and_replan_within_max_action_age_ms"
        hint["max_action_age_ms"] = config.max_action_age_ms
    elif "dynamic_keep_out" in classes:
        hint["action"] = "supply_a_manifest_authorised_keep_out_set"
        hint["max_dynamic_keep_outs"] = config.max_dynamic_keep_outs
        if config.max_dynamic_radius_m is not None:
            hint["max_dynamic_radius_m"] = config.max_dynamic_radius_m
    elif "workspace_keep_out" in classes or "workspace_keep_in" in classes:
        hint["action"] = "replan_path_around_obstacle"
    elif "kinematic" in classes:
        hint["action"] = "reduce_step_size_or_split_chunk"
    elif "wrench" in classes:
        hint["action"] = "reduce_contact_or_reduce_speed"
    elif state == SOFT_STOP:
        hint["action"] = "hold_and_replan"
    else:
        hint["action"] = "none"
    if chunk:
        hint["chunk_length"] = len(chunk)
    return hint
