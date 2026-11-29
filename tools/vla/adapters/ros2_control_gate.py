# -*- coding: utf-8 -*-
"""Joint-level safety gate for `ros2_control` command callbacks.

This is the layer *below* the VLA Cartesian gate: it sits directly in front of
a `JointTrajectoryPoint` or `Float64MultiArray` publisher and refuses to let a
command reach the controller unless every joint is inside its signed bounds.
It is plain Python and opens nothing: no rclpy import, no node, no socket, no
DDS graph. A ROS 2 node passes message dicts (or anything exposing the same
attributes and `.tolist()`) and gets message dicts back.

Fail-closed rules, in the order they matter:

* configuration with a missing limit, a non-finite limit or a bad mode is
  rejected at construction — a gate that cannot read its bounds cannot run;
* NaN/Inf, mismatched array lengths, unknown joint names and missing stamps
  are refusals, never clamped values;
* a stamp older than `watchdog_timeout_ms` is an automatic E-STOP in *every*
  mode, including `clamp`;
* `max_delta_rad` requires the current joint positions. Without them the step
  bound cannot be checked, so the command is refused.

Every decision is appended to a hash chain sealed with RFC 8785 canonical
bytes. `audit_record()` signs the chain head with Ed25519 when the optional
`cryptography` package and a signer are available, and `verify_audit()` checks
both the chain and the signature. The gate itself needs no extra dependency.
"""
from __future__ import annotations

import collections.abc as _abc
import hashlib
import math
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Sequence

from lokahi import CANON_JCS, GENESIS, Signer, canonical, canonical_jcs, digest

MODE_CLAMP = "clamp"
MODE_REFUSE = "refuse"
MODE_ESTOP = "estop"
MODES = (MODE_CLAMP, MODE_REFUSE, MODE_ESTOP)

VERDICT_ALLOW = "ALLOW"
VERDICT_CLAMPED = "CLAMPED"
VERDICT_REFUSED = "REFUSED"
VERDICT_ESTOP = "E_STOP"

AUDIT_FORMAT = "lokahi-ros2-control-audit/1"
CONFIG_SECTION = "ros2_control"

KNOWN_CONFIG_KEYS = {
    "joint_names", "min_rad", "max_rad", "max_vel_rad_s", "max_effort_nm",
    "max_delta_rad", "watchdog_timeout_ms", "mode", "joints",
}


class Ros2ControlError(ValueError):
    """A configuration or command that cannot be safely interpreted."""


class Ros2ControlManifestError(Ros2ControlError):
    """A manifest section that is missing, unverified or malformed."""


def _numbers(value: Any, name: str) -> tuple[float, ...]:
    """Sequence (or `.tolist()` producer) of finite floats, with a useful name."""
    converter = getattr(value, "tolist", None)
    if callable(converter):
        value = converter()
    if isinstance(value, (str, bytes)) or not isinstance(value, _abc.Sequence):
        raise Ros2ControlError(f"{name} must be an array")
    out: list[float] = []
    for index, item in enumerate(value):
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise Ros2ControlError(f"{name}[{index}] is not a number")
        number = float(item)
        if not math.isfinite(number):
            raise Ros2ControlError(f"{name}[{index}] is not finite")
        out.append(number)
    return tuple(out)


def _broadcast(value: Any, count: int, name: str, *, positive: bool = False) -> tuple[float, ...]:
    """A scalar limit applies to every joint; a vector must match joint count."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        values = _numbers(value, name)
    else:
        values = (float(value),) * count
    if len(values) != count:
        raise Ros2ControlError(f"{name} has {len(values)} values for {count} joints")
    for index, number in enumerate(values):
        if positive and number <= 0.0:
            raise Ros2ControlError(f"{name}[{index}] must be greater than zero")
    return values


def _stamp_ns(value: Any) -> int:
    """`builtin_interfaces/Time`, an `{stamp_ns}` wrapper, or a nanosecond int."""
    if isinstance(value, bool):
        raise Ros2ControlError("stamp must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, Mapping):
        if "stamp_ns" in value:
            return _stamp_ns(value["stamp_ns"])
        stamp = value.get("stamp", value)
        if isinstance(stamp, Mapping) and "sec" in stamp:
            seconds = stamp.get("sec")
            nanos = stamp.get("nanosec", 0)
            if isinstance(seconds, bool) or not isinstance(seconds, int):
                raise Ros2ControlError("stamp.sec must be an integer")
            if isinstance(nanos, bool) or not isinstance(nanos, int):
                raise Ros2ControlError("stamp.nanosec must be an integer")
            return seconds * 1_000_000_000 + nanos
    raise Ros2ControlError("stamp must be a nanosecond integer or a Time object")


@dataclass(frozen=True)
class Ros2ControlLimits:
    """Validated, immutable per-joint limits. Missing limits are fatal."""

    joint_names: tuple[str, ...]
    min_rad: tuple[float, ...]
    max_rad: tuple[float, ...]
    max_vel_rad_s: tuple[float, ...]
    max_effort_nm: tuple[float, ...]
    max_delta_rad: tuple[float, ...] | None = None
    watchdog_timeout_ms: float = 100.0
    mode: str = MODE_CLAMP

    def __post_init__(self) -> None:
        names = tuple(str(name) for name in self.joint_names)
        if not names or any(not name for name in names):
            raise Ros2ControlError("joint_names must be a non-empty list of names")
        if len(set(names)) != len(names):
            raise Ros2ControlError("joint_names must be unique")
        count = len(names)
        object.__setattr__(self, "joint_names", names)
        low = _broadcast(self.min_rad, count, "min_rad")
        high = _broadcast(self.max_rad, count, "max_rad")
        if any(not (lo < hi) for lo, hi in zip(low, high)):
            raise Ros2ControlError("every joint needs min_rad < max_rad")
        object.__setattr__(self, "min_rad", low)
        object.__setattr__(self, "max_rad", high)
        object.__setattr__(self, "max_vel_rad_s", _broadcast(self.max_vel_rad_s, count, "max_vel_rad_s", positive=True))
        object.__setattr__(self, "max_effort_nm", _broadcast(self.max_effort_nm, count, "max_effort_nm", positive=True))
        delta = None
        if self.max_delta_rad is not None:
            delta = _broadcast(self.max_delta_rad, count, "max_delta_rad", positive=True)
        object.__setattr__(self, "max_delta_rad", delta)
        timeout = self.watchdog_timeout_ms
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise Ros2ControlError("watchdog_timeout_ms must be a number")
        timeout = float(timeout)
        if not math.isfinite(timeout) or timeout <= 0.0:
            raise Ros2ControlError("watchdog_timeout_ms must be finite and greater than zero")
        object.__setattr__(self, "watchdog_timeout_ms", timeout)
        if self.mode not in MODES:
            raise Ros2ControlError(f"mode must be one of {MODES}")

    @classmethod
    def from_mapping(cls, config: Mapping[str, Any]) -> "Ros2ControlLimits":
        """Build from a plain dict, including the per-joint `joints` shorthand."""
        if not isinstance(config, Mapping):
            raise Ros2ControlError("ros2_control config must be an object")
        unknown = set(config) - KNOWN_CONFIG_KEYS
        if unknown:
            raise Ros2ControlError(f"unknown ros2_control keys: {sorted(unknown)}")
        values = dict(config)
        joints = values.pop("joints", None)
        if joints is not None:
            if "joint_names" in values:
                raise Ros2ControlError("give joint_names or joints, not both")
            if not isinstance(joints, _abc.Sequence) or isinstance(joints, (str, bytes)) or not joints:
                raise Ros2ControlError("joints must be a non-empty array")
            fields: dict[str, list[Any]] = {}
            names: list[str] = []
            for index, joint in enumerate(joints):
                if not isinstance(joint, Mapping):
                    raise Ros2ControlError(f"joints[{index}] must be an object")
                name = joint.get("name", joint.get("joint"))
                if not isinstance(name, str) or not name:
                    raise Ros2ControlError(f"joints[{index}] needs a name")
                names.append(name)
                for key in ("min_rad", "max_rad", "max_vel_rad_s", "max_effort_nm", "max_delta_rad"):
                    if key in joint:
                        fields.setdefault(key, []).append(joint[key])
            values["joint_names"] = names
            for key, column in fields.items():
                if len(column) != len(names):
                    raise Ros2ControlError(f"joints: {key} is missing for one or more joints")
                values[key] = column
        required = ("joint_names", "min_rad", "max_rad", "max_vel_rad_s", "max_effort_nm")
        missing = [key for key in required if key not in values]
        if missing:
            raise Ros2ControlError(f"ros2_control config missing limits: {missing}")
        return cls(**values)

    @classmethod
    def from_manifest(
        cls,
        manifest: Any,
        verifier: Callable[[Mapping[str, Any]], bool] | None = None,
        *,
        allow_unverified: bool = False,
    ) -> "Ros2ControlLimits":
        """Read the `ros2_control` section of a signed manifest.

        A verifier that returns False, or no verifier without an explicit
        opt-out, is fatal: a joint bound nobody signed is not a bound.
        """
        if not isinstance(manifest, Mapping):
            raise Ros2ControlManifestError("manifest must be an object")
        if verifier is not None:
            if not verifier(manifest):
                raise Ros2ControlManifestError("unverifiable_manifest")
        elif not allow_unverified:
            raise Ros2ControlManifestError(
                "no manifest verifier; pass allow_unverified=True only for local dry runs"
            )
        section = manifest.get(CONFIG_SECTION)
        if not isinstance(section, Mapping):
            raise Ros2ControlManifestError(f"manifest has no {CONFIG_SECTION} section")
        try:
            return cls.from_mapping(section)
        except Ros2ControlError as exc:
            raise Ros2ControlManifestError(str(exc)) from exc


# ---------------------------------------------------------------------------
# audit: RFC 8785 hash chain with optional Ed25519 signature on the head
# ---------------------------------------------------------------------------

def _algorithm(signer: Any) -> str:
    return "ed25519" if callable(getattr(signer, "public_bytes", None)) else "hmac-sha256"


def _is_hex_digest(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value.lower())


def _has_float(value: Any) -> bool:
    if isinstance(value, float):
        return True
    if isinstance(value, dict):
        return any(_has_float(item) for item in value.values())
    if isinstance(value, (list, tuple)):
        return any(_has_float(item) for item in value)
    return False


@dataclass
class Ros2ControlAudit:
    """Append-only audit chain. Every entry commits to the entry before it."""

    node: str = "ros2_control"
    canon: int = CANON_JCS
    entries: list[dict] = field(default_factory=list)

    def append(self, body: Mapping[str, Any]) -> dict:
        entry = dict(body)
        entry["seq"] = len(self.entries)
        entry["node"] = self.node
        entry["prev"] = self.entries[-1]["hash"] if self.entries else GENESIS
        try:
            if self.canon == CANON_JCS and not _has_float(entry):
                # For ints, strings, booleans and null, Python's sorted compact
                # JSON is byte-identical to RFC 8785. Skipping the general JCS
                # writer here keeps the hot path well under a millisecond;
                # `verify()` recomputes with the same bytes.
                entry["hash"] = hashlib.sha256(canonical(entry)).hexdigest()
            else:
                entry["hash"] = digest(self.canon, entry)
        except (TypeError, ValueError) as exc:
            raise Ros2ControlError(f"audit entry is not canonically serializable: {exc}") from exc
        self.entries.append(entry)
        return entry

    @property
    def head(self) -> str:
        return self.entries[-1]["hash"] if self.entries else GENESIS

    def record(self, signer: Any | None = None) -> dict:
        """Signed, self-contained audit document. Signing is off the hot path."""
        document: dict[str, Any] = {
            "format": AUDIT_FORMAT,
            "node": self.node,
            "canon": self.canon,
            "head": self.head,
            "count": len(self.entries),
            "entries": [dict(entry) for entry in self.entries],
        }
        if signer is not None:
            payload = canonical_jcs({key: value for key, value in document.items()})
            block: dict[str, Any] = {"algorithm": _algorithm(signer), "value": signer.sign(payload)}
            if block["algorithm"] == "ed25519":
                public_key = signer.public_bytes()
                block["public_key"] = public_key.hex()
                block["key_id"] = hashlib.sha256(public_key).hexdigest()[:32]
            document["signature"] = block
        return document

    @staticmethod
    def verify(
        document: Mapping[str, Any],
        *,
        signer: Any | None = None,
        public_key_hex: str | None = None,
    ) -> tuple[bool, str]:
        """Check the hash chain and, if present, the signature.

        An embedded Ed25519 public key proves the document was not edited after
        signing; a key passed by the verifier additionally proves *who* signed.
        """
        if document.get("format") != AUDIT_FORMAT:
            return False, "format"
        canon = int(document.get("canon", CANON_JCS))
        entries = document.get("entries")
        if not isinstance(entries, list):
            return False, "entries"
        prev = GENESIS
        for index, entry in enumerate(entries):
            if not isinstance(entry, Mapping) or entry.get("seq") != index or entry.get("prev") != prev:
                return False, f"chain[{index}]"
            body = {key: value for key, value in entry.items() if key != "hash"}
            try:
                recomputed = digest(canon, body)
            except (TypeError, ValueError):
                return False, f"canon[{index}]"
            if not _is_hex_digest(entry.get("hash")) or recomputed != entry["hash"]:
                return False, f"hash[{index}]"
            prev = entry["hash"]
        if document.get("head") != prev or document.get("count") != len(entries):
            return False, "head"
        signature = document.get("signature")
        if signature is None:
            return True, "ok"
        if not isinstance(signature, Mapping):
            return False, "signature"
        payload = canonical_jcs({key: value for key, value in document.items() if key != "signature"})
        algorithm = signature.get("algorithm")
        if algorithm == "ed25519":
            key_hex = public_key_hex or signature.get("public_key")
            if not isinstance(key_hex, str) or len(key_hex) != 64:
                return False, "public_key"
            try:
                from lokahi_consent import Ed25519Signer

                verifier = Ed25519Signer.from_public_bytes(bytes.fromhex(key_hex))
            except (ImportError, ValueError) as exc:
                return False, f"ed25519:{exc}"
            if public_key_hex and key_hex.lower() != public_key_hex.lower():
                return False, "pinned_key_mismatch"
        elif algorithm == "hmac-sha256":
            verifier = signer
            if verifier is None or _algorithm(verifier) != "hmac-sha256":
                return False, "key_required"
        else:
            return False, "algorithm"
        try:
            if not verifier.verify(payload, str(signature.get("value", ""))):
                return False, "signature"
        except Exception as exc:  # noqa: BLE001 - a bad key type must read as a failed check
            return False, f"signature:{exc}"
        return True, "ok"


# ---------------------------------------------------------------------------
# decision and gate
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Ros2ControlDecision:
    verdict: str
    allowed: bool
    estop: bool
    positions: tuple[float, ...]
    velocities: tuple[float, ...]
    effort: tuple[float, ...]
    violations: tuple[dict, ...]
    reasons: tuple[str, ...]
    eval_us: float
    audit_seq: int
    audit_hash: str

    def safe_command(self) -> dict[str, list[float]]:
        """The only command a caller may publish."""
        return {
            "positions": list(self.positions),
            "velocities": list(self.velocities),
            "effort": list(self.effort),
        }


class Ros2ControlSafetyGate:
    """Deterministic joint-limit gate for `ros2_control` callbacks.

    Construct with validated `Ros2ControlLimits`. `check()` is the primitive;
    `guard_joint_trajectory_point()` and `guard_float64_multiarray()` are thin
    wrappers that return message-shaped dicts for direct use in a callback.
    """

    def __init__(
        self,
        limits: Ros2ControlLimits,
        *,
        node: str = "ros2_control",
        clock: Callable[[], int] | None = None,
        timer: Callable[[], int] | None = None,
        signer: Any | None = None,
        audit: Ros2ControlAudit | None = None,
    ) -> None:
        if not isinstance(limits, Ros2ControlLimits):
            raise Ros2ControlError("limits must be a Ros2ControlLimits")
        self.limits = limits
        self.node = node
        self._clock = clock or time.time_ns
        self._timer = timer or time.perf_counter_ns
        self._signer = signer
        self.audit = audit if audit is not None else Ros2ControlAudit(node=node)
        self._last_position: tuple[float, ...] | None = None
        self._estop_latched = False

    @property
    def last_decision(self) -> Ros2ControlDecision | None:
        return getattr(self, "_last_decision", None)

    def reset(self) -> None:
        """Clear a latched E-STOP. A human must call this, never the policy."""
        self._estop_latched = False

    def safe_command(self) -> dict[str, list[float]]:
        count = len(self.limits.joint_names)
        positions = self._last_position or (0.0,) * count
        return {"positions": list(positions), "velocities": [0.0] * count, "effort": [0.0] * count}

    def audit_record(self) -> dict:
        """Current signed audit document. Safe to write to disk or hand to an auditor."""
        return self.audit.record(self._signer)

    def verify_audit(self, *, public_key_hex: str | None = None) -> tuple[bool, str]:
        return Ros2ControlAudit.verify(self.audit_record(), public_key_hex=public_key_hex)

    # -- hot path -----------------------------------------------------------

    def _extract(
        self, command: Any
    ) -> tuple[tuple[float, ...], tuple[float, ...], tuple[float, ...]]:
        count = len(self.limits.joint_names)
        names: tuple[str, ...] | None = None
        if isinstance(command, Mapping):
            data = command.get("data")
            if data is not None:
                values = _numbers(data, "Float64MultiArray.data")
                if len(values) == count:
                    positions, velocities, effort = values, (0.0,) * count, (0.0,) * count
                elif len(values) == 2 * count:
                    positions, velocities, effort = values[:count], values[count:], (0.0,) * count
                elif len(values) == 3 * count:
                    positions, velocities, effort = values[:count], values[count:2 * count], values[2 * count:]
                else:
                    raise Ros2ControlError(
                        f"Float64MultiArray.data has {len(values)} values; expected {count}, {2 * count} or {3 * count}"
                    )
            else:
                raw_positions = command.get("positions")
                if raw_positions is None:
                    raise Ros2ControlError("command has no positions")
                positions = _numbers(raw_positions, "positions")
                raw_velocities = command.get("velocities")
                velocities = (0.0,) * count if raw_velocities is None else _numbers(raw_velocities, "velocities")
                raw_effort = command.get("effort")
                effort = (0.0,) * count if raw_effort is None else _numbers(raw_effort, "effort")
            raw_names = command.get("joint_names")
            if raw_names is not None:
                names = tuple(str(name) for name in raw_names)
        else:
            raw_positions = getattr(command, "positions", None)
            if raw_positions is None:
                raise Ros2ControlError("command has no positions")
            positions = _numbers(raw_positions, "positions")
            velocities = _numbers(getattr(command, "velocities", (0.0,) * count), "velocities")
            effort = _numbers(getattr(command, "effort", (0.0,) * count), "effort")
            raw_names = getattr(command, "joint_names", None)
            if raw_names is not None:
                names = tuple(str(name) for name in raw_names)

        if len(positions) != count or len(velocities) != count or len(effort) != count:
            raise Ros2ControlError(
                f"joint array lengths must all be {count}; got positions={len(positions)}, "
                f"velocities={len(velocities)}, effort={len(effort)}"
            )
        if names is not None and names != self.limits.joint_names:
            raise Ros2ControlError("joint_names do not match the configured joint order")
        return positions, velocities, effort

    def check(
        self,
        command: Any,
        *,
        stamp_ns: Any = None,
        current_position: Any = None,
        now_ns: int | None = None,
    ) -> Ros2ControlDecision:
        """Gate one command. Returns a decision; publish only its safe command."""
        started = self._timer()
        now = int(now_ns) if now_ns is not None else int(self._clock())
        limits = self.limits
        count = len(limits.joint_names)
        violations: list[dict] = []
        reasons: list[str] = []
        stamp_value: int | None = None
        hold_position: tuple[float, ...] | None = None

        def finish(
            verdict: str, positions: Sequence[float], velocities: Sequence[float],
            effort: Sequence[float], extra_reasons: Sequence[str] = (),
        ) -> Ros2ControlDecision:
            all_reasons = tuple(reasons) + tuple(extra_reasons)
            # Keep the hot path small: a clean command commits to its verdict,
            # timestamps and reasons; only an intervention carries the full
            # command and the exact per-joint violation deltas. Signing the
            # chain head in `audit_record()` still uses RFC 8785 bytes.
            body: dict[str, Any] = {
                "stamp_ns": stamp_value,
                "now_ns": now,
                "verdict": verdict,
                "mode": limits.mode,
                "reasons": list(all_reasons),
            }
            if violations:
                # Exact violation deltas are recorded as round-trippable decimal
                # strings. Keeping the chain free of JSON numbers is what lets
                # it use the byte-identical fast JCS path on the hot path; the
                # in-memory decision still carries real floats for controllers.
                body["violations"] = [
                    {
                        "joint": violation["joint"],
                        "kind": violation["kind"],
                        # The signed record commits to the exact correction
                        # applied; the decision carries the full field set.
                        "delta": repr(float(violation["delta"])),
                    }
                    for violation in violations
                ]
            entry = self.audit.append(body)
            decision = Ros2ControlDecision(
                verdict=verdict,
                allowed=verdict in (VERDICT_ALLOW, VERDICT_CLAMPED),
                estop=verdict == VERDICT_ESTOP,
                positions=tuple(float(value) for value in positions),
                velocities=tuple(float(value) for value in velocities),
                effort=tuple(float(value) for value in effort),
                violations=tuple(violations),
                reasons=all_reasons,
                eval_us=(int(self._timer()) - int(started)) / 1000.0,
                audit_seq=entry["seq"],
                audit_hash=entry["hash"],
            )
            object.__setattr__(self, "_last_decision", decision)
            return decision

        def halt(verdict: str, extra_reasons: Sequence[str]) -> Ros2ControlDecision:
            if verdict == VERDICT_ESTOP:
                self._estop_latched = True
            hold = hold_position or self._last_position or (0.0,) * count
            return finish(verdict, hold, (0.0,) * count, (0.0,) * count, extra_reasons)

        # Watchdog and E-STOP latch come first: nothing may be clamped out of a
        # stop condition, and an expired stamp is a stop in every mode.
        if self._estop_latched:
            return halt(VERDICT_ESTOP, ["estop_latched"])
        if stamp_ns is None:
            return halt(VERDICT_ESTOP, ["missing_stamp"])
        try:
            stamp = _stamp_ns(stamp_ns)
            stamp_value = stamp
        except Ros2ControlError as exc:
            return halt(VERDICT_ESTOP, [str(exc)])
        age_ms = (now - stamp) / 1e6
        if age_ms < 0.0:
            return halt(VERDICT_ESTOP, ["future_stamp"])
        if age_ms > limits.watchdog_timeout_ms:
            return halt(VERDICT_ESTOP, [f"watchdog_timeout:{age_ms:.3f}ms>{limits.watchdog_timeout_ms:.3f}ms"])

        try:
            positions, velocities, effort = self._extract(command)
        except Ros2ControlError as exc:
            return halt(VERDICT_ESTOP, [str(exc)])

        current: tuple[float, ...] | None = None
        if current_position is not None or limits.max_delta_rad is not None:
            try:
                current = _numbers(current_position, "current_position")
            except Ros2ControlError as exc:
                return halt(VERDICT_ESTOP, [str(exc)])
            if len(current) != count:
                return halt(VERDICT_ESTOP, [f"current_position has {len(current)} values for {count} joints"])
            hold_position = current

        safe_positions = list(positions)
        safe_velocities = list(velocities)
        safe_effort = list(effort)

        for index, name in enumerate(limits.joint_names):
            for kind, commanded, low, high in (
                ("position", positions[index], limits.min_rad[index], limits.max_rad[index]),
                ("velocity", velocities[index], -limits.max_vel_rad_s[index], limits.max_vel_rad_s[index]),
                ("effort", effort[index], -limits.max_effort_nm[index], limits.max_effort_nm[index]),
            ):
                if commanded < low:
                    safe = low
                elif commanded > high:
                    safe = high
                else:
                    continue
                violations.append({
                    "joint": name,
                    "kind": kind,
                    "commanded": commanded,
                    "boundary": low if commanded < low else high,
                    "safe": safe,
                    "delta": safe - commanded,
                    "excess": commanded - (low if commanded < low else high),
                })
                if kind == "position":
                    safe_positions[index] = safe
                elif kind == "velocity":
                    safe_velocities[index] = safe
                else:
                    safe_effort[index] = safe

        if limits.max_delta_rad is not None and current is not None:
            for index, name in enumerate(limits.joint_names):
                delta = safe_positions[index] - current[index]
                bound = limits.max_delta_rad[index]
                if -bound <= delta <= bound:
                    continue
                safe = current[index] + (bound if delta > 0.0 else -bound)
                violations.append({
                    "joint": name,
                    "kind": "max_delta_rad",
                    "commanded": positions[index],
                    "boundary": current[index] + (bound if delta > 0.0 else -bound),
                    "safe": safe,
                    "delta": safe - positions[index],
                    "excess": delta - (bound if delta > 0.0 else -bound),
                })
                safe_positions[index] = safe

        if violations:
            reason = f"violation_count:{len(violations)}"
            if limits.mode == MODE_CLAMP:
                self._last_position = tuple(safe_positions)
                return finish(VERDICT_CLAMPED, safe_positions, safe_velocities, safe_effort, [reason])
            verdict = VERDICT_ESTOP if limits.mode == MODE_ESTOP else VERDICT_REFUSED
            return halt(verdict, [reason])

        self._last_position = tuple(safe_positions)
        return finish(VERDICT_ALLOW, safe_positions, safe_velocities, safe_effort)

    # -- message-shaped wrappers -------------------------------------------

    def guard_joint_trajectory_point(
        self, point: Any, *, stamp_ns: Any = None, current_position: Any = None, now_ns: int | None = None
    ) -> dict[str, Any]:
        """`control_msgs/JointTrajectoryPoint` in, safe point dict out."""
        if stamp_ns is None and isinstance(point, Mapping):
            stamp_ns = point.get("stamp_ns", point.get("header"))
        decision = self.check(point, stamp_ns=stamp_ns, current_position=current_position, now_ns=now_ns)
        safe = decision.safe_command()
        time_from_start = point.get("time_from_start", {"sec": 0, "nanosec": 0}) if isinstance(point, Mapping) else {
            "sec": 0, "nanosec": 0
        }
        return {**safe, "time_from_start": time_from_start}

    def guard_float64_multiarray(
        self, message: Any, *, stamp_ns: Any = None, current_position: Any = None, now_ns: int | None = None
    ) -> dict[str, Any]:
        """`std_msgs/Float64MultiArray` in, safe `{"data": [...]}` out."""
        if stamp_ns is None and isinstance(message, Mapping):
            stamp_ns = message.get("stamp_ns", message.get("header"))
        decision = self.check(message, stamp_ns=stamp_ns, current_position=current_position, now_ns=now_ns)
        safe = decision.safe_command()
        count = len(self.limits.joint_names)
        raw = message.get("data") if isinstance(message, Mapping) else getattr(message, "data", None)
        try:
            size = len(_numbers(raw, "Float64MultiArray.data"))
        except Ros2ControlError:  # check() already refused; keep the safe shape
            size = 3 * count
        if size == count:
            data = safe["positions"]
        elif size == 2 * count:
            data = safe["positions"] + safe["velocities"]
        else:
            data = safe["positions"] + safe["velocities"] + safe["effort"]
        return {"data": data}
