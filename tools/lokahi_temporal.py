# -*- coding: utf-8 -*-
"""Stateful sequence dimension for the deterministic gate.

Cedar and the other policy-as-code engines decide one request at a time. They
can say "this payment is under $2,000" but not "the payments in the last 24
hours sum to under $5,000", so an agent can split one refused $5,000 action
into three allowed $2,000 actions. This module is the missing state: a
sliding-window read over the same hash-chained :class:`lokahi.Ledger` that
already records every decision.

The dimension is deliberately small. It is **not** a policy language:

    "sequence": {
      "window_seconds": 86400,
      "tools": ["pay_invoice", "wire_transfer"],
      "amount_arg": "amount_usd",
      "amount_cap": 5000,
      "max_calls": 10,
      "on_exceed": "clamp",
      "approval_once": true,
      "principal_scope": "per_agent",
      "principal_max_calls": 3,
      "principal_amount_cap": 200,
      "denied_calls": {"max": 20, "cooldown_seconds": 300},
      "reservation": {"per_call_cap": 50, "ttl_seconds": 120}
    }

`window_seconds`, `amount_arg`, `amount_cap`, `max_calls`, `tools`,
`on_exceed` and `approval_once` are declarative budget metadata in the signed
manifest, next to `exceptions` and `physical_envelope`. There is nothing to
compile and no expression to evaluate.

Optional swarm extensions (WP-A2): `principal_scope: "per_agent"` scopes caps
to one verified OAuth principal while manifest-wide caps still apply;
`denied_calls` puts a principal into cooldown after repeated refusals;
`reservation` holds `max(executed_amount, per_call_cap)` while a call is in
flight (unforwarded refusals/escalations release immediately; forwarded calls
without an actual stay held until `ttl_seconds`).

Decision semantics, in the gate's vocabulary:

    ALLOW      the requested action fits the remaining window budget
    CLAMPED    the action is executable only at a reduced amount; the caller
               receives the clamped arguments and MUST execute those
    FORBIDDEN  no part of the action fits, or the amount cannot be measured

`FORBIDDEN` is also returned when the ledger cannot answer the question: a
missing, non-numeric, non-finite, negative or boolean amount, an unreadable
timestamp, or a prior in-scope decision whose amount was never recorded. "I
could not measure this" is never reported as "this is fine".

Outcome vocabulary (T-164): the verdict words above are the legacy surface
(the gateway and ``replay()`` key on them, unchanged), but every verdict now
also carries an ``outcome`` -- ALLOW, FORBIDDEN (a policy said no),
REFUSED (permission could not be established; fail closed) or
NOT_APPLICABLE (no rule matched) -- following XACML 3.0's Permit / Deny /
Indeterminate / NotApplicable, with Indeterminate ("could not determine")
as the prior art for REFUSED. Here the split is: cap/collisions exceeded
(``sequence_cap_exceeded``, ``sequence_calls_exceeded``) are FORBIDDEN --
the signed budget said no -- while the unmeasurable family
(``sequence_amount_unmeasurable``, ``sequence_history_unmeasurable``,
``sequence_time_unmeasurable``) is REFUSED: nobody said no, the dimension
could not measure the call. An out-of-scope tool (or no sequence config)
is NOT_APPLICABLE rather than the legacy all-clear ALLOW.

Adoption note (POLICY.md, integrate-first): `cedar-policy` (Apache-2.0) is the
right per-request policy engine and is already tracked for export under R1-23,
but it is stateless by design and cannot close this gap. `limits` (MIT) is a
maintained moving-window counter, but its counters are not tamper-evident and
adopting it would put a runtime dependency inside the zero-dependency core.
The window arithmetic here is a few dozen lines over the ledger we already
keep, and the ledger is the product's differentiator, so this is a case where
building is cheaper than integrating.

Durability (T-313): this dimension holds no counters of its own. Every
admission re-derives the window usage from the ledger entries it is handed,
so the budget survives a restart exactly as far as the ledger itself does.
The gateway rehydrates that ledger from its JSONL file at startup
(`Ledger.from_jsonl`, chain-verified); without that step a fresh gateway
would see an empty history and a restarted spend. `usage()` names the
rebuild explicitly for callers that need the counters without admitting a
call.
"""
from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from typing import Any, Iterable, Mapping

from lokahi import OUTCOME_NOT_APPLICABLE, outcome_for_verdict

ALLOW = "ALLOW"
CLAMPED = "CLAMPED"
FORBIDDEN = "FORBIDDEN"

DEFAULT_WINDOW_SECONDS = 86400.0
ON_EXCEED = ("refuse", "clamp")

# Keys this version understands. An unknown key is a configuration error, not
# something to ignore: a typo in a signed budget must not silently disable it.
_CONFIG_KEYS = frozenset(
    {
        "window_seconds",
        "window_hours",
        "tools",
        "amount_arg",
        "amount_cap",
        "max_calls",
        "on_exceed",
        "approval_once",
        "principal_scope",
        "principal_max_calls",
        "principal_amount_cap",
        "denied_calls",
        "reservation",
    }
)

PRINCIPAL_SCOPES = ("manifest", "per_agent")
_DENIED_CALLS_KEYS = frozenset({"max", "cooldown_seconds", "window_seconds"})
_RESERVATION_KEYS = frozenset({"per_call_cap", "ttl_seconds", "max_concurrent"})
DEFAULT_RESERVATION_TTL_SECONDS = 120.0


class TemporalConfigError(ValueError):
    """The signed sequence section cannot be read as a budget."""


def _decimal(value: Any) -> Decimal | None:
    """Return a non-negative finite Decimal for a JSON number, else None.

    Booleans are rejected even though Python treats them as ints; a JSON
    `true` is not an amount. Strings are rejected rather than parsed: an agent
    that sends `"2000"` has not made a measurable claim.
    """
    if isinstance(value, bool):
        return None
    if isinstance(value, Decimal):
        if not value.is_finite() or value < 0:
            return None
        return value
    if isinstance(value, int):
        return Decimal(value) if value >= 0 else None
    if isinstance(value, float):
        if not math.isfinite(value) or value < 0:
            return None
        try:
            return Decimal(str(value))
        except InvalidOperation:  # pragma: no cover - guarded by isfinite
            return None
    return None


def _number(value: Decimal) -> float:
    """JSON-safe rendering of a Decimal. Floats keep the ledger JSON simple."""
    return float(value)


def _scope_prefix(scope: str) -> str:
    """Reason prefix: the manifest scope keeps the historical wording."""
    return "sequence_" if scope == "manifest" else "sequence_principal_"


def _positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise TemporalConfigError(f"{name} must be a positive integer")
    return value


def _positive_seconds(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TemporalConfigError(f"{name} must be a positive number")
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise TemporalConfigError(f"{name} must be a positive finite number")
    return number


@dataclass(frozen=True)
class DeniedCallsConfig:
    """Failure-burst window: ``max_denied`` refusals trip ``cooldown_seconds``."""

    max_denied: int
    cooldown_seconds: float
    window_seconds: float | None = None


@dataclass(frozen=True)
class ReservationConfig:
    """Reserve-before-forward ceiling held while an admitted call is in flight."""

    per_call_cap: Decimal
    ttl_seconds: float = DEFAULT_RESERVATION_TTL_SECONDS
    max_concurrent: int | None = None


@dataclass(frozen=True)
class TemporalConfig:
    """A signed, declarative budget for a sequence of decisions."""

    window_seconds: float = DEFAULT_WINDOW_SECONDS
    tools: tuple[str, ...] = ()          # empty means every tool
    amount_arg: str | None = None
    amount_cap: Decimal | None = None
    max_calls: int | None = None
    on_exceed: str = "refuse"
    approval_once: bool = True
    # Per-principal scope (WP-A2): when "per_agent" every cap is ALSO checked
    # against one OAuth subject, so 40 rotated accounts cannot share one
    # budget -- and the manifest-wide caps keep applying (defense in depth).
    principal_scope: str = "manifest"
    principal_max_calls: int | None = None
    principal_amount_cap: Decimal | None = None
    denied_calls: DeniedCallsConfig | None = None
    reservation: ReservationConfig | None = None

    def in_scope(self, tool: str) -> bool:
        return not self.tools or tool in self.tools

    @classmethod
    def from_manifest(cls, manifest: Any) -> "TemporalConfig | None":
        raw = getattr(manifest, "sequence", None)
        if raw is None:
            return None
        if not isinstance(raw, Mapping):
            raise TemporalConfigError("sequence must be an object")
        unknown = sorted(set(raw) - _CONFIG_KEYS)
        if unknown:
            raise TemporalConfigError(f"unknown sequence keys: {','.join(unknown)}")

        window = raw.get("window_seconds")
        hours = raw.get("window_hours")
        if window is not None and hours is not None:
            raise TemporalConfigError("set window_seconds or window_hours, not both")
        if window is not None:
            window_seconds = _positive_seconds(window, "window_seconds")
        elif hours is not None:
            window_seconds = _positive_seconds(hours, "window_hours") * 3600.0
        else:
            window_seconds = DEFAULT_WINDOW_SECONDS

        tools_raw = raw.get("tools", ())
        if isinstance(tools_raw, str) or not isinstance(tools_raw, (list, tuple)):
            raise TemporalConfigError("tools must be a list of tool names")
        if any(not isinstance(t, str) or not t.strip() for t in tools_raw):
            raise TemporalConfigError("tools must contain non-empty tool names")
        tools = tuple(sorted(set(tools_raw)))

        amount_arg = raw.get("amount_arg")
        amount_cap_raw = raw.get("amount_cap")
        amount_cap = None
        if amount_cap_raw is not None:
            amount_cap = _decimal(amount_cap_raw)
            if amount_cap is None or amount_cap <= 0:
                raise TemporalConfigError("amount_cap must be a positive finite number")
            if not isinstance(amount_arg, str) or not amount_arg.strip():
                raise TemporalConfigError("amount_arg is required when amount_cap is set")

        max_calls = raw.get("max_calls")
        if max_calls is not None:
            max_calls = _positive_int(max_calls, "max_calls")

        on_exceed = str(raw.get("on_exceed", "refuse"))
        if on_exceed not in ON_EXCEED:
            raise TemporalConfigError(f"on_exceed must be one of {','.join(ON_EXCEED)}")

        approval_once = raw.get("approval_once", True)
        if not isinstance(approval_once, bool):
            raise TemporalConfigError("approval_once must be true or false")

        principal_scope = raw.get("principal_scope", "manifest")
        if principal_scope not in PRINCIPAL_SCOPES:
            raise TemporalConfigError(
                f"principal_scope must be one of {','.join(PRINCIPAL_SCOPES)}"
            )
        principal_max_calls = raw.get("principal_max_calls")
        if principal_max_calls is not None:
            principal_max_calls = _positive_int(principal_max_calls, "principal_max_calls")
        principal_amount_cap_raw = raw.get("principal_amount_cap")
        principal_amount_cap = None
        if principal_amount_cap_raw is not None:
            principal_amount_cap = _decimal(principal_amount_cap_raw)
            if principal_amount_cap is None or principal_amount_cap <= 0:
                raise TemporalConfigError("principal_amount_cap must be a positive finite number")
            if amount_arg is None:
                raise TemporalConfigError("amount_arg is required when principal_amount_cap is set")
        if amount_arg is not None and amount_cap is None and principal_amount_cap is None:
            raise TemporalConfigError("amount_arg is set without amount_cap")
        if all(x is None for x in (amount_cap, max_calls, principal_amount_cap, principal_max_calls)):
            raise TemporalConfigError("sequence declares no cap (amount_cap, max_calls, principal_amount_cap or principal_max_calls)")
        if (principal_max_calls is not None or principal_amount_cap is not None) and principal_scope != "per_agent":
            raise TemporalConfigError("principal_max_calls/principal_amount_cap require principal_scope per_agent")

        denied_calls_raw = raw.get("denied_calls")
        denied_calls = None
        if denied_calls_raw is not None:
            if not isinstance(denied_calls_raw, Mapping):
                raise TemporalConfigError("denied_calls must be an object")
            unknown_denied = sorted(set(denied_calls_raw) - _DENIED_CALLS_KEYS)
            if unknown_denied:
                raise TemporalConfigError(
                    f"unknown denied_calls keys: {','.join(unknown_denied)}"
                )
            denied_max = _positive_int(denied_calls_raw.get("max"), "denied_calls.max")
            denied_cooldown = _positive_seconds(
                denied_calls_raw.get("cooldown_seconds"), "denied_calls.cooldown_seconds"
            )
            denied_window = denied_calls_raw.get("window_seconds")
            if denied_window is not None:
                denied_window = _positive_seconds(denied_window, "denied_calls.window_seconds")
            denied_calls = DeniedCallsConfig(
                max_denied=denied_max,
                cooldown_seconds=denied_cooldown,
                window_seconds=denied_window,
            )

        reservation_raw = raw.get("reservation")
        reservation = None
        if reservation_raw is not None:
            if not isinstance(reservation_raw, Mapping):
                raise TemporalConfigError("reservation must be an object")
            unknown_reservation = sorted(set(reservation_raw) - _RESERVATION_KEYS)
            if unknown_reservation:
                raise TemporalConfigError(
                    f"unknown reservation keys: {','.join(unknown_reservation)}"
                )
            if amount_cap is None and raw.get("principal_amount_cap") is None:
                # A hold protects an amount window; with only max_calls the
                # call itself is already counted and the hold would double it.
                raise TemporalConfigError(
                    "reservation requires amount_cap or principal_amount_cap"
                )
            per_call_cap = _decimal(reservation_raw.get("per_call_cap"))
            if per_call_cap is None or per_call_cap <= 0:
                raise TemporalConfigError("reservation.per_call_cap must be a positive finite number")
            ttl = reservation_raw.get("ttl_seconds")
            ttl = (
                _positive_seconds(ttl, "reservation.ttl_seconds")
                if ttl is not None
                else DEFAULT_RESERVATION_TTL_SECONDS
            )
            mc = reservation_raw.get("max_concurrent")
            mc = _positive_int(mc, "reservation.max_concurrent") if mc is not None else None
            reservation = ReservationConfig(per_call_cap=per_call_cap, ttl_seconds=ttl, max_concurrent=mc)

        return cls(
            window_seconds=window_seconds,
            tools=tools,
            amount_arg=str(amount_arg) if amount_arg is not None else None,
            amount_cap=amount_cap,
            max_calls=max_calls,
            on_exceed=on_exceed,
            approval_once=approval_once,
            principal_scope=principal_scope,
            principal_max_calls=principal_max_calls,
            principal_amount_cap=principal_amount_cap,
            denied_calls=denied_calls,
            reservation=reservation,
        )


@dataclass
class TemporalVerdict:
    """The sequence dimension's answer for one proposed action."""

    verdict: str
    reasons: list[str] = field(default_factory=list)
    amount_arg: str | None = None
    window_seconds: float = DEFAULT_WINDOW_SECONDS
    requested: dict[str, float] = field(default_factory=dict)
    executed: dict[str, float] = field(default_factory=dict)
    used_before: dict[str, float] = field(default_factory=dict)
    remaining_after: dict[str, float] = field(default_factory=dict)
    calls_before: int = 0
    max_calls: int | None = None
    # Per-principal scope (WP-A2): the subject this verdict was measured for,
    # and the reservation id held for the call while it is in flight.
    principal: str | None = None
    reservation: str | None = None
    retry_after: int | None = None
    # False only for the out-of-scope all-clear path (all_clear): the legacy
    # verdict there is ALLOW ("nothing to object to"), but no sequence rule
    # was consulted at all -- T-164 spells that NOT_APPLICABLE.
    applicable: bool = True

    @property
    def allowed(self) -> bool:
        return self.verdict in (ALLOW, CLAMPED)

    @property
    def outcome(self) -> str:
        """T-164 outcome for this verdict (see the module docstring)."""
        if not self.applicable:
            return OUTCOME_NOT_APPLICABLE
        return outcome_for_verdict(self.verdict, self.reasons)

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "outcome": self.outcome,
            "reasons": list(self.reasons),
            "amount_arg": self.amount_arg,
            "window_seconds": self.window_seconds,
            "requested": dict(self.requested),
            "executed": dict(self.executed),
            "used_before": dict(self.used_before),
            "remaining_after": dict(self.remaining_after),
            "calls_before": self.calls_before,
            "max_calls": self.max_calls,
            **({"principal": self.principal} if self.principal else {}),
            **({"reservation": self.reservation} if self.reservation else {}),
            **({"retry_after": self.retry_after} if self.retry_after is not None else {}),
        }

    def ledger_record(self) -> dict[str, Any]:
        """The subset written into the hash chain.

        ``outcome`` (T-164) is not redundant: it is the only place the
        record separates a budget that said no (FORBIDDEN) from a budget
        that could not be measured (REFUSED) behind the one legacy
        FORBIDDEN verdict. ``replay()`` keys on ``verdict`` as before and
        ignores the extra field.
        """
        return {
            "verdict": self.verdict,
            "outcome": self.outcome,
            "window_seconds": self.window_seconds,
            "amount_arg": self.amount_arg,
            "requested": dict(self.requested),
            "executed": dict(self.executed),
            "used_before": dict(self.used_before),
            "remaining_after": dict(self.remaining_after),
            "calls_before": self.calls_before,
            "max_calls": self.max_calls,
            # Additive fields (WP-A2): the principal the window was scoped to
            # and the reservation this call held. Replay ignores both.
            **({"principal": self.principal} if self.principal else {}),
            **({"reservation": self.reservation} if self.reservation else {}),
        }

    @classmethod
    def all_clear(cls, config: TemporalConfig | None = None) -> "TemporalVerdict":
        """No sequence rule consulted (no config, or the tool is out of scope).

        The legacy verdict stays ALLOW for existing consumers (the gateway
        only calls ``admit`` in-scope anyway); the T-164 outcome is
        NOT_APPLICABLE, so no reader can mistake "not my department" for
        "fits the budget".
        """
        return cls(
            verdict=ALLOW,
            reasons=[],
            amount_arg=getattr(config, "amount_arg", None),
            window_seconds=getattr(config, "window_seconds", DEFAULT_WINDOW_SECONDS),
            applicable=False,
        )


@dataclass
class ReplayReport:
    """A deterministic replay of the sequence dimension over a ledger."""

    ok: bool
    checked: int
    verdicts: list[str]
    total_executed: float
    total_calls: int
    mismatch_seq: int | None = None
    reason: str = ""


class TemporalLedger:
    """Read and replay the stateful dimension over a hash-chained ledger."""

    def __init__(self, config: TemporalConfig | None, *, window_store: Any = None, node: str = "") -> None:
        self.config = config
        self.window_store = window_store
        self._store_node = node
        # In-flight holds (WP-A2). Deliberately process-local and bounded by
        # ttl_seconds: WP-A3 moves them into the durable window store so a
        # restart cannot forget them. Until then a hung call counts against
        # the window for at most its TTL and is never released to zero.
        self._reservations: dict[str, dict[str, Any]] = {}
        self._reservation_seq = 0
        # Reentrant: admit() holds it across the budget read AND the hold it
        # inserts, so two callers can never both pass the same free budget.
        self._reservation_lock = threading.RLock()

    @classmethod
    def from_manifest(cls, manifest: Any, *, window_store: Any = None) -> "TemporalLedger | None":
        config = TemporalConfig.from_manifest(manifest)
        return cls(config, window_store=window_store, node=str(getattr(manifest, "node", "") or "")) if config is not None else None

    # ------------------------------------------------------------------
    # admission
    # ------------------------------------------------------------------
    def admit(
        self,
        entries: Iterable[Mapping[str, Any]],
        tool: str,
        arguments: Mapping[str, Any],
        now: float,
        node: str,
        principal: str | None = None,
        reserve_amount: Any = None,
        ledger_head_hash: str = "",
    ) -> TemporalVerdict:
        config = self.config
        if config is None or not config.in_scope(tool):
            return TemporalVerdict.all_clear(config)

        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
            return self._forbidden("sequence_time_unmeasurable")
        # The window is read once per scope, so a one-shot iterable is
        # materialised before any of those reads.
        if not isinstance(entries, (list, tuple)):
            entries = list(entries)

        requested_amount: Decimal | None = None
        if config.amount_cap is not None or config.principal_amount_cap is not None:
            raw = arguments.get(config.amount_arg) if config.amount_arg is not None else None
            requested_amount = _decimal(raw)
            if requested_amount is None:
                return self._forbidden(f"sequence_amount_unmeasurable:{config.amount_arg}")

        scopes: list[tuple[str, str | None]] = []
        if config.principal_scope == "per_agent":
            if not isinstance(principal, str) or not principal.strip():
                # Per-agent windows that cannot name the agent are not a
                # reason to fall back to the shared budget: refuse. Checked
                # before the burst so an anonymous call is never measured
                # against another identity's failures.
                return self._forbidden("sequence_principal_unmeasurable")
            scopes.append(("principal", principal))
        scopes.append(("manifest", None))

        if self.window_store is not None:
            return self._admit_via_store(tool, now, node, principal, requested_amount, reserve_amount, ledger_head_hash)

        # A principal that is already refusing call after call is in
        # cooldown: the burst check runs before any budget is read, so a
        # retrying attacker cannot spend the window while it is locked out.
        burst = self._failure_burst(entries, node, now, principal)
        if burst is not None:
            return burst

        with self._reservation_lock:
            measured: list[tuple[str, Decimal, int, Decimal, int]] = []
            for scope, who in scopes:
                used_amount, used_calls, history_error = self._usage(entries, node, now, principal=who)
                if history_error:
                    return self._forbidden(history_error)
                reserved_amount, reserved_calls = self._active_reservations_locked(now, principal=who)
                measured.append((scope, used_amount, used_calls, reserved_amount, reserved_calls))

            principal_field = principal if config.principal_scope == "per_agent" else None
            for scope, _, used_calls, _, reserved_calls in measured:
                cap_calls = config.max_calls if scope == "manifest" else config.principal_max_calls
                enforced_calls = used_calls + reserved_calls
                if cap_calls is not None and enforced_calls >= cap_calls:
                    verdict = self._scope_forbidden(
                        scope,
                        f"{_scope_prefix(scope)}calls_exceeded:{enforced_calls}>={cap_calls}",
                        calls_before=used_calls,
                        max_calls=cap_calls,
                    )
                    verdict.principal = principal_field
                    return verdict

            executed_amount = requested_amount or Decimal(0)
            clamped = False
            for scope, used_amount, used_calls, reserved_amount, _ in measured:
                cap = config.amount_cap if scope == "manifest" else config.principal_amount_cap
                if cap is None:
                    continue
                enforced_amount = used_amount + reserved_amount
                remaining = cap - enforced_amount
                if remaining <= 0:
                    verdict = self._scope_forbidden(
                        scope,
                        f"{_scope_prefix(scope)}cap_exceeded:{config.amount_arg}",
                        used_before={config.amount_arg: _number(used_amount)},
                        remaining_after={config.amount_arg: 0.0},
                        calls_before=used_calls,
                        max_calls=config.max_calls,
                    )
                    verdict.principal = principal_field
                    return verdict
                if requested_amount is not None and requested_amount > remaining:
                    if config.on_exceed != "clamp":
                        verdict = self._scope_forbidden(
                            scope,
                            f"{_scope_prefix(scope)}cap_exceeded:{config.amount_arg}",
                            requested={config.amount_arg: _number(requested_amount)},
                            used_before={config.amount_arg: _number(used_amount)},
                            remaining_after={config.amount_arg: _number(remaining)},
                            calls_before=used_calls,
                            max_calls=config.max_calls,
                        )
                        verdict.principal = principal_field
                        return verdict
                    executed_amount = min(executed_amount, remaining) if executed_amount else remaining
                    clamped = True

            manifest_amount, manifest_calls, principal_amount = Decimal(0), 0, Decimal(0)
            for scope, used_amount, used_calls, _, _ in measured:
                if scope == "manifest":
                    manifest_amount, manifest_calls = used_amount, used_calls
                elif scope == "principal":
                    principal_amount = used_amount
            ref_cap = config.amount_cap if config.amount_cap is not None else config.principal_amount_cap
            ref_used = manifest_amount if config.amount_cap is not None else principal_amount
            reasons = (
                [f"sequence_clamped:{config.amount_arg}:{_number(executed_amount)}:{_number(ref_cap)}"]
                if clamped and ref_cap is not None else []
            )
            reservation_id = None
            if reserve_amount is not None and config.reservation is not None:
                # Hold max(executed_amount, reserve_amount) so concurrent calls
                # requesting above per_call_cap cannot spend past the cap.
                hold = _decimal(reserve_amount)
                if hold is not None and executed_amount > hold:
                    hold = executed_amount
                reservation_id = self._reserve_locked(principal, hold, now)
            record = TemporalVerdict(
                verdict=CLAMPED if clamped else ALLOW,
                reasons=reasons,
                amount_arg=config.amount_arg,
                window_seconds=config.window_seconds,
                requested={config.amount_arg: _number(requested_amount)} if requested_amount is not None else {},
                executed={config.amount_arg: _number(executed_amount)} if config.amount_arg is not None else {},
                used_before={config.amount_arg: _number(ref_used)} if config.amount_arg is not None else {},
                remaining_after={config.amount_arg: _number(ref_cap - ref_used - executed_amount)}
                if ref_cap is not None and config.amount_arg is not None else {},
                calls_before=manifest_calls,
                max_calls=config.max_calls,
                principal=principal_field,
                reservation=reservation_id,
            )
        return record

    def _admit_via_store(self, tool: str, now: float, node: str, principal: str | None,
                         requested_amount: Decimal | None, reserve_amount: Any, ledger_head_hash: str) -> TemporalVerdict:
        config = self.config
        assert config is not None
        res_dec = _decimal(reserve_amount) if reserve_amount is not None else None
        try:
            res = self.window_store.admit_and_reserve(config, node, tool, float(now), principal=principal,
                                                      requested_amount=requested_amount, reserve_amount=res_dec, ledger_head_hash=ledger_head_hash)
        except Exception as exc:  # noqa: BLE001 - fail closed on store lock/corruption
            return self._forbidden(f"sequence_store_unmeasurable:{type(exc).__name__}")
        principal_field = principal if config.principal_scope == "per_agent" else None
        if res["verdict"] == FORBIDDEN:
            v = self._scope_forbidden(
                res.get("scope", "manifest"), res["reason"],
                used_before={config.amount_arg: _number(res["used_before"])} if "used_before" in res and config.amount_arg else None,
                remaining_after={config.amount_arg: _number(res["remaining_after"])} if "remaining_after" in res and config.amount_arg else None,
                requested={config.amount_arg: _number(res["requested"])} if res.get("requested") is not None and config.amount_arg else None,
                calls_before=res.get("calls_before", 0), max_calls=res.get("max_calls"),
            )
            v.principal, v.retry_after = principal_field, res.get("retry_after")
            return v
        ex, m_amt, m_calls, p_amt = res["executed_amount"], res["manifest_amount"], res["manifest_calls"], res["principal_amount"]
        ref_cap = config.amount_cap if config.amount_cap is not None else config.principal_amount_cap
        ref_used = m_amt if config.amount_cap is not None else p_amt
        reasons = [f"sequence_clamped:{config.amount_arg}:{_number(ex)}:{_number(ref_cap)}"] if res.get("clamped") and ref_cap is not None else []
        return TemporalVerdict(
            verdict=res["verdict"], reasons=reasons, amount_arg=config.amount_arg, window_seconds=config.window_seconds,
            requested={config.amount_arg: _number(requested_amount)} if requested_amount is not None else {},
            executed={config.amount_arg: _number(ex)} if config.amount_arg is not None else {},
            used_before={config.amount_arg: _number(ref_used)} if config.amount_arg is not None else {},
            remaining_after={config.amount_arg: _number(ref_cap - ref_used - ex)} if ref_cap is not None and config.amount_arg is not None else {},
            calls_before=m_calls, max_calls=config.max_calls, principal=principal_field, reservation=res.get("reservation"),
        )

    def record_decision(self, node: str, tool: str, verdict: str, now: float, *, principal: str | None = None,
                        executed_amount: Any = 0, reservation_id: str | None = None, ledger_seq: int | None = None,
                        ledger_head_hash: str = "", is_burst_block: bool = False, release_reservation: bool = False):
        if self.window_store is None:
            return None
        amt = _decimal(executed_amount) if executed_amount is not None else Decimal(0)
        return self.window_store.record_decision(
            node, tool, verdict, float(now), principal=principal, executed_amount=amt if amt is not None else Decimal(0),
            reservation_id=reservation_id, ledger_seq=ledger_seq, ledger_head_hash=ledger_head_hash,
            is_burst_block=is_burst_block, release_reservation=release_reservation,
        )

    def _scope_forbidden(
        self,
        scope: str,
        reason: str,
        *,
        used_before: Mapping[str, float] | None = None,
        remaining_after: Mapping[str, float] | None = None,
        requested: Mapping[str, float] | None = None,
        calls_before: int = 0,
        max_calls: int | None = None,
    ) -> TemporalVerdict:
        config = self.config
        return TemporalVerdict(
            verdict=FORBIDDEN,
            reasons=[reason],
            amount_arg=getattr(config, "amount_arg", None),
            window_seconds=getattr(config, "window_seconds", DEFAULT_WINDOW_SECONDS),
            requested=dict(requested or {}),
            used_before=dict(used_before or {}),
            remaining_after=dict(remaining_after or {}),
            calls_before=calls_before,
            max_calls=max_calls if max_calls is not None else getattr(config, "max_calls", None),
        )

    def _failure_burst(
        self,
        entries: Iterable[Mapping[str, Any]],
        node: str,
        now: float,
        principal: str | None,
    ) -> TemporalVerdict | None:
        """Refuse for a cooldown after too many denials in the window.

        Counts non-compliant in-scope decisions (a refusal did not spend
        budget, but it is exactly the signal of a rotating swarm). Entries
        whose own reason is a burst block are not counted, so the block does
        not extend itself; the cooldown runs from the last genuine denial.
        """
        config = self.config
        burst = config.denied_calls if config is not None else None
        if burst is None:
            return None
        window = burst.window_seconds if burst.window_seconds is not None else config.window_seconds
        cutoff = float(now) - window
        denied = 0
        last: float | None = None
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("node") != node:
                continue
            entry_tool = entry.get("tool")
            if not isinstance(entry_tool, str) or not config.in_scope(entry_tool):
                continue
            if config.principal_scope == "per_agent" and entry.get("principal") != principal:
                continue
            if entry.get("verdict") == "compliant":
                continue
            ts = entry.get("ts")
            if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                return self._forbidden("sequence_history_unmeasurable:timestamp")
            ts = float(ts)
            if ts < cutoff or ts > float(now):
                continue
            reasons = entry.get("reasons") or ()
            if any(isinstance(r, str) and r.startswith("sequence_failure_burst") for r in reasons):
                continue
            denied += 1
            last = ts if last is None else max(last, ts)
        if denied >= burst.max_denied and last is not None:
            remaining = burst.cooldown_seconds - (float(now) - last)
            if remaining > 0:
                verdict = self._forbidden(
                    "sequence_failure_burst:denied=%d>=%d:cooldown_remaining=%d"
                    % (denied, burst.max_denied, int(math.ceil(remaining)))
                )
                verdict.calls_before = denied
                return verdict
        return None

    def _forbidden(self, reason: str) -> TemporalVerdict:
        config = self.config
        return TemporalVerdict(
            verdict=FORBIDDEN,
            reasons=[reason],
            amount_arg=getattr(config, "amount_arg", None),
            window_seconds=getattr(config, "window_seconds", DEFAULT_WINDOW_SECONDS),
            max_calls=getattr(config, "max_calls", None),
        )

    # ------------------------------------------------------------------
    # usage
    # ------------------------------------------------------------------
    def usage(
        self,
        entries: Iterable[Mapping[str, Any]],
        node: str,
        now: float,
        principal: str | None = None,
    ) -> tuple[Decimal, int, str]:
        """Rebuild the window counters from ledger entries (T-313).

        There is no separate counter to persist: the signed ledger is the
        budget state. A gateway that rehydrates its ledger at startup (see
        `Ledger.from_jsonl`) therefore re-derives exactly these counters
        after a restart, and a restart cannot reset spend. Returns
        (executed_amount_in_window, calls_in_window, history_error); a
        non-empty error means the history cannot be measured and callers
        must refuse rather than treat the window as empty.
        """
        if self.window_store is not None and self.config is not None:
            try:
                amt, calls = self.window_store.usage(self.config, node, float(now), principal=principal)
                return amt, calls, ""
            except Exception as exc:  # noqa: BLE001
                return Decimal(0), 0, f"sequence_store_unmeasurable:{type(exc).__name__}"
        return self._usage(entries, node, now, principal=principal)

    def _usage(
        self,
        entries: Iterable[Mapping[str, Any]],
        node: str,
        now: float,
        principal: str | None = None,
    ) -> tuple[Decimal, int, str]:
        """Sum the executed amount and call count inside one sliding window.

        The budget is shared by every tool in the manifest's scope list; that
        is what lets one cap cover both `pay_invoice` and `wire_transfer`.
        Only decisions that were allowed (COMPLIANT, including CLAMPED) spend
        budget. A refusal did not execute, so it must not consume the cap.
        `sequence` entries are the only measurable ones; an in-scope allowed
        entry without that record means the gate cannot know what it spent,
        and that is a refusal rather than a zero.
        """
        config = self.config
        if config is None:
            return Decimal(0), 0, ""
        cutoff = float(now) - config.window_seconds
        amount = Decimal(0)
        calls = 0
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            if entry.get("node") != node:
                continue
            if principal is not None and entry.get("principal") != principal:
                # One OAuth subject's window: entries recorded for another
                # account on the same gateway do not spend this budget.
                continue
            entry_tool = entry.get("tool")
            if not isinstance(entry_tool, str) or not config.in_scope(entry_tool):
                continue
            if entry.get("verdict") != "compliant":
                continue
            ts = entry.get("ts")
            if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                return Decimal(0), 0, "sequence_history_unmeasurable:timestamp"
            ts = float(ts)
            if ts < cutoff or ts > float(now):
                continue
            record = entry.get("sequence")
            if not isinstance(record, Mapping):
                return Decimal(0), 0, f"sequence_history_unmeasurable:{entry_tool}"
            executed = record.get("executed")
            if config.amount_cap is not None or config.principal_amount_cap is not None:
                if not isinstance(executed, Mapping):
                    return Decimal(0), 0, f"sequence_history_unmeasurable:{entry_tool}"
                value = _decimal(executed.get(config.amount_arg))
                if value is None:
                    return Decimal(0), 0, f"sequence_history_unmeasurable:{entry_tool}"
                amount += value
            calls += 1
        return amount, calls, ""

    # ------------------------------------------------------------------
    # reservations (reserve-before-forward)
    # ------------------------------------------------------------------
    def reserve(
        self,
        principal: str | None,
        amount: Any,
        now: float,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Hold an estimate for an in-flight call; None when not configured.

        The hold is counted by every later ``admit`` (per principal when the
        scope is per_agent, and always in the manifest-wide window) until
        ``settle`` or its TTL. No reservation is ever released to zero
        without a settlement record.
        """
        if self.window_store is not None:
            config = self.config
            val = _decimal(amount)
            if config is None or config.reservation is None or val is None or val <= 0:
                return None
            ttl = config.reservation.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
            return self.window_store.reserve(self._store_node, config.tools[0] if config.tools else "*", principal, val, float(now), ttl)
        with self._reservation_lock:
            return self._reserve_locked(principal, amount, now, ttl_seconds)

    def _reserve_locked(
        self,
        principal: str | None,
        amount: Any,
        now: float,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Insert a hold; callers already hold ``_reservation_lock``."""
        config = self.config
        if config is None or config.reservation is None:
            return None
        value = _decimal(amount)
        if value is None or value <= 0:
            return None
        ttl = config.reservation.ttl_seconds if ttl_seconds is None else float(ttl_seconds)
        if not math.isfinite(ttl) or ttl <= 0:
            return None
        self._reservation_seq += 1
        reservation_id = "res-%d" % self._reservation_seq
        self._reservations[reservation_id] = {
            "principal": principal,
            "amount": value,
            "created": float(now),
            "expires": float(now) + ttl,
            "abandoned": False,
        }
        return reservation_id

    def settle(
        self,
        reservation_id: str | None,
        actual: Any = None,
        now: float | None = None,
        *,
        release: bool = False,
    ) -> dict[str, Any] | None:
        """Close a hold with ledgered actual, release unforwarded calls, or keep until TTL."""
        if not reservation_id:
            return None
        if self.window_store is not None:
            return self.window_store.settle(reservation_id, _decimal(actual) if actual is not None else None, now=now, release=release)
        with self._reservation_lock:
            item = self._reservations.get(reservation_id)
            if item is None:
                return None
            if release:
                self._reservations.pop(reservation_id, None)
                return {
                    "reservation": reservation_id, "reserved": _number(item["amount"]),
                    "actual": None, "charged": 0.0, "pending_ttl": False, "released": True,
                }
            actual_value = _decimal(actual) if actual is not None else None
            if actual_value is None:
                item["abandoned"] = True
                return {
                    "reservation": reservation_id, "reserved": _number(item["amount"]),
                    "actual": None, "charged": _number(item["amount"]), "pending_ttl": True,
                }
            self._reservations.pop(reservation_id, None)
            return {
                "reservation": reservation_id, "reserved": _number(item["amount"]),
                "actual": _number(actual_value), "charged": _number(actual_value), "pending_ttl": False,
            }

    def active_reservations(
        self, now: float, principal: str | None = None
    ) -> tuple[Decimal, int]:
        """(amount, count) still held at ``now``; expired holds are dropped."""
        if self.window_store is not None:
            return self.window_store.active_reservations(self._store_node, float(now), principal=principal, config=self.config)
        with self._reservation_lock:
            return self._active_reservations_locked(now, principal=principal)

    def _active_reservations_locked(
        self, now: float, principal: str | None = None
    ) -> tuple[Decimal, int]:
        """``active_reservations`` for callers already holding the lock."""
        for reservation_id, item in list(self._reservations.items()):
            if float(now) >= item["expires"]:
                self._reservations.pop(reservation_id, None)
        items = [
            item
            for item in self._reservations.values()
            if principal is None or item["principal"] == principal
        ]
        amount = sum((item["amount"] for item in items), Decimal(0))
        return amount, len(items)

    # ------------------------------------------------------------------
    # replay and approval-once
    # ------------------------------------------------------------------
    def check_replay(
        self,
        entries: Iterable[Mapping[str, Any]],
        node: str,
        digest: str,
        approval_fingerprints: Iterable[str] = (),
        require_quorum: bool = False,
    ) -> list[str]:
        """Reasons a decision or an approval has already been consumed.

        A digest is the exact tool + arguments + round nonce. Replaying an
        executed irreversible decision is refused even if the caller presents
        fresh signatures, because the action itself already happened. An
        approval nonce is single-use across the whole ledger.
        """
        config = self.config
        if config is None or not config.approval_once:
            return []
        reasons: list[str] = []
        seen_approvals: set[str] = set()
        for entry in entries:
            if not isinstance(entry, Mapping) or entry.get("node") != node:
                continue
            if entry.get("verdict") == "compliant":
                if require_quorum and digest and entry.get("action_digest") == digest:
                    reasons.append(f"decision_replayed:{digest[:16]}")
                for fingerprint in entry.get("approval_fingerprints", ()) or ():
                    seen_approvals.add(str(fingerprint))
        for fingerprint in approval_fingerprints:
            if str(fingerprint) in seen_approvals:
                reasons.append(f"approval_replayed:{fingerprint}")
        # Stable, de-duplicated reasons.
        return sorted(dict.fromkeys(reasons))

    def replay(
        self,
        entries: Iterable[Mapping[str, Any]],
        node: str,
    ) -> ReplayReport:
        """Recompute every sequence verdict from the ledger, from zero.

        The recheck is the audit claim: given the ordered entries, the same
        window arithmetic must produce the same ALLOW / CLAMPED / FORBIDDEN
        sequence and the same totals. A mismatch means either the ledger was
        edited (the hash chain also catches that) or two different code paths
        disagreed about the budget.
        """
        config = self.config
        if config is None:
            return ReplayReport(True, 0, [], 0.0, 0, reason="no sequence configuration")

        checked = 0
        verdicts: list[str] = []
        total_amount = Decimal(0)
        total_calls = 0
        prior: list[Mapping[str, Any]] = []

        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            record = entry.get("sequence")
            if entry.get("node") != node or not isinstance(record, Mapping):
                prior.append(entry)
                continue

            checked += 1
            seq = entry.get("seq")
            ts = entry.get("ts")
            if isinstance(ts, bool) or not isinstance(ts, (int, float)):
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason="unreadable timestamp")
            used_amount, used_calls, history_error = self._usage(prior, node, float(ts))
            principal_used = Decimal(0)
            if not history_error and config.principal_scope == "per_agent":
                entry_principal = record.get("principal") or entry.get("principal")
                principal_used, _, history_error = self._usage(prior, node, float(ts), principal=entry_principal)
            prior.append(entry)
            if history_error:
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason=history_error)

            stored_verdict = str(record.get("verdict", ""))
            if stored_verdict == FORBIDDEN:
                verdicts.append(FORBIDDEN)
                continue
            if stored_verdict not in (ALLOW, CLAMPED):
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason=f"unknown verdict {stored_verdict!r}")

            ref_cap = config.amount_cap if config.amount_cap is not None else config.principal_amount_cap
            ref_used = used_amount if config.amount_cap is not None else principal_used
            stored_used = record.get("used_before")
            if ref_cap is not None:
                if not isinstance(stored_used, Mapping):
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="missing used_before")
                expected_used = _decimal(stored_used.get(config.amount_arg))
                if expected_used is None or expected_used != ref_used:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="used_before does not replay")
            if record.get("calls_before") != used_calls:
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason="calls_before does not replay")

            executed = record.get("executed")
            if ref_cap is not None:
                if not isinstance(executed, Mapping):
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="missing executed amount")
                executed_amount = _decimal(executed.get(config.amount_arg))
                requested = _decimal(record.get("requested", {}).get(config.amount_arg))
                if executed_amount is None or requested is None:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="unreadable amount")
                rem_caps = []
                if config.amount_cap is not None:
                    rem_caps.append(config.amount_cap - used_amount)
                if config.principal_scope == "per_agent" and config.principal_amount_cap is not None:
                    rem_caps.append(config.principal_amount_cap - principal_used)
                effective_remaining = min(rem_caps)
                expected_executed = min(requested, effective_remaining) if config.on_exceed == "clamp" else requested
                if executed_amount != expected_executed:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="executed amount does not replay")
                expected_verdict = CLAMPED if executed_amount < requested else ALLOW
                if expected_verdict != stored_verdict:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="verdict does not replay")
                stored_remaining = record.get("remaining_after")
                if not isinstance(stored_remaining, Mapping):
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="missing remaining_after")
                expected_remaining = _decimal(stored_remaining.get(config.amount_arg))
                if expected_remaining is None or expected_remaining != ref_cap - ref_used - executed_amount:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="remaining_after does not replay")
                total_amount += executed_amount
            total_calls += 1
            verdicts.append(stored_verdict)

        return ReplayReport(True, checked, verdicts, _number(total_amount), total_calls)


def legacy_manifest_has_no_sequence(manifest: Any) -> bool:
    """True when a manifest predates the sequence section (canonical unchanged)."""
    return getattr(manifest, "sequence", None) is None
