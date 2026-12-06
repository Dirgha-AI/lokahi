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
      "approval_once": true
    }

`window_seconds`, `amount_arg`, `amount_cap`, `max_calls`, `tools`,
`on_exceed` and `approval_once` are declarative budget metadata in the signed
manifest, next to `exceptions` and `physical_envelope`. There is nothing to
compile and no expression to evaluate.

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
    }
)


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
class TemporalConfig:
    """A signed, declarative budget for a sequence of decisions."""

    window_seconds: float = DEFAULT_WINDOW_SECONDS
    tools: tuple[str, ...] = ()          # empty means every tool
    amount_arg: str | None = None
    amount_cap: Decimal | None = None
    max_calls: int | None = None
    on_exceed: str = "refuse"
    approval_once: bool = True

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
        elif amount_arg is not None:
            raise TemporalConfigError("amount_arg is set without amount_cap")

        max_calls = raw.get("max_calls")
        if max_calls is not None:
            max_calls = _positive_int(max_calls, "max_calls")

        if amount_cap is None and max_calls is None:
            raise TemporalConfigError("sequence declares neither amount_cap nor max_calls")

        on_exceed = str(raw.get("on_exceed", "refuse"))
        if on_exceed not in ON_EXCEED:
            raise TemporalConfigError(f"on_exceed must be one of {','.join(ON_EXCEED)}")

        approval_once = raw.get("approval_once", True)
        if not isinstance(approval_once, bool):
            raise TemporalConfigError("approval_once must be true or false")

        return cls(
            window_seconds=window_seconds,
            tools=tools,
            amount_arg=str(amount_arg) if amount_arg is not None else None,
            amount_cap=amount_cap,
            max_calls=max_calls,
            on_exceed=on_exceed,
            approval_once=approval_once,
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

    def __init__(self, config: TemporalConfig | None) -> None:
        self.config = config

    @classmethod
    def from_manifest(cls, manifest: Any) -> "TemporalLedger | None":
        config = TemporalConfig.from_manifest(manifest)
        return cls(config) if config is not None else None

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
    ) -> TemporalVerdict:
        config = self.config
        if config is None or not config.in_scope(tool):
            return TemporalVerdict.all_clear(config)

        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
            return self._forbidden("sequence_time_unmeasurable")

        requested_amount: Decimal | None = None
        if config.amount_cap is not None:
            raw = arguments.get(config.amount_arg) if config.amount_arg is not None else None
            requested_amount = _decimal(raw)
            if requested_amount is None:
                return self._forbidden(f"sequence_amount_unmeasurable:{config.amount_arg}")

        used_amount, used_calls, history_error = self._usage(entries, node, now)
        if history_error:
            return self._forbidden(history_error)

        if config.max_calls is not None and used_calls >= config.max_calls:
            return TemporalVerdict(
                verdict=FORBIDDEN,
                reasons=[f"sequence_calls_exceeded:{used_calls}>={config.max_calls}"],
                amount_arg=config.amount_arg,
                window_seconds=config.window_seconds,
                used_before={"calls": float(used_calls), "amount": _number(used_amount)},
                calls_before=used_calls,
                max_calls=config.max_calls,
            )

        executed_amount = requested_amount or Decimal(0)
        clamped = False
        if config.amount_cap is not None:
            remaining = config.amount_cap - used_amount
            if remaining <= 0:
                return TemporalVerdict(
                    verdict=FORBIDDEN,
                    reasons=[f"sequence_cap_exceeded:{config.amount_arg}"],
                    amount_arg=config.amount_arg,
                    window_seconds=config.window_seconds,
                    requested={config.amount_arg: _number(requested_amount or Decimal(0))},
                    used_before={config.amount_arg: _number(used_amount)},
                    remaining_after={config.amount_arg: 0.0},
                    calls_before=used_calls,
                    max_calls=config.max_calls,
                )
            if requested_amount is not None and requested_amount > remaining:
                if config.on_exceed != "clamp":
                    return TemporalVerdict(
                        verdict=FORBIDDEN,
                        reasons=[f"sequence_cap_exceeded:{config.amount_arg}"],
                        amount_arg=config.amount_arg,
                        window_seconds=config.window_seconds,
                        requested={config.amount_arg: _number(requested_amount)},
                        used_before={config.amount_arg: _number(used_amount)},
                        remaining_after={config.amount_arg: _number(remaining)},
                        calls_before=used_calls,
                        max_calls=config.max_calls,
                    )
                executed_amount = remaining
                clamped = True

        reasons: list[str] = []
        if clamped:
            reasons.append(
                "sequence_clamped:%s:%s:%s"
                % (
                    config.amount_arg,
                    _number(executed_amount),
                    _number(config.amount_cap),  # type: ignore[arg-type]
                )
            )

        verdict = CLAMPED if clamped else ALLOW
        record = TemporalVerdict(
            verdict=verdict,
            reasons=reasons,
            amount_arg=config.amount_arg,
            window_seconds=config.window_seconds,
            requested={config.amount_arg: _number(requested_amount)} if requested_amount is not None else {},
            executed={config.amount_arg: _number(executed_amount)} if config.amount_arg is not None else {},
            used_before={config.amount_arg: _number(used_amount)} if config.amount_arg is not None else {},
            remaining_after={
                config.amount_arg: _number(config.amount_cap - used_amount - executed_amount)
            }
            if config.amount_cap is not None and config.amount_arg is not None
            else {},
            calls_before=used_calls,
            max_calls=config.max_calls,
        )
        return record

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
        return self._usage(entries, node, now)

    def _usage(
        self,
        entries: Iterable[Mapping[str, Any]],
        node: str,
        now: float,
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
            if config.amount_cap is not None:
                if not isinstance(executed, Mapping):
                    return Decimal(0), 0, f"sequence_history_unmeasurable:{entry_tool}"
                value = _decimal(executed.get(config.amount_arg))
                if value is None:
                    return Decimal(0), 0, f"sequence_history_unmeasurable:{entry_tool}"
                amount += value
            calls += 1
        return amount, calls, ""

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
            prior.append(entry)
            if history_error:
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason=history_error)

            stored_verdict = str(record.get("verdict", ""))
            if stored_verdict == FORBIDDEN:
                # Refusals are recorded for audit; they spend nothing.
                verdicts.append(FORBIDDEN)
                continue
            if stored_verdict not in (ALLOW, CLAMPED):
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason=f"unknown verdict {stored_verdict!r}")

            stored_used = record.get("used_before")
            stored_calls = record.get("calls_before")
            if config.amount_cap is not None:
                if not isinstance(stored_used, Mapping):
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="missing used_before")
                expected_used = _decimal(stored_used.get(config.amount_arg))
                if expected_used is None or expected_used != used_amount:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="used_before does not replay")
            if stored_calls != used_calls:
                return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                    mismatch_seq=seq, reason="calls_before does not replay")

            executed = record.get("executed")
            if config.amount_cap is not None:
                if not isinstance(executed, Mapping):
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="missing executed amount")
                executed_amount = _decimal(executed.get(config.amount_arg))
                requested = _decimal(record.get("requested", {}).get(config.amount_arg))
                if executed_amount is None or requested is None:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="unreadable amount")
                remaining = config.amount_cap - used_amount
                expected_executed = (
                    min(requested, remaining) if config.on_exceed == "clamp" else requested
                )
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
                if expected_remaining is None or expected_remaining != remaining - executed_amount:
                    return ReplayReport(False, checked, verdicts, _number(total_amount), total_calls,
                                        mismatch_seq=seq, reason="remaining_after does not replay")
                total_amount += executed_amount
            total_calls += 1
            verdicts.append(stored_verdict)

        return ReplayReport(True, checked, verdicts, _number(total_amount), total_calls)


def legacy_manifest_has_no_sequence(manifest: Any) -> bool:
    """True when a manifest predates the sequence section (canonical unchanged)."""
    return getattr(manifest, "sequence", None) is None
