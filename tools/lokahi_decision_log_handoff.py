# -*- coding: utf-8 -*-
"""Ledger-to-decision-log handoff.

Connects one ``DecisionLogger`` to a ``Ledger`` through ``Ledger(on_append=...)``
so every sealed ledger entry (tool decision or lifecycle event) produces one
masked, hash-chained decision-log line.  Logging stays fail-open: a broken
sink or logger never changes a verdict, and failures are counted.
"""
from __future__ import annotations

from typing import Any, Mapping, Optional

__all__ = ["DecisionLogHandoff"]


class DecisionLogHandoff:
    """Populate ledger linkage fields and emit one decision-log line per entry."""

    def __init__(self, logger: Any, ledger: Any) -> None:
        self.logger = logger
        self.ledger = ledger
        self.failures = 0
        self.last_error: Optional[str] = None

    def _ledger_verified(self) -> bool:
        verify = getattr(self.ledger, "verify", None)
        if not callable(verify):
            return False
        try:
            ok, _bad = verify()
            return bool(ok)
        except Exception:  # noqa: BLE001 - unverifiable means recorded, not verified
            return False

    def emit_entry(self, entry: Any, *, details: Optional[Mapping[str, Any]] = None) -> bool:
        """Emit ``entry`` through the logger; never raises."""
        logger = self.logger
        if logger is None:
            return False
        try:
            if not isinstance(entry, Mapping):
                entry = dict(entry) if isinstance(entry, Mapping) else {}
            verified = self._ledger_verified()
            prepared = dict(entry)
            seq = entry.get("seq")
            entry_hash = entry.get("hash", "")
            prepared["ledger_seq"] = seq
            if entry_hash:
                prepared["receipt_id"] = entry_hash
                prepared["ledger_hash"] = entry_hash
            if not prepared.get("rule_id") and entry.get("rule_id"):
                prepared["rule_id"] = entry["rule_id"]
            if not prepared.get("trace_digest"):
                if entry.get("explain_trace_digest"):
                    prepared["trace_digest"] = entry["explain_trace_digest"]
                elif entry.get("trace_digest"):
                    prepared["trace_digest"] = entry["trace_digest"]
            extra = entry.get("extra")
            if isinstance(extra, Mapping):
                if not prepared.get("rule_id") and extra.get("rule_id"):
                    prepared["rule_id"] = extra["rule_id"]
                if not prepared.get("trace_digest") and extra.get("explain_trace_digest"):
                    prepared["trace_digest"] = extra["explain_trace_digest"]
            if details is not None and details.get("resource") and not prepared.get("resource"):
                prepared["resource"] = details["resource"]
            prepared["receipt_state"] = "verified" if verified else "recorded"
            kwargs: dict[str, Any] = {"chain_verified": verified}
            if details is not None:
                kwargs["details"] = details
            accepted = logger.emit(prepared, **kwargs)
            if not accepted:
                # The built-in logger records its own failures in stats();
                # mirror a count here so handoff failures are observable too.
                stats = getattr(logger, "stats", None)
                if callable(stats):
                    try:
                        if stats().get("failed", 0):
                            self.failures += 1
                    except Exception:  # noqa: BLE001
                        pass
            return bool(accepted)
        except Exception as exc:  # noqa: BLE001 - logging must never break a decision
            self.failures += 1
            self.last_error = f"{type(exc).__name__}: {exc}"[:500]
            return False

    # Alias used by callbacks/tests.
    __call__ = emit_entry
