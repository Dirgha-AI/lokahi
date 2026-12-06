# -*- coding: utf-8 -*-
"""Explicit per-agent / per-tool kill switch for the Lokahi gateway (T-315).

The fail-secure manager (`lokahi_failsecure`) is a *global* lock: one secure
state for the whole gateway, entered on cascade failure and cleared by a
human re-arm. The tool ACL (`lokahi_acl`) is static configuration. Neither is
the operator's pause button for one misbehaving agent or one dangerous tool,
which is what a pilot incident actually needs. This module is that button:

* `pause_agent` / `pause_tool` refuse every later call from that agent or to
  that tool, checked pre-forward in the gateway's single decision path (so
  the legacy stdio, Streamable HTTP and FastMCP surfaces all inherit it via
  `LokahiMCPGateway.intercept` — no surface re-implements the check).
* Pauses are **fail-closed across restarts**: every pause/resume is appended
  to the hash-chained ledger as an event, and a fresh `KillSwitch` rebuilds
  its state by replaying those events (same rebuild-from-ledger rule as the
  sequence budgets, T-313). A restart cannot unpause what an operator paused.
* Resuming is the audited direction: the resume event is ledgered *before*
  the pause lifts, so a failed ledger append leaves the target paused. A
  pause, by contrast, applies in memory even if its audit append fails —
  taking effect late is worse than recording late — and reports the ledger
  error in its result instead of hiding it.

Agent identity is whatever stable string the surface authenticated: a
consumer id (`team:analytics`, from OAuth claims) or the gateway requester
(`agent:mcp-client`, or `consumer:<id>` on the legacy path). The gateway
checks both candidate forms, so pausing either spelling pauses the agent.
"""
from __future__ import annotations

import time
from typing import Any, Iterable, Mapping, Optional

AGENT_PAUSED = "kill_switch_agent_paused"
AGENT_RESUMED = "kill_switch_agent_resumed"
TOOL_PAUSED = "kill_switch_tool_paused"
TOOL_RESUMED = "kill_switch_tool_resumed"

_PAUSE_VERDICTS = frozenset({AGENT_PAUSED, TOOL_PAUSED})
_RESUME_VERDICTS = frozenset({AGENT_RESUMED, TOOL_RESUMED})
_ALL_VERDICTS = _PAUSE_VERDICTS | _RESUME_VERDICTS


def _require_name(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{what} must be a non-empty string")
    return value.strip()


class KillSwitch:
    """Per-agent and per-tool pause flags over one hash-chained ledger."""

    def __init__(self, ledger: Any, node: str) -> None:
        self.ledger = ledger
        self.node = node
        self._paused_agents: set[str] = set()
        self._paused_tools: set[str] = set()
        self._rebuild()

    # ------------------------------------------------------------------
    # rebuild from the ledger (the restart path)
    # ------------------------------------------------------------------
    def _rebuild(self) -> None:
        """Replay past pause/resume events in chain order; last write wins.

        A kill-switch event whose payload cannot be read refuses the rebuild:
        guessing "probably not paused" from a damaged audit trail would be a
        fail-open default. (Chain verification itself happens when the ledger
        is loaded — see `Ledger.from_entries`.)
        """
        entries = getattr(self.ledger, "entries", None) or ()
        for entry in entries:
            if not isinstance(entry, Mapping):
                continue
            verdict = entry.get("verdict")
            if verdict not in _ALL_VERDICTS:
                continue
            extra = entry.get("extra")
            seq = entry.get("seq")
            if not isinstance(extra, Mapping):
                raise ValueError(f"malformed kill_switch ledger event at seq {seq}")
            scope_key = "agent" if verdict in (AGENT_PAUSED, AGENT_RESUMED) else "tool"
            target = extra.get(scope_key)
            if not isinstance(target, str) or not target.strip():
                raise ValueError(f"malformed kill_switch ledger event at seq {seq}")
            target = target.strip()
            paused = self._paused_agents if scope_key == "agent" else self._paused_tools
            if verdict in _PAUSE_VERDICTS:
                paused.add(target)
            else:
                paused.discard(target)

    # ------------------------------------------------------------------
    # queries
    # ------------------------------------------------------------------
    def is_agent_paused(self, agent: Any) -> bool:
        return isinstance(agent, str) and agent.strip() in self._paused_agents

    def is_tool_paused(self, tool: Any) -> bool:
        return isinstance(tool, str) and tool.strip() in self._paused_tools

    def paused_agents(self) -> list[str]:
        return sorted(self._paused_agents)

    def paused_tools(self) -> list[str]:
        return sorted(self._paused_tools)

    def reason_for(self, agents: Iterable[Any], tool: Any) -> Optional[str]:
        """The refusal reason for this (agent candidates, tool), or None.

        Agent pauses are reported before tool pauses so the operator sees
        whose pause fired when both apply.
        """
        for agent in agents or ():
            if isinstance(agent, str) and agent.strip() in self._paused_agents:
                return f"kill_switch_agent_paused:{agent.strip()}"
        if isinstance(tool, str) and tool.strip() in self._paused_tools:
            return f"kill_switch_tool_paused:{tool.strip()}"
        return None

    def visible_tools(self, names: Iterable[Any]) -> list[str]:
        """Tool names minus the paused ones, in the caller's order."""
        return [
            name for name in names
            if not (isinstance(name, str) and name.strip() in self._paused_tools)
        ]

    def filter_tools_list(self, payload: Any) -> Any:
        """Remove paused tools from an MCP `tools/list` result payload.

        Accepts the result object (`{"tools": [...]}`) or a bare list of tool
        entries. Entries without a usable name cannot be checked against the
        pause list, so they are dropped rather than shown: an unnameable tool
        in a list is a catalogue error, and listing it would advertise a tool
        the gate cannot prove is unpaused. A payload that is neither shape is
        returned unchanged (it is not a tool catalogue this helper owns).
        """
        def keep(entry: Any) -> bool:
            if not isinstance(entry, Mapping):
                return False
            name = entry.get("name")
            return (
                isinstance(name, str)
                and bool(name.strip())
                and name.strip() not in self._paused_tools
            )

        if isinstance(payload, list):
            return [entry for entry in payload if keep(entry)]
        if isinstance(payload, Mapping) and isinstance(payload.get("tools"), list):
            filtered = dict(payload)
            filtered["tools"] = [entry for entry in payload["tools"] if keep(entry)]
            return filtered
        return payload

    def status(self) -> dict[str, Any]:
        return {
            "paused_agents": self.paused_agents(),
            "paused_tools": self.paused_tools(),
            "agent_count": len(self._paused_agents),
            "tool_count": len(self._paused_tools),
        }

    # ------------------------------------------------------------------
    # operator actions (each one ledgered)
    # ------------------------------------------------------------------
    def pause_agent(self, agent: str, *, operator: str = "", reason: str = "",
                    now: Optional[float] = None) -> dict[str, Any]:
        return self._set_pause(
            "agent", _require_name(agent, "agent"), AGENT_PAUSED,
            operator=operator, reason=reason, now=now, pause=True,
        )

    def resume_agent(self, agent: str, *, operator: str = "", reason: str = "",
                     now: Optional[float] = None) -> dict[str, Any]:
        return self._set_pause(
            "agent", _require_name(agent, "agent"), AGENT_RESUMED,
            operator=operator, reason=reason, now=now, pause=False,
        )

    def pause_tool(self, tool: str, *, operator: str = "", reason: str = "",
                   now: Optional[float] = None) -> dict[str, Any]:
        return self._set_pause(
            "tool", _require_name(tool, "tool"), TOOL_PAUSED,
            operator=operator, reason=reason, now=now, pause=True,
        )

    def resume_tool(self, tool: str, *, operator: str = "", reason: str = "",
                    now: Optional[float] = None) -> dict[str, Any]:
        return self._set_pause(
            "tool", _require_name(tool, "tool"), TOOL_RESUMED,
            operator=operator, reason=reason, now=now, pause=False,
        )

    def _set_pause(
        self,
        scope: str,
        target: str,
        verdict: str,
        *,
        operator: str,
        reason: str,
        now: Optional[float],
        pause: bool,
    ) -> dict[str, Any]:
        paused = self._paused_agents if scope == "agent" else self._paused_tools
        extra = {scope: target, "operator": operator, "reason": reason}
        result: dict[str, Any] = {
            scope: target,
            "paused": pause,
            "operator": operator,
            "reason": reason,
        }
        if pause:
            # Apply first, audit second: a pause that waits on the ledger is
            # a pause that has not happened during an incident.
            paused.add(target)
            entry = self._append_event(verdict, target, extra, now)
            if entry is None:
                result["ledger_error"] = "append_failed"
            else:
                result["ledger_seq"] = entry.get("seq")
                result["ledger_hash"] = entry.get("hash", "")
            return result
        # Resume: audit first. If the append fails the pause stays in force —
        # lifting a pause without a record of who lifted it is not allowed.
        entry = self._append_event(verdict, target, extra, now)
        if entry is None:
            result["resumed"] = False
            result["reason"] = "kill_switch_audit_failed"
            result["ledger_error"] = "append_failed"
            return result
        paused.discard(target)
        result["resumed"] = True
        result["ledger_seq"] = entry.get("seq")
        result["ledger_hash"] = entry.get("hash", "")
        return result

    def _append_event(
        self, verdict: str, target: str, extra: dict[str, Any], now: Optional[float]
    ) -> Optional[dict[str, Any]]:
        try:
            append_event = getattr(self.ledger, "append_event", None)
            if not callable(append_event):
                return None
            return append_event(
                verdict=verdict,
                reasons=[f"{verdict}:{target}"],
                node=self.node,
                extra=extra,
                ts=now if now is not None else time.time(),
            )
        except Exception:  # noqa: BLE001 - callers decide fail-closed handling per direction
            return None
