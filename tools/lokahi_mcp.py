# -*- coding: utf-8 -*-
"""FastMCP surface for the six transport-agnostic operations.

Both transports wrap `lokahi_ops`; neither contains decision, receipt,
verification, compilation, ratification or conformance logic of its own.

    python tools/mcp_stdio_proxy.py --manifest m.json --key-file m.key \
        --mcp-surface fastmcp --transport stdio
    python tools/mcp_stdio_proxy.py --manifest m.json --key-file m.key \
        --mcp-surface fastmcp --transport http --http-listen 127.0.0.1:8787

A refusal is returned as a FastMCP `ToolResult` with `is_error=True`, which
the MCP SDK renders as a tool-execution error (`isError: true`, text in
`content`, no `structuredContent`). It is never a JSON-RPC protocol error: a
refusal is an answer from the tool, not a crashed server. The same
`lokahi_ops.tool_result` renderer produces the bytes for the legacy stdio and
HTTP surfaces, so the convention cannot drift between transports.
"""
from __future__ import annotations

import inspect
from typing import Any, Optional

from fastmcp import FastMCP
from fastmcp.tools import ToolResult

import lokahi_ops as ops
from lokahi import __version__ as LOKAHI_VERSION

TOOL_NAMES = ("decide", "receipt", "verify", "compile", "ratify", "conformance")


def _manifest_document(gateway) -> dict[str, Any]:
    document = gateway.manifest.to_dict()
    if gateway.manifest.signature:
        document["signature"] = gateway.manifest.signature
    return document


def _paused_operation_tools(gateway) -> set[str]:
    """Operation tools the gateway kill switch currently pauses (T-315).

    A gateway without a switch has nothing paused. A switch whose state
    cannot be read hides every operation tool: listing tools the gate
    cannot prove are unpaused would defeat the pause.
    """
    switch = getattr(gateway, "kill_switch", None)
    paused_tools = getattr(switch, "paused_tools", None)
    if not callable(paused_tools):
        return set()
    try:
        return {str(name) for name in paused_tools()}
    except Exception:  # noqa: BLE001 - unreadable pause state hides everything
        return set(TOOL_NAMES)


def _ensure_open(gateway, name: str) -> None:
    """Refuse a direct call to a kill-switched operation tool."""
    if name in _paused_operation_tools(gateway):
        raise RuntimeError(f"LOKAHI_FORBIDDEN: kill_switch_tool_paused:{name}")


def _hide_tool(mcp: FastMCP, name: str) -> None:
    """Best-effort removal of one tool from the server's catalogue.

    FastMCP 2.x removes by name and can also disable a tool object; try the
    removal first so the tool is absent from `tools/list`, not merely
    flagged. A server build that offers neither still gets the call-time
    guard in `_ensure_open`.
    """
    remove_tool = getattr(mcp, "remove_tool", None)
    if callable(remove_tool):
        try:
            remove_tool(name)
            return
        except Exception:  # noqa: BLE001 - fall through to disable
            pass
    get_tool = getattr(mcp, "get_tool", None)
    if callable(get_tool):
        try:
            tool = get_tool(name)
            if inspect.isawaitable(tool):
                # FastMCP >=3/4: get_tool is async; a sync build cannot await
                # it. Close the coroutine (no state change) and let the
                # build-time conditional registration + call-time guard carry.
                close = getattr(tool, "close", None)
                if callable(close):
                    close()
            else:
                tool.enabled = False
        except Exception:  # noqa: BLE001 - call-time guard still applies
            pass


def _op_tool(mcp: FastMCP, paused: set[str], name: str):
    """Register an operation tool unless the kill switch pauses it at build.

    Paused-at-build operations never enter the catalogue, so they are absent
    from `tools/list` (FastMCP 4.x `get_tool` is async and cannot be disabled
    from this synchronous builder). Pauses applied after build are enforced
    by the call-time `_ensure_open` guard in each operation.
    """

    def deco(fn):
        if name not in paused:
            mcp.tool(name=name)(fn)
        return fn

    return deco


def build_server(gateway, name: str = "lokahi") -> FastMCP:
    """Build the MCP server over one configured gateway.

    The returned object is the same for stdio and Streamable HTTP; the
    transport is chosen by `serve`, not by the tool definitions.
    """
    mcp = FastMCP(
        name,
        version=LOKAHI_VERSION,
        instructions=(
            "Lokahi policy gate. `decide` evaluates a tool call against the "
            "signed manifest; a refusal is returned as a tool error. `receipt` "
            "builds an offline evidence bundle, `verify` checks one, `compile` "
            "compiles a manifest's tool policy, `ratify` counts signed approvals, "
            "and `conformance` runs the published behaviour suite."
        ),
    )

    paused_ops = _paused_operation_tools(gateway) & set(TOOL_NAMES)

    @_op_tool(mcp, paused_ops, "decide")
    def decide_tool(
        tool: str,
        arguments: Optional[dict[str, Any]] = None,
        consumer: Optional[str] = None,
        now: Optional[float] = None,
        explain: Optional[str] = "none",
    ) -> ToolResult:
        """Evaluate one tool call against the signed policy."""
        _ensure_open(gateway, "decide")
        result = ops.decide(
            gateway,
            ops.DecideRequest(
                tool=tool,
                arguments=arguments or {},
                consumer=consumer,
                now=now,
                explain=explain or "none",
            ),
        )
        wire = ops.tool_result(result)
        return ToolResult(
            content=wire["content"],
            structured_content=wire.get("structuredContent"),
            meta=wire.get("_meta"),
            is_error=bool(wire.get("isError")),
        )

    @_op_tool(mcp, paused_ops, "receipt")
    def receipt_tool(
        seq: Optional[int] = None,
        entries: Optional[list[dict[str, Any]]] = None,
        manifest: Optional[dict[str, Any]] = None,
        approvals: Optional[list[dict[str, Any]]] = None,
        action_digest: Optional[str] = None,
        pack_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Build an offline evidence bundle for one ledger entry."""
        _ensure_open(gateway, "receipt")
        ledger_entries = entries if entries is not None else gateway.ledger.entries
        if not ledger_entries:
            raise ToolError("LOKAHI_RECEIPT: the ledger is empty")
        target = seq if seq is not None else int(ledger_entries[-1]["seq"])
        document = manifest if manifest is not None else _manifest_document(gateway)
        result = ops.receipt(
            ops.ReceiptRequest(
                entries=ledger_entries,
                seq=target,
                manifest=document,
                approvals=approvals or [],
                action_digest=action_digest,
                pack_key=pack_key,
            )
        )
        return result.to_dict()

    @_op_tool(mcp, paused_ops, "verify")
    def verify_tool(
        bundle: dict[str, Any],
        manifest_key: Optional[str] = None,
        validators: Optional[dict[str, str]] = None,
        pack_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Verify a receipt bundle offline.

        Returns chain-valid, signature-valid, the receipt's verdict, and
        whether the bundle shows tampering. Verification failure is a result,
        not a tool error: the caller asked a question and gets the answer.
        """
        _ensure_open(gateway, "verify")
        return ops.verify(
            ops.VerifyRequest(
                bundle=bundle,
                manifest_key=manifest_key,
                validators=validators,
                pack_key=pack_key,
            )
        ).to_dict()

    @_op_tool(mcp, paused_ops, "compile")
    def compile_tool(
        document: dict[str, Any],
        manifest_key: Optional[str] = None,
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        """Validate a manifest and compile its enforced tool policy."""
        _ensure_open(gateway, "compile")
        return ops.compile(
            ops.CompileRequest(document=document, manifest_key=manifest_key, now=now)
        ).to_dict()

    @_op_tool(mcp, paused_ops, "ratify")
    def ratify_tool(
        approvals: list[dict[str, Any]],
        action_digest: str,
        approvers: dict[str, str],
        required: int = 1,
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        """Count signed approvals bound to one action digest."""
        _ensure_open(gateway, "ratify")
        return ops.ratify(
            ops.RatifyRequest(
                approvals=approvals,
                action_digest=action_digest,
                approvers=approvers,
                required=required,
                now=now,
            )
        ).to_dict()

    @_op_tool(mcp, paused_ops, "conformance")
    def conformance_tool() -> dict[str, Any]:
        """Run the published in-process conformance suite."""
        _ensure_open(gateway, "conformance")
        return ops.conformance(ops.ConformanceRequest()).to_dict()

    # Tools paused at build time were never registered (see `_op_tool`), so
    # they are absent from `tools/list` as well as refused when called
    # directly. Pauses applied after `build_server` take effect through the
    # call-time guards above; rebuilding the server re-hides them from the
    # list. This loop is a best-effort belt for older FastMCP surfaces that
    # expose a synchronous remove/disable.
    for name in sorted(_paused_operation_tools(gateway) & set(TOOL_NAMES)):
        _hide_tool(mcp, name)

    return mcp


def serve(
    gateway,
    *,
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8000,
    path: str = "/mcp",
) -> int:
    """Serve the operation set over stdio or Streamable HTTP."""
    mcp = build_server(gateway)
    if transport == "stdio":
        mcp.run(transport="stdio", show_banner=False)
        return 0
    if transport in ("http", "streamable-http"):
        mcp.run(
            transport="http",
            host=host,
            port=port,
            path=path,
            show_banner=False,
        )
        return 0
    raise ValueError(f"unknown MCP transport: {transport}")
