# -*- coding: utf-8 -*-
"""FastMCP surface for the six transport-agnostic operations.

Both transports wrap `lokahi_ops`; neither contains decision, receipt,
verification, compilation, ratification or conformance logic of its own.

    python tools/mcp_stdio_proxy.py --manifest m.json --key-file m.key \
        --mcp-surface fastmcp --transport stdio
    python tools/mcp_stdio_proxy.py --manifest m.json --key-file m.key \
        --mcp-surface fastmcp --transport http --http-listen 127.0.0.1:8787

A FORBIDDEN is raised as a FastMCP `ToolError`, which the MCP SDK renders as a
tool-execution error (`isError: true`, text in `content`, no
`structuredContent`). It is never a JSON-RPC protocol error: a refusal is an
answer from the tool, not a crashed server.
"""
from __future__ import annotations

from typing import Any, Optional

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError

import lokahi_ops as ops

TOOL_NAMES = ("decide", "receipt", "verify", "compile", "ratify", "conformance")


def _manifest_document(gateway) -> dict[str, Any]:
    document = gateway.manifest.to_dict()
    if gateway.manifest.signature:
        document["signature"] = gateway.manifest.signature
    return document


def build_server(gateway, name: str = "lokahi") -> FastMCP:
    """Build the MCP server over one configured gateway.

    The returned object is the same for stdio and Streamable HTTP; the
    transport is chosen by `serve`, not by the tool definitions.
    """
    mcp = FastMCP(
        name,
        instructions=(
            "Lokahi policy gate. `decide` evaluates a tool call against the "
            "signed manifest; a refusal is returned as a tool error. `receipt` "
            "builds an offline evidence bundle, `verify` checks one, `compile` "
            "compiles a manifest's tool policy, `ratify` counts signed approvals, "
            "and `conformance` runs the published behaviour suite."
        ),
    )

    @mcp.tool(name="decide")
    def decide_tool(
        tool: str,
        arguments: Optional[dict[str, Any]] = None,
        consumer: Optional[str] = None,
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        """Evaluate one tool call against the signed policy."""
        result = ops.decide(
            gateway,
            ops.DecideRequest(
                tool=tool,
                arguments=arguments or {},
                consumer=consumer,
                now=now,
            ),
        )
        if result.verdict == "forbidden":
            raise ToolError(_refusal_message("FORBIDDEN", result.reasons))
        if result.verdict == "escalate":
            raise ToolError(_refusal_message("ESCALATE", result.reasons))
        return result.to_dict()

    @mcp.tool(name="receipt")
    def receipt_tool(
        seq: Optional[int] = None,
        entries: Optional[list[dict[str, Any]]] = None,
        manifest: Optional[dict[str, Any]] = None,
        approvals: Optional[list[dict[str, Any]]] = None,
        action_digest: Optional[str] = None,
        pack_key: Optional[str] = None,
    ) -> dict[str, Any]:
        """Build an offline evidence bundle for one ledger entry."""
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

    @mcp.tool(name="verify")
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
        return ops.verify(
            ops.VerifyRequest(
                bundle=bundle,
                manifest_key=manifest_key,
                validators=validators,
                pack_key=pack_key,
            )
        ).to_dict()

    @mcp.tool(name="compile")
    def compile_tool(
        document: dict[str, Any],
        manifest_key: Optional[str] = None,
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        """Validate a manifest and compile its enforced tool policy."""
        return ops.compile(
            ops.CompileRequest(document=document, manifest_key=manifest_key, now=now)
        ).to_dict()

    @mcp.tool(name="ratify")
    def ratify_tool(
        approvals: list[dict[str, Any]],
        action_digest: str,
        approvers: dict[str, str],
        required: int = 1,
        now: Optional[float] = None,
    ) -> dict[str, Any]:
        """Count signed approvals bound to one action digest."""
        return ops.ratify(
            ops.RatifyRequest(
                approvals=approvals,
                action_digest=action_digest,
                approvers=approvers,
                required=required,
                now=now,
            )
        ).to_dict()

    @mcp.tool(name="conformance")
    def conformance_tool() -> dict[str, Any]:
        """Run the published in-process conformance suite."""
        return ops.conformance(ops.ConformanceRequest()).to_dict()

    return mcp


def _refusal_message(verdict: str, reasons: list[str]) -> str:
    detail = ",".join(reasons) if reasons else "no_reason"
    return f"LOKAHI_{verdict}: {detail}"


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
