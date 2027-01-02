# -*- coding: utf-8 -*-
"""FastMCP serves the same operation set over stdio and Streamable HTTP.

The transport is a flag; the tool definitions and the results are identical.
"""
from __future__ import annotations

import asyncio
import json
import os
import socket
import subprocess
import sys
import time

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

pytest.importorskip("fastmcp")

from fastmcp import Client  # noqa: E402
from fastmcp.client.transports import PythonStdioTransport, StreamableHttpTransport  # noqa: E402

from lokahi import Manifest, Signer  # noqa: E402

KEY = b"both-transports-manifest-key"
SERVER = os.path.join(ROOT, "tools", "mcp_stdio_proxy.py")


def _document() -> dict:
    signer = Signer(KEY)
    manifest = Manifest(
        node="both-transports",
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:transports.example/steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer)
    return manifest.to_dict() | {"signature": manifest.signature}


def _fixture(tmp_path):
    document = _document()
    manifest_path = tmp_path / "manifest.json"
    key_path = tmp_path / "manifest.key"
    manifest_path.write_text(json.dumps(document), encoding="utf-8")
    key_path.write_text(KEY.decode("ascii"), encoding="ascii")
    return manifest_path, key_path, document


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_for_port(port: int, process: subprocess.Popen, timeout: float = 90.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if process.poll() is not None:
            out, err = process.communicate(timeout=5)
            raise AssertionError(f"HTTP server exited early: {out}\n{err}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.2)
    process.terminate()
    raise AssertionError("HTTP server did not start listening")


def test_both_transports_expose_the_same_tools_and_results(tmp_path):
    manifest_path, key_path, document = _fixture(tmp_path)
    common = [
        "--manifest", str(manifest_path),
        "--key-file", str(key_path),
        "--mcp-surface", "fastmcp",
    ]

    port = _free_port()
    http = subprocess.Popen(
        [
            sys.executable, SERVER, *common,
            "--transport", "http",
            "--http-listen", f"127.0.0.1:{port}",
        ],
        cwd=ROOT,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        _wait_for_port(port, http)

        async def compare():
            stdio_transport = PythonStdioTransport(
                SERVER, args=[*common, "--transport", "stdio"], cwd=ROOT
            )
            async with Client(stdio_transport, timeout=120) as stdio:
                async with Client(StreamableHttpTransport(f"http://127.0.0.1:{port}/mcp"), timeout=120) as http_client:
                    stdio_tools = sorted(t.name for t in await stdio.list_tools())
                    http_tools = sorted(t.name for t in await http_client.list_tools())

                    payload = {"document": document, "manifest_key": KEY.decode()}
                    stdio_result = await stdio.call_tool_mcp("compile", payload)
                    http_result = await http_client.call_tool_mcp("compile", payload)
                    return stdio_tools, http_tools, stdio_result, http_result

        stdio_names, http_names, stdio_result, http_result = asyncio.run(compare())
    finally:
        http.terminate()
        try:
            http.wait(timeout=15)
        except subprocess.TimeoutExpired:  # pragma: no cover - cleanup best effort
            http.kill()

    expected = ["compile", "conformance", "decide", "ratify", "receipt", "verify"]
    assert stdio_names == expected
    assert http_names == expected

    assert stdio_result.is_error is False
    assert http_result.is_error is False
    assert stdio_result.structured_content == http_result.structured_content
    assert stdio_result.structured_content["ok"] is True
    assert stdio_result.structured_content["policy_digest"] == http_result.structured_content["policy_digest"]


def test_mcp_server_reports_the_lokahi_version():
    import lokahi
    from lokahi_mcp import build_server

    assert build_server(object()).version == lokahi.__version__


def test_mcp_entry_point_chooses_the_fastmcp_stdio_surface(monkeypatch):
    import mcp_stdio_proxy

    seen = []
    monkeypatch.setattr(mcp_stdio_proxy, "main", lambda argv=None: seen.append(argv) or 0)

    assert mcp_stdio_proxy.mcp_main(["--manifest", "m.json"]) == 0
    assert seen == [["--mcp-surface", "fastmcp", "--transport", "stdio", "--manifest", "m.json"]]
