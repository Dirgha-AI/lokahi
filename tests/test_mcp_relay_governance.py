# -*- coding: utf-8 -*-
"""MCP relay method allowlist and strict response contract (G-33)."""
import json
import os
import subprocess
import sys
import threading

import pytest  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)
sys.path.insert(0, HERE)

import mcp_relay  # noqa: E402
import test_mcp_relay as base  # noqa: E402

HOST_SOURCE = '''
import json, os, sys
marker_dir = sys.argv[1]
os.makedirs(marker_dir, exist_ok=True)
received_path = os.path.join(marker_dir, "received.jsonl")
out = sys.stdout.buffer
inp = sys.stdin.buffer

def send(obj):
    out.write(json.dumps(obj).encode("utf-8") + b"\\n")
    out.flush()

while True:
    line = inp.readline()
    if not line:
        break
    if not line.strip():
        continue
    try:
        msg = json.loads(line)
    except ValueError:
        continue
    with open(received_path, "ab") as f:
        f.write(line if line.endswith(b"\\n") else line + b"\\n")
    if not isinstance(msg, dict):
        continue
    method = msg.get("method")
    msg_id = msg.get("id")
    if method == "tools/call":
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        trigger = args.get("manuscript_text", "")
        if trigger == "host-error":
            send({"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32000, "message": "boom"}})
            continue
        if trigger == "uncorrelated":
            send({"jsonrpc": "2.0", "id": 99999, "result": {"content": [{"type": "text", "text": "stray"}]}})
        if trigger == "host-notification":
            send({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"k": 1}})
        if trigger == "malformed":
            out.write(b"this is not json at all\\n")
            out.flush()
        result = {"content": [{"type": "text", "text": "clean echo: " + str(trigger)}]}
        send({"jsonrpc": "2.0", "id": msg_id, "result": result})
    elif method and msg_id is not None:
        send({"jsonrpc": "2.0", "id": msg_id, "result": {"ok": True, "method": method}})
'''


def write_host(directory):
    path = os.path.join(directory, "gov_host.py")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(HOST_SOURCE)
    return path


def start_governed_relay(tmp_path, relay_args=None, env_extra=None):
    manifest_path, key_path = base.write_signed_manifest(str(tmp_path))
    host = write_host(str(tmp_path))
    marker_dir = tmp_path / "markers"
    marker_dir.mkdir(exist_ok=True)
    ledger_path = tmp_path / "ledger.jsonl"
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    for name in ("LOKAHI_CONTENT_CLASSIFIER", "LOKAHI_CONTENT_MASK", "LOKAHI_MANIFEST_KEY"):
        env.pop(name, None)
    if env_extra:
        env.update(env_extra)
    cmd = [
        sys.executable, "-m", "tools.mcp_relay",
        "--manifest", manifest_path, "--key-file", key_path,
        "--ledger-path", str(ledger_path),
        *(relay_args or []),
        "--", sys.executable, host, str(marker_dir),
    ]
    proc = subprocess.Popen(cmd, cwd=ROOT, env=env, stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return base.RelayClient(proc, ledger_path, str(marker_dir))


def tool_call(msg_id, text):
    return {
        "jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
        "params": {"name": "summarize_submission",
                   "arguments": {"submission_id": "S1", "manuscript_text": text}},
    }


def test_constructor_validates_contract_and_methods():
    gateway = object()
    with pytest.raises(ValueError):
        mcp_relay.McpRelay(gateway, ["host"], response_contract="loose")
    with pytest.raises(ValueError):
        mcp_relay.McpRelay(gateway, ["host"], allowed_methods="tools/call")
    with pytest.raises(ValueError):
        mcp_relay.McpRelay(gateway, ["host"], allowed_methods=[""])


def test_allowlist_refuses_unknown_methods_and_forwards_allowed_ones(tmp_path):
    with start_governed_relay(tmp_path, relay_args=["--allowed-method", "resources/read"]) as relay:
        relay.send({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        denied = relay.read_json()
        assert denied["id"] == 1
        assert denied["error"]["code"] == -32601

        relay.send({"jsonrpc": "2.0", "id": 2, "method": "resources/read"})
        allowed = relay.read_json()
        assert allowed["id"] == 2
        assert allowed["result"]["method"] == "resources/read"

        relay.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}})
        received = relay.host_received()
        assert b"resources/list" not in received
        assert b"resources/read" in received
        assert b"notifications/cancelled" not in received
        assert relay.close_and_wait() == 0


def test_strict_response_contract_refuses_unscannable_and_uncorrelated(tmp_path):
    with start_governed_relay(tmp_path, relay_args=["--response-contract", "strict"]) as relay:
        relay.send(tool_call(1, "host-error"))
        refused = relay.read_json()
        assert refused["error"]["code"] == -32001
        assert "host error response refused" in refused["error"]["message"]

        relay.send(tool_call(2, "uncorrelated"))
        refused = relay.read_json()
        assert refused["id"] == 99999
        assert "uncorrelated host response" in refused["error"]["message"]
        echoed = relay.read_json()
        assert echoed["id"] == 2 and "clean echo" in echoed["result"]["content"][0]["text"]

        relay.send(tool_call(3, "host-notification"))
        echoed = relay.read_json()
        assert echoed["id"] == 3

        relay.send(tool_call(4, "malformed"))
        refused = relay.read_json()
        assert refused["id"] is None
        assert "unparseable host response" in refused["error"]["message"]
        echoed = relay.read_json()
        assert echoed["id"] == 4
        assert relay.close_and_wait() == 0


def test_compat_contract_keeps_forwarding_host_errors(tmp_path):
    with start_governed_relay(tmp_path) as relay:
        relay.send(tool_call(1, "host-error"))
        response = relay.read_json()
        assert response["id"] == 1
        assert response["error"]["code"] == -32000
        assert relay.close_and_wait() == 0


def test_invalid_classifier_config_fails_closed_at_startup(tmp_path):
    relay = start_governed_relay(
        tmp_path,
        relay_args=["--response-contract", "strict"],
        env_extra={"LOKAHI_CONTENT_CLASSIFIER": "not-a-mode"},
    )
    try:
        assert relay.wait_exit(timeout=5) == 2
        assert "LOKAHI_CONTENT_CLASSIFIER" in relay.stderr_text()
    finally:
        relay.close_quietly()


def test_allowlist_and_strict_contract_work_together(tmp_path):
    with start_governed_relay(
        tmp_path,
        relay_args=["--allowed-method", "resources/read", "--response-contract", "strict"],
    ) as relay:
        relay.send({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        refused = relay.read_json()
        assert refused["id"] == 1
        assert refused["error"]["code"] == -32601

        relay.send({"jsonrpc": "2.0", "id": 2, "method": "resources/read"})
        allowed = relay.read_json()
        assert allowed["id"] == 2
        assert allowed["result"]["method"] == "resources/read"
        assert relay.close_and_wait() == 0
