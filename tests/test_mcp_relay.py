# -*- coding: utf-8 -*-
"""Tests for the bidirectional MCP relay (tools/mcp_relay.py, T-359 Phase 1c).

Standard library only, hermetic: the editorial-desk example manifest
signed with a throwaway key (the test_content_classifier.py harness
pattern), a fake host stdio server written to ``tmp_path``, and the
relay itself spawned as ``python -m tools.mcp_relay``. Several cases
share one relay session where the environment allows it, to keep the
spawning cost (and the runtime) small. Synthetic, documentation-shaped
secret values only -- never a real credential.

Run: python -m pytest tests/test_mcp_relay.py -q
"""
import json
import os
import queue
import subprocess
import sys
import threading
import time

import pytest  # noqa: F401  (tmp_path fixture; collected by pytest)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import lokahi  # noqa: E402

DEMO_KEY = b"demo-only-key-not-secret-0123456789"
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
GENERIC_VALUE = "sk-test-value-12345"
GENERIC_TEXT = f'config: api_key = "{GENERIC_VALUE}"'
MALFORMED_HOST_LINE = b"this is not json at all\n"

FAKE_HOST_SOURCE = '''
import json
import os
import sys

marker_dir = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) > 2 else "normal"
os.makedirs(marker_dir, exist_ok=True)
with open(os.path.join(marker_dir, "host.pid"), "w", encoding="utf-8") as f:
    f.write(str(os.getpid()))
    f.flush()
if mode == "early-exit":
    sys.exit(3)

AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
inp = sys.stdin.buffer
out = sys.stdout.buffer
received_path = os.path.join(marker_dir, "received.jsonl")


def send(obj):
    # Distinctive spacing (" , " / " : ") so tests can prove a line was
    # forwarded byte-identical rather than re-serialised by the relay.
    out.write(json.dumps(obj, separators=(" , ", " : ")).encode("utf-8") + b"\\n")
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
    if method == "tools/call":
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        manuscript = arguments.get("manuscript_text", "")
        if manuscript == "trigger-secret":
            text = "aws " + AWS_EXAMPLE + " end"
        elif manuscript == "trigger-malformed":
            out.write(b"this is not json at all\\n")
            out.flush()
            text = "clean after malformed"
        else:
            text = "clean echo: " + str(manuscript)
        result = {"content": [{"type": "text", "text": text}], "structuredContent": {"ok": True}}
        send({"id": msg.get("id"), "jsonrpc": "2.0", "result": result})
    elif method and "id" in msg:
        # Requests get a reply; notifications (no id) never do.
        send({"id": msg.get("id"), "jsonrpc": "2.0", "result": {"tools": []}})
'''


def write_signed_manifest(directory):
    with open(os.path.join(ROOT, "examples", "editorial-desk.manifest.json"), encoding="utf-8") as f:
        document = json.load(f)
    signer = lokahi.Signer(DEMO_KEY)
    manifest = lokahi.Manifest.from_dict(document).sign(signer)
    signed = manifest.to_dict()
    signed["signature"] = manifest.signature
    manifest_path = os.path.join(directory, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(signed, f)
    key_path = os.path.join(directory, "manifest.key")
    with open(key_path, "wb") as f:
        f.write(DEMO_KEY)
    return manifest_path, key_path


def write_fake_host(directory):
    path = os.path.join(directory, "fake_host.py")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(FAKE_HOST_SOURCE)
    return path


def pid_alive(pid):
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            exit_code = ctypes.c_ulong(0)
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def wait_pid_dead(marker_dir, timeout=3.0):
    """Poll (deadline, not a fixed wait) until the host pid file's pid is dead."""
    pid_path = os.path.join(marker_dir, "host.pid")
    deadline = time.monotonic() + timeout
    pid = None
    while time.monotonic() < deadline:
        if os.path.exists(pid_path):
            with open(pid_path, encoding="utf-8") as f:
                text = f.read().strip()
            if text:
                pid = int(text)
                if not pid_alive(pid):
                    return pid
        time.sleep(0.02)
    raise AssertionError(f"host pid {pid} still alive after {timeout}s (orphan)")


class RelayClient:
    """The relay as the agent sees it: binary stdin/stdout pipes."""

    def __init__(self, proc, ledger_path, marker_dir):
        self.proc = proc
        self.ledger_path = ledger_path
        self.marker_dir = marker_dir
        self._out_queue = queue.Queue()
        self._err_lines = []
        self._err_lock = threading.Lock()
        threading.Thread(target=self._pump_stdout, daemon=True).start()
        threading.Thread(target=self._pump_stderr, daemon=True).start()

    def _pump_stdout(self):
        while True:
            line = self.proc.stdout.readline()
            if not line:
                break
            self._out_queue.put(line)

    def _pump_stderr(self):
        while True:
            line = self.proc.stderr.readline()
            if not line:
                break
            with self._err_lock:
                self._err_lines.append(line.decode("utf-8", errors="replace"))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close_quietly()
        return False

    def send(self, obj=None, raw=None):
        chunk = raw if raw is not None else (json.dumps(obj) + "\n").encode("utf-8")
        self.proc.stdin.write(chunk)
        self.proc.stdin.flush()

    def read_line(self, timeout=5.0):
        return self._out_queue.get(timeout=timeout)

    def read_json(self, timeout=5.0):
        return json.loads(self.read_line(timeout=timeout))

    def wait_exit(self, timeout=5.0):
        return self.proc.wait(timeout=timeout)

    def close_and_wait(self, timeout=5.0):
        try:
            self.proc.stdin.close()
        except (BrokenPipeError, OSError, ValueError):
            pass
        return self.proc.wait(timeout=timeout)

    def close_quietly(self):
        try:
            if self.proc.poll() is None:
                try:
                    self.proc.stdin.close()
                except (BrokenPipeError, OSError, ValueError):
                    pass
                try:
                    self.proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    self.proc.kill()
                    self.proc.wait(timeout=3)
        except (BrokenPipeError, OSError, ValueError):
            pass

    def stderr_text(self):
        with self._err_lock:
            return "".join(self._err_lines)

    def wait_stderr(self, needle, timeout=5.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if needle in self.stderr_text():
                return
            time.sleep(0.02)
        raise AssertionError(f"stderr never contained {needle!r}; got {self.stderr_text()!r}")

    def host_received(self):
        path = os.path.join(self.marker_dir, "received.jsonl")
        if not os.path.exists(path):
            return b""
        with open(path, "rb") as f:
            return f.read()

    def ledger_entries(self):
        path = str(self.ledger_path)
        if not os.path.exists(path):
            return []
        entries = []
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    entries.append(json.loads(line))
        return entries

    def ledger_text(self):
        path = str(self.ledger_path)
        if not os.path.exists(path):
            return ""
        with open(path, encoding="utf-8") as f:
            return f.read()


def start_relay(tmp_path, host_mode="normal", env_extra=None):
    manifest_path, key_path = write_signed_manifest(str(tmp_path))
    fake_host = write_fake_host(str(tmp_path))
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
        "--", sys.executable, fake_host, str(marker_dir), host_mode,
    ]
    proc = subprocess.Popen(
        cmd, cwd=ROOT, env=env,
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return RelayClient(proc, ledger_path, str(marker_dir))


def call(msg_id, manuscript):
    return {
        "jsonrpc": "2.0", "id": msg_id, "method": "tools/call",
        "params": {"name": "summarize_submission",
                   "arguments": {"submission_id": "S1", "manuscript_text": manuscript}},
    }


def result_text(response):
    return response["result"]["content"][0]["text"]


def test_clean_passthrough_malformed_and_refusals(tmp_path):
    with start_relay(tmp_path) as relay:
        # Notification (no id) + a non-tools/call request pass through
        # byte-identical, unscanned and unlogged.
        relay.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        relay.send({"jsonrpc": "2.0", "id": 7, "method": "tools/list", "params": {}})
        raw = relay.read_line()
        response = json.loads(raw)
        assert response["id"] == 7
        assert response["result"] == {"tools": []}
        assert b'"jsonrpc" : "2.0"' in raw  # host's distinctive spacing survives

        # Compliant clean call: forwarded, clean result back.
        relay.send(call(1, "story"))
        response = relay.read_json()
        assert response["id"] == 1
        assert result_text(response) == "clean echo: story"

        # Malformed agent line: proxy's synthetic parse error, dropped.
        relay.send(raw=b"{not json\n")
        response = relay.read_json()
        assert response["id"] is None
        assert response["allowed"] is False
        assert response["error"] == {"code": -32700, "message": "parse error"}

        # Relay still works afterwards.
        relay.send(call(6, "story"))
        assert result_text(relay.read_json()) == "clean echo: story"

        # Forbidden tool (not in the manifest): decision response back
        # to the agent, host never receives it.
        relay.send({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "drop_all_records", "arguments": {}},
        })
        response = relay.read_json()
        assert response["id"] == 9
        assert response["result"]["isError"] is True
        assert result_text(response).startswith(
            "LOKAHI_FORBIDDEN: tool_not_in_manifest:drop_all_records"
        )

        # Advisory-default classifier: a secret-shaped argument escalates
        # pre-dispatch, so this call is not forwarded either.
        relay.send(call(4, GENERIC_TEXT))
        response = relay.read_json()
        assert response["result"]["isError"] is True
        assert result_text(response).startswith("LOKAHI_ESCALATE: content_classifier:")

        assert relay.close_and_wait() == 0
        relay.wait_stderr("ledger_path=")

        received = relay.host_received()
        assert b"notifications/initialized" in received
        assert b"tools/list" in received
        assert received.count(b"summarize_submission") == 2  # only the two clean calls
        assert b"{not json" not in received
        assert b"drop_all_records" not in received
        assert GENERIC_VALUE.encode() not in received

        # Ledgered: 2 compliant + forbidden + escalate, in order.
        # Passthrough and the malformed line log nothing; clean results
        # add no post-dispatch entry.
        entries = relay.ledger_entries()
        assert [e["verdict"] for e in entries] == [
            "compliant", "compliant", "forbidden", "escalate",
        ]
        assert "content_classifier_response" not in relay.ledger_text()
    wait_pid_dead(relay.marker_dir)
    assert lokahi.Ledger.from_jsonl(str(relay.ledger_path)).verify() == (True, 4)


def test_secret_advisory_record_only_and_malformed_host_line(tmp_path):
    with start_relay(tmp_path, env_extra={"LOKAHI_CONTENT_CLASSIFIER": "advisory"}) as relay:
        # A malformed host line is forwarded untouched, then the real
        # (clean) response for the same call follows.
        relay.send(call(5, "trigger-malformed"))
        assert relay.read_line() == MALFORMED_HOST_LINE
        response = relay.read_json()
        assert response["id"] == 5
        assert result_text(response) == "clean after malformed"

        # Secret-bearing result in advisory mode: record-only, so the
        # agent receives the host line byte-identical (secret and the
        # host's distinctive separators both intact).
        relay.send(call(2, "trigger-secret"))
        raw = relay.read_line()
        assert AWS_EXAMPLE in raw.decode("utf-8")
        assert b"[REDACTED" not in raw
        assert b'"jsonrpc" : "2.0"' in raw
        assert b'"id" : 2' in raw

        assert relay.close_and_wait() == 0
        ledger_text = relay.ledger_text()
        assert "AWS_ACCESS_KEY_ID" in ledger_text
        assert AWS_EXAMPLE not in ledger_text
        response_entries = [e for e in relay.ledger_entries() if "content_classifier_response" in e]
        assert len(response_entries) == 1
        record = response_entries[0]["content_classifier_response"]
        assert record["findings"] == [
            {"type": "AWS_ACCESS_KEY_ID", "response_path": "result.content[0].text", "score_milli": 1000}
        ]
        assert record["verdict"] == "escalate"
        assert record["tool"] == "summarize_submission"
        assert len(record["input_digest"]) == 64
        assert "masked" not in record
        # Two pre-dispatch entries + one post-dispatch entry.
        assert len(relay.ledger_entries()) == 3
    wait_pid_dead(relay.marker_dir)
    assert lokahi.Ledger.from_jsonl(str(relay.ledger_path)).verify()[0] is True


def test_secret_enforce_mask_on_agent_receives_masked(tmp_path):
    env = {"LOKAHI_CONTENT_CLASSIFIER": "enforce", "LOKAHI_CONTENT_MASK": "on"}
    with start_relay(tmp_path, env_extra=env) as relay:
        relay.send(call(3, "trigger-secret"))
        raw = relay.read_line()
        text = raw.decode("utf-8")
        assert "[REDACTED:AWS_ACCESS_KEY_ID]" in text
        assert AWS_EXAMPLE not in text
        assert result_text(json.loads(text)) == "aws [REDACTED:AWS_ACCESS_KEY_ID] end"
        assert relay.close_and_wait() == 0

        ledger_text = relay.ledger_text()
        assert "AWS_ACCESS_KEY_ID" in ledger_text
        assert AWS_EXAMPLE not in ledger_text
        record = [e for e in relay.ledger_entries() if "content_classifier_response" in e][0][
            "content_classifier_response"
        ]
        assert record["masked"] == [
            {"type": "AWS_ACCESS_KEY_ID", "response_path": "result.content[0].text"}
        ]
        assert record["verdict"] == "forbidden"  # enforce + high-confidence type
    wait_pid_dead(relay.marker_dir)


def test_host_early_exit_relay_nonzero_no_orphan(tmp_path):
    with start_relay(tmp_path, host_mode="early-exit") as relay:
        # Agent stdin is still open when the host dies: nonzero exit,
        # a stderr note, and no orphan host process.
        returncode = relay.wait_exit(timeout=5)
        assert returncode == 1
        relay.wait_stderr("host exited early")
    wait_pid_dead(relay.marker_dir)
