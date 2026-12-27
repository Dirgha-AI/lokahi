# -*- coding: utf-8 -*-
"""OPA-compatible decision-log uploader: conversion, batching, retries, CLI.

Run: python -m pytest tests/test_decision_log_upload.py -q
"""
import gzip
import http.server
import io
import json
import os
import sys
import threading

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_decision_log_upload import (  # noqa: E402
    DecisionLogUploader,
    UploadError,
    convert_record,
    main as upload_main,
)
import mcp_stdio_proxy as proxy  # noqa: E402

RECORD = {
    "v": 1,
    "timestamp": "2026-12-27T12:00:00Z",
    "decision_id": "dec-abc123",
    "receipt_id": "r-1",
    "principal": "agent:claude",
    "action": "read_meter",
    "resource": "Meter::M-104",
    "verdict": "ALLOW",
    "outcome": "ALLOW",
    "on_fail": "noop",
    "policy_version": "1.3.3",
    "receipt_state": "recorded",
    "ledger_seq": 7,
    "ledger_hash": "abc",
    "reasons": [],
    "rule_id": "rule:read_meter",
    "trace_digest": "",
    "details": {"arguments": {"meter_id": "M-104", "api_key": "sk-secret"}},
    "masking": {"masked_keys": ["api_key"]},
}


class _FakeResponse:
    def __init__(self, status=200):
        self.status = status

    def getcode(self):
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Recorder:
    def __init__(self, failures=0, status=200):
        self.failures = failures
        self.status = status
        self.requests = []

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        if self.failures > 0:
            self.failures -= 1
            raise OSError("connection refused")
        return _FakeResponse(self.status)


def test_convert_record_maps_v1_record_to_opa_event():
    event = convert_record(RECORD, labels={"env": "test"})
    assert event["labels"] == {"env": "test"}
    assert event["decision_id"] == "dec-abc123"
    assert event["path"] == "lokahi/decision"
    assert event["bundles"] == {"revision": "1.3.3"}
    assert event["timestamp"] == "2026-12-27T12:00:00Z"
    assert event["input"]["principal"] == "agent:claude"
    assert event["input"]["action"] == "read_meter"
    assert event["input"]["resource"] == "Meter::M-104"
    assert event["input"]["details"]["arguments"]["meter_id"] == "M-104"
    assert event["input"]["details"]["arguments"]["api_key"] == "[MASKED]"
    result = event["result"]
    assert result["allow"] is True
    assert result["verdict"] == "ALLOW"
    assert result["outcome"] == "ALLOW"
    assert result["rule_id"] == "rule:read_meter"
    assert result["ledger_seq"] == 7
    assert result["receipt_id"] == "r-1"
    json.dumps(event)


def test_convert_record_accepts_decide_result_dict_and_derives_id():
    decide_result = {
        "allowed": False, "verdict": "forbidden", "outcome": "FORBIDDEN",
        "reasons": ["forbidden_target:x"], "action_digest": "sha256:abc",
        "ledger_seq": 3, "ledger_hash": "h", "approval_status": "not_requested",
        "rule_id": "rule:1", "decision_id": "dec-from-ops",
    }
    event = convert_record(decide_result)
    assert event["decision_id"] == "dec-from-ops"
    assert event["result"]["allow"] is False
    assert event["result"]["reasons"] == ["forbidden_target:x"]
    assert event["result"]["action_digest"] == "sha256:abc"
    assert "bundles" not in event
    derived = convert_record({"verdict": "REFUSE", "receipt_id": "r-9"})
    assert derived["decision_id"].startswith("dec-")
    assert derived["decision_id"] == convert_record(
        {"verdict": "REFUSE", "receipt_id": "r-9"})["decision_id"]
    assert derived["result"]["allow"] is False


def test_convert_record_passes_metrics_and_masking_fields():
    record = dict(RECORD, metrics={"latency_us": 12}, erased=["input.secret"],
                  masked=["input.details.arguments.api_key"])
    event = convert_record(record)
    assert event["metrics"] == {"latency_us": 12}
    assert event["erased"] == ["input.secret"]
    assert event["masked"] == ["input.details.arguments.api_key"]


def test_uploader_batches_by_size_and_posts_gzip_json_array():
    recorder = _Recorder()
    uploader = DecisionLogUploader(
        "http://127.0.0.1:8181/logs", labels={"env": "test"},
        upload_size_limit_bytes=200, opener=recorder, sleep=lambda _: None)
    for _ in range(3):
        uploader.add_record(RECORD)
    stats = uploader.stats()
    assert stats["events_added"] == 3
    assert stats["events_uploaded"] == 3
    assert stats["batches_uploaded"] >= 1
    assert stats["buffered_events"] == 0
    assert recorder.requests
    request = recorder.requests[0]
    assert request.full_url == "http://127.0.0.1:8181/logs"
    assert request.get_header("Content-encoding") == "gzip"
    assert request.get_header("Content-type") == "application/json"
    events = json.loads(gzip.decompress(request.data).decode("utf-8"))
    assert isinstance(events, list) and events
    assert events[0]["labels"] == {"env": "test"}
    assert events[0]["decision_id"] == "dec-abc123"


def test_uploader_batches_by_event_count_and_flushes_remainder():
    recorder = _Recorder()
    uploader = DecisionLogUploader(
        "http://127.0.0.1:8181/logs", buffer_size_limit_events=2,
        opener=recorder, sleep=lambda _: None)
    uploader.add_record(RECORD)
    assert recorder.requests == []
    uploader.add_record(RECORD)
    assert len(recorder.requests) == 1
    uploader.add_record(RECORD)
    assert uploader.stats()["buffered_events"] == 1
    assert uploader.flush() == 1
    assert uploader.stats()["events_uploaded"] == 3
    assert uploader.stats()["batches_uploaded"] == 2


def test_uploader_retries_with_exponential_backoff():
    recorder = _Recorder(failures=2)
    delays = []
    uploader = DecisionLogUploader(
        "http://127.0.0.1:8181/logs", max_retries=3, backoff_base=0.5,
        backoff_max=30.0, opener=recorder, sleep=delays.append)
    uploader.add_record(RECORD)
    assert uploader.flush() == 1
    assert delays == [0.5, 1.0]
    stats = uploader.stats()
    assert stats["failed_attempts"] == 2
    assert stats["events_uploaded"] == 1
    assert stats["last_error"] == ""


def test_uploader_raises_after_retries_and_keeps_buffer():
    recorder = _Recorder(failures=10)
    uploader = DecisionLogUploader(
        "http://127.0.0.1:8181/logs", max_retries=2, backoff_base=0.0,
        opener=recorder, sleep=lambda _: None)
    uploader.add_record(RECORD)
    with pytest.raises(UploadError):
        uploader.flush()
    stats = uploader.stats()
    assert stats["failed_attempts"] == 3
    assert stats["buffered_events"] == 1
    assert stats["events_uploaded"] == 0
    assert stats["last_error"]


def test_uploader_console_mode_prints_events_without_network():
    stream = io.StringIO()
    uploader = DecisionLogUploader(
        "http://127.0.0.1:8181/logs", console=True, console_stream=stream,
        opener=_Recorder())
    uploader.add_record(RECORD)
    assert uploader.flush() == 1
    lines = [line for line in stream.getvalue().splitlines() if line]
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event["decision_id"] == "dec-abc123"
    assert uploader.stats()["events_uploaded"] == 1


def test_uploader_validates_configuration():
    with pytest.raises(ValueError):
        DecisionLogUploader("ftp://example.com/logs")
    with pytest.raises(ValueError):
        DecisionLogUploader("http://x/logs", upload_size_limit_bytes=0)
    with pytest.raises(ValueError):
        DecisionLogUploader("http://x/logs", buffer_size_limit_events=0)
    with pytest.raises(ValueError):
        DecisionLogUploader("http://x/logs", buffer_size_limit_bytes=0)
    with pytest.raises(ValueError):
        DecisionLogUploader("http://x/logs", max_retries=-1)


def test_cli_convert_and_console_upload(tmp_path, capsys):
    source = tmp_path / "decisions.ndjson"
    source.write_text(json.dumps(RECORD) + "\n\n" + json.dumps(
        dict(RECORD, decision_id="dec-2", verdict="REFUSE", outcome="REFUSED")) + "\n",
        encoding="utf-8")
    assert upload_main(["decision-log", "convert", "--file", str(source),
                        "--labels", "env=test"]) == 0
    lines = [line for line in capsys.readouterr().out.splitlines() if line]
    assert len(lines) == 2
    assert json.loads(lines[0])["labels"] == {"env": "test"}
    assert json.loads(lines[1])["result"]["allow"] is False
    assert upload_main(["decision-log", "upload", "--file", str(source),
                        "--console", "--json"]) == 0
    out = capsys.readouterr().out
    assert '"events_uploaded": 2' in out


def test_cli_upload_against_local_http_server(tmp_path, capsys):
    received = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append({
                "path": self.path,
                "encoding": self.headers.get("Content-Encoding"),
                "events": json.loads(gzip.decompress(body).decode("utf-8")),
            })
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        source = tmp_path / "decisions.ndjson"
        source.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")
        url = f"http://127.0.0.1:{server.server_address[1]}/logs"
        assert upload_main(["decision-log", "upload", "--file", str(source),
                            "--url", url, "--labels", "env=test",
                            "--max-retries", "0"]) == 0
        assert "1 event(s)" in capsys.readouterr().out
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
    assert len(received) == 1
    assert received[0]["path"] == "/logs"
    assert received[0]["encoding"] == "gzip"
    assert received[0]["events"][0]["decision_id"] == "dec-abc123"
    assert received[0]["events"][0]["labels"] == {"env": "test"}


def test_cli_upload_failure_exit_1_and_bad_input_exit_2(tmp_path, capsys):
    source = tmp_path / "decisions.ndjson"
    source.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")
    # Port 9 (discard) is closed on the test host; retries are zeroed.
    assert upload_main(["decision-log", "upload", "--file", str(source),
                        "--url", "http://127.0.0.1:9/logs",
                        "--max-retries", "0", "--timeout", "0.2"]) == 1
    assert "failed" in capsys.readouterr().err
    bad = tmp_path / "bad.ndjson"
    bad.write_text("not json\n", encoding="utf-8")
    assert upload_main(["decision-log", "upload", "--file", str(bad),
                        "--console"]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_proxy_dispatches_decision_log(tmp_path, capsys):
    source = tmp_path / "decisions.ndjson"
    source.write_text(json.dumps(RECORD) + "\n", encoding="utf-8")
    assert proxy.main(["decision-log", "convert", "--file", str(source)]) == 0
    event = json.loads(capsys.readouterr().out)
    assert event["decision_id"] == "dec-abc123"
