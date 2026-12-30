"""OTLP trace spans for decisions (G-36).

The telemetry fan-out already shipped OTLP/HTTP logs; these tests pin the
trace sink: a server span per decision at /v1/traces with deterministic ids,
verdict status, decision attributes only (no arguments), and fail-open
delivery through the bounded Telemetry queue.
"""
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_telemetry import DecisionEvent, OTLPTraceSink, Telemetry  # noqa: E402


def _event(**overrides):
    base = dict(
        ts=1800000000.25,
        node="node-a",
        tool="read_meter",
        verdict="compliant",
        reasons=["manifest_ok"],
        requester="agent:mcp-client",
        quorum_required=0,
        quorum_met=0,
        action_digest="a" * 64,
        ledger_seq=7,
        ledger_hash="b" * 64,
        actuator_interlock="",
        consumer="consumer-1",
        layer="gateway",
    )
    base.update(overrides)
    return DecisionEvent(**base)


def test_trace_payload_is_an_otlp_server_span():
    sink = OTLPTraceSink("http://collector.example:4318", service_name="lokahi-test")
    payload = sink._payload(_event())
    resource_spans = payload["resourceSpans"]
    assert len(resource_spans) == 1
    scope_spans = resource_spans[0]["scopeSpans"]
    assert scope_spans[0]["scope"]["name"] == "lokahi.decision"
    span = scope_spans[0]["spans"][0]
    assert span["kind"] == 2
    assert span["name"] == "lokahi.decision read_meter"
    assert len(span["traceId"]) == 32 and len(span["spanId"]) == 16
    assert int(span["traceId"], 16) > 0 and int(span["spanId"], 16) > 0
    assert span["startTimeUnixNano"] == str(int(1800000000.25 * 1_000_000_000))
    assert span["endTimeUnixNano"] == span["startTimeUnixNano"]
    assert span["status"] == {"code": 1, "message": "compliant"}


def test_trace_ids_are_deterministic_per_decision_and_differ_across_decisions():
    sink = OTLPTraceSink("http://collector.example:4318")
    first = sink._payload(_event())["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    again = sink._payload(_event())["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert first["traceId"] == again["traceId"]
    assert first["spanId"] == again["spanId"]
    other = sink._payload(_event(action_digest="c" * 64))["resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert other["traceId"] != first["traceId"]


def test_denied_decision_carries_error_status_and_names_the_reason():
    sink = OTLPTraceSink("http://collector.example:4318")
    span = sink._payload(_event(verdict="forbidden", reasons=["unsigned_manifest"]))[
        "resourceSpans"][0]["scopeSpans"][0]["spans"][0]
    assert span["status"] == {"code": 2, "message": "forbidden"}
    attributes = {item["key"]: item["value"] for item in span["attributes"]}
    assert attributes["lokahi.verdict"] == {"stringValue": "forbidden"}
    assert attributes["lokahi.reasons"] == {"stringValue": "unsigned_manifest"}
    assert attributes["lokahi.action_digest"] == {"stringValue": "a" * 64}


def test_sink_posts_spans_json_to_the_v1_traces_endpoint(monkeypatch):
    calls = []

    def fake_post(url, body, headers, timeout):
        calls.append((url, json.loads(body.decode("utf-8")), headers, timeout))
        return 200

    monkeypatch.setattr("lokahi_telemetry._http_post", fake_post)
    sink = OTLPTraceSink("http://collector.example:4318/", timeout=2.0)
    sink.send(_event())
    assert len(calls) == 1
    url, payload, headers, timeout = calls[0]
    assert url == "http://collector.example:4318/v1/traces"
    assert headers["Content-Type"] == "application/json"
    assert timeout == 2.0
    assert "resourceSpans" in payload


def test_sink_does_not_double_append_the_traces_path(monkeypatch):
    calls = []
    monkeypatch.setattr(
        "lokahi_telemetry._http_post",
        lambda url, body, headers, timeout: calls.append(url) or 200,
    )
    OTLPTraceSink("http://collector.example:4318/v1/traces").send(_event())
    assert calls == ["http://collector.example:4318/v1/traces"]


def test_telemetry_delivers_spans_and_stays_fail_open(monkeypatch):
    seen = []

    def fake_post(url, body, headers, timeout):
        seen.append(url)
        raise OSError("collector down")

    monkeypatch.setattr("lokahi_telemetry._http_post", fake_post)
    telemetry = Telemetry([OTLPTraceSink("http://collector.example:4318")])
    try:
        telemetry.emit(_event())
        assert telemetry.flush(timeout=3.0)
    finally:
        telemetry.close()
    assert seen == ["http://collector.example:4318/v1/traces"]
    assert telemetry.stats.failed == 1
    assert telemetry.stats.sent == 0


def test_from_env_wires_the_traces_endpoint(monkeypatch):
    monkeypatch.setenv("LOKAHI_OTEL_TRACES_ENDPOINT", "http://collector.example:4318")
    monkeypatch.delenv("LOKAHI_OTEL_ENDPOINT", raising=False)
    telemetry = Telemetry.from_env()
    assert telemetry is not None
    try:
        assert [sink.name for sink in telemetry.sinks] == ["otlp_traces"]
    finally:
        telemetry.close()
