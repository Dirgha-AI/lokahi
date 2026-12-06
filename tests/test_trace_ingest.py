# -*- coding: utf-8 -*-
"""Tests for trace-ingest normalization (T-178).

One internal span model must absorb both upstream vocabularies: the OTel
GenAI semantic conventions (Development, unreleased — pinned here by
literal operation/attribute names) and OpenInference. The W3C Trace
Context ids are the stable core and must survive verbatim; unknown
attributes must be kept; malformed events must be refused cleanly.
"""
from __future__ import annotations

import copy
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_trace_ingest import (  # noqa: E402
    PINNED_CONVENTIONS,
    NormalizedSpan,
    TraceNormalizationError,
    detect_schema,
    normalize_event,
    normalize_events,
    normalize_otlp_payload,
    parse_event_json,
)

TRACE_ID = "4bf92f3577b34da6a9ce174d3d60e2f5"
SPAN_ID = "00f067aa0ba902b7"
PARENT_ID = "8f3c2d1e9a0b4c5d"


def _core(**over):
    base = {"trace_id": TRACE_ID, "span_id": SPAN_ID, "parent_span_id": PARENT_ID}
    base.update(over)
    return base


class TestOtelGenAiSchema(unittest.TestCase):
    def test_execute_tool_flat_event(self):
        span = normalize_event(_core(
            name="execute_tool read_file",
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": "read_file",
                "gen_ai.tool.call.id": "call_42",
                "gen_ai.agent.name": "planner",
                "gen_ai.request.model": "model-x",
            },
            status={"code": 1},
        ))
        self.assertIsInstance(span, NormalizedSpan)
        self.assertEqual(span.source_schema, "otel_gen_ai")
        self.assertEqual(span.operation_name, "execute_tool")
        self.assertEqual(span.tool_name, "read_file")
        self.assertEqual(span.agent_name, "planner")
        self.assertEqual(span.model_name, "model-x")
        self.assertEqual(span.status, "ok")
        # W3C core preserved verbatim.
        self.assertEqual((span.trace_id, span.span_id, span.parent_span_id), (TRACE_ID, SPAN_ID, PARENT_ID))
        self.assertTrue(span.source_convention_version.startswith("otel_gen_ai_semconv:"))
        self.assertIn("development-unreleased", span.source_convention_version)

    def test_each_genai_operation_name_is_carried(self):
        cases = [
            ("invoke_agent", {"gen_ai.agent.name": "researcher"}, "researcher", ""),
            ("execute_tool", {"gen_ai.tool.name": "search"}, "", "search"),
            ("plan", {"gen_ai.agent.name": "planner"}, "planner", ""),
            ("invoke_workflow", {"gen_ai.workflow.name": "nightly-sync"}, "", ""),
        ]
        for operation, attrs, agent, tool in cases:
            with self.subTest(operation=operation):
                attrs = {"gen_ai.operation.name": operation, **attrs}
                span = normalize_event(_core(name=operation, attributes=attrs))
                self.assertEqual(span.operation_name, operation)
                self.assertEqual(span.agent_name, agent)
                self.assertEqual(span.tool_name, tool)
                if operation == "invoke_workflow":
                    self.assertEqual(span.workflow_name, "nightly-sync")

    def test_otlp_encoded_genai_span(self):
        span = normalize_event({
            "traceId": TRACE_ID.upper(),  # case normalized to lower hex
            "spanId": SPAN_ID,
            "parentSpanId": PARENT_ID,
            "name": "execute_tool search",
            "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "execute_tool"}},
                {"key": "gen_ai.tool.name", "value": {"stringValue": "search"}},
                {"key": "gen_ai.agent.name", "value": {"stringValue": "planner"}},
                {"key": "gen_ai.response.model", "value": {"stringValue": "model-y"}},
                {"key": "gen_ai.tool.call.count", "value": {"intValue": "3"}},
            ],
            "status": {"code": 2, "message": "upstream timeout"},
            "startTimeUnixNano": "1700000000000000000",
            "endTimeUnixNano": 1700000001000000000,
        })
        self.assertEqual(span.trace_id, TRACE_ID)
        self.assertEqual(span.operation_name, "execute_tool")
        self.assertEqual(span.tool_name, "search")
        self.assertEqual(span.agent_name, "planner")
        self.assertEqual(span.model_name, "model-y")
        self.assertEqual(span.status, "error")
        self.assertEqual(span.status_message, "upstream timeout")
        self.assertEqual(span.attributes["gen_ai.tool.call.count"], 3)
        self.assertEqual(span.start_time_unix_nano, 1700000000000000000)
        self.assertEqual(span.end_time_unix_nano, 1700000001000000000)


class TestOpenInferenceSchema(unittest.TestCase):
    def test_tool_kind_maps_to_execute_tool(self):
        span = normalize_event(_core(
            name="search",
            attributes={"openinference.span.kind": "TOOL", "tool.name": "search"},
        ))
        self.assertEqual(span.source_schema, "openinference")
        self.assertEqual(span.operation_name, "execute_tool")
        self.assertEqual(span.tool_name, "search")
        self.assertTrue(span.source_convention_version.startswith("openinference:"))

    def test_agent_and_llm_kinds(self):
        agent = normalize_event(_core(
            name="researcher",
            attributes={"openinference.span.kind": "AGENT", "agent.name": "researcher"},
        ))
        self.assertEqual(agent.operation_name, "invoke_agent")
        self.assertEqual(agent.agent_name, "researcher")

        llm = normalize_event(_core(
            name="chat model-z",
            attributes={"openinference.span.kind": "LLM", "llm.model_name": "model-z"},
        ))
        self.assertEqual(llm.operation_name, "chat")
        self.assertEqual(llm.model_name, "model-z")

    def test_cross_schema_equivalence_on_stable_core(self):
        """The point of the layer: the same activity, two vocabularies,
        one internal model, identical W3C identity."""
        genai = normalize_event(_core(
            name="execute_tool search",
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": "search",
                "gen_ai.agent.name": "planner",
                "gen_ai.request.model": "model-x",
            },
        ))
        openinf = normalize_event(_core(
            name="search",
            attributes={
                "openinference.span.kind": "TOOL",
                "tool.name": "search",
                "agent.name": "planner",
                "llm.model_name": "model-x",
            },
        ))
        for field in ("trace_id", "span_id", "parent_span_id", "operation_name",
                      "tool_name", "agent_name", "model_name"):
            self.assertEqual(getattr(genai, field), getattr(openinf, field), field)
        self.assertNotEqual(genai.source_schema, openinf.source_schema)

    def test_detect_schema(self):
        self.assertEqual(detect_schema({"gen_ai.tool.name": "t"}), "otel_gen_ai")
        self.assertEqual(detect_schema({"tool.name": "t"}), "openinference")
        self.assertEqual(detect_schema({"http.method": "GET"}), "otel")


class TestUnknownAttributesKept(unittest.TestCase):
    def test_unknown_flat_attributes_preserved_verbatim(self):
        event = _core(
            name="execute_tool search",
            attributes={
                "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": "search",
                "vendor.experiment.id": "exp-9",
                "vendor.flags": {"beta": True, "weights": [1, 2, 3]},
                "custom_count": 7,
            },
        )
        snapshot = copy.deepcopy(event)
        span = normalize_event(event)
        self.assertEqual(span.attributes["vendor.experiment.id"], "exp-9")
        self.assertEqual(span.attributes["vendor.flags"], {"beta": True, "weights": [1, 2, 3]})
        self.assertEqual(span.attributes["custom_count"], 7)
        # Known attributes are retained too, and the caller's event is untouched.
        self.assertEqual(span.attributes["gen_ai.tool.name"], "search")
        self.assertEqual(event, snapshot)
        # The normalized record stays JSON-serializable for ledgering.
        doc = json.loads(json.dumps(span.to_dict()))
        self.assertEqual(doc["attributes"]["vendor.flags"]["weights"], [1, 2, 3])
        self.assertEqual(doc["trace_id"], TRACE_ID)

    def test_unknown_otlp_attributes_preserved(self):
        span = normalize_event({
            "traceId": TRACE_ID, "spanId": SPAN_ID,
            "name": "call",
            "attributes": [
                {"key": "gen_ai.operation.name", "value": {"stringValue": "chat"}},
                {"key": "vendor.tags", "value": {"arrayValue": {"values": [
                    {"stringValue": "a"}, {"intValue": "2"}]}}},
                {"key": "vendor.meta", "value": {"kvlistValue": {"values": [
                    {"key": "k", "value": {"boolValue": True}}]}}},
            ],
        })
        self.assertEqual(span.attributes["vendor.tags"], ["a", 2])
        self.assertEqual(span.attributes["vendor.meta"], {"k": True})


class TestW3CCore(unittest.TestCase):
    def test_traceparent_supplies_ids_and_root_parent_is_none(self):
        span = normalize_event({
            "traceparent": f"00-{TRACE_ID}-{SPAN_ID}-01",
            "parent_span_id": "0" * 16,
            "name": "invoke_agent planner",
            "attributes": {"gen_ai.operation.name": "invoke_agent", "gen_ai.agent.name": "planner"},
        })
        self.assertEqual((span.trace_id, span.span_id), (TRACE_ID, SPAN_ID))
        self.assertIsNone(span.parent_span_id)

    def test_traceparent_flags_and_tracestate_kept_separate(self):
        span = normalize_event(_core(
            traceparent=f"00-{TRACE_ID}-{SPAN_ID}-09",
            tracestate="vendor=value",
            name="chat",
            attributes={"gen_ai.operation.name": "chat"},
        ))
        self.assertEqual(span.tracestate, "vendor=value")
        self.assertEqual(span.status, "unset")


class TestStatusMapping(unittest.TestCase):
    def test_status_spellings(self):
        cases = [
            ({"status": {"code": 0}}, "unset"),
            ({"status": {"code": 1}}, "ok"),
            ({"status": {"code": "ERROR"}}, "error"),
            ({"status_code": "OK"}, "ok"),
            ({"status": "error"}, "error"),
            ({}, "unset"),
            ({"attributes": {"gen_ai.operation.name": "chat", "error.type": "Timeout"}}, "error"),
            ({"attributes": {"gen_ai.operation.name": "chat", "error": True}}, "error"),
        ]
        for extra, expected in cases:
            with self.subTest(extra=extra):
                event = _core(name="chat", attributes={"gen_ai.operation.name": "chat"})
                event.update({k: v for k, v in extra.items() if k != "attributes"})
                if "attributes" in extra:
                    event["attributes"].update(extra["attributes"])
                self.assertEqual(normalize_event(event).status, expected)


class TestMalformedRefusals(unittest.TestCase):
    def test_malformed_events_refused_cleanly(self):
        bad = [
            (None, "malformed_event_not_object"),
            (["not", "an", "object"], "malformed_event_not_object"),
            ("text", "malformed_event_not_object"),
            ({"span_id": SPAN_ID}, "missing_trace_id"),
            ({"trace_id": TRACE_ID}, "missing_span_id"),
            (_core(trace_id="not-hex"), "malformed_trace_id"),
            (_core(trace_id="0" * 32), "malformed_trace_id"),
            (_core(trace_id=TRACE_ID[:31]), "malformed_trace_id"),
            (_core(span_id="xyz"), "malformed_span_id"),
            (_core(parent_span_id="zz"), "malformed_parent_span_id"),
            (_core(attributes="nope"), "malformed_attributes"),
            (_core(traceparent="garbage"), "malformed_traceparent"),
            (_core(traceparent=f"00-{'a' * 32}-{SPAN_ID}-01"), "conflicting_traceparent"),
            (_core(status={"code": 7}), "malformed_status"),
            (_core(status="banana"), "malformed_status"),
            (_core(attributes=[{"key": 1, "value": {"stringValue": "x"}}]), "malformed_attribute"),
        ]
        for event, reason in bad:
            with self.subTest(reason=reason, event=repr(event)[:60]):
                with self.assertRaises(TraceNormalizationError) as ctx:
                    normalize_event(event)
                self.assertEqual(ctx.exception.reason, reason)
                self.assertIsInstance(ctx.exception, ValueError)

    def test_malformed_json_refused(self):
        with self.assertRaises(TraceNormalizationError) as ctx:
            parse_event_json("{not json")
        self.assertEqual(ctx.exception.reason, "malformed_json")

    def test_batch_collects_errors_and_keeps_good_spans(self):
        good = _core(name="chat", attributes={"gen_ai.operation.name": "chat"})
        batch = normalize_events([good, {"span_id": SPAN_ID}, _core(name="x", attributes={"tool.name": "t"})])
        self.assertEqual(len(batch.spans), 2)
        self.assertEqual(len(batch.errors), 1)
        self.assertEqual(batch.errors[0].reason, "missing_trace_id")
        self.assertFalse(batch.ok)
        self.assertEqual(batch.spans[1].operation_name, "execute_tool")

    def test_batch_rejects_a_single_event_as_a_batch(self):
        with self.assertRaises(TraceNormalizationError):
            normalize_events(_core(name="chat"))


class TestOtlpPayloadAndJson(unittest.TestCase):
    def test_resource_spans_payload(self):
        payload = {"resourceSpans": [{
            "resource": {"attributes": []},
            "scopeSpans": [{"scope": {"name": "genai"}, "spans": [
                {"traceId": TRACE_ID, "spanId": SPAN_ID, "name": "invoke_agent planner",
                 "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "invoke_agent"}},
                                {"key": "gen_ai.agent.name", "value": {"stringValue": "planner"}}],
                 "status": {"code": 1}},
                {"traceId": TRACE_ID, "spanId": "a" * 16, "parentSpanId": SPAN_ID, "name": "plan",
                 "attributes": [{"key": "gen_ai.operation.name", "value": {"stringValue": "plan"}}]},
                {"spanId": SPAN_ID},  # malformed: no trace id
            ]}],
        }]}
        batch = normalize_otlp_payload(payload)
        self.assertEqual([s.operation_name for s in batch.spans], ["invoke_agent", "plan"])
        self.assertEqual(batch.spans[0].agent_name, "planner")
        self.assertEqual(batch.spans[1].parent_span_id, SPAN_ID)
        self.assertEqual(len(batch.errors), 1)

    def test_parse_event_json_roundtrip(self):
        text = json.dumps(_core(
            name="search",
            attributes={"openinference.span.kind": "TOOL", "tool.name": "search"},
        ))
        span = parse_event_json(text.encode("utf-8"))
        self.assertEqual(span.tool_name, "search")
        self.assertEqual(span.operation_name, "execute_tool")


class TestPinnedConventions(unittest.TestCase):
    def test_genai_pin_says_development_unreleased(self):
        pin = PINNED_CONVENTIONS["otel_gen_ai_semconv"]
        self.assertEqual(pin["status"], "Development")
        self.assertIn("unreleased", pin["version"])
        self.assertIn("invoke_agent", pin["note"])
        self.assertIn("execute_tool", pin["note"])

    def test_w3c_pin_is_stable_v1(self):
        pin = PINNED_CONVENTIONS["w3c_trace_context"]
        self.assertEqual(pin["version"], "1")
        self.assertEqual(pin["status"], "stable")


if __name__ == "__main__":
    unittest.main()
