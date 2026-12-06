# -*- coding: utf-8 -*-
"""Lokahi — normalize agent traces at ingest, onto one internal span model.

Two upstream vocabularies describe the same agent activity, and a third
thing — the trace identity itself — is the only stable part of either:

* **W3C Trace Context** (traceparent header / trace-id + span-id) is a
  stable Recommendation. ``trace_id`` / ``span_id`` / ``parent_span_id``
  are taken through verbatim (lower-cased hex) and are the stable core
  every normalized span keeps, whatever vocabulary it arrived in.
* **OpenTelemetry GenAI semantic conventions** name operations
  ``invoke_agent``, ``execute_tool``, ``plan`` and ``invoke_workflow``
  (plus ``create_agent`` / ``chat`` and friends) with attributes such as
  ``gen_ai.operation.name``, ``gen_ai.tool.name``, ``gen_ai.agent.name``
  and ``gen_ai.request.model``. **Those conventions are Development
  status and unreleased: there is no released GenAI semconv version to
  pin to.** This module therefore pins the *attribute and operation
  names* it implements, by literal key, and records that pin on every
  span it emits (``source_convention_version``) so a future semconv
  release can be diffed against exactly what was accepted here.
* **OpenInference** (Arize) is a second schema for the same spans:
  ``openinference.span.kind`` in {LLM, CHAIN, AGENT, TOOL, EMBEDDING,
  RERANKER, EVALUATOR, GUARDRAIL} with attributes such as ``tool.name``
  and ``llm.model_name``. That attribute vocabulary is likewise pinned
  by literal key below, not by an upstream release number.

The normalizer accepts either vocabulary — as a flat span-event dict
(``{"trace_id": ..., "attributes": {...}}``), as a single OTLP/JSON span
(``traceId`` / ``spanId`` / typed attribute values), or a whole
OTLP/JSON ``resourceSpans`` payload — and maps it onto the one internal
model, :class:`NormalizedSpan`: operation name, tool name, agent,
model, status, plus the W3C identity core.

Unknown attributes are **kept**, never dropped: every source attribute
(decoded from OTLP typed values when necessary) is carried verbatim in
``attributes``, including the ones the mapping understood, so the
original event stays auditable next to its normalized form.

Malformed events are refused cleanly: :func:`normalize_event` raises
:class:`TraceNormalizationError` (a ``ValueError`` carrying a stable
reason code) and never returns a half-populated span.
:func:`normalize_events` / :func:`normalize_otlp_payload` collect the
good spans and the refusal reasons side by side for batch ingest.

Pure standard library. No OpenTelemetry packages are required (the
repo's dependency policy treats them as a hard dep, so this parser is
deliberately stdlib-only over the event JSON, as T-178 allows).

Schema detection, in order: any ``gen_ai.*`` attribute ⇒
``otel_gen_ai``; else any ``openinference.*`` / ``llm.*`` / ``tool.*`` /
``embedding.*`` / ``reranker.*`` attribute ⇒ ``openinference``; else a
generic OTLP span, labelled ``otel``. A caller that knows its feed can
force the label with ``source_schema=``.
"""
from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any, Optional

__all__ = [
    "GENAI_OPERATION_NAMES",
    "OPENINFERENCE_KIND_OPERATIONS",
    "PINNED_CONVENTIONS",
    "SCHEMA_OTEL",
    "SCHEMA_OTEL_GENAI",
    "SCHEMA_OPENINFERENCE",
    "NormalizedBatch",
    "NormalizedSpan",
    "NormalizedTraceEvent",
    "TraceNormalizationError",
    "detect_schema",
    "normalize_event",
    "normalize_events",
    "normalize_otlp_payload",
    "parse_event_json",
]

SCHEMA_OTEL_GENAI = "otel_gen_ai"
SCHEMA_OPENINFERENCE = "openinference"
SCHEMA_OTEL = "otel"

# ---------------------------------------------------------------------------
# Pinned convention versions
# ---------------------------------------------------------------------------
# These are the exact vocabularies this module implements. The GenAI pin
# is deliberately *not* a semver: the GenAI semantic conventions are
# Development status with no release, so the literal keys and operation
# names below are the pin, and re-checking them is a code change here.

PINNED_CONVENTIONS: dict[str, dict[str, str]] = {
    "w3c_trace_context": {
        "version": "1",
        "status": "stable",
        "note": "traceparent version field + 32-hex trace-id / 16-hex span-id; the stable identity core",
    },
    "otel_gen_ai_semconv": {
        "version": "development-unreleased",
        "status": "Development",
        "note": (
            "OTel GenAI semantic conventions have no release; pinned by the literal "
            "operation names (invoke_agent, execute_tool, plan, invoke_workflow, "
            "create_agent, chat, ...) and attribute keys (gen_ai.operation.name, "
            "gen_ai.tool.name, gen_ai.agent.name, gen_ai.workflow.name, "
            "gen_ai.request.model, gen_ai.response.model) implemented in this module"
        ),
    },
    "openinference": {
        "version": "pinned-attribute-vocabulary-v1",
        "status": "attribute vocabulary pinned by literal key",
        "note": (
            "openinference.span.kind values and attributes (tool.name, llm.model_name, "
            "embedding.model_name, reranker.model_name) as implemented in this module"
        ),
    },
}

_CONVENTION_VERSION_BY_SCHEMA = {
    SCHEMA_OTEL_GENAI: "otel_gen_ai_semconv:development-unreleased",
    SCHEMA_OPENINFERENCE: "openinference:pinned-attribute-vocabulary-v1",
    SCHEMA_OTEL: "w3c_trace_context:1+otel-generic",
}

#: GenAI operation names this module recognizes as operations (rather than
#: treating a leading span-name token as free text).
GENAI_OPERATION_NAMES = frozenset({
    "invoke_agent",
    "execute_tool",
    "plan",
    "invoke_workflow",
    "create_agent",
    "chat",
    "text_completion",
    "generate_content",
    "embedding",
})

#: OpenInference span kinds mapped onto the internal operation vocabulary.
#: AGENT and TOOL land on the same operations their GenAI counterparts use,
#: so one consumer sees one operation name whichever producer sent the span.
OPENINFERENCE_KIND_OPERATIONS = {
    "AGENT": "invoke_agent",
    "TOOL": "execute_tool",
    "LLM": "chat",
    "CHAIN": "chain",
    "EMBEDDING": "embedding",
    "RERANKER": "reranker",
    "EVALUATOR": "evaluator",
    "GUARDRAIL": "guardrail",
    "PROMPT": "prompt",
}

_HEX32 = re.compile(r"^[0-9a-f]{32}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")
_HEX2 = re.compile(r"^[0-9a-f]{2}$")
_ZERO32 = "0" * 32
_ZERO16 = "0" * 16

_OPENINFERENCE_PREFIXES = ("openinference.", "llm.", "tool.", "embedding.", "reranker.")

#: Top-level event keys that are structure, not span attributes. Everything
#: else found at the top level of a flat event is merged into attributes so
#: nothing a producer sent is silently dropped.
_RESERVED_EVENT_KEYS = frozenset({
    "trace_id", "traceId", "span_id", "spanId",
    "parent_span_id", "parentSpanId", "parent_id", "parentId",
    "traceparent", "traceParent", "tracestate", "traceState",
    "name", "span_name", "spanName",
    "attributes", "status", "status_code", "statusCode",
    "kind", "span_kind", "spanKind",
    "events",
    "start_time_unix_nano", "startTimeUnixNano", "start_time", "startTime",
    "end_time_unix_nano", "endTimeUnixNano", "end_time", "endTime",
})

_ID_KEYS = {
    "trace_id": ("trace_id", "traceId"),
    "span_id": ("span_id", "spanId"),
    "parent_span_id": ("parent_span_id", "parentSpanId", "parent_id", "parentId"),
}


class TraceNormalizationError(ValueError):
    """A span event was refused at ingest. ``reason`` is a stable code."""

    def __init__(self, reason: str, detail: str = "") -> None:
        self.reason = reason
        super().__init__(f"{reason}: {detail}" if detail else reason)


# ---------------------------------------------------------------------------
# The one internal model
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class NormalizedSpan:
    """One agent-trace span, normalized from either upstream schema.

    ``trace_id`` / ``span_id`` / ``parent_span_id`` are the W3C Trace
    Context core, preserved verbatim (lower-cased hex; ``parent_span_id``
    is ``None`` for a root span). ``operation_name``, ``tool_name``,
    ``agent_name``, ``model_name`` and ``status`` are the mapped fields;
    empty string means the source event carried no such attribute, and
    ``status`` is one of ``"ok"`` / ``"error"`` / ``"unset"``.
    ``attributes`` carries every source attribute verbatim, including
    ones no mapping understood.
    """

    trace_id: str
    span_id: str
    parent_span_id: Optional[str] = None
    operation_name: str = ""
    tool_name: str = ""
    agent_name: str = ""
    workflow_name: str = ""
    model_name: str = ""
    status: str = "unset"
    status_message: str = ""
    span_name: str = ""
    source_schema: str = SCHEMA_OTEL
    source_convention_version: str = _CONVENTION_VERSION_BY_SCHEMA[SCHEMA_OTEL]
    span_kind: str = ""
    tracestate: str = ""
    start_time_unix_nano: Optional[int] = None
    end_time_unix_nano: Optional[int] = None
    attributes: dict[str, Any] = field(default_factory=dict)
    events: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serializable form, suitable for a ledger/evidence record."""
        return {
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "operation_name": self.operation_name,
            "tool_name": self.tool_name,
            "agent_name": self.agent_name,
            "workflow_name": self.workflow_name,
            "model_name": self.model_name,
            "status": self.status,
            "status_message": self.status_message,
            "span_name": self.span_name,
            "source_schema": self.source_schema,
            "source_convention_version": self.source_convention_version,
            "span_kind": self.span_kind,
            "tracestate": self.tracestate,
            "start_time_unix_nano": self.start_time_unix_nano,
            "end_time_unix_nano": self.end_time_unix_nano,
            "attributes": copy.deepcopy(self.attributes),
            "events": copy.deepcopy(self.events),
        }


#: The same record under its other natural name ("span event" is how
#: producers describe what they send).
NormalizedTraceEvent = NormalizedSpan


@dataclass
class NormalizedBatch:
    """Result of a batch ingest: good spans kept, refusals collected."""

    spans: list[NormalizedSpan] = field(default_factory=list)
    errors: list[TraceNormalizationError] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.errors


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _as_str(value: Any) -> str:
    return value.strip() if isinstance(value, str) and value.strip() else ""


def _first_str(attributes: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        text = _as_str(attributes.get(key))
        if text:
            return text
    return ""


def _first_present(event: dict[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in event and event[key] is not None:
            return event[key]
    return None


def _clean_id(value: Any, *, length: int, field_name: str) -> str:
    if not isinstance(value, str):
        raise TraceNormalizationError(
            f"malformed_{field_name}", f"{field_name} must be a hex string, got {type(value).__name__}"
        )
    cleaned = value.strip().lower()
    pattern = _HEX32 if length == 32 else _HEX16
    if not pattern.match(cleaned) or cleaned == "0" * length:
        raise TraceNormalizationError(
            f"malformed_{field_name}", f"{field_name} {value!r} is not a {length}-hex-digit non-zero id"
        )
    return cleaned


def _parse_traceparent(value: Any) -> tuple[str, str]:
    if not isinstance(value, str):
        raise TraceNormalizationError("malformed_traceparent", "traceparent must be a string")
    parts = value.strip().lower().split("-")
    if len(parts) < 4 or not all(_HEX2.match(part) for part in (parts[0], parts[3])):
        raise TraceNormalizationError("malformed_traceparent", f"traceparent {value!r} is not version-trace-span-flags")
    trace_id = _clean_id(parts[1], length=32, field_name="trace_id")
    span_id = _clean_id(parts[2], length=16, field_name="span_id")
    return trace_id, span_id


def _coerce_nano(value: Any, *, field_name: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool):
        raise TraceNormalizationError(f"malformed_{field_name}", f"{field_name} must be an integer timestamp")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str) and value.strip().isdigit():
        result = int(value.strip())
    else:
        raise TraceNormalizationError(f"malformed_{field_name}", f"{field_name} {value!r} is not an integer timestamp")
    if result < 0:
        raise TraceNormalizationError(f"malformed_{field_name}", f"{field_name} must not be negative")
    return result


def _coerce_seconds(value: Any, *, field_name: str) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TraceNormalizationError(f"malformed_{field_name}", f"{field_name} {value!r} is not a numeric timestamp")
    if value < 0:
        raise TraceNormalizationError(f"malformed_{field_name}", f"{field_name} must not be negative")
    return int(round(float(value) * 1_000_000_000))


def _decode_otlp_value(value: Any, key: str) -> Any:
    """Decode one OTLP/JSON typed attribute value to a plain Python value."""
    if not isinstance(value, dict) or len(value) != 1:
        raise TraceNormalizationError(
            "malformed_attribute", f"attribute {key!r} value must be a single typed-value object"
        )
    kind, raw = next(iter(value.items()))
    if kind == "stringValue":
        return raw
    if kind == "boolValue":
        return bool(raw)
    if kind == "intValue":
        try:
            return int(raw)
        except (TypeError, ValueError) as exc:
            raise TraceNormalizationError("malformed_attribute", f"attribute {key!r} intValue {raw!r}") from exc
    if kind == "doubleValue":
        try:
            return float(raw)
        except (TypeError, ValueError) as exc:
            raise TraceNormalizationError("malformed_attribute", f"attribute {key!r} doubleValue {raw!r}") from exc
    if kind == "arrayValue":
        items = raw.get("values", []) if isinstance(raw, dict) else None
        if not isinstance(items, list):
            raise TraceNormalizationError("malformed_attribute", f"attribute {key!r} arrayValue has no values list")
        return [_decode_otlp_value(item, key) for item in items]
    if kind == "kvlistValue":
        entries = raw.get("values", []) if isinstance(raw, dict) else None
        if not isinstance(entries, list):
            raise TraceNormalizationError("malformed_attribute", f"attribute {key!r} kvlistValue has no values list")
        return _decode_otlp_attributes(entries)
    if kind == "bytesValue":
        return raw
    raise TraceNormalizationError("malformed_attribute", f"attribute {key!r} has unknown value kind {kind!r}")


def _decode_otlp_attributes(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, list):
        raise TraceNormalizationError("malformed_attributes", "OTLP attributes must be a list of key/value objects")
    attributes: dict[str, Any] = {}
    for entry in raw:
        if not isinstance(entry, dict) or not isinstance(entry.get("key"), str) or "value" not in entry:
            raise TraceNormalizationError("malformed_attribute", f"OTLP attribute entry {entry!r} has no string key/value")
        attributes[entry["key"]] = _decode_otlp_value(entry["value"], entry["key"])
    return attributes


def _collect_attributes(event: dict[str, Any]) -> dict[str, Any]:
    """All source attributes: the ``attributes`` member, plus any flat
    dotted/vendor keys carried at the event top level. Nothing is dropped."""
    attributes: dict[str, Any] = {}
    raw = event.get("attributes")
    if raw is not None:
        if isinstance(raw, dict):
            attributes.update(copy.deepcopy(dict(raw)))
        elif isinstance(raw, list):
            attributes.update(_decode_otlp_attributes(raw))
        else:
            raise TraceNormalizationError(
                "malformed_attributes", f"attributes must be an object or OTLP attribute list, got {type(raw).__name__}"
            )
    for key, value in event.items():
        if key not in _RESERVED_EVENT_KEYS and key not in attributes:
            attributes[key] = copy.deepcopy(value)
    return attributes


# ---------------------------------------------------------------------------
# Schema detection and field mapping
# ---------------------------------------------------------------------------

def detect_schema(attributes: dict[str, Any]) -> str:
    """Which upstream vocabulary a span's attributes belong to."""
    keys = [str(k) for k in attributes]
    if any(k.startswith("gen_ai.") for k in keys):
        return SCHEMA_OTEL_GENAI
    if any(k.startswith(_OPENINFERENCE_PREFIXES) for k in keys):
        return SCHEMA_OPENINFERENCE
    return SCHEMA_OTEL


def _operation_name(attributes: dict[str, Any], span_name: str) -> str:
    explicit = _first_str(attributes, ("gen_ai.operation.name", "operation_name", "operation"))
    if explicit:
        return explicit.lower()
    kind = _first_str(attributes, ("openinference.span.kind", "span.kind")).upper()
    if kind in OPENINFERENCE_KIND_OPERATIONS:
        return OPENINFERENCE_KIND_OPERATIONS[kind]
    # Inference from distinctive attributes, in a fixed order.
    if _as_str(attributes.get("tool.name")):
        return "execute_tool"
    if _as_str(attributes.get("embedding.model_name")) or _as_str(attributes.get("embedding.embeddings")):
        return "embedding"
    if _as_str(attributes.get("reranker.model_name")):
        return "reranker"
    if kind:
        return kind.lower()
    # Span-name convention: "execute_tool read_file", "invoke_agent planner".
    tokens = span_name.split()
    if tokens and tokens[0].lower() in GENAI_OPERATION_NAMES:
        return tokens[0].lower()
    return span_name


def _agent_name(attributes: dict[str, Any], operation_name: str, span_name: str) -> str:
    agent = _first_str(attributes, ("gen_ai.agent.name", "agent.name", "agent_name", "agent"))
    if agent:
        return agent
    tokens = span_name.split()
    if operation_name in ("invoke_agent", "create_agent", "plan") and len(tokens) > 1 and tokens[0].lower() == operation_name:
        return " ".join(tokens[1:])
    return ""


def _status(event: dict[str, Any], attributes: dict[str, Any], events: list[Any]) -> tuple[str, str]:
    """Map every accepted status spelling onto ok/error/unset."""
    message = ""
    raw: Any = None
    status_obj = event.get("status")
    if isinstance(status_obj, dict):
        raw = status_obj.get("code")
        message = _as_str(status_obj.get("message"))
    elif status_obj is not None:
        raw = status_obj
    if raw is None:
        raw = _first_present(event, ("status_code", "statusCode"))
    if raw is None:
        raw = attributes.get("status_code", attributes.get("statusCode", attributes.get("status.code")))

    status = "unset"
    if raw is not None:
        if isinstance(raw, bool):
            raise TraceNormalizationError("malformed_status", f"status {raw!r} is not a status code")
        if isinstance(raw, int):
            mapping = {0: "unset", 1: "ok", 2: "error"}
            if raw not in mapping:
                raise TraceNormalizationError("malformed_status", f"OTLP status code {raw!r} is not 0, 1 or 2")
            status = mapping[raw]
        elif isinstance(raw, str):
            token = raw.strip().upper().replace("STATUS_CODE_", "")
            mapping = {"": "unset", "0": "unset", "UNSET": "unset", "OK": "ok", "1": "ok",
                       "ERROR": "error", "2": "error"}
            if token not in mapping:
                raise TraceNormalizationError("malformed_status", f"status {raw!r} is not a recognized status")
            status = mapping[token]
        else:
            raise TraceNormalizationError("malformed_status", f"status {raw!r} has unsupported type")

    # Error signals that producers put on attributes/events rather than the
    # OTLP status field still mean the span failed.
    if attributes.get("error") is True or _as_str(attributes.get("error.type")):
        status = "error"
    if any(isinstance(e, dict) and _as_str(e.get("name")) == "exception" for e in events):
        status = "error"
    return status, message


# ---------------------------------------------------------------------------
# Normalization
# ---------------------------------------------------------------------------

def normalize_event(event: Any, *, source_schema: Optional[str] = None) -> NormalizedSpan:
    """Normalize one span event (either schema) onto :class:`NormalizedSpan`.

    Raises :class:`TraceNormalizationError` — a clean refusal with a
    stable reason code — for anything malformed: not an object, missing
    or non-hex W3C ids, a traceparent that disagrees with the explicit
    ids, unreadable attributes, or an unrecognized status.
    """
    if not isinstance(event, dict):
        raise TraceNormalizationError(
            "malformed_event_not_object", f"span event must be a JSON object, got {type(event).__name__}"
        )
    attributes = _collect_attributes(event)

    # --- W3C Trace Context core (the stable part) -----------------------
    traceparent = _first_present(event, ("traceparent", "traceParent"))
    tp_trace_id, tp_span_id = (None, None)
    if traceparent is not None:
        tp_trace_id, tp_span_id = _parse_traceparent(traceparent)

    raw_trace_id = _first_present(event, _ID_KEYS["trace_id"])
    raw_span_id = _first_present(event, _ID_KEYS["span_id"])
    trace_id = _clean_id(raw_trace_id, length=32, field_name="trace_id") if raw_trace_id is not None else tp_trace_id
    span_id = _clean_id(raw_span_id, length=16, field_name="span_id") if raw_span_id is not None else tp_span_id
    if trace_id is None:
        raise TraceNormalizationError("missing_trace_id", "span event carries no trace_id and no traceparent")
    if span_id is None:
        raise TraceNormalizationError("missing_span_id", "span event carries no span_id and no traceparent")
    if tp_trace_id is not None and (tp_trace_id != trace_id or tp_span_id != span_id):
        raise TraceNormalizationError(
            "conflicting_traceparent", "explicit trace/span ids disagree with the traceparent header"
        )

    raw_parent = _first_present(event, _ID_KEYS["parent_span_id"])
    parent_span_id: Optional[str] = None
    if raw_parent is not None and not (isinstance(raw_parent, str) and raw_parent.strip().lower() in ("", _ZERO16)):
        parent_span_id = _clean_id(raw_parent, length=16, field_name="parent_span_id")

    # --- Mapped fields ---------------------------------------------------
    if source_schema is not None and source_schema not in _CONVENTION_VERSION_BY_SCHEMA:
        raise TraceNormalizationError("unknown_source_schema", f"source_schema {source_schema!r} is not a known schema")
    schema = source_schema or detect_schema(attributes)

    raw_events = event.get("events") or []
    if not isinstance(raw_events, list):
        raise TraceNormalizationError("malformed_events", "span events must be a list")
    events = copy.deepcopy(raw_events)

    span_name = _first_str(event, ("name", "span_name", "spanName"))
    operation_name = _operation_name(attributes, span_name)
    status_value, status_message = _status(event, attributes, events)

    start_nano = _first_present(event, ("start_time_unix_nano", "startTimeUnixNano"))
    end_nano = _first_present(event, ("end_time_unix_nano", "endTimeUnixNano"))
    start_time = (
        _coerce_nano(start_nano, field_name="start_time_unix_nano")
        if start_nano is not None
        else _coerce_seconds(_first_present(event, ("start_time", "startTime")), field_name="start_time")
    )
    end_time = (
        _coerce_nano(end_nano, field_name="end_time_unix_nano")
        if end_nano is not None
        else _coerce_seconds(_first_present(event, ("end_time", "endTime")), field_name="end_time")
    )

    return NormalizedSpan(
        trace_id=trace_id,
        span_id=span_id,
        parent_span_id=parent_span_id,
        operation_name=operation_name,
        tool_name=_first_str(attributes, ("gen_ai.tool.name", "tool.name", "tool_name")),
        agent_name=_agent_name(attributes, operation_name, span_name),
        workflow_name=_first_str(attributes, ("gen_ai.workflow.name", "workflow.name", "workflow_name")),
        model_name=_first_str(attributes, (
            "gen_ai.request.model", "gen_ai.response.model",
            "llm.request.model", "llm.model_name",
            "embedding.model_name", "reranker.model_name",
            "model_name", "model",
        )),
        status=status_value,
        status_message=status_message,
        span_name=span_name,
        source_schema=schema,
        source_convention_version=_CONVENTION_VERSION_BY_SCHEMA[schema],
        span_kind=_first_str(event, ("kind", "span_kind", "spanKind"))
        or _first_str(attributes, ("openinference.span.kind",)),
        tracestate=_first_str(event, ("tracestate", "traceState")),
        start_time_unix_nano=start_time,
        end_time_unix_nano=end_time,
        attributes=attributes,
        events=events,
    )


def normalize_events(events: Any, *, source_schema: Optional[str] = None) -> NormalizedBatch:
    """Normalize a batch of span events, collecting refusals instead of
    aborting the batch on the first bad event."""
    if isinstance(events, (dict, str, bytes)) or not isinstance(events, list) and not hasattr(events, "__iter__"):
        raise TraceNormalizationError("malformed_batch", "expected an iterable of span-event objects")
    batch = NormalizedBatch()
    for item in events:
        try:
            batch.spans.append(normalize_event(item, source_schema=source_schema))
        except TraceNormalizationError as exc:
            batch.errors.append(exc)
    return batch


def normalize_otlp_payload(payload: Any, *, source_schema: Optional[str] = None) -> NormalizedBatch:
    """Normalize an OTLP/JSON traces payload (``resourceSpans`` nesting),
    a ``{"spans": [...]}`` wrapper, or a bare list of spans.

    A structurally unreadable container is refused wholesale; individual
    bad spans inside a readable container are collected as errors."""
    spans: list[Any] = []
    if isinstance(payload, list):
        spans = payload
    elif isinstance(payload, dict) and isinstance(payload.get("resourceSpans"), list):
        for resource in payload["resourceSpans"]:
            if not isinstance(resource, dict):
                raise TraceNormalizationError("malformed_otlp_payload", "resourceSpans entry is not an object")
            for scope in resource.get("scopeSpans") or []:
                if not isinstance(scope, dict):
                    raise TraceNormalizationError("malformed_otlp_payload", "scopeSpans entry is not an object")
                spans.extend(scope.get("spans") or [])
    elif isinstance(payload, dict) and isinstance(payload.get("spans"), list):
        spans = payload["spans"]
    else:
        raise TraceNormalizationError(
            "malformed_otlp_payload",
            "payload must be an OTLP resourceSpans document, a {spans: [...]} wrapper, or a span list",
        )
    return normalize_events(spans, source_schema=source_schema)


def parse_event_json(text: Any, *, source_schema: Optional[str] = None) -> NormalizedSpan:
    """Parse one span event from JSON text/bytes and normalize it."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    if not isinstance(text, str):
        raise TraceNormalizationError("malformed_event_not_object", f"expected JSON text, got {type(text).__name__}")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TraceNormalizationError("malformed_json", str(exc)) from exc
    return normalize_event(parsed, source_schema=source_schema)
