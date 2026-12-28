# -*- coding: utf-8 -*-
"""Request-schema completeness validation for the ordered-rule engine and gateway.

Fail-closed is a property of the whole stack, not of a single rule. An ordered
rule set that never reads ``target`` or ``tool`` cannot notice their absence,
and Python's ``bool`` is a subclass of ``int`` so ``False >= 4`` is ``False``
and ``False <= 2`` is ``True``. This module validates the request envelope
against a declarative schema *before* any rule runs:

* required envelope fields (``tool``, ``action``, ``target``, ``roles``,
  ``resource``, ``context``) must be present and non-null;
* strings must be strings, non-empty after trimming, and are normalised by
  trimming (``"   "`` is not a target);
* numbers must be real numbers -- booleans are never numbers, and NaN/Inf are
  rejected;
* lists must be non-empty and carry the declared item type;
* the tool must be in the allowlist (the signed manifest's tool table at the
  gateway boundary) and the action in the declared vocabulary;
* nested ``resource`` / ``context`` objects are checked field by field, with
  conditional requirements (a ``write`` requires ``context.jurisdiction``).

Every failure is a named diagnostic, never a silent skip:

* ``missing_attribute:<path>`` -- required field absent or null;
* ``invalid_attribute:<path>`` -- present but wrong type / empty / blank;
* ``unknown_tool:<name>`` -- tool outside the allowlist;
* ``unknown_action:<name>`` -- action outside the declared vocabulary;
* ``invalid_request:<detail>`` -- the request itself is not an object.

``evaluate_request`` composes the schema with ``lokahi.evaluate_rules``: any
finding becomes an ``indeterminate`` (outcome REFUSED) decision carrying the
diagnostics, never an allow. ``evaluate_rules(..., request_schema=...)``
applies the same check to an already-flattened attribute mapping so callers
that build attributes themselves still get the completeness guarantee.

Standard library only. Validation never raises on malformed request input; it
returns findings.
"""
from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

REQUEST_SCHEMA_FORMAT = "lokahi-request-schema/1"

#: Action vocabulary shared with the Guard call surface (read/write/edit/
#: delete/exec/network/spend). A policy request may declare its own enum.
DEFAULT_ACTIONS = ("read", "write", "edit", "delete", "exec", "network", "spend")

#: The canonical request envelope. Every field a broad permit might rely on is
#: declared here so an unreferenced field cannot be silently absent.
DEFAULT_REQUEST_SCHEMA: dict[str, Any] = {
    "format": REQUEST_SCHEMA_FORMAT,
    "required": ["tool", "action", "target", "roles", "resource", "context"],
    "fields": {
        "tool": {"type": "string", "non_empty": True, "trim": True},
        "action": {
            "type": "string",
            "non_empty": True,
            "trim": True,
            "enum": list(DEFAULT_ACTIONS),
        },
        "target": {"type": "string", "non_empty": True, "trim": True},
        "roles": {"type": "list", "item_type": "string", "non_empty": True, "item_trim": True},
        "resource": {
            "type": "object",
            "required": ["folder"],
            "fields": {
                "folder": {"type": "string", "non_empty": True, "trim": True},
                "classification": {"type": "string", "non_empty": True, "trim": True},
                "jurisdiction": {"type": "string", "non_empty": True, "trim": True},
            },
        },
        "context": {
            "type": "object",
            "required": ["risk"],
            "fields": {
                "risk": {"type": "number", "min": 0},
                "jurisdiction": {
                    "type": "string",
                    "non_empty": True,
                    "trim": True,
                    "required_if": {"field": "action", "equals": "write"},
                },
                "approval": {"type": "string", "non_empty": True, "trim": True},
                "spent_today": {"type": "number"},
                "amount": {"type": "number"},
                "budget": {"type": "number"},
            },
        },
    },
}

#: The canonical Guard call envelope (tool, action, target) shared by the
#: WASM bridge and the TypeScript Guard.
GUARD_CALL_SCHEMA: dict[str, Any] = {
    "format": REQUEST_SCHEMA_FORMAT,
    "required": ["tool", "action", "target"],
    "fields": {
        "tool": {"type": "string", "non_empty": True, "trim": True},
        "action": {
            "type": "string",
            "non_empty": True,
            "trim": True,
            "enum": list(DEFAULT_ACTIONS),
        },
        "target": {"type": "string", "non_empty": True, "trim": True},
    },
}


@dataclass(frozen=True)
class SchemaFinding:
    """One named request-schema diagnostic."""

    code: str
    path: str
    detail: str

    @property
    def reason(self) -> str:
        if self.code in ("missing_attribute", "invalid_attribute"):
            return f"{self.code}:{self.path}"
        if self.code in ("unknown_tool", "unknown_action"):
            return f"{self.code}:{self.path}"
        return f"{self.code}:{self.detail}"

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "detail": self.detail, "reason": self.reason}


def _is_number(value: Any) -> bool:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _type_ok(value: Any, spec: Mapping[str, Any]) -> bool:
    kind = spec.get("type")
    if kind == "string":
        return isinstance(value, str)
    if kind == "number":
        return _is_number(value)
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "bool":
        return isinstance(value, bool)
    if kind == "list":
        return isinstance(value, (list, tuple))
    if kind == "object":
        return isinstance(value, Mapping)
    return True


def _check_value(
    value: Any,
    spec: Mapping[str, Any],
    path: str,
    findings: list[SchemaFinding],
    *,
    root: Mapping[str, Any],
) -> None:
    if not _type_ok(value, spec):
        findings.append(
            SchemaFinding("invalid_attribute", path, f"expected {spec.get('type')}, got {type(value).__name__}")
        )
        return
    kind = spec.get("type")
    if kind == "string":
        if spec.get("non_empty") and not value.strip():
            findings.append(SchemaFinding("invalid_attribute", path, "must be a non-empty string"))
            return
        enum = spec.get("enum")
        if enum is not None and value.strip() not in enum:
            findings.append(SchemaFinding("unknown_action", value.strip(), "action outside the declared vocabulary"))
            return
    elif kind in ("number", "integer"):
        if "min" in spec and value < spec["min"]:
            findings.append(SchemaFinding("invalid_attribute", path, f"must be >= {spec['min']}"))
        if "max" in spec and value > spec["max"]:
            findings.append(SchemaFinding("invalid_attribute", path, f"must be <= {spec['max']}"))
    elif kind == "list":
        if spec.get("non_empty") and len(value) == 0:
            findings.append(SchemaFinding("invalid_attribute", path, "must be a non-empty list"))
            return
        item_type = spec.get("item_type")
        if item_type is not None:
            for index, item in enumerate(value):
                item_path = f"{path}[{index}]"
                if item_type == "string":
                    if not isinstance(item, str):
                        findings.append(
                            SchemaFinding("invalid_attribute", item_path, "list items must be strings")
                        )
                    elif spec.get("item_trim") and not item.strip():
                        findings.append(
                            SchemaFinding("invalid_attribute", item_path, "list items must be non-empty strings")
                        )
                elif not _type_ok(item, {"type": item_type}):
                    findings.append(
                        SchemaFinding("invalid_attribute", item_path, f"list items must be {item_type}")
                    )
    elif kind == "object":
        _check_object(value, spec, path, findings, root=root)


def _check_object(
    value: Mapping[str, Any],
    spec: Mapping[str, Any],
    path: str,
    findings: list[SchemaFinding],
    *,
    root: Mapping[str, Any],
) -> None:
    fields: Mapping[str, Any] = spec.get("fields") or {}
    required = list(spec.get("required") or [])
    for name in required:
        child_path = f"{path}.{name}" if path else name
        if name not in value:
            findings.append(SchemaFinding("missing_attribute", child_path, "required field is absent"))
        elif value[name] is None:
            findings.append(SchemaFinding("invalid_attribute", child_path, "required field must not be null"))
    for name, field_spec in fields.items():
        child_path = f"{path}.{name}" if path else name
        if name not in value:
            condition = field_spec.get("required_if")
            if condition is not None:
                other = root.get(condition.get("field"))
                if isinstance(other, str):
                    other = other.strip()
                if other == condition.get("equals"):
                    findings.append(
                        SchemaFinding(
                            "missing_attribute",
                            child_path,
                            f"required when {condition.get('field')} == {condition.get('equals')!r}",
                        )
                    )
            continue
        if value[name] is None:
            if name not in required:
                findings.append(SchemaFinding("invalid_attribute", child_path, "field must not be null"))
            continue
        _check_value(value[name], field_spec, child_path, findings, root=root)


def _schema_or_default(schema: Mapping[str, Any] | None) -> Mapping[str, Any]:
    return DEFAULT_REQUEST_SCHEMA if schema is None else schema


def validate_request(
    request: Any,
    schema: Mapping[str, Any] | None = None,
    *,
    allowed_tools: Any = None,
) -> list[SchemaFinding]:
    """Validate a raw request envelope; return named findings (empty = complete)."""
    schema = _schema_or_default(schema)
    if not isinstance(request, Mapping):
        return [SchemaFinding("invalid_request", "", "request must be a JSON object")]
    findings: list[SchemaFinding] = []
    fields: Mapping[str, Any] = schema.get("fields") or {}
    for name in schema.get("required") or []:
        if name not in request:
            findings.append(SchemaFinding("missing_attribute", name, "required field is absent"))
        elif request[name] is None:
            findings.append(SchemaFinding("invalid_attribute", name, "required field must not be null"))
    for name, spec in fields.items():
        if name not in request:
            condition = spec.get("required_if")
            if condition is not None:
                other = request.get(condition.get("field"))
                if isinstance(other, str):
                    other = other.strip()
                if other == condition.get("equals"):
                    findings.append(
                        SchemaFinding(
                            "missing_attribute",
                            name,
                            f"required when {condition.get('field')} == {condition.get('equals')!r}",
                        )
                    )
            continue
        if request[name] is None:
            if name not in (schema.get("required") or []):
                findings.append(SchemaFinding("invalid_attribute", name, "field must not be null"))
            continue
        _check_value(request[name], spec, name, findings, root=request)
    if allowed_tools is not None and not any(f.path == "tool" for f in findings):
        tool = request.get("tool")
        if isinstance(tool, str):
            tool_name = tool.strip()
            allowed = {str(item).strip() for item in allowed_tools}
            if tool_name not in allowed:
                findings.append(
                    SchemaFinding("unknown_tool", tool_name, "tool is not in the allowlist")
                )
    return findings


def normalize_request(
    request: Mapping[str, Any],
    schema: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a copy of ``request`` with declared string fields trimmed."""
    schema = _schema_or_default(schema)
    fields: Mapping[str, Any] = schema.get("fields") or {}

    def _normalize_object(value: Mapping[str, Any], object_spec: Mapping[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        object_fields: Mapping[str, Any] = object_spec.get("fields") or {}
        for key, item in value.items():
            field_spec = object_fields.get(key)
            if field_spec is None:
                out[key] = item
                continue
            kind = field_spec.get("type")
            if kind == "string" and isinstance(item, str) and field_spec.get("trim"):
                out[key] = item.strip()
            elif kind == "list" and isinstance(item, (list, tuple)) and field_spec.get("item_trim"):
                out[key] = [entry.strip() if isinstance(entry, str) else entry for entry in item]
            elif kind == "object" and isinstance(item, Mapping):
                out[key] = _normalize_object(item, field_spec)
            else:
                out[key] = item
        return out

    if not isinstance(request, Mapping):
        return {}
    return _normalize_object(request, schema)


def extract_attributes(request: Mapping[str, Any]) -> dict[str, Any]:
    """Flatten a validated request into the ordered-rule attribute mapping.

    Mirrors the canonical projection used by the policy corpus: top-level
    ``tool`` / ``action`` / ``target``, ``resource`` fields under their flat
    names (``folder``, ``classification``, ``resource_jurisdiction``), role
    booleans, and every ``context`` key at top level. Raises ``ValueError`` on
    a non-object request/resource/context so a malformed request can never be
    silently flattened into a permissive attribute set.
    """
    if not isinstance(request, Mapping):
        raise ValueError("request must be a JSON object")
    roles_raw = request.get("roles")
    if roles_raw is None:
        roles: list[Any] = []
    elif isinstance(roles_raw, (list, tuple)):
        roles = list(roles_raw)
    else:
        raise ValueError("roles must be a list")
    resource = request.get("resource")
    if resource is None:
        resource = {}
    if not isinstance(resource, Mapping):
        raise ValueError("resource must be an object")
    context = request.get("context")
    if context is None:
        context = {}
    if not isinstance(context, Mapping):
        raise ValueError("context must be an object")
    attrs: dict[str, Any] = {
        "actor": request.get("actor"),
        "roles": roles,
        "is_reader": "reader" in roles,
        "is_writer": "writer" in roles,
        "is_developer": "developer" in roles,
        "tool": request.get("tool"),
        "action": request.get("action"),
        "target": request.get("target"),
        "folder": resource.get("folder"),
        "classification": resource.get("classification"),
        "resource_jurisdiction": resource.get("jurisdiction"),
    }
    for key, value in context.items():
        attrs[key] = value
    return attrs


def attribute_schema(schema: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Derive the flattened attribute schema from a request schema."""
    schema = _schema_or_default(schema)
    fields: dict[str, Any] = {}
    required: list[str] = []
    top_fields: Mapping[str, Any] = schema.get("fields") or {}
    for name in ("tool", "action", "target", "roles"):
        if name in top_fields:
            fields[name] = dict(top_fields[name])
            if name in (schema.get("required") or []):
                required.append(name)
    resource = top_fields.get("resource") or {}
    resource_fields: Mapping[str, Any] = resource.get("fields") or {}
    for name, spec in resource_fields.items():
        flat = "resource_jurisdiction" if name == "jurisdiction" else name
        fields[flat] = dict(spec)
        if name in (resource.get("required") or []):
            required.append(flat)
    context = top_fields.get("context") or {}
    context_fields: Mapping[str, Any] = context.get("fields") or {}
    for name, spec in context_fields.items():
        fields[name] = dict(spec)
        if name in (context.get("required") or []):
            required.append(name)
    return {
        "format": REQUEST_SCHEMA_FORMAT,
        "required": required,
        "fields": fields,
    }


def validate_attributes(
    attributes: Any,
    schema: Mapping[str, Any] | None = None,
) -> list[SchemaFinding]:
    """Validate a flattened attribute mapping against the derived schema."""
    if not isinstance(attributes, Mapping):
        return [SchemaFinding("invalid_request", "", "attributes must be a mapping")]
    derived = attribute_schema(schema)
    findings: list[SchemaFinding] = []
    fields: Mapping[str, Any] = derived.get("fields") or {}
    for name in derived.get("required") or []:
        if name not in attributes or attributes[name] is None:
            findings.append(SchemaFinding("missing_attribute", name, "required attribute is absent"))
    for name, spec in fields.items():
        if name not in attributes:
            condition = spec.get("required_if")
            if condition is not None:
                other = attributes.get(condition.get("field"))
                if isinstance(other, str):
                    other = other.strip()
                if other == condition.get("equals"):
                    findings.append(
                        SchemaFinding(
                            "missing_attribute",
                            name,
                            f"required when {condition.get('field')} == {condition.get('equals')!r}",
                        )
                    )
            continue
        if attributes[name] is None:
            if name not in (derived.get("required") or []):
                findings.append(SchemaFinding("invalid_attribute", name, "attribute must not be null"))
            continue
        _check_value(attributes[name], spec, name, findings, root=attributes)
    return findings


def evaluate_request(
    rules: Any,
    request: Any,
    *,
    schema: Mapping[str, Any] | None = None,
    allowed_tools: Any = None,
    known_rule_ids: Any = None,
    explain: str = "none",
) -> Any:
    """Validate ``request`` against the schema, then evaluate ``rules``.

    Any schema finding fails closed as an ``indeterminate`` decision whose
    reasons are the named diagnostics (``missing_attribute:<path>``,
    ``invalid_attribute:<path>``, ``unknown_tool:<name>``,
    ``unknown_action:<name>``, ``invalid_request:<detail>``).
    """
    import lokahi
    from lokahi_explain import RuleStep, build_generic_inputs, normalize_level

    schema = _schema_or_default(schema)
    level = normalize_level(explain) if explain is not None else "none"
    findings = validate_request(request, schema, allowed_tools=allowed_tools)
    if findings:
        reasons = [finding.reason for finding in findings]
        inputs = build_generic_inputs(request if isinstance(request, Mapping) else {})
        decision = lokahi.Decision(
            lokahi.INDETERMINATE,
            reasons,
            rule_id="rule:request_schema",
            inputs=inputs,
            steps=(
                RuleStep(
                    "rule:request_schema",
                    0,
                    "error",
                    reasons[0],
                    "request schema completeness check failed",
                ),
            ),
        )
        decision.trace = decision.to_explain(level if level != "none" else "fails")
        return decision
    normalized = normalize_request(request, schema)
    attributes = extract_attributes(normalized)
    return lokahi.evaluate_rules(
        rules,
        attributes,
        known_rule_ids=known_rule_ids,
        explain=explain,
        request_schema=schema,
    )


def validate_call(
    call: Any,
    *,
    schema: Mapping[str, Any] | None = None,
    allowed_tools: Any = None,
) -> list[SchemaFinding]:
    """Validate a Guard call envelope (``tool``, ``action``, ``target``)."""
    return validate_request(call, GUARD_CALL_SCHEMA if schema is None else schema, allowed_tools=allowed_tools)
