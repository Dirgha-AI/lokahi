# -*- coding: utf-8 -*-
"""Schema validation for Lokahi policies (Cedar validator analogue).

IR validation (``lokahi_policy_frontends``) proves a policy is well-formed
*as IR*. This module is the next gate, modelled on Cedar's schema
validation: a declarative schema declares the entity types and the
``principal`` / ``resource`` / ``context`` attribute namespaces a
deployment actually has, and a policy is checked against it *before* it
may load. A policy that cannot be proven well-formed against the schema
is refused with typed findings, never silently accepted.

Schema document (JSON)::

    {
      "format": "lokahi-policy-schema/1",
      "mode": "strict" | "permissive",            # optional, default strict
      "entity_types": {
        "User": {"attributes": {
          "department":      {"type": "string", "required": true},
          "clearance_level": {"type": "number", "required": true},
          "groups":          {"type": "list", "item_type": "string"}}},
        "Meter": {"attributes": {
          "region": {"type": "string", "required": true},
          "active": {"type": "bool",   "required": true}}}
      },
      "namespaces": {
        "context": {"attributes": {
          "meter_id":  {"type": "string", "required": true},
          "emergency": {"type": "bool"},                       # optional
          "tags":      {"type": "list", "item_type": "string"},
          "profile":   {"type": "record", "fields": {
              "region": {"type": "string", "required": true}}}}}
      },
      "tool_classes": ["read", "write_reversible"],   # optional, DAK packs
      "pack_attributes": {                            # optional, DAK packs
        "owner_team": {"type": "string", "required": true}}
    }

Attribute types are ``string`` / ``number`` / ``bool`` / ``list`` /
``record`` (``integer``, ``boolean``, ``array`` and ``object`` are
accepted aliases). An attribute spec may also be a bare type string
(``"department": "string"``). ``"context"`` may be given top-level as an
alias for ``namespaces.context`` (not both). Entity/namespace specs may
omit the ``attributes`` wrapper and list attributes directly.

Findings (stable ``code`` values, severity ``error`` or ``warning``):

* ``unknown_entity_type`` -- a principal/resource scope pins an entity
  type (``User::alice``) the schema does not declare. Error in strict
  mode, warning in permissive mode. Only checked when the schema
  declares at least one entity type.
* ``unknown_attribute`` -- the namespace (or pinned entity type) *is*
  declared in the schema, but the referenced attribute is not in it.
  Error in strict mode, warning in permissive mode.
* ``undeclared_attribute`` -- the policy references an attribute in a
  namespace the schema does not declare at all (including record
  sub-fields of a record whose fields the schema does not describe).
  Always a warning: a partial schema cannot condemn what it does not
  cover, but the author is told the reference is schema-blind.
* ``attribute_type_mismatch`` -- the literal a condition compares the
  attribute against has the wrong type (``bool`` is never a ``number``),
  an ordering operator is used on a non-orderable type, ``contains``
  is used on a non-list, ``in`` is given a non-list, or a list/record
  literal disagrees with ``item_type``/``fields``. Always an error.
* ``missing_required_attribute`` -- the attribute is not declared
  ``required`` by the schema (so the schema does not guarantee it is
  present at evaluation) and the condition uses it *unguarded*: a
  negated condition (Cedar ``unless`` / Rego ``not``) or a ``!=``
  comparison, where a missing attribute silently changes meaning in
  the source languages. A positive ``==``/``in``/ordering use is
  guarded by the comparison itself -- ``evaluate_ir`` fails closed
  (INDETERMINATE) on a missing operand, never a silent allow. A
  condition carrying ``"guarded": true`` (a hand-written IR guard
  marker) is never unguarded. Error in strict mode, warning in
  permissive mode.
* ``invalid_policy`` / ``invalid_schema`` / ``invalid_pack`` /
  ``unknown_tool_class`` -- malformed IR, malformed schema document,
  malformed DAK pack, or a pack tool class outside the schema's
  ``tool_classes`` list. Always errors: the validator fails closed
  instead of raising or guessing.

Attribute resolution for a condition operand:

* ``context.<attr>`` -> the ``context`` namespace; bare ``<attr>`` and
  flattened Rego ``input.<attr>`` are also read as context attributes.
* ``principal.<attr>`` / ``resource.<attr>`` -> the same-named
  namespace if the schema declares one, else the entity type(s) pinned
  by the rule's scope (``principal == User::"alice"``), else -- for an
  ``any`` scope -- the union of the schema's entity types (the first
  declaring type wins; this leniency is deliberate, a schema that pins
  namespaces per entity type should declare the namespaces).
* ``input.principal.<attr>`` / ``input.resource.<attr>`` and
  ``input.context.<attr>`` map onto the namespaces above.
* Record sub-paths (``context.profile.region``) walk declared
  ``fields``; dereferencing a non-record attribute is a type mismatch.

Modes: the effective mode is the explicit ``mode`` argument, else the
schema's ``mode``, else ``"strict"``. Strict is Cedar's strict
validation; permissive downgrades the three schema-coverage codes
above to warnings (type mismatches and malformed documents stay
errors -- they are provably wrong, not merely uncovered).

Stdlib only. Validation never raises on malformed policy/schema input;
it returns findings. The one exception is a bad ``mode`` *argument*
(a programmer error), which raises ``ValueError``.

CLI exit codes (Wave 5A-1 contract): 0 = no error findings,
1 = error findings, 3 = usage/infra (unreadable/unparseable schema or
policy file, argparse errors). There is no inconclusive state here:
every finding is decidable from the two input documents.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

try:  # DAK pack structural check; the schema checks below do not need it.
    import lokahi_dak
except Exception:  # noqa: BLE001 - validator must not crash on a missing extra
    lokahi_dak = None  # type: ignore[assignment]

__all__ = [
    "SCHEMA_FORMAT",
    "IR_FORMAT",
    "MODES",
    "TYPES",
    "SchemaError",
    "SchemaFinding",
    "load_schema",
    "validate_schema",
    "validate_policy",
    "validate_pack",
    "validate_policy_document",
    "document_kind",
    "has_errors",
]

SCHEMA_FORMAT = "lokahi-policy-schema/1"
#: Mirrors ``lokahi_policy_frontends.IR_FORMAT`` (kept a literal so this
#: module stays importable without the frontend).
IR_FORMAT = "lokahi-rule-ir/1"

MODES = ("strict", "permissive")
TYPES = ("string", "number", "bool", "list", "record")

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"

CODE_UNKNOWN_ENTITY_TYPE = "unknown_entity_type"
CODE_UNKNOWN_ATTRIBUTE = "unknown_attribute"
CODE_UNDECLARED_ATTRIBUTE = "undeclared_attribute"
CODE_TYPE_MISMATCH = "attribute_type_mismatch"
CODE_MISSING_REQUIRED = "missing_required_attribute"
CODE_INVALID_POLICY = "invalid_policy"
CODE_INVALID_SCHEMA = "invalid_schema"
CODE_INVALID_PACK = "invalid_pack"
CODE_UNKNOWN_TOOL_CLASS = "unknown_tool_class"

_TYPE_ALIASES = {
    "string": "string", "str": "string",
    "number": "number", "int": "number", "integer": "number",
    "float": "number", "double": "number",
    "bool": "bool", "boolean": "bool",
    "list": "list", "array": "list",
    "record": "record", "object": "record",
}
_KNOWN_NAMESPACES = ("principal", "resource", "context", "action", "input", "pack")
_TOP_LEVEL_KEYS = frozenset({
    "format", "mode", "entity_types", "namespaces", "context",
    "pack_attributes", "tool_classes",
})
_SPEC_KEYS = frozenset({
    "type", "required", "item_type", "items", "element_type", "fields",
})
_CONDITION_OPS = frozenset({
    "==", "!=", "<", "<=", ">", ">=", "in", "contains",
    "startswith", "endswith", "str_contains", "matches",
    "count_eq", "count_ne", "count_lt", "count_le", "count_gt", "count_ge",
})
_ORDERING_OPS = frozenset({"<", "<=", ">", ">="})
_STRING_OPS = frozenset({"startswith", "endswith", "str_contains", "matches"})
_COUNT_OPS = frozenset({"count_eq", "count_ne", "count_lt", "count_le",
                        "count_gt", "count_ge"})
_PACK_KEYS = frozenset({"pack_id", "tool_class_map"})
_MISSING = object()
_MAX_SPEC_DEPTH = 4


class SchemaError(ValueError):
    """A schema file could not be read or parsed as a JSON object."""


@dataclass(frozen=True)
class SchemaFinding:
    """One typed schema-validation finding."""

    severity: str
    code: str
    message: str
    rule_id: Optional[str] = None
    namespace: Optional[str] = None
    attribute: Optional[str] = None
    operand: Optional[str] = None
    entity_type: Optional[str] = None
    expected: Optional[str] = None
    actual: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "severity": self.severity,
            "code": self.code,
            "message": self.message,
            "rule_id": self.rule_id,
            "namespace": self.namespace,
            "attribute": self.attribute,
            "operand": self.operand,
            "entity_type": self.entity_type,
            "expected": self.expected,
            "actual": self.actual,
        }


def has_errors(findings) -> bool:
    return any(getattr(f, "severity", None) == SEVERITY_ERROR for f in findings)


def _finding(code: str, message: str, severity: str = SEVERITY_ERROR,
             **kw: Any) -> SchemaFinding:
    return SchemaFinding(severity=severity, code=code, message=message, **kw)


def _dedupe(findings: list[SchemaFinding]) -> list[SchemaFinding]:
    seen: set = set()
    out: list[SchemaFinding] = []
    for f in findings:
        key = (f.severity, f.code, f.rule_id, f.namespace, f.attribute,
               f.operand, f.entity_type, f.expected, f.actual)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


# ----------------------------------------------------------------------
# Schema document handling: validate + normalise in one pass
# ----------------------------------------------------------------------

def _resolve_mode(schema: Any, mode: Optional[str]) -> str:
    if mode is not None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}, got {mode!r}")
        return mode
    if isinstance(schema, Mapping):
        schema_mode = schema.get("mode")
        if isinstance(schema_mode, str) and schema_mode in MODES:
            return schema_mode
    return "strict"


def _normalize_spec(raw: Any, label: str, findings: list[SchemaFinding],
                    depth: int = 0) -> Optional[dict]:
    """Normalise one attribute spec to {type, required, item_type, fields}."""
    if depth > _MAX_SPEC_DEPTH:
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema attribute {label!r} is nested too deeply"))
        return None
    if isinstance(raw, str):
        canonical = _TYPE_ALIASES.get(raw)
        if canonical is None:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema attribute {label!r} has unknown type {raw!r} "
                f"(allowed: {', '.join(TYPES)})"))
            return None
        return {"type": canonical, "required": False,
                "item_type": None, "fields": None}
    if not isinstance(raw, Mapping):
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema attribute {label!r} must be a type string or a spec "
            f"object, got {type(raw).__name__}"))
        return None
    unknown_keys = sorted(set(raw) - _SPEC_KEYS)
    if unknown_keys:
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema attribute {label!r} has unknown spec keys {unknown_keys}"))
        return None
    raw_type = raw.get("type")
    canonical = _TYPE_ALIASES.get(raw_type) if isinstance(raw_type, str) else None
    if canonical is None:
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema attribute {label!r} has unknown type {raw_type!r} "
            f"(allowed: {', '.join(TYPES)})"))
        return None
    required = raw.get("required", False)
    if not isinstance(required, bool):
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema attribute {label!r}: 'required' must be a boolean"))
        return None
    item_type = None
    item_raw = raw.get("item_type", raw.get("items", raw.get("element_type")))
    if item_raw is not None:
        if canonical != "list":
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema attribute {label!r}: item_type is only meaningful "
                f"on a list attribute"))
            return None
        item_type = _TYPE_ALIASES.get(item_raw) if isinstance(item_raw, str) else None
        if item_type is None:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema attribute {label!r} has unknown item_type {item_raw!r}"))
            return None
    fields = None
    if raw.get("fields") is not None:
        if canonical != "record":
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema attribute {label!r}: fields is only meaningful "
                f"on a record attribute"))
            return None
        if not isinstance(raw.get("fields"), Mapping):
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema attribute {label!r}: 'fields' must be an object"))
            return None
        fields = {}
        for field_name, field_raw in raw["fields"].items():
            if not isinstance(field_name, str) or not field_name:
                findings.append(_finding(
                    CODE_INVALID_SCHEMA,
                    f"schema attribute {label!r} has a non-string field name"))
                continue
            field_spec = _normalize_spec(
                field_raw, f"{label}.{field_name}", findings, depth + 1)
            if field_spec is not None:
                fields[field_name] = field_spec
    return {"type": canonical, "required": required,
            "item_type": item_type, "fields": fields}


def _normalize_attributes(raw_attrs: Any, label: str,
                          findings: list[SchemaFinding]) -> dict:
    attrs: dict = {}
    if not isinstance(raw_attrs, Mapping):
        findings.append(_finding(
            CODE_INVALID_SCHEMA, f"schema {label}: 'attributes' must be an object"))
        return attrs
    for name, raw_spec in raw_attrs.items():
        if not isinstance(name, str) or not name:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema {label} has a non-string attribute name"))
            continue
        spec = _normalize_spec(raw_spec, f"{label}.{name}", findings)
        if spec is not None:
            attrs[name] = spec
    return attrs


def _normalize_named_spec(raw: Any, label: str,
                          findings: list[SchemaFinding]) -> dict:
    """Entity-type / namespace spec -> {attributes: {...}} (wrapper optional)."""
    if not isinstance(raw, Mapping):
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema {label} must be an object, got {type(raw).__name__}"))
        return {"attributes": {}}
    if "attributes" in raw:
        extra = sorted(set(raw) - {"attributes", "description"})
        if extra:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema {label} has unknown keys {extra}"))
        return {"attributes": _normalize_attributes(raw["attributes"], label, findings)}
    direct = {k: v for k, v in raw.items() if k != "description"}
    return {"attributes": _normalize_attributes(direct, label, findings)}


def _normalize_schema(schema: Any) -> tuple[dict, list[SchemaFinding]]:
    """(normalised schema, findings). Normalised shape is internal."""
    findings: list[SchemaFinding] = []
    normalized: dict = {
        "entity_types": {}, "namespaces": {}, "pack_attributes": None,
        "tool_classes": None,
    }
    if not isinstance(schema, Mapping):
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema must be a JSON object, got {type(schema).__name__}"))
        return normalized, findings
    for key in sorted(schema, key=str):
        if key not in _TOP_LEVEL_KEYS:
            findings.append(_finding(
                CODE_INVALID_SCHEMA, f"schema has unknown top-level key {key!r}"))
    fmt = schema.get("format")
    if fmt is not None and fmt != SCHEMA_FORMAT:
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"unsupported schema format {fmt!r} (expected {SCHEMA_FORMAT!r})"))
    schema_mode = schema.get("mode")
    if schema_mode is not None and schema_mode not in MODES:
        findings.append(_finding(
            CODE_INVALID_SCHEMA,
            f"schema mode must be one of {MODES}, got {schema_mode!r}"))
    entity_types = schema.get("entity_types")
    if entity_types is not None:
        if not isinstance(entity_types, Mapping):
            findings.append(_finding(
                CODE_INVALID_SCHEMA, "schema 'entity_types' must be an object"))
        else:
            for name, raw_spec in entity_types.items():
                if not isinstance(name, str) or not name:
                    findings.append(_finding(
                        CODE_INVALID_SCHEMA,
                        "schema entity type names must be non-empty strings"))
                    continue
                normalized["entity_types"][name] = _normalize_named_spec(
                    raw_spec, f"entity_types.{name}", findings)
    namespaces = schema.get("namespaces")
    raw_namespaces: dict = {}
    if namespaces is not None:
        if not isinstance(namespaces, Mapping):
            findings.append(_finding(
                CODE_INVALID_SCHEMA, "schema 'namespaces' must be an object"))
        else:
            raw_namespaces = dict(namespaces)
    if "context" in schema:
        if "context" in raw_namespaces:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                "schema declares context both top-level and under "
                "'namespaces'; keep exactly one"))
        else:
            raw_namespaces["context"] = schema["context"]
    for ns_name, raw_spec in raw_namespaces.items():
        if ns_name not in _KNOWN_NAMESPACES:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                f"schema namespace {ns_name!r} is not one of "
                f"{', '.join(_KNOWN_NAMESPACES)}"))
            continue
        normalized["namespaces"][ns_name] = _normalize_named_spec(
            raw_spec, f"namespaces.{ns_name}", findings)
    # Pack attributes: namespaces.pack and/or the top-level alias.
    pack_attrs: dict = {}
    pack_declared = False
    if "pack" in normalized["namespaces"]:
        pack_attrs.update(normalized["namespaces"]["pack"]["attributes"])
        pack_declared = True
    if schema.get("pack_attributes") is not None:
        if pack_declared:
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                "schema declares pack attributes both under "
                "'namespaces.pack' and 'pack_attributes'; keep exactly one"))
        else:
            pack_attrs = _normalize_attributes(
                schema["pack_attributes"], "pack_attributes", findings)
            pack_declared = True
    if pack_declared:
        normalized["pack_attributes"] = pack_attrs
    tool_classes = schema.get("tool_classes")
    if tool_classes is not None:
        if (not isinstance(tool_classes, (list, tuple))
                or not all(isinstance(c, str) and c for c in tool_classes)):
            findings.append(_finding(
                CODE_INVALID_SCHEMA,
                "schema 'tool_classes' must be a list of non-empty strings"))
        else:
            normalized["tool_classes"] = list(tool_classes)
    return normalized, _dedupe(findings)


def validate_schema(schema: Any) -> list[SchemaFinding]:
    """Validate a schema document itself. Empty list means usable."""
    _normalized, findings = _normalize_schema(schema)
    return findings


def load_schema(path) -> dict:
    """Load a schema JSON file. Raises SchemaError (never returns junk)."""
    try:
        with open(path, encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError, RecursionError) as exc:
        raise SchemaError(f"cannot load schema {str(path)!r}: {exc}") from exc
    if not isinstance(doc, Mapping):
        raise SchemaError(f"schema {str(path)!r} must be a JSON object")
    return dict(doc)


def _prepare(schema: Any, mode: Optional[str]):
    """(normalised, schema findings, effective mode); ValueError on bad arg."""
    effective_mode = _resolve_mode(schema, mode)
    normalized, schema_findings = _normalize_schema(schema)
    return normalized, schema_findings, effective_mode


# ----------------------------------------------------------------------
# Literal typing
# ----------------------------------------------------------------------

def _literal_type(value: Any) -> Optional[str]:
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (list, tuple)):
        return "list"
    if isinstance(value, Mapping):
        return "record"
    if value is None:
        return "null"
    return None


def _scalar_matches(declared: str, value: Any) -> bool:
    actual = _literal_type(value)
    return actual is not None and actual == declared


def _check_literal(spec: dict, value: Any, operator: str, label: str,
                   rule_id: Optional[str], namespace: Optional[str],
                   attribute: str, operand: Optional[str],
                   entity_type: Optional[str]) -> list[SchemaFinding]:
    """Type-check one condition literal against its declared spec."""
    findings: list[SchemaFinding] = []
    declared = spec["type"]

    def mismatch(expected: str, actual: Any, detail: str = "") -> None:
        findings.append(_finding(
            CODE_TYPE_MISMATCH,
            f"{label}: attribute {attribute!r} is declared {expected} but the policy "
            f"compares it with {detail or _literal_type(actual) or type(actual).__name__}"
            + (f" ({operand})" if operand else ""),
            rule_id=rule_id, namespace=namespace, attribute=attribute,
            operand=operand, entity_type=entity_type,
            expected=expected, actual=_literal_type(actual) or type(actual).__name__))

    if value is None:
        if operator in _ORDERING_OPS or operator == "contains":
            mismatch(declared, value, "null")
        return findings
    if operator == "in":
        if isinstance(value, Mapping):
            if declared != "string":
                mismatch("string (object key membership)", value)
            return findings
        if not isinstance(value, (list, tuple)):
            mismatch(f"list of {declared}", value)
            return findings
        for element in value:
            if not _scalar_matches(declared, element):
                mismatch(declared, element)
                break
        return findings
    if operator == "contains":
        if declared != "list":
            mismatch("list", value,
                     f"a value used with 'contains' on a {declared} attribute")
            return findings
        item_type = spec.get("item_type")
        if item_type is not None and not _scalar_matches(item_type, value):
            mismatch(item_type, value)
        return findings
    if operator in _ORDERING_OPS and declared not in ("number", "string"):
        mismatch("number or string (ordered comparison)", value)
        return findings
    if operator in _STRING_OPS:
        if declared != "string":
            mismatch("string", value,
                     f"a value used with {operator!r} on a {declared} attribute")
            return findings
        if not isinstance(value, str):
            mismatch("string", value)
        return findings
    if operator in _COUNT_OPS:
        if declared not in ("list", "record", "string"):
            mismatch("list, record or string (count comparison)", value)
            return findings
        if isinstance(value, bool) or not isinstance(value, int):
            mismatch("integer", value, f"a non-integer count comparison value")
        return findings
    # == / != and ordering comparisons: direct type agreement.
    if declared == "list":
        if not isinstance(value, (list, tuple)):
            mismatch("list", value)
            return findings
        item_type = spec.get("item_type")
        if item_type is not None:
            for element in value:
                if not _scalar_matches(item_type, element):
                    mismatch(item_type, element)
                    break
        return findings
    if declared == "record":
        if not isinstance(value, Mapping):
            mismatch("record", value)
            return findings
        fields = spec.get("fields")
        if fields is not None:
            for key in value:
                if key not in fields:
                    findings.append(_finding(
                        CODE_UNKNOWN_ATTRIBUTE,
                        f"record literal for {attribute!r} has undeclared "
                        f"field {key!r}",
                        rule_id=rule_id, namespace=namespace,
                        attribute=f"{attribute}.{key}", operand=operand,
                        entity_type=entity_type))
            for field_name, field_spec in fields.items():
                if field_spec["required"] and field_name not in value:
                    findings.append(_finding(
                        CODE_MISSING_REQUIRED,
                        f"record literal for {attribute!r} is missing required "
                        f"field {field_name!r}",
                        rule_id=rule_id, namespace=namespace,
                        attribute=f"{attribute}.{field_name}", operand=operand,
                        entity_type=entity_type))
        return findings
    if not _scalar_matches(declared, value):
        mismatch(declared, value)
    return findings


# ----------------------------------------------------------------------
# Operand resolution
# ----------------------------------------------------------------------

def _split_operand(operand: str) -> Optional[tuple[str, list[str]]]:
    """(namespace, attribute path) for a condition operand, or None if malformed."""
    parts = operand.split(".")
    if any(not part.isidentifier() for part in parts):
        return None
    head, rest = parts[0], parts[1:]
    if head in ("principal", "resource", "action", "context"):
        return head, rest
    if head == "input":
        if not rest:
            return None
        second = rest[0]
        if second in ("principal", "resource", "action"):
            return second, rest[1:]
        if second == "context":
            return "context", rest[1:]
        return "context", rest
    return "context", parts


def _entity_type_of(value: Any) -> Optional[str]:
    if not isinstance(value, str) or "::" not in value:
        return None
    type_name = value.rsplit("::", 1)[0].strip().strip('"')
    return type_name or None


def _pinned_entity_types(rule: Mapping, namespace: str) -> list[str]:
    scope = rule.get(namespace)
    if not isinstance(scope, Mapping):
        return []
    if scope.get("operator") in (None, "any"):
        return []
    value = scope.get("value")
    values = value if isinstance(value, (list, tuple)) else [value]
    types: list[str] = []
    for item in values:
        type_name = _entity_type_of(item)
        if type_name is not None and type_name not in types:
            types.append(type_name)
    return types


def _resolve_attribute(normalized: dict, namespace: str, path: list[str],
                       pinned_types: list[str]):
    """Resolve path[0] in a namespace.

    Returns (kind, spec, entity_type) where kind is one of
    ``declared`` / ``unknown`` / ``undeclared`` / ``skip``.
    """
    first = path[0]
    namespaces = normalized["namespaces"]
    entity_types = normalized["entity_types"]
    if namespace in namespaces:
        attrs = namespaces[namespace]["attributes"]
        if first in attrs:
            return "declared", attrs[first], None
        return "unknown", None, None
    if namespace in ("principal", "resource"):
        if pinned_types:
            declared_pinned = [t for t in pinned_types if t in entity_types]
            if not declared_pinned:
                return "skip", None, None  # unknown_entity_type already reported
            for type_name in declared_pinned:
                attrs = entity_types[type_name]["attributes"]
                if first in attrs:
                    return "declared", attrs[first], type_name
            return "unknown", None, declared_pinned[0]
        if entity_types:
            for type_name, type_spec in entity_types.items():
                attrs = type_spec["attributes"]
                if first in attrs:
                    return "declared", attrs[first], type_name
            return "unknown", None, None
    return "undeclared", None, None


def _walk_path(spec: dict, path: list[str]):
    """Walk a resolved spec along path[1:] through record fields.

    Returns (kind, leaf_spec, chain) with kind ``declared`` / ``unknown``
    (undeclared record field) / ``open`` (record fields not described) /
    ``deref`` (dereferencing a non-record). ``chain`` lists every spec
    visited, for the effective-required computation.
    """
    chain = [spec]
    current = spec
    for component in path[1:]:
        if current["type"] != "record":
            return "deref", current, chain
        fields = current.get("fields")
        if fields is None:
            return "open", current, chain
        if component not in fields:
            return "unknown", current, chain
        current = fields[component]
        chain.append(current)
    return "declared", current, chain


def _is_unguarded(condition: Mapping) -> bool:
    if condition.get("guarded") is True:
        return False
    return bool(condition.get("negated")) or condition.get("operator") == "!="


def _coverage_severity(code_mode: str) -> str:
    return SEVERITY_ERROR if code_mode == "strict" else SEVERITY_WARNING


# ----------------------------------------------------------------------
# Policy (IR) validation
# ----------------------------------------------------------------------

def validate_policy(policy_ir: Any, schema: Any,
                    mode: Optional[str] = None) -> list[SchemaFinding]:
    """Validate canonical Lokahi rule IR against a schema document.

    Returns typed findings (empty means the policy is schema-valid).
    An invalid schema document short-circuits: only the schema
    findings are returned (fail closed, no guessing around bad config).
    """
    normalized, schema_findings, effective_mode = _prepare(schema, mode)
    if has_errors(schema_findings):
        return schema_findings
    findings: list[SchemaFinding] = list(schema_findings)
    if not isinstance(policy_ir, Mapping):
        findings.append(_finding(
            CODE_INVALID_POLICY,
            f"policy IR must be a JSON object, got {type(policy_ir).__name__}"))
        return _dedupe(findings)
    rules = policy_ir.get("rules")
    if not isinstance(rules, (list, tuple)):
        findings.append(_finding(
            CODE_INVALID_POLICY,
            "policy IR must carry a 'rules' list (lokahi-rule-ir/1)"))
        return _dedupe(findings)

    entity_types = normalized["entity_types"]
    coverage = _coverage_severity(effective_mode)
    for index, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            findings.append(_finding(
                CODE_INVALID_POLICY,
                f"rule at index {index} must be an object"))
            continue
        rule_id = rule.get("id") if isinstance(rule.get("id"), str) else None
        rule_label = f"rule {rule_id!r}" if rule_id else f"rule at index {index}"
        # Entity-type scopes (principal/resource only; actions are not
        # entity-typed in this schema model).
        pinned: dict[str, list[str]] = {}
        for ns in ("principal", "resource"):
            pinned[ns] = _pinned_entity_types(rule, ns)
            if entity_types:
                for type_name in pinned[ns]:
                    if type_name not in entity_types:
                        findings.append(_finding(
                            CODE_UNKNOWN_ENTITY_TYPE,
                            f"{rule_label} {ns} scope pins undeclared entity "
                            f"type {type_name!r}",
                            severity=coverage, rule_id=rule_id, namespace=ns,
                            entity_type=type_name))
        conditions = rule.get("conditions") or []
        if not isinstance(conditions, (list, tuple)):
            findings.append(_finding(
                CODE_INVALID_POLICY,
                f"{rule_label} 'conditions' must be a list",
                rule_id=rule_id))
            continue
        for condition in conditions:
            findings.extend(_validate_condition(
                condition, normalized, effective_mode, rule, pinned,
                rule_id, rule_label))
    return _dedupe(findings)


def _validate_condition(condition: Any, normalized: dict, effective_mode: str,
                        rule: Mapping, pinned: dict,
                        rule_id: Optional[str], rule_label: str) -> list[SchemaFinding]:
    findings: list[SchemaFinding] = []
    coverage = _coverage_severity(effective_mode)
    if not isinstance(condition, Mapping):
        findings.append(_finding(
            CODE_INVALID_POLICY,
            f"{rule_label} has a non-object condition", rule_id=rule_id))
        return findings
    operand = condition.get("operand")
    if not isinstance(operand, str) or not operand:
        findings.append(_finding(
            CODE_INVALID_POLICY,
            f"{rule_label} has a condition without a string operand",
            rule_id=rule_id))
        return findings
    operator = condition.get("operator")
    if operator not in _CONDITION_OPS:
        findings.append(_finding(
            CODE_INVALID_POLICY,
            f"{rule_label} condition on {operand!r} has unknown operator "
            f"{operator!r}",
            rule_id=rule_id, operand=operand))
        return findings
    split = _split_operand(operand)
    if split is None:
        findings.append(_finding(
            CODE_INVALID_POLICY,
            f"{rule_label} condition operand {operand!r} is not a dotted "
            f"identifier path",
            rule_id=rule_id, operand=operand))
        return findings
    namespace, path = split
    if not path:
        return findings  # bare scope operand (e.g. "principal"): scope-checked
    attribute = ".".join(path)
    pinned_types = pinned.get(namespace, []) if namespace in ("principal", "resource") else []
    kind, spec, entity_type = _resolve_attribute(
        normalized, namespace, path, pinned_types)
    if kind == "skip":
        return findings
    if kind == "undeclared":
        findings.append(_finding(
            CODE_UNDECLARED_ATTRIBUTE,
            f"{rule_label} references {operand!r} but the schema declares "
            f"no {namespace!r} namespace or entity attributes to check it "
            f"against",
            severity=SEVERITY_WARNING, rule_id=rule_id, namespace=namespace,
            attribute=attribute, operand=operand))
        return findings
    if kind == "unknown":
        findings.append(_finding(
            CODE_UNKNOWN_ATTRIBUTE,
            f"{rule_label} references unknown attribute {attribute!r} in "
            f"the {namespace!r} namespace"
            + (f" of entity type {entity_type!r}" if entity_type else
               " declared by the schema"),
            severity=coverage, rule_id=rule_id, namespace=namespace,
            attribute=attribute, operand=operand, entity_type=entity_type))
        return findings
    assert spec is not None
    walk_kind, leaf_spec, chain = _walk_path(spec, path)
    if walk_kind == "deref":
        findings.append(_finding(
            CODE_TYPE_MISMATCH,
            f"{rule_label} dereferences {operand!r} through attribute "
            f"{path[0]!r} which is declared {chain[-1]['type']}, not record",
            rule_id=rule_id, namespace=namespace, attribute=attribute,
            operand=operand, entity_type=entity_type,
            expected="record", actual=chain[-1]["type"]))
        return findings
    if walk_kind == "open":
        findings.append(_finding(
            CODE_UNDECLARED_ATTRIBUTE,
            f"{rule_label} references {operand!r} but the schema does not "
            f"describe the fields of record attribute {path[0]!r}",
            severity=SEVERITY_WARNING, rule_id=rule_id, namespace=namespace,
            attribute=attribute, operand=operand, entity_type=entity_type))
        return findings
    if walk_kind == "unknown":
        findings.append(_finding(
            CODE_UNKNOWN_ATTRIBUTE,
            f"{rule_label} references unknown field {attribute!r} on record "
            f"attribute {path[0]!r}",
            severity=coverage, rule_id=rule_id, namespace=namespace,
            attribute=attribute, operand=operand, entity_type=entity_type))
        return findings
    findings.extend(_check_literal(
        leaf_spec, condition.get("value"), str(operator),
        f"{rule_label} condition", rule_id, namespace, attribute, operand,
        entity_type))
    effective_required = all(s["required"] for s in chain)
    if not effective_required and _is_unguarded(condition):
        findings.append(_finding(
            CODE_MISSING_REQUIRED,
            f"{rule_label} uses {operand!r} unguarded (negated or '!=') but "
            f"the schema does not declare it required, so its presence is "
            f"not guaranteed at evaluation",
            severity=coverage, rule_id=rule_id, namespace=namespace,
            attribute=attribute, operand=operand, entity_type=entity_type,
            expected="required attribute"))
    return findings


# ----------------------------------------------------------------------
# DAK pack validation
# ----------------------------------------------------------------------

def document_kind(document: Any) -> str:
    """Classify a policy document: ``"ir"``, ``"pack"`` or ``"generic"``."""
    if not isinstance(document, Mapping):
        return "generic"
    if document.get("format") == IR_FORMAT or isinstance(document.get("rules"), (list, tuple)):
        return "ir"
    if document.keys() & _PACK_KEYS:
        return "pack"
    if (isinstance(document.get("policy_ir"), Mapping)
            or isinstance(document.get("ir"), Mapping)):
        return "pack"
    return "generic"


def _pack_to_dict(pack: Any) -> Optional[dict]:
    if isinstance(pack, Mapping):
        return dict(pack)
    to_dict = getattr(pack, "to_dict", None)
    if callable(to_dict):
        try:
            doc = to_dict()
        except Exception:  # noqa: BLE001 - a broken pack object is a finding, not a crash
            return None
        if isinstance(doc, Mapping):
            return dict(doc)
    return None


def _resolve_pack_path(pack: Mapping, dotted: str) -> Any:
    current: Any = pack
    for part in dotted.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


def validate_pack(pack: Any, schema: Any,
                  mode: Optional[str] = None) -> list[SchemaFinding]:
    """Validate a DAK policy pack against a schema document.

    A pack may be a ``lokahi_dak.PolicyPack`` or its dict form, may
    carry rule IR directly (a ``rules`` list / ``format``) or under a
    ``policy_ir``/``ir`` key (validated as IR), and is structurally
    checked with ``lokahi_dak.PolicyPack.from_dict`` when that module
    is importable. Schema ``tool_classes`` and ``pack_attributes``
    (``namespaces.pack``) are enforced when declared.
    """
    normalized, schema_findings, effective_mode = _prepare(schema, mode)
    if has_errors(schema_findings):
        return schema_findings
    findings: list[SchemaFinding] = list(schema_findings)
    pack_dict = _pack_to_dict(pack)
    if pack_dict is None:
        findings.append(_finding(
            CODE_INVALID_PACK,
            f"policy pack must be a JSON object or a PolicyPack, got "
            f"{type(pack).__name__}"))
        return _dedupe(findings)
    kind = document_kind(pack_dict)
    embedded = None
    for key in ("policy_ir", "ir"):
        if isinstance(pack_dict.get(key), Mapping):
            embedded = pack_dict[key]
            break
    if kind == "ir":
        findings.extend(validate_policy(pack_dict, schema, mode=effective_mode))
    elif embedded is not None:
        findings.extend(validate_policy(embedded, schema, mode=effective_mode))
    pack_shaped = bool(pack_dict.keys() & _PACK_KEYS)
    if pack_shaped:
        if lokahi_dak is not None:
            try:
                lokahi_dak.PolicyPack.from_dict(pack_dict)
            except Exception as exc:  # noqa: BLE001 - any load refusal is a finding
                findings.append(_finding(
                    CODE_INVALID_PACK,
                    f"policy pack does not load as a valid DAK pack: {exc}"))
        tool_classes = normalized["tool_classes"]
        if tool_classes is not None:
            tool_class_map = pack_dict.get("tool_class_map")
            if isinstance(tool_class_map, Mapping):
                for tool, tool_class in sorted(tool_class_map.items(), key=lambda kv: str(kv[0])):
                    if tool_class not in tool_classes:
                        findings.append(_finding(
                            CODE_UNKNOWN_TOOL_CLASS,
                            f"policy pack tool {tool!r} is classified "
                            f"{tool_class!r}, which the schema does not declare",
                            namespace="pack", attribute="tool_class_map",
                            expected="declared tool class",
                            actual=str(tool_class)))
    pack_attrs = normalized["pack_attributes"]
    if pack_attrs:
        for dotted, spec in pack_attrs.items():
            value = _resolve_pack_path(pack_dict, dotted)
            if value is _MISSING or (value is None and spec["required"]):
                if spec["required"]:
                    findings.append(_finding(
                        CODE_MISSING_REQUIRED,
                        f"policy pack is missing required pack attribute "
                        f"{dotted!r}",
                        namespace="pack", attribute=dotted,
                        expected="required attribute"))
                continue
            if value is None:
                continue
            findings.extend(_check_pack_literal(spec, value, dotted))
    if kind == "generic" and not pack_shaped and embedded is None:
        findings.append(_finding(
            CODE_INVALID_PACK,
            "policy pack is neither a DAK pack (pack_id/tool_class_map) "
            "nor rule IR"))
    return _dedupe(findings)


def _check_pack_literal(spec: dict, value: Any, dotted: str) -> list[SchemaFinding]:
    # Reuse the policy literal checker with pack-flavoured labels.
    return _check_literal(spec, value, "==", "pack", None, "pack", dotted, dotted, None)


def validate_policy_document(document: Any, schema: Any,
                             mode: Optional[str] = None) -> list[SchemaFinding]:
    """Validate any policy document: IR as IR, DAK pack as a pack.

    Generic JSON documents are validated as IR and therefore fail with
    ``invalid_policy`` -- callers that accept generic repository
    documents (the admin API) dispatch on :func:`document_kind`
    themselves and skip the schema gate for those.
    """
    kind = document_kind(document)
    if kind == "pack":
        return validate_pack(document, schema, mode=mode)
    return validate_policy(document, schema, mode=mode)


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def _print_findings(findings: list[SchemaFinding], as_json: bool) -> int:
    errors = sum(1 for f in findings if f.severity == SEVERITY_ERROR)
    warnings = sum(1 for f in findings if f.severity == SEVERITY_WARNING)
    if as_json:
        print(json.dumps({
            "valid": errors == 0,
            "errors": errors,
            "warnings": warnings,
            "findings": [f.to_dict() for f in findings],
        }, indent=2, sort_keys=True))
    else:
        for f in findings:
            print(f"{f.severity} {f.code}: {f.message}")
        print(f"{'invalid' if errors else 'valid'}: "
              f"{errors} error(s), {warnings} warning(s)")
    return 1 if errors else 0


def _load_json_document(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - exotic streams keep their encoding
            pass
    parser = argparse.ArgumentParser(
        prog="lokahi_schema",
        description="Validate Lokahi policies against a declarative "
                    "attribute schema (Cedar-style schema validation).")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (
        ("validate", "validate a policy document (IR or DAK pack) against a schema"),
        ("validate-pack", "validate a DAK policy pack against a schema"),
        ("validate-policy", "validate rule IR against a schema"),
        ("validate-schema", "validate a schema document itself"),
    ):
        p = sub.add_parser(name, help=help_text)
        if name == "validate-schema":
            p.add_argument("schema", help="schema JSON file")
        else:
            target = "pack" if name == "validate-pack" else "policy"
            p.add_argument(target, help="policy JSON file")
            p.add_argument("--schema", required=True, help="schema JSON file")
            p.add_argument("--mode", choices=MODES, default=None,
                           help="override the schema mode (default: schema's, else strict)")
        p.add_argument("--json", dest="json_output", action="store_true",
                       help="print findings as JSON")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc
    try:
        if args.command == "validate-schema":
            schema_doc = load_schema(args.schema)
            return _print_findings(validate_schema(schema_doc), args.json_output)
        schema_doc = load_schema(args.schema)
        target_path = getattr(args, "pack", None) or getattr(args, "policy")
        document = _load_json_document(target_path)
    except SchemaError as exc:
        # Unreadable/invalid caller-supplied schema or policy: usage/infra.
        print(f"error: {exc}", file=sys.stderr)
        return 3
    except (OSError, ValueError, RecursionError) as exc:
        print(f"error: cannot load {target_path if 'target_path' in locals() else 'input'}: {exc}",
              file=sys.stderr)
        return 3
    if args.command == "validate-pack":
        findings = validate_pack(document, schema_doc, mode=args.mode)
    elif args.command == "validate-policy":
        findings = validate_policy(document, schema_doc, mode=args.mode)
    else:
        findings = validate_policy_document(document, schema_doc, mode=args.mode)
    return _print_findings(findings, args.json_output)


if __name__ == "__main__":
    raise SystemExit(main())
