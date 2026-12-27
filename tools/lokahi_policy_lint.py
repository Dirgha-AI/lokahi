# -*- coding: utf-8 -*-
"""Static analysis lint for Lokahi rule sets and policy manifests (L4).

The analyzer is a deterministic, pure-stdlib pass over the policy documents
Lokahi already loads: canonical rule IR (``lokahi-rule-ir/1``), ordered
allow/deny/require_approval rule sets (the ``evaluate_rules`` shape), signed
manifest tool-policy tables, and DAK policy packs.  It finds authoring defects
*before* deployment: shadowed or unreachable rules, overlapping allow/deny
rules, unknown or mistyped actions/effects/fields, missing typed inputs,
duplicate rule ids, and contradictory (dead) conditions.

Findings are stable objects: ``code`` (a stable string), ``severity``
(``error`` / ``warning``), ``rule_id`` (and ``rule_ids`` for multi-rule
findings), a human-readable ``message`` (the reason), and optional ``field``
/ ``index`` / ``suggestion``.  Output is deterministic: findings are sorted
by ``(rule_id, code, field, message)`` and JSON keys are sorted.

Supported documents
-------------------
* **Canonical rule IR** -- ``{"format": "lokahi-rule-ir/1", "rules": [...]}``
  with ``principal`` / ``action`` / ``resource`` scopes and condition lists.
  Deny/REFUSE takes precedence over allow/ALLOW regardless of order.
* **Ordered rule sets** -- a bare list of rules or ``{"rules": [...]}`` with
  ``effect`` and optional ``conditions`` mapping/list.  First match wins.
* **Manifests** -- ``Manifest``-shaped documents with a ``tools`` table.
* **DAK policy packs** -- documents with ``tool_class_map`` / ``pack_id``
  and an optional embedded ``policy_ir`` / ``ir`` rule IR.

Optional typed inputs
---------------------
* ``schema`` (argument or ``--schema`` or an embedded ``schema`` /
  ``input_schema`` document) is checked with :mod:`lokahi_schema` when the
  policy is canonical rule IR.  Schema findings map onto lint codes:
  unknown attribute/entity -> ``unknown_field``, type mismatch ->
  ``mistyped_field``, missing required attribute -> ``missing_typed_input``,
  malformed document -> ``malformed_rule``.
* ``typed_inputs`` (argument or document key) is a simpler map of condition
  operand -> type string or ``{"type": ..., "item_type": ...}`` spec.  A
  condition operand absent from the map is ``missing_typed_input``; a
  literal whose type disagrees with the declaration is ``mistyped_field``.
* ``actions`` (argument, ``--actions``, or document key ``actions`` /
  ``allowed_actions``) is an optional action vocabulary.  Action scope values
  outside it are ``unknown_action``.  Both ``Action::read_meter`` and
  ``read_meter`` spellings match the same vocabulary entry.

Severity: every definite authoring defect is an ``error``; schema coverage
warnings keep ``warning`` severity.  The analyzer is deliberately conservative
(no SMT solver): it reports provable contradictions/coverage, and leaves
constructs it cannot decide alone.  That is what keeps valid policies at zero
false positives.  Stdlib only; no new runtime dependencies.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence, TextIO

try:  # package import
    from . import lokahi_schema
except ImportError:  # script / source-checkout import
    import lokahi_schema  # type: ignore[no-redef]

__all__ = [
    "REPORT_FORMAT",
    "SEVERITY_ERROR",
    "SEVERITY_WARNING",
    "CODE_DUPLICATE_ID",
    "CODE_UNKNOWN_EFFECT",
    "CODE_MISTYPED_EFFECT",
    "CODE_UNKNOWN_ACTION",
    "CODE_MISTYPED_ACTION",
    "CODE_UNKNOWN_FIELD",
    "CODE_MISTYPED_FIELD",
    "CODE_MISSING_TYPED_INPUT",
    "CODE_DEAD_CONDITION",
    "CODE_SHADOWED_RULE",
    "CODE_UNREACHABLE_RULE",
    "CODE_CONFLICTING_RULES",
    "CODE_MALFORMED_RULE",
    "DEFECT_CLASSES",
    "LintFinding",
    "LintReport",
    "lint_policy",
    "lint_document",
    "lint_file",
    "main",
]

REPORT_FORMAT = "lokahi-lint/1"
IR_FORMAT = "lokahi-rule-ir/1"

SEVERITY_ERROR = "error"
SEVERITY_WARNING = "warning"

CODE_DUPLICATE_ID = "duplicate_rule_id"
CODE_UNKNOWN_EFFECT = "unknown_effect"
CODE_MISTYPED_EFFECT = "mistyped_effect"
CODE_UNKNOWN_ACTION = "unknown_action"
CODE_MISTYPED_ACTION = "mistyped_action"
CODE_UNKNOWN_FIELD = "unknown_field"
CODE_MISTYPED_FIELD = "mistyped_field"
CODE_MISSING_TYPED_INPUT = "missing_typed_input"
CODE_DEAD_CONDITION = "dead_condition"
CODE_SHADOWED_RULE = "shadowed_rule"
CODE_UNREACHABLE_RULE = "unreachable_rule"
CODE_CONFLICTING_RULES = "conflicting_rules"
CODE_MALFORMED_RULE = "malformed_rule"

#: Human-readable defect classes -> the stable finding codes that catch them.
DEFECT_CLASSES = {
    "shadowed": (CODE_SHADOWED_RULE,),
    "conflicting": (CODE_CONFLICTING_RULES,),
    "unreachable": (CODE_UNREACHABLE_RULE,),
    "unknown_action": (CODE_UNKNOWN_ACTION,),
    "mistyped_action": (CODE_MISTYPED_ACTION,),
    "unknown_effect": (CODE_UNKNOWN_EFFECT,),
    "mistyped_effect": (CODE_MISTYPED_EFFECT,),
    "unknown_field": (CODE_UNKNOWN_FIELD,),
    "mistyped_field": (CODE_MISTYPED_FIELD,),
    "missing_typed_input": (CODE_MISSING_TYPED_INPUT,),
    "duplicate_id": (CODE_DUPLICATE_ID,),
    "dead_condition": (CODE_DEAD_CONDITION,),
    "malformed": (CODE_MALFORMED_RULE,),
}

_CONDITION_OPS = ("==", "!=", "in", "contains", "<", "<=", ">", ">=",
                  "startswith", "endswith", "str_contains", "matches",
                  "count_eq", "count_ne", "count_lt", "count_le",
                  "count_gt", "count_ge")
_STRING_OPS = frozenset({"startswith", "endswith", "str_contains", "matches"})
_COUNT_OPS = frozenset({"count_eq", "count_ne", "count_lt", "count_le",
                        "count_gt", "count_ge"})
_SCOPE_OPS = ("any", "*", "==", "in")
_IR_VERDICTS = ("ALLOW", "REFUSE")
_IR_KINDS = frozenset({
    "permit", "forbid", "allow", "deny", "fail_closed",
    "require_approval", "requireapproval", "escalate",
})
_RULE_EFFECTS = {
    "allow": "allow", "permit": "allow", "permitted": "allow",
    "deny": "deny", "forbid": "deny", "refuse": "deny", "refused": "deny",
    "require_approval": "require_approval",
    "requireapproval": "require_approval",
    "escalate": "require_approval",
    "escalated": "require_approval",
    "not_applicable": "not_applicable",
    "notapplicable": "not_applicable",
    "effect_no_match": "not_applicable",
    "no_match": "not_applicable",
    "no_rule_matched": "not_applicable",
    "passthrough": "not_applicable",
}

_MANIFEST_TOOL_CLASSES = ("read", "write", "irreversible")
_MANIFEST_TOOL_KEYS = frozenset({
    "class", "args", "stores_in", "jurisdiction",
    "population_affecting", "physical",
})
_DAK_TOOL_CLASSES = (
    "read", "write_reversible", "write_irreversible",
    "money", "egress", "code_exec",
)
_TYPE_ALIASES = {
    "string": "string", "str": "string",
    "number": "number", "int": "number", "integer": "number",
    "float": "number", "double": "number",
    "bool": "bool", "boolean": "bool",
    "list": "list", "array": "list",
    "record": "record", "object": "record",
}
_ORDERING_OPS = frozenset({"<", "<=", ">", ">="})
_OPERAND_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_NEGATED_OP = {
    "==": "!=", "!=": "==", "in": "not_in", "contains": "not_contains",
    "<": ">=", "<=": ">", ">": "<=", ">=": "<",
    "startswith": "not_startswith", "endswith": "not_endswith",
    "str_contains": "not_str_contains", "matches": "not_matches",
    "count_eq": "count_ne", "count_ne": "count_eq",
    "count_lt": "count_ge", "count_le": "count_gt",
    "count_gt": "count_le", "count_ge": "count_lt",
}


# ----------------------------------------------------------------------
# Findings / report
# ----------------------------------------------------------------------

@dataclass(frozen=True)
class LintFinding:
    """One deterministic lint finding."""

    code: str
    severity: str
    message: str
    rule_id: Optional[str] = None
    rule_ids: tuple[str, ...] = ()
    field: Optional[str] = None
    index: Optional[int] = None
    suggestion: str = ""

    def to_dict(self) -> dict:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "rule_id": self.rule_id,
            "rule_ids": list(self.rule_ids),
            "field": self.field,
            "index": self.index,
            "suggestion": self.suggestion,
        }


@dataclass(frozen=True)
class LintReport:
    """All findings for one document, with deterministic summary counts."""

    findings: tuple[LintFinding, ...] = ()
    path: Optional[str] = None

    @property
    def clean(self) -> bool:
        return not self.findings

    @property
    def has_errors(self) -> bool:
        return any(f.severity == SEVERITY_ERROR for f in self.findings)

    def by_code(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for finding in self.findings:
            counts[finding.code] = counts.get(finding.code, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict:
        errors = sum(1 for f in self.findings if f.severity == SEVERITY_ERROR)
        warnings = sum(1 for f in self.findings if f.severity == SEVERITY_WARNING)
        return {
            "format": REPORT_FORMAT,
            "path": self.path,
            "clean": self.clean,
            "findings": [f.to_dict() for f in self.findings],
            "summary": {
                "total": len(self.findings),
                "errors": errors,
                "warnings": warnings,
                "by_code": self.by_code(),
            },
        }


class _Collector:
    def __init__(self) -> None:
        self._findings: list[LintFinding] = []
        self._seen: set[tuple] = set()

    def add(self, code: str, message: str, *, rule_id: Optional[str] = None,
            rule_ids: Iterable[str] = (), field: Optional[str] = None,
            index: Optional[int] = None, severity: str = SEVERITY_ERROR,
            suggestion: str = "") -> None:
        ids = tuple(rule_ids)
        finding = LintFinding(
            code=code, severity=severity, message=message, rule_id=rule_id,
            rule_ids=ids, field=field, index=index, suggestion=suggestion,
        )
        key = (finding.code, finding.severity, finding.rule_id,
               finding.rule_ids, finding.field, finding.index, finding.message)
        if key in self._seen:
            return
        self._seen.add(key)
        self._findings.append(finding)

    def findings(self) -> tuple[LintFinding, ...]:
        return tuple(sorted(
            self._findings,
            key=lambda f: (
                f.rule_id or "", f.code, f.field or "", f.message,
                f.index if f.index is not None else -1,
            ),
        ))


# ----------------------------------------------------------------------
# Value helpers
# ----------------------------------------------------------------------

def _freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return tuple(sorted((str(k), _freeze(v)) for k, v in value.items()))
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(v) for v in value)
    return value


def _norm_value(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return re.sub(r'::"([^"]*)"', r"::\1", value.strip())


def _action_key(value: Any) -> Any:
    normalized = _norm_value(value)
    if isinstance(normalized, str) and normalized.startswith("Action::"):
        return normalized[len("Action::"):]
    return normalized


def _values_equal(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return isinstance(a, bool) and isinstance(b, bool) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
        return len(a) == len(b) and all(_values_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, Mapping) and isinstance(b, Mapping):
        return (set(a) == set(b)
                and all(_values_equal(a[k], b[k]) for k in a))
    return type(a) is type(b) and a == b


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
    return _literal_type(value) == declared


# ----------------------------------------------------------------------
# Conditions
# ----------------------------------------------------------------------

@dataclass(frozen=True)
class _Condition:
    operand: str
    operator: str
    value: Any
    negated: bool = False

    def key(self) -> tuple:
        return (self.operand, self.operator, _freeze(self.value))


def _normalize_operator(operator: str, negated: bool) -> str:
    return _NEGATED_OP.get(operator, operator) if negated else operator


def _constraint_satisfied(value: Any, condition: _Condition) -> bool:
    operator = condition.operator
    expected = condition.value
    if operator == "==":
        return _values_equal(value, expected)
    if operator == "!=":
        return not _values_equal(value, expected)
    if operator == "in":
        return isinstance(expected, (list, tuple, dict)) and any(
            _values_equal(value, item) for item in expected)
    if operator == "not_in":
        return isinstance(expected, (list, tuple, dict)) and not any(
            _values_equal(value, item) for item in expected)
    if operator == "contains":
        return isinstance(value, (list, tuple)) and any(
            _values_equal(item, expected) for item in value)
    if operator == "not_contains":
        return isinstance(value, (list, tuple)) and not any(
            _values_equal(item, expected) for item in value)
    if operator in _STRING_OPS or operator in {
            "not_startswith", "not_endswith", "not_str_contains", "not_matches"}:
        if not isinstance(value, str) or not isinstance(expected, str):
            return False
        base = operator[4:] if operator.startswith("not_") else operator
        if base == "startswith":
            result = value.startswith(expected)
        elif base == "endswith":
            result = value.endswith(expected)
        elif base == "str_contains":
            result = expected in value
        else:
            try:
                result = re.search(expected, value) is not None
            except re.error:
                return False
        return (not result) if operator.startswith("not_") else result
    if operator in _COUNT_OPS:
        if (not isinstance(value, (list, tuple, dict, str))
                or isinstance(expected, bool) or not isinstance(expected, int)):
            return False
        size = len(value)
        return {
            "count_eq": size == expected, "count_ne": size != expected,
            "count_lt": size < expected, "count_le": size <= expected,
            "count_gt": size > expected, "count_ge": size >= expected,
        }[operator]
    try:
        if operator == "<":
            return value < expected
        if operator == "<=":
            return value <= expected
        if operator == ">":
            return value > expected
        if operator == ">=":
            return value >= expected
    except TypeError:
        return True
    return True


def _ordering_values_compatible(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return False
    return (isinstance(a, (int, float)) and isinstance(b, (int, float))) or (
        isinstance(a, str) and isinstance(b, str))


def _constraints_dead(constraints: Sequence[_Condition]) -> bool:
    """True when the conjunction of simple constraints is provably unsatisfiable."""
    eqs = [c.value for c in constraints if c.operator == "=="]
    neqs = [c.value for c in constraints if c.operator == "!="]
    ins = [c.value for c in constraints if c.operator == "in"]
    not_ins = [c.value for c in constraints if c.operator == "not_in"]
    contains = [c.value for c in constraints if c.operator == "contains"]
    not_contains = [c.value for c in constraints if c.operator == "not_contains"]

    for values in ins:
        if isinstance(values, (list, tuple)) and len(values) == 0:
            return True
    # More than one distinct equality is unsatisfiable.
    for i, a in enumerate(eqs):
        for b in eqs[i + 1:]:
            if not _values_equal(a, b):
                return True
    if eqs:
        value = eqs[0]
        for other in eqs[1:]:
            if not _values_equal(value, other):
                return True
        if any(_values_equal(value, other) for other in neqs):
            return True
        for allowed in ins:
            if isinstance(allowed, (list, tuple)) and not any(
                    _values_equal(value, item) for item in allowed):
                return True
        for blocked in not_ins:
            if isinstance(blocked, (list, tuple)) and any(
                    _values_equal(value, item) for item in blocked):
                return True
        for condition_value in contains:
            if isinstance(value, (list, tuple)) and not any(
                    _values_equal(item, condition_value) for item in value):
                return True
            if not isinstance(value, (list, tuple)):
                return True
        for condition_value in not_contains:
            if isinstance(value, (list, tuple)) and any(
                    _values_equal(item, condition_value) for item in value):
                return True
        for c in constraints:
            if c.operator in _ORDERING_OPS:
                if not _ordering_values_compatible(value, c.value):
                    continue
                try:
                    if c.operator == "<" and not value < c.value:
                        return True
                    if c.operator == "<=" and not value <= c.value:
                        return True
                    if c.operator == ">" and not value > c.value:
                        return True
                    if c.operator == ">=" and not value >= c.value:
                        return True
                except TypeError:
                    pass
    # Intersection of finite 'in' sets, minus excluded values, is empty.
    if ins:
        if not all(isinstance(values, (list, tuple)) for values in ins):
            pass
        else:
            candidates = list(ins[0])
            for allowed in ins[1:]:
                candidates = [
                    c for c in candidates
                    if any(_values_equal(c, item) for item in allowed)
                ]
            for excluded in neqs:
                candidates = [c for c in candidates
                              if not _values_equal(c, excluded)]
            for blocked in not_ins:
                if isinstance(blocked, (list, tuple)):
                    candidates = [
                        c for c in candidates
                        if not any(_values_equal(c, item) for item in blocked)
                    ]
            if not candidates:
                return True
    # Ordering lower/upper bounds.
    lower: Optional[tuple[Any, bool]] = None
    upper: Optional[tuple[Any, bool]] = None
    for c in constraints:
        if c.operator not in _ORDERING_OPS:
            continue
        inclusive = c.operator in ("<=", ">=")
        if c.operator in (">", ">="):
            if lower is None:
                lower = (c.value, inclusive)
            else:
                try:
                    if c.value > lower[0] or (
                            c.value == lower[0] and lower[1] and not inclusive):
                        lower = (c.value, inclusive)
                except TypeError:
                    continue
        else:
            if upper is None:
                upper = (c.value, inclusive)
            else:
                try:
                    if c.value < upper[0] or (
                            c.value == upper[0] and upper[1] and not inclusive):
                        upper = (c.value, inclusive)
                except TypeError:
                    continue
    if lower is not None and upper is not None:
        try:
            if lower[0] > upper[0]:
                return True
            if lower[0] == upper[0] and not (lower[1] and upper[1]):
                return True
        except TypeError:
            pass
    return False


def _conditions_satisfiable(conditions: Sequence[_Condition]) -> bool:
    by_operand: dict[str, list[_Condition]] = {}
    for condition in conditions:
        by_operand.setdefault(condition.operand, []).append(condition)
    return not any(_constraints_dead(items) for items in by_operand.values())


def _constraint_implied_by(constraints: Sequence[_Condition],
                           target: _Condition) -> bool:
    """True when every assignment satisfying ``constraints`` satisfies target."""
    for c in constraints:
        if c.key() == target.key():
            return True
    for c in constraints:
        if c.operator == "==" and _constraint_satisfied(c.value, target):
            return True
        if c.operator == "in" and isinstance(c.value, (list, tuple)):
            if target.operator == "==" and len(c.value) == 1 and _values_equal(
                    c.value[0], target.value):
                return True
            if target.operator == "in" and isinstance(target.value, (list, tuple)):
                if all(any(_values_equal(v, tv) for tv in target.value)
                       for v in c.value):
                    return True
            if target.operator == "!=" and not any(
                    _values_equal(v, target.value) for v in c.value):
                return True
            if target.operator == "not_in" and isinstance(
                    target.value, (list, tuple)):
                if not any(_values_equal(v, tv) for v in c.value
                           for tv in target.value):
                    return True
        if c.operator == "not_in" and isinstance(c.value, (list, tuple)):
            if target.operator == "not_in" and isinstance(
                    target.value, (list, tuple)):
                if all(any(_values_equal(v, tv) for tv in target.value)
                       for v in c.value):
                    return True
    return False


def _conditions_cover(earlier: Sequence[_Condition],
                      later: Sequence[_Condition]) -> bool:
    """True when ``earlier`` is at least as broad as ``later`` (later implies earlier)."""
    if not earlier:
        return True
    by_operand: dict[str, list[_Condition]] = {}
    for condition in later:
        by_operand.setdefault(condition.operand, []).append(condition)
    for condition in earlier:
        candidates = by_operand.get(condition.operand, [])
        if not _constraint_implied_by(candidates, condition):
            return False
    return True


# ----------------------------------------------------------------------
# Scopes
# ----------------------------------------------------------------------

@dataclass(frozen=True)
class _Domain:
    kind: str  # "any" | "set" | "empty" | "invalid"
    values: frozenset = frozenset()


def _domain_intersects(a: _Domain, b: _Domain) -> bool:
    if a.kind == "invalid" or b.kind == "invalid":
        return False
    if a.kind == "empty" or b.kind == "empty":
        return False
    if a.kind == "any" or b.kind == "any":
        return True
    return bool(a.values & b.values)


def _domain_covers(a: _Domain, b: _Domain) -> bool:
    if a.kind == "invalid" or b.kind == "invalid":
        return False
    if b.kind == "empty":
        return True
    if a.kind == "any":
        return True
    if a.kind == "empty":
        return False
    if b.kind == "any":
        return False
    return b.values <= a.values


# ----------------------------------------------------------------------
# Rule analysis
# ----------------------------------------------------------------------

@dataclass
class _RuleInfo:
    index: int
    rule_id: str
    effect_kind: str
    scopes: dict[str, _Domain]
    conditions: list[_Condition]
    analyzable: bool


def _is_ir_document(document: Any) -> bool:
    if not isinstance(document, Mapping):
        return False
    if document.get("format") == IR_FORMAT:
        return True
    rules = document.get("rules")
    if not isinstance(rules, (list, tuple)):
        return False
    for rule in rules:
        if isinstance(rule, Mapping):
            if any(key in rule for key in ("principal", "resource", "kind")):
                return True
            action = rule.get("action")
            if isinstance(action, Mapping) and "operator" in action:
                return True
            if "verdict" in rule and "effect" not in rule:
                return True
    return False


def _is_manifest(document: Any) -> bool:
    if not isinstance(document, Mapping):
        return False
    if _is_ir_document(document):
        return False
    if "tool_class_map" in document or "pack_id" in document:
        return False
    return any(key in document for key in (
        "tools", "informational", "forbidden_targets", "residency", "node",
    ))


def _is_pack(document: Any) -> bool:
    return isinstance(document, Mapping) and (
        "tool_class_map" in document or "pack_id" in document)


def _parse_scope(raw: Any, name: str, rule_id: str, index: int,
                 collector: _Collector) -> _Domain:
    code_mistyped = CODE_MISTYPED_ACTION if name == "action" else CODE_MISTYPED_FIELD
    if raw is None:
        return _Domain("any")
    if isinstance(raw, str):
        if raw in ("any", "*"):
            return _Domain("any")
        return _Domain("set", frozenset({_norm_value(raw)}))
    if not isinstance(raw, Mapping):
        collector.add(code_mistyped, f"{name} scope must be an object or string, "
                      f"got {type(raw).__name__}", rule_id=rule_id, field=name,
                      index=index)
        return _Domain("invalid")
    operator = raw.get("operator", "any")
    if operator is None:
        return _Domain("any")
    if not isinstance(operator, str):
        collector.add(code_mistyped, f"{name} scope operator must be a string",
                      rule_id=rule_id, field=name, index=index)
        return _Domain("invalid")
    op = operator.strip().lower()
    if op in ("any", "*"):
        return _Domain("any")
    if op not in ("==", "in"):
        collector.add(code_mistyped, f"{name} scope has unknown operator "
                      f"{operator!r}", rule_id=rule_id, field=name, index=index)
        return _Domain("invalid")
    value = raw.get("value")
    if op == "==":
        if not isinstance(value, str) or not value.strip():
            collector.add(code_mistyped, f"{name} scope '==' needs a non-empty "
                          f"string value", rule_id=rule_id, field=name, index=index)
            return _Domain("invalid")
        return _Domain("set", frozenset({_norm_value(value)}))
    if not isinstance(value, (list, tuple)):
        collector.add(code_mistyped, f"{name} scope 'in' needs a list value",
                      rule_id=rule_id, field=name, index=index)
        return _Domain("invalid")
    if not value:
        collector.add(CODE_UNREACHABLE_RULE,
                      f"rule {rule_id!r} has an empty {name} scope and can never match",
                      rule_id=rule_id, field=name, index=index,
                      suggestion="list at least one scope value or use operator 'any'")
        return _Domain("empty")
    values = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            collector.add(code_mistyped, f"{name} scope 'in' values must be "
                          f"non-empty strings", rule_id=rule_id, field=name,
                          index=index)
            return _Domain("invalid")
        values.add(_norm_value(item))
    return _Domain("set", frozenset(values))


def _check_typed_literal(spec: Any, operator: str, value: Any) -> Optional[str]:
    """Return a mismatch reason, or None when the literal fits the declaration."""
    if isinstance(spec, str):
        declared = _TYPE_ALIASES.get(spec.lower())
        item_type = None
    elif isinstance(spec, Mapping):
        raw_type = spec.get("type")
        declared = _TYPE_ALIASES.get(raw_type.lower()) if isinstance(raw_type, str) else None
        raw_item = spec.get("item_type", spec.get("items"))
        item_type = (_TYPE_ALIASES.get(raw_item.lower())
                     if isinstance(raw_item, str) else None)
    else:
        return None
    if declared is None:
        return None
    if value is None:
        return None if operator in ("==", "!=") else f"null value for {declared}"
    if operator == "in":
        if not isinstance(value, (list, tuple)):
            return f"expected a list of {declared} for 'in', got {_literal_type(value)}"
        for item in value:
            if not _scalar_matches(declared, item):
                return f"expected {declared} list item, got {_literal_type(item)}"
        return None
    if operator == "contains":
        if declared != "list":
            return f"'contains' used on {declared}, expected list"
        if item_type is not None and not _scalar_matches(item_type, value):
            return f"expected {item_type} list item, got {_literal_type(value)}"
        return None
    if operator in _ORDERING_OPS and declared not in ("number", "string"):
        return f"ordered comparison on {declared}, expected number or string"
    if declared == "list":
        if not isinstance(value, (list, tuple)):
            return f"expected list, got {_literal_type(value)}"
        if item_type is not None:
            for item in value:
                if not _scalar_matches(item_type, item):
                    return f"expected {item_type} list item, got {_literal_type(item)}"
        return None
    if declared == "record":
        if not isinstance(value, Mapping):
            return f"expected record, got {_literal_type(value)}"
        return None
    if not _scalar_matches(declared, value):
        return f"expected {declared}, got {_literal_type(value)}"
    return None


def _typed_input_lookup(typed_inputs: Mapping, operand: str) -> tuple[bool, Any]:
    if operand in typed_inputs:
        return True, typed_inputs[operand]
    if operand.startswith("input."):
        alias = "context." + operand[len("input."):]
        if alias in typed_inputs:
            return True, typed_inputs[alias]
    if operand.startswith("context."):
        alias = "input." + operand[len("context."):]
        if alias in typed_inputs:
            return True, typed_inputs[alias]
    return False, None


def _parse_condition(raw: Any, rule_id: str, index: int,
                     collector: _Collector, *,
                     typed_inputs: Optional[Mapping] = None,
                     default_negated: bool = False) -> Optional[_Condition]:
    if not isinstance(raw, Mapping):
        collector.add(CODE_MALFORMED_RULE,
                      f"rule {rule_id!r} has a non-object condition",
                      rule_id=rule_id, index=index)
        return None
    operand = raw.get("operand")
    if not isinstance(operand, str) or not operand.strip():
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition operand must be a non-empty string",
                      rule_id=rule_id, field="operand", index=index)
        return None
    operand = operand.strip()
    if not _OPERAND_RE.fullmatch(operand):
        collector.add(CODE_UNKNOWN_FIELD,
                      f"rule {rule_id!r} condition operand {operand!r} is not a "
                      f"dotted identifier path",
                      rule_id=rule_id, field=operand, index=index)
        return None
    operator = raw.get("operator")
    if not isinstance(operator, str):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} has a "
                      f"non-string operator", rule_id=rule_id, field=operand,
                      index=index)
        return None
    if operator not in _CONDITION_OPS:
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} has unknown "
                      f"operator {operator!r}", rule_id=rule_id, field=operand,
                      index=index)
        return None
    negated = raw.get("negated", default_negated)
    if not isinstance(negated, bool):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} has non-boolean "
                      f"'negated'", rule_id=rule_id, field=operand, index=index)
        negated = bool(negated)
    guarded = raw.get("guarded", False)
    if not isinstance(guarded, bool):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} has non-boolean "
                      f"'guarded'", rule_id=rule_id, field=operand, index=index)
    value = raw.get("value")
    if operator == "in" and not isinstance(value, (list, tuple)):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} uses 'in' with "
                      f"a non-list value", rule_id=rule_id, field=operand,
                      index=index)
        return None
    if operator in _ORDERING_OPS and (
            isinstance(value, bool) or not isinstance(value, (str, int, float))):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} uses {operator!r} "
                      f"with a non-orderable value", rule_id=rule_id, field=operand,
                      index=index)
        return None
    if operator in _STRING_OPS and not isinstance(value, str):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} uses {operator!r} "
                      f"with a non-string value", rule_id=rule_id, field=operand,
                      index=index)
        return None
    if operator in _COUNT_OPS and (
            isinstance(value, bool) or not isinstance(value, int)):
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule {rule_id!r} condition on {operand!r} uses {operator!r} "
                      f"with a non-integer value", rule_id=rule_id, field=operand,
                      index=index)
        return None
    if typed_inputs is not None:
        found, spec = _typed_input_lookup(typed_inputs, operand)
        if not found:
            collector.add(CODE_MISSING_TYPED_INPUT,
                          f"rule {rule_id!r} references input {operand!r} that is "
                          f"not declared in typed_inputs",
                          rule_id=rule_id, field=operand, index=index,
                          suggestion="declare the input type or remove the condition")
        else:
            mismatch = _check_typed_literal(spec, operator, value)
            if mismatch is not None:
                collector.add(CODE_MISTYPED_FIELD,
                              f"rule {rule_id!r} condition on {operand!r} has a "
                              f"mistyped value: {mismatch}",
                              rule_id=rule_id, field=operand, index=index)
    return _Condition(
        operand=operand,
        operator=_normalize_operator(operator, bool(negated)),
        value=value,
        negated=bool(negated),
    )


def _parse_conditions(raw: Any, rule_id: str, index: int,
                      collector: _Collector, *,
                      typed_inputs: Optional[Mapping] = None,
                      ordered: bool = False) -> tuple[list[_Condition], bool]:
    if raw is None:
        return [], True
    if ordered and isinstance(raw, Mapping):
        conditions: list[_Condition] = []
        valid = True
        for name in sorted(raw, key=str):
            expected = raw[name]
            if not isinstance(name, str) or not name.strip():
                collector.add(CODE_MISTYPED_FIELD,
                              f"rule {rule_id!r} has a non-string condition name",
                              rule_id=rule_id, field="conditions", index=index)
                valid = False
                continue
            if callable(expected):
                # Python predicate: statically opaque, validate the name only.
                if not _OPERAND_RE.fullmatch(name):
                    collector.add(CODE_UNKNOWN_FIELD,
                                  f"rule {rule_id!r} condition name {name!r} is "
                                  f"not a dotted identifier path",
                                  rule_id=rule_id, field=name, index=index)
                    valid = False
                continue
            condition = _parse_condition(
                {"operand": name, "operator": "==", "value": expected,
                 "negated": False},
                rule_id, index, collector, typed_inputs=typed_inputs)
            if condition is None:
                valid = False
            else:
                conditions.append(condition)
        return conditions, valid
    if not isinstance(raw, (list, tuple)):
        collector.add(CODE_MALFORMED_RULE,
                      f"rule {rule_id!r} 'conditions' must be a list or object",
                      rule_id=rule_id, field="conditions", index=index)
        return [], False
    conditions = []
    valid = True
    for item in raw:
        condition = _parse_condition(item, rule_id, index, collector,
                                     typed_inputs=typed_inputs)
        if condition is None:
            valid = False
        else:
            conditions.append(condition)
    return conditions, valid


def _check_action_vocabulary(rule: _RuleInfo, vocabulary: Optional[frozenset],
                             collector: _Collector) -> None:
    if vocabulary is None:
        return
    domain = rule.scopes.get("action")
    if domain is None or domain.kind != "set":
        return
    for value in sorted(domain.values, key=str):
        if _action_key(value) not in vocabulary and value not in vocabulary:
            collector.add(CODE_UNKNOWN_ACTION,
                          f"rule {rule.rule_id!r} action {value!r} is not in the "
                          f"allowed action vocabulary",
                          rule_id=rule.rule_id, field="action", index=rule.index)


def _check_condition_action_vocabulary(rule: _RuleInfo, conditions: Sequence[_Condition],
                                       vocabulary: Optional[frozenset],
                                       collector: _Collector) -> None:
    if vocabulary is None:
        return
    for condition in conditions:
        if condition.operand != "action":
            continue
        if condition.operator == "==":
            candidates = [condition.value]
        elif condition.operator == "in" and isinstance(condition.value, (list, tuple)):
            candidates = list(condition.value)
        else:
            continue
        for value in candidates:
            if isinstance(value, str) and _action_key(value) not in vocabulary \
                    and value not in vocabulary:
                collector.add(CODE_UNKNOWN_ACTION,
                              f"rule {rule.rule_id!r} condition references unknown "
                              f"action {value!r}",
                              rule_id=rule.rule_id, field="action",
                              index=rule.index)


def _parse_rule(raw: Any, index: int, collector: _Collector, *,
                ir_mode: bool, typed_inputs: Optional[Mapping],
                vocabulary: Optional[frozenset],
                seen_ids: dict[str, int]) -> Optional[_RuleInfo]:
    if not isinstance(raw, Mapping):
        collector.add(CODE_MALFORMED_RULE,
                      f"rule at index {index} must be an object, got "
                      f"{type(raw).__name__}", index=index)
        return None
    raw_id = raw.get("id")
    if raw_id is None:
        rule_id = f"rule:{index}"
    elif not isinstance(raw_id, str) or not raw_id.strip():
        collector.add(CODE_MISTYPED_FIELD,
                      f"rule at index {index} has a non-string or empty id",
                      rule_id=f"rule:{index}", field="id", index=index)
        rule_id = f"rule:{index}"
    else:
        rule_id = raw_id.strip()
        if rule_id in seen_ids:
            collector.add(CODE_DUPLICATE_ID,
                          f"duplicate rule id {rule_id!r} (first at index "
                          f"{seen_ids[rule_id]}, again at index {index})",
                          rule_id=rule_id, field="id", index=index,
                          suggestion="give every rule a unique id")
        else:
            seen_ids[rule_id] = index

    # Effect / verdict.
    if ir_mode:
        raw_verdict = raw.get("verdict")
        raw_effect = raw.get("effect")
        if raw_verdict is not None and raw_effect is not None:
            if (not isinstance(raw_verdict, str) or not isinstance(raw_effect, str)
                    or raw_verdict.strip().upper() != raw_effect.strip().upper()):
                collector.add(CODE_MISTYPED_EFFECT,
                              f"rule {rule_id!r} verdict {raw_verdict!r} disagrees "
                              f"with effect {raw_effect!r}",
                              rule_id=rule_id, field="effect", index=index)
        effect_raw = raw_verdict if raw_verdict is not None else raw_effect
        effect_kind = "unknown"
        if not isinstance(effect_raw, str) or not effect_raw.strip():
            collector.add(CODE_MISTYPED_EFFECT,
                          f"rule {rule_id!r} has a missing or non-string effect/verdict",
                          rule_id=rule_id, field="effect", index=index)
        elif effect_raw.strip() not in _IR_VERDICTS:
            collector.add(CODE_UNKNOWN_EFFECT,
                          f"rule {rule_id!r} has unknown verdict {effect_raw!r} "
                          f"(expected ALLOW or REFUSE)",
                          rule_id=rule_id, field="effect", index=index)
        else:
            effect_kind = "allow" if effect_raw.strip() == "ALLOW" else "deny"
        raw_kind = raw.get("kind")
        if raw_kind is not None:
            if not isinstance(raw_kind, str):
                collector.add(CODE_MISTYPED_EFFECT,
                              f"rule {rule_id!r} has a non-string kind",
                              rule_id=rule_id, field="kind", index=index)
            elif raw_kind not in _IR_KINDS:
                collector.add(CODE_UNKNOWN_EFFECT,
                              f"rule {rule_id!r} has unknown kind {raw_kind!r}",
                              rule_id=rule_id, field="kind", index=index)
    else:
        raw_effect = raw.get("effect", raw.get("verdict"))
        effect_kind = "unknown"
        if not isinstance(raw_effect, str) or not raw_effect.strip():
            collector.add(CODE_MISTYPED_EFFECT,
                          f"rule {rule_id!r} has a missing or non-string effect",
                          rule_id=rule_id, field="effect", index=index)
        else:
            word = raw_effect.strip().lower().replace("-", "_").replace(" ", "_")
            mapped = _RULE_EFFECTS.get(word)
            if mapped is None:
                collector.add(CODE_UNKNOWN_EFFECT,
                              f"rule {rule_id!r} has unknown effect {raw_effect!r}",
                              rule_id=rule_id, field="effect", index=index)
            else:
                effect_kind = mapped

    # Scopes.
    if ir_mode:
        scopes = {
            name: _parse_scope(raw.get(name), name, rule_id, index, collector)
            for name in ("principal", "action", "resource")
        }
    else:
        scopes = {
            "principal": _Domain("any"),
            "action": _Domain("any"),
            "resource": _Domain("any"),
        }
        # Ordered rule sets may optionally carry an action/resource field;
        # treat a present action scope the same way.
        if "action" in raw:
            scopes["action"] = _parse_scope(
                raw.get("action"), "action", rule_id, index, collector)

    conditions, conditions_valid = _parse_conditions(
        raw.get("conditions"), rule_id, index, collector,
        typed_inputs=typed_inputs, ordered=not ir_mode)
    if not ir_mode and raw.get("when") is not None and not callable(raw.get("when")):
        collector.add(CODE_MALFORMED_RULE,
                      f"rule {rule_id!r} 'when' must be callable",
                      rule_id=rule_id, field="when", index=index)
        conditions_valid = False

    scopes_valid = all(domain.kind != "invalid" for domain in scopes.values())
    rule = _RuleInfo(
        index=index, rule_id=rule_id, effect_kind=effect_kind, scopes=scopes,
        conditions=conditions,
        analyzable=(effect_kind != "unknown" and scopes_valid and conditions_valid),
    )
    _check_action_vocabulary(rule, vocabulary, collector)
    _check_condition_action_vocabulary(rule, conditions, vocabulary, collector)

    # Dead conditions: contradictory constraints per operand, and conditions
    # on principal/action/resource that contradict the rule's scope.
    by_operand: dict[str, list[_Condition]] = {}
    for condition in conditions:
        by_operand.setdefault(condition.operand, []).append(condition)
    for operand in sorted(by_operand):
        if _constraints_dead(by_operand[operand]):
            collector.add(CODE_DEAD_CONDITION,
                          f"rule {rule_id!r} has contradictory conditions on "
                          f"{operand!r} that can never all hold",
                          rule_id=rule_id, field=operand, index=index,
                          suggestion="remove or fix the conflicting condition")
    for scope_name in ("principal", "action", "resource"):
        constraints = by_operand.get(scope_name)
        if not constraints:
            continue
        domain = scopes.get(scope_name)
        if domain is None or domain.kind != "set":
            continue
        for condition in constraints:
            if condition.operator == "==":
                value = _norm_value(condition.value)
                if value not in domain.values:
                    collector.add(CODE_DEAD_CONDITION,
                                  f"rule {rule_id!r} condition {scope_name} == "
                                  f"{condition.value!r} contradicts its {scope_name} "
                                  f"scope",
                                  rule_id=rule_id, field=scope_name, index=index)
            elif condition.operator == "in" and isinstance(
                    condition.value, (list, tuple)):
                allowed = {_norm_value(v) for v in condition.value}
                if not (allowed & domain.values):
                    collector.add(CODE_DEAD_CONDITION,
                                  f"rule {rule_id!r} condition {scope_name} in ... "
                                  f"contradicts its {scope_name} scope",
                                  rule_id=rule_id, field=scope_name, index=index)
    return rule


def _rule_covers(earlier: _RuleInfo, later: _RuleInfo) -> bool:
    for name in ("principal", "action", "resource"):
        if not _domain_covers(earlier.scopes[name], later.scopes[name]):
            return False
    return _conditions_cover(earlier.conditions, later.conditions)


def _rules_overlap(a: _RuleInfo, b: _RuleInfo) -> bool:
    for name in ("principal", "action", "resource"):
        if not _domain_intersects(a.scopes[name], b.scopes[name]):
            return False
    return _conditions_satisfiable(list(a.conditions) + list(b.conditions))


def _analyze_rule_relations(rules: Sequence[_RuleInfo], *, ir_mode: bool,
                            collector: _Collector) -> None:
    analyzable = [r for r in rules if r.analyzable]
    if ir_mode:
        # Deny wins regardless of list order; allows are ORed.
        for i, first in enumerate(analyzable):
            for second in analyzable[i + 1:]:
                pair = (first, second)
                allow = next((r for r in pair if r.effect_kind == "allow"), None)
                deny = next((r for r in pair if r.effect_kind == "deny"), None)
                if allow is not None and deny is not None:
                    if _rule_covers(deny, allow):
                        collector.add(
                            CODE_SHADOWED_RULE,
                            f"rule {allow.rule_id!r} is shadowed by deny rule "
                            f"{deny.rule_id!r}: every request it allows is refused first",
                            rule_id=allow.rule_id, rule_ids=(deny.rule_id, allow.rule_id),
                            index=allow.index,
                            suggestion="remove the shadowed allow or narrow the deny")
                    elif _rules_overlap(allow, deny):
                        collector.add(
                            CODE_CONFLICTING_RULES,
                            f"allow rule {allow.rule_id!r} conflicts with deny rule "
                            f"{deny.rule_id!r} on overlapping action/resource scope",
                            rule_id=allow.rule_id, rule_ids=(allow.rule_id, deny.rule_id),
                            index=max(allow.index, deny.index),
                            suggestion="make the scopes disjoint or document the deny precedence")
                    continue
                # Same-effect redundancy: an earlier catch-all (or broader
                # rule) hides a later narrower rule.
                if _rule_covers(first, second):
                    collector.add(
                        CODE_SHADOWED_RULE,
                        f"rule {second.rule_id!r} is shadowed by earlier rule "
                        f"{first.rule_id!r}, which already covers its match set",
                        rule_id=second.rule_id, rule_ids=(first.rule_id, second.rule_id),
                        index=second.index,
                        suggestion="remove the redundant rule or narrow the earlier one")
                elif _rule_covers(second, first) and first.effect_kind == "deny":
                    # A later deny that covers an earlier deny makes the earlier
                    # one redundant under deny-precedence semantics.
                    collector.add(
                        CODE_SHADOWED_RULE,
                        f"rule {first.rule_id!r} is shadowed by deny rule "
                        f"{second.rule_id!r}, which covers its match set",
                        rule_id=first.rule_id, rule_ids=(second.rule_id, first.rule_id),
                        index=first.index,
                        suggestion="remove the redundant deny rule")
        return

    # Ordered, first-match-wins rule sets.
    for i, earlier in enumerate(analyzable):
        for later in analyzable[i + 1:]:
            if _rule_covers(earlier, later):
                collector.add(
                    CODE_SHADOWED_RULE,
                    f"rule {later.rule_id!r} is shadowed by earlier rule "
                    f"{earlier.rule_id!r}, which matches every request it could",
                    rule_id=later.rule_id,
                    rule_ids=(earlier.rule_id, later.rule_id),
                    index=later.index,
                    suggestion="remove the unreachable rule or reorder/narrow the earlier one")
                continue
            if (earlier.effect_kind == "allow" and later.effect_kind == "deny") or (
                    earlier.effect_kind == "deny" and later.effect_kind == "allow"):
                if _rules_overlap(earlier, later):
                    collector.add(
                        CODE_CONFLICTING_RULES,
                        f"rule {earlier.rule_id!r} ({earlier.effect_kind}) overlaps "
                        f"rule {later.rule_id!r} ({later.effect_kind}) with opposite effects",
                        rule_id=earlier.rule_id,
                        rule_ids=(earlier.rule_id, later.rule_id),
                        index=later.index,
                        suggestion="make the conditions disjoint or order the rules explicitly")


# ----------------------------------------------------------------------
# Document analyzers
# ----------------------------------------------------------------------

def _schema_findings(document: Mapping, schema: Any, mode: Optional[str],
                     collector: _Collector) -> None:
    findings = lokahi_schema.validate_policy(document, schema, mode=mode)
    mapping = {
        "unknown_attribute": CODE_UNKNOWN_FIELD,
        "unknown_entity_type": CODE_UNKNOWN_FIELD,
        "undeclared_attribute": CODE_UNKNOWN_FIELD,
        "attribute_type_mismatch": CODE_MISTYPED_FIELD,
        "missing_required_attribute": CODE_MISSING_TYPED_INPUT,
        "invalid_policy": CODE_MALFORMED_RULE,
        "invalid_schema": CODE_MALFORMED_RULE,
        "unknown_tool_class": CODE_UNKNOWN_EFFECT,
        "invalid_pack": CODE_MALFORMED_RULE,
    }
    for finding in findings:
        code = mapping.get(finding.code, CODE_MALFORMED_RULE)
        severity = (SEVERITY_ERROR if finding.severity == "error"
                    else SEVERITY_WARNING)
        collector.add(
            code, finding.message, rule_id=finding.rule_id, severity=severity,
            field=finding.operand or finding.attribute or finding.entity_type,
        )


def _lint_rule_document(document: Any, collector: _Collector, *,
                        ir_mode: bool, schema: Any,
                        actions: Optional[Sequence[str]],
                        typed_inputs: Optional[Mapping],
                        mode: Optional[str]) -> None:
    if ir_mode:
        if isinstance(document, Mapping):
            errors = document.get("errors")
            if isinstance(errors, (list, tuple)):
                for error in errors:
                    if isinstance(error, Mapping):
                        message = error.get("message") or error.get("code") or str(error)
                        code = error.get("code") or "policy_error"
                        collector.add(CODE_MALFORMED_RULE,
                                      f"policy IR reports {code}: {message}",
                                      field="errors")
                    else:
                        collector.add(CODE_MALFORMED_RULE,
                                      f"policy IR reports error: {error}",
                                      field="errors")
        rules_raw = document.get("rules") if isinstance(document, Mapping) else document
    else:
        rules_raw = document.get("rules") if isinstance(document, Mapping) else document
    if not isinstance(rules_raw, (list, tuple)):
        collector.add(CODE_MALFORMED_RULE,
                      "policy document must carry a 'rules' list",
                      field="rules")
        return
    if schema is not None and ir_mode:
        _schema_findings(document, schema, mode, collector)
    vocabulary: Optional[frozenset] = None
    if actions is not None:
        vocabulary = frozenset(
            item for item in (_action_key(a) for a in actions if isinstance(a, str))
        ) | frozenset(a for a in actions if isinstance(a, str))
    seen_ids: dict[str, int] = {}
    rules: list[_RuleInfo] = []
    for index, raw in enumerate(rules_raw):
        rule = _parse_rule(
            raw, index, collector, ir_mode=ir_mode, typed_inputs=typed_inputs,
            vocabulary=vocabulary, seen_ids=seen_ids,
        )
        if rule is not None:
            rules.append(rule)
    _analyze_rule_relations(rules, ir_mode=ir_mode, collector=collector)


def _string_list(raw: Any, label: str, collector: _Collector,
                 rule_id: Optional[str] = None) -> Optional[list[str]]:
    if raw is None:
        return None
    if not isinstance(raw, (list, tuple)) or not all(
            isinstance(item, str) and item.strip() for item in raw):
        collector.add(CODE_MISTYPED_FIELD,
                      f"{label} must be a list of non-empty strings",
                      rule_id=rule_id, field=label)
        return None
    return list(raw)


def _lint_manifest(document: Mapping, collector: _Collector) -> None:
    informational = _string_list(document.get("informational"), "informational",
                                 collector)
    forbidden = _string_list(document.get("forbidden_targets"),
                             "forbidden_targets", collector)
    _string_list(document.get("residency"), "residency", collector)
    if informational is not None and forbidden is not None:
        overlap = sorted(set(informational) & set(forbidden))
        if overlap:
            collector.add(CODE_CONFLICTING_RULES,
                          "fields are listed as both informational and forbidden: "
                          + ", ".join(overlap), field="forbidden_targets")
    tools = document.get("tools")
    if tools is None:
        return
    if not isinstance(tools, Mapping):
        collector.add(CODE_MISTYPED_FIELD, "manifest 'tools' must be an object",
                      field="tools")
        return
    if not tools:
        collector.add(CODE_MALFORMED_RULE, "manifest 'tools' table is empty",
                      field="tools")
        return
    has_envelope = document.get("physical_envelope") is not None
    for name in sorted(tools, key=str):
        policy = tools[name]
        rule_id = str(name)
        if not isinstance(policy, Mapping):
            collector.add(CODE_MALFORMED_RULE,
                          f"tool policy for {rule_id!r} must be an object",
                          rule_id=rule_id)
            continue
        for key in sorted(set(policy) - _MANIFEST_TOOL_KEYS, key=str):
            collector.add(CODE_UNKNOWN_FIELD,
                          f"tool policy for {rule_id!r} has unknown field {key!r}",
                          rule_id=rule_id, field=str(key))
        tool_class = policy.get("class")
        if tool_class is None:
            collector.add(CODE_UNKNOWN_EFFECT,
                          f"tool policy for {rule_id!r} is missing its class",
                          rule_id=rule_id, field="class")
        elif not isinstance(tool_class, str) or not tool_class.strip():
            collector.add(CODE_MISTYPED_EFFECT,
                          f"tool policy for {rule_id!r} class must be a string",
                          rule_id=rule_id, field="class")
        elif tool_class not in _MANIFEST_TOOL_CLASSES:
            collector.add(CODE_UNKNOWN_EFFECT,
                          f"tool policy for {rule_id!r} has unknown class "
                          f"{tool_class!r}", rule_id=rule_id, field="class")
        args = policy.get("args")
        if args is None:
            collector.add(CODE_MISSING_TYPED_INPUT,
                          f"tool policy for {rule_id!r} has no typed args map",
                          rule_id=rule_id, field="args")
        elif not isinstance(args, Mapping):
            collector.add(CODE_MISTYPED_FIELD,
                          f"tool policy for {rule_id!r} args must be an object",
                          rule_id=rule_id, field="args")
        else:
            for arg_name in sorted(args, key=str):
                mapped = args[arg_name]
                field = f"args.{arg_name}"
                if not isinstance(arg_name, str) or not arg_name.strip():
                    collector.add(CODE_MISTYPED_FIELD,
                                  f"tool policy for {rule_id!r} has an invalid "
                                  f"argument name", rule_id=rule_id, field="args")
                    continue
                if mapped is None:
                    continue
                if not isinstance(mapped, str) or not mapped.strip():
                    collector.add(CODE_MISTYPED_FIELD,
                                  f"tool policy for {rule_id!r} arg {arg_name!r} "
                                  f"must map to a feature name or null",
                                  rule_id=rule_id, field=field)
                    continue
                if forbidden is not None and mapped in forbidden:
                    collector.add(CODE_CONFLICTING_RULES,
                                  f"tool policy for {rule_id!r} arg {arg_name!r} "
                                  f"maps to forbidden target {mapped!r}",
                                  rule_id=rule_id, field=field)
                if informational is not None and mapped not in informational:
                    collector.add(CODE_UNKNOWN_FIELD,
                                  f"tool policy for {rule_id!r} arg {arg_name!r} "
                                  f"maps to undeclared feature {mapped!r}",
                                  rule_id=rule_id, field=field)
        stores_in = policy.get("stores_in")
        if stores_in is not None:
            _string_list(stores_in, f"tools.{rule_id}.stores_in", collector,
                         rule_id=rule_id)
        if "jurisdiction" in policy and not isinstance(
                policy.get("jurisdiction"), str):
            collector.add(CODE_MISTYPED_FIELD,
                          f"tool policy for {rule_id!r} jurisdiction must be a string",
                          rule_id=rule_id, field="jurisdiction")
        for flag in ("population_affecting", "physical"):
            if flag in policy and not isinstance(policy.get(flag), bool):
                collector.add(CODE_MISTYPED_FIELD,
                              f"tool policy for {rule_id!r} {flag} must be a boolean",
                              rule_id=rule_id, field=flag)
        if policy.get("physical") is True and not has_envelope:
            collector.add(CODE_MISSING_TYPED_INPUT,
                          f"tool policy for {rule_id!r} is physical but the "
                          f"manifest has no physical_envelope",
                          rule_id=rule_id, field="physical_envelope")


def _lint_pack(document: Mapping, collector: _Collector, *,
               schema: Any = None, actions: Optional[Sequence[str]] = None,
               typed_inputs: Optional[Mapping] = None,
               mode: Optional[str] = None) -> None:
    tool_class_map = document.get("tool_class_map")
    if tool_class_map is not None:
        if not isinstance(tool_class_map, Mapping):
            collector.add(CODE_MISTYPED_FIELD,
                          "pack 'tool_class_map' must be an object",
                          field="tool_class_map")
        else:
            for name in sorted(tool_class_map, key=str):
                value = tool_class_map[name]
                if not isinstance(value, str) or not value.strip():
                    collector.add(CODE_MISTYPED_EFFECT,
                                  f"pack tool class for {name!r} must be a string",
                                  rule_id=str(name), field="class")
                elif value not in _DAK_TOOL_CLASSES:
                    collector.add(CODE_UNKNOWN_EFFECT,
                                  f"pack tool class for {name!r} is unknown: {value!r}",
                                  rule_id=str(name), field="class")
    deny_tools = document.get("deny_tools")
    if deny_tools is not None:
        if not isinstance(deny_tools, (list, tuple)):
            collector.add(CODE_MISTYPED_FIELD,
                          "pack 'deny_tools' must be a list", field="deny_tools")
        else:
            seen: set[str] = set()
            for item in deny_tools:
                if not isinstance(item, str) or not item.strip():
                    collector.add(CODE_MISTYPED_FIELD,
                                  "pack 'deny_tools' entries must be non-empty strings",
                                  field="deny_tools")
                    continue
                if item in seen:
                    collector.add(CODE_DUPLICATE_ID,
                                  f"duplicate deny_tools entry {item!r}",
                                  rule_id=item, field="deny_tools")
                seen.add(item)
    obligations = document.get("obligations_by_tool_class")
    if isinstance(obligations, Mapping):
        for key in sorted(obligations, key=str):
            if key not in _DAK_TOOL_CLASSES:
                collector.add(CODE_UNKNOWN_EFFECT,
                              f"pack obligations reference unknown tool class {key!r}",
                              rule_id=str(key), field="obligations_by_tool_class")
    for key in ("policy_ir", "ir"):
        embedded = document.get(key)
        if isinstance(embedded, Mapping):
            _lint_rule_document(
                embedded, collector, ir_mode=True, schema=schema,
                actions=actions, typed_inputs=typed_inputs, mode=mode)


def _extract_document_options(document: Any, schema: Any,
                              actions: Optional[Sequence[str]],
                              typed_inputs: Optional[Mapping]):
    if isinstance(document, Mapping):
        if schema is None:
            embedded = document.get("schema")
            if embedded is None:
                embedded = document.get("input_schema")
            if embedded is not None:
                schema = embedded
        if actions is None:
            embedded_actions = document.get("actions")
            if embedded_actions is None:
                embedded_actions = document.get("allowed_actions")
            if embedded_actions is not None and isinstance(
                    embedded_actions, (list, tuple)):
                actions = list(embedded_actions)
        if typed_inputs is None:
            embedded_inputs = document.get("typed_inputs")
            if isinstance(embedded_inputs, Mapping):
                typed_inputs = embedded_inputs
    return schema, actions, typed_inputs


def lint_policy(document: Any, *, schema: Any = None,
                actions: Optional[Sequence[str]] = None,
                typed_inputs: Optional[Mapping] = None,
                mode: Optional[str] = None,
                path: Optional[str] = None) -> LintReport:
    """Lint one policy document and return a deterministic :class:`LintReport`.

    ``document`` may be canonical rule IR, an ordered rule set (list or
    ``{"rules": [...]}``), a manifest, or a DAK policy pack.  Never raises on
    malformed policy input: malformed shapes become findings.
    """
    collector = _Collector()
    schema, actions, typed_inputs = _extract_document_options(
        document, schema, actions, typed_inputs)
    if isinstance(document, Mapping) and _is_pack(document):
        _lint_pack(document, collector, schema=schema, actions=actions,
                   typed_inputs=typed_inputs, mode=mode)
        # A pack may also carry rules directly (not only policy_ir/ir).
        if "rules" in document:
            ir_mode = _is_ir_document(document)
            _lint_rule_document(
                document, collector, ir_mode=ir_mode, schema=schema,
                actions=actions, typed_inputs=typed_inputs, mode=mode)
    elif isinstance(document, Mapping) and _is_manifest(document):
        _lint_manifest(document, collector)
    elif isinstance(document, Mapping) and "rules" in document:
        _lint_rule_document(
            document, collector, ir_mode=_is_ir_document(document),
            schema=schema, actions=actions, typed_inputs=typed_inputs, mode=mode)
    elif isinstance(document, (list, tuple)):
        _lint_rule_document(
            document, collector, ir_mode=False, schema=schema, actions=actions,
            typed_inputs=typed_inputs, mode=mode)
    elif isinstance(document, Mapping):
        # Could be a manifest-like document with only a tools table, or an
        # empty/unknown document.  A bare manifest with no node still has tools.
        if "tools" in document:
            _lint_manifest(document, collector)
        else:
            collector.add(CODE_MALFORMED_RULE,
                          "unrecognised policy document: expected rule IR, a "
                          "'rules' list, a manifest with 'tools', or a policy pack",
                          field="document")
    else:
        collector.add(CODE_MALFORMED_RULE,
                      f"policy document must be an object or list, got "
                      f"{type(document).__name__}", field="document")
    return LintReport(findings=collector.findings(), path=path)


#: Alias with the document-oriented name.
lint_document = lint_policy


def lint_file(path: str, *, schema: Any = None,
              actions: Optional[Sequence[str]] = None,
              typed_inputs: Optional[Mapping] = None,
              mode: Optional[str] = None) -> LintReport:
    """Load a JSON policy file and lint it. Raises OSError/ValueError on I/O."""
    with open(path, encoding="utf-8") as handle:
        document = json.load(handle)
    return lint_policy(document, schema=schema, actions=actions,
                       typed_inputs=typed_inputs, mode=mode, path=str(path))


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def _format_text(path: str, report: LintReport) -> list[str]:
    lines = []
    for finding in report.findings:
        rule_id = finding.rule_id or "policy"
        line = f"{path}: {rule_id}: {finding.code} [{finding.severity}] {finding.message}"
        if finding.field and finding.field not in line:
            line += f" (field={finding.field})"
        lines.append(line)
    return lines


def main(argv: Optional[Sequence[str]] = None,
         stdin: Optional[TextIO] = None,
         stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None) -> int:
    """CLI entry point. Returns 1 if any error finding, 0 if clean/warnings, 2 on usage/IO."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    for stream in (stdout, stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass
    parser = argparse.ArgumentParser(
        prog="lokahi-lint",
        description="Static analysis lint for Lokahi rule sets, manifests and "
                    "policy packs (shadowed/conflicting/unreachable rules, "
                    "typed inputs, duplicate ids, dead conditions).",
    )
    parser.add_argument("paths", nargs="+", metavar="PATH",
                        help="Policy JSON file(s) to lint; '-' reads stdin")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="output format (default: text)")
    parser.add_argument("--schema", metavar="PATH",
                        help="typed input schema JSON for canonical rule IR")
    parser.add_argument("--actions", metavar="A,B",
                        help="comma-separated allowed action vocabulary")
    parser.add_argument("--mode", choices=("strict", "permissive"), default=None,
                        help="schema validation mode (default: schema's mode or strict)")
    args = parser.parse_args(argv)

    schema = None
    if args.schema:
        try:
            with open(args.schema, encoding="utf-8") as handle:
                schema = json.load(handle)
        except (OSError, ValueError) as exc:
            print(f"lokahi-lint: cannot read schema {args.schema}: {exc}",
                  file=stderr)
            return 2
    actions = None
    if args.actions is not None:
        actions = [part.strip() for part in args.actions.split(",") if part.strip()]

    reports: list[tuple[str, LintReport]] = []
    for path in args.paths:
        display = path
        try:
            if path == "-":
                document = json.loads(stdin.read())
                display = "<stdin>"
            else:
                with open(path, encoding="utf-8") as handle:
                    document = json.load(handle)
        except (OSError, ValueError, RecursionError) as exc:
            print(f"lokahi-lint: cannot read {path}: {exc}", file=stderr)
            return 2
        reports.append((display, lint_policy(
            document, schema=schema, actions=actions, mode=args.mode,
            path=display)))

    all_findings = [
        {"path": path, **finding.to_dict()}
        for path, report in reports for finding in report.findings
    ]
    errors = sum(1 for item in all_findings if item["severity"] == SEVERITY_ERROR)
    warnings = sum(1 for item in all_findings if item["severity"] == SEVERITY_WARNING)
    if args.format == "json":
        payload = {
            "format": REPORT_FORMAT,
            "reports": [report.to_dict() for _path, report in reports],
            "findings": all_findings,
            "summary": {
                "files": len(reports),
                "total": len(all_findings),
                "errors": errors,
                "warnings": warnings,
            },
        }
        print(json.dumps(payload, indent=2, sort_keys=True), file=stdout)
    else:
        for path, report in reports:
            for line in _format_text(path, report):
                print(line, file=stdout)
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
