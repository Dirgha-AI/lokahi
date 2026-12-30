# -*- coding: utf-8 -*-
"""Query planning over canonical Lokahi rule IR (Cerbos PlanResources shape).

:class:`plan_resources` turns "which resources of type *T* may this
principal perform this action on?" into a filter expression a database or
API query can apply directly, instead of forcing callers into one
``evaluate_ir`` check per resource. It plans over the existing IR
(``lokahi_policy_frontends``: ``{"format": "lokahi-rule-ir/1", "rules":
[...]}``) and is *not* a new policy language or evaluator: ``evaluate_ir``
stays authoritative, and every plan either is exactly equivalent to it
(on the planning domain below) or refuses to be a filter at all.

Equivalence contract
--------------------
For an exact plan (``kind`` is ``allow_all``, ``deny_all`` or ``filter``),
for every candidate resource in the planning domain:

    plan.matches(resource)  ==  (evaluate_ir(...) == "ALLOW")

i.e. soundness (matching implies evaluate ALLOW -- never over-matching)
and completeness (evaluate ALLOW implies matching -- never excluding an
allowed resource). ``tests/test_planner.py`` proves both directions over a
generated corpus, including candidates with missing attributes.

Planning domain / candidate resources
-------------------------------------
A candidate resource is a mapping of attributes. Two keys are special:

* ``"id"`` -- the resource identity string exactly as ``evaluate_ir``
  receives it (e.g. ``"Meter::M-104"``), already normalised the way the
  frontends emit scope values;
* ``"type"`` -- the resource type (e.g. ``"Meter"``), when known.

All other keys are candidate attributes (nested mappings are addressed by
dotted paths such as ``"owner.id"``). The caller evaluates a candidate by
bridging it into ``evaluate_ir`` so attribute conditions resolve against
the candidate, e.g.::

    evaluate_ir(ir, principal=principal, action=action,
                resource=candidate["id"],
                context={**attrs,
                         "input": {**attrs, "resource": attrs}})

In that bridge ``context.<attr>``, ``input.<attr>``,
``input.resource.<attr>`` and ``context.resource.<attr>`` all denote the
candidate attribute ``<attr>``, and bare ``resource`` denotes ``"id"``.
Plans are only valid for candidate sets of the planned ``resource_type``
(the query's ``WHERE type = ?`` is the caller's own clause, exactly as in
Cerbos PlanResources); resource *scopes* inside rules are still encoded
as ``id`` constraints.

How conditions are planned
--------------------------
A rule is *applicable* when its principal and action scopes match the
supplied principal/action (via the same ``_scope_matches`` evaluate uses)
and its resource scope can match this resource type. For each condition
of an applicable rule, in order:

1. If the operand resolves from the known planning inputs (principal,
   action, or a caller-supplied ``context``) the condition is folded to a
   constant at plan time -- the same resolution ``evaluate_ir`` performs.
   A folded-false condition makes the whole rule inapplicable.
2. Else if the operand names a candidate attribute under one of the
   prefixes above (or bare ``resource`` == ``id``), it becomes a filter
   comparison on that attribute path.
3. Else the plan is not exact.

Combining mirrors ``evaluate_ir``: REFUSE rules veto ALLOW rules, and a
missing operand in any applicable rule makes the whole evaluation
INDETERMINATE (fail closed, never a quiet non-match) -- so the filter
also carries an ``exists`` conjunct for every attribute referenced by an
applicable rule. Attribute values are assumed type-consistent with the
policy literals -- the typed-column domain a DB/API query planner runs
in: a present attribute whose type cannot be compared with the literal
(e.g. a string where the policy compares a number) is INDETERMINATE in
``evaluate_ir`` and outside the exactness domain here (per-comparison
matching still treats it as unknown, three-valued below; only the
cross-rule OR interaction differs, and typed columns exclude it).

Conservatism (errors closed)
----------------------------
Anything outside the subset the planner can represent *exactly* --
malformed IR (the shapes ``evaluate_ir`` poisons to INDETERMINATE),
unknown scope operators, extended IR operators the filter AST cannot
represent (``startswith``/``endswith``/``str_contains``/``matches`` and
``count_*`` on a per-resource attribute), unmappable operands
(``principal.role`` with a string principal, ``data.*``, ...),
non-scalar/SQL-unfriendly literal values (dicts, list equality, ``None``
in ordering/in/contains), or attribute paths that are not plain dotted
identifiers -- yields
``kind == "requires_evaluation"`` with a residual marker filter
``{"op": "requires_evaluation", ...}``. A residual plan matches *nothing*
(``matches`` is always false) and ``to_sql_where`` raises
:class:`PlannerError`: the caller must fall back to per-resource
``evaluate_ir``. A residual can therefore never over-match.

Filter AST
----------
JSON-serialisable dicts: ``{"op": "and"|"or", "args": [...]}``,
``{"op": "not", "arg": {...}}``, ``{"op": "true"|"false"}``,
``{"op": "exists", "field": path}`` and comparisons
``{"op": "eq"|"ne"|"gt"|"ge"|"lt"|"le"|"in"|"contains",
   "field": path, "value": literal}``.
Matching is three-valued (SQL NULL logic): a comparison on a missing
field is neither true nor false, ``not``/``and``/``or`` propagate that
Kleene-style, and only a top-level *true* matches.

SQL rendering
-------------
``to_sql_where()`` returns ``(where_clause, params)`` for the ``?``
(qmark) placeholder style. Values are *only* ever bound as parameters --
never interpolated into the clause -- and field paths are validated
dotted identifiers, double-quoted whole. ``contains`` renders in the
SQLite idiom ``EXISTS (SELECT 1 FROM json_each(field) WHERE value = ?)``
(column must hold a JSON array); other dialects raise
:class:`PlannerError` rather than guessing. ``exists`` renders
``IS NOT NULL`` (so SQL properties assume present attributes are
non-NULL typed columns, as usual for DB rows). Stdlib only.
"""
from __future__ import annotations

import copy
import json
import math
import re
from dataclasses import dataclass, field as _dc_field
from typing import Any, Mapping, Optional, Sequence

from lokahi_policy_frontends import (
    ALLOW,
    REFUSE,
    _CONDITION_OPS,
    _EXTENDED_CONDITION_OPS,
    _condition_matches,
    _scope_matches,
)

__all__ = [
    "PLAN_PATH",
    "KIND_ALLOW_ALL",
    "KIND_DENY_ALL",
    "KIND_FILTER",
    "KIND_REQUIRES_EVALUATION",
    "PlannerError",
    "PlanResult",
    "PlanRequest",
    "plan_resources",
    "parse_plan_request",
    "evaluate_filter",
    "filter_matches",
    "matches",
    "to_json",
    "to_sql_where",
]

#: AuthZEN-shaped HTTP route served by ``lokahi_http`` when a planner IR
#: is configured. Not part of the AuthZEN spec: an additive sibling of the
#: evaluation route, returning a plan document instead of a decision.
PLAN_PATH = "/access/v1/plan-resources"

KIND_ALLOW_ALL = "allow_all"
KIND_DENY_ALL = "deny_all"
KIND_FILTER = "filter"
KIND_REQUIRES_EVALUATION = "requires_evaluation"

_OP_MAP = {
    "==": "eq",
    "!=": "ne",
    "<": "lt",
    "<=": "le",
    ">": "gt",
    ">=": "ge",
    "in": "in",
    "contains": "contains",
}

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_PATH_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")

_MISSING = object()


class PlannerError(ValueError):
    """A plan or filter cannot be rendered/applied as requested.

    Raised fail-closed: e.g. rendering a ``requires_evaluation`` residual
    to SQL, an unknown dialect, or an invalid field path. Never raised by
    :func:`plan_resources` itself -- unplannable policies return a
    residual plan instead."""


# ----------------------------------------------------------------------
# Filter AST helpers (construction + constant folding)
# ----------------------------------------------------------------------

def _true() -> dict:
    return {"op": "true"}


def _false() -> dict:
    return {"op": "false"}


def _is_op(node: Any, op: str) -> bool:
    return isinstance(node, Mapping) and node.get("op") == op


def _flatten(node: dict, op: str) -> list:
    if _is_op(node, op) and isinstance(node.get("args"), (list, tuple)):
        out: list = []
        for child in node["args"]:
            out.extend(_flatten(child, op))
        return out
    return [node]


def _dedupe(nodes: list) -> list:
    seen: set = set()
    out: list = []
    for node in nodes:
        key = json.dumps(node, sort_keys=True, default=str)
        if key not in seen:
            seen.add(key)
            out.append(node)
    return out


def _and(args: Sequence[dict]) -> dict:
    flat: list = []
    for arg in args:
        flat.extend(_flatten(arg, "and"))
    if any(_is_op(n, "false") for n in flat):
        return _false()
    flat = _dedupe([n for n in flat if not _is_op(n, "true")])
    if not flat:
        return _true()
    if len(flat) == 1:
        return flat[0]
    return {"op": "and", "args": flat}


def _or(args: Sequence[dict]) -> dict:
    flat: list = []
    for arg in args:
        flat.extend(_flatten(arg, "or"))
    if any(_is_op(n, "true") for n in flat):
        return _true()
    flat = _dedupe([n for n in flat if not _is_op(n, "false")])
    if not flat:
        return _false()
    if len(flat) == 1:
        return flat[0]
    return {"op": "or", "args": flat}


def _not(arg: dict) -> dict:
    if _is_op(arg, "true"):
        return _false()
    if _is_op(arg, "false"):
        return _true()
    if _is_op(arg, "not"):
        return arg["arg"]
    return {"op": "not", "arg": arg}


# ----------------------------------------------------------------------
# PlanResult
# ----------------------------------------------------------------------

@dataclass
class PlanResult:
    """The outcome of :func:`plan_resources` for one query.

    ``kind`` is one of ``allow_all`` / ``deny_all`` / ``filter`` /
    ``requires_evaluation``. ``filter`` is the AST (a true/false node for
    the unconditional kinds, the ``requires_evaluation`` marker for the
    residual kind). ``residual`` mirrors the marker for residual plans
    and is ``None`` otherwise; ``reason``/``detail`` explain a residual
    (or why an unconditional plan arose).
    """

    kind: str
    filter: Optional[dict] = None
    residual: Optional[dict] = None
    reason: str = ""
    detail: str = ""
    resource_type: Optional[str] = None

    @property
    def requires_evaluation(self) -> bool:
        return self.kind == KIND_REQUIRES_EVALUATION

    @property
    def is_unconditional_allow(self) -> bool:
        return self.kind == KIND_ALLOW_ALL

    @property
    def is_unconditional_deny(self) -> bool:
        return self.kind == KIND_DENY_ALL

    @property
    def effect(self) -> str:
        """Coarse verdict word: ALLOW / DENY for unconditional plans,
        FILTER for an exact filter, REQUIRES_EVALUATION for a residual."""
        return {
            KIND_ALLOW_ALL: ALLOW,
            KIND_DENY_ALL: "DENY",
            KIND_FILTER: "FILTER",
            KIND_REQUIRES_EVALUATION: "REQUIRES_EVALUATION",
        }.get(self.kind, "UNKNOWN")

    @property
    def expression(self) -> Optional[dict]:
        """Alias for ``filter`` (the AST)."""
        return self.filter

    @property
    def filter_ast(self) -> Optional[dict]:
        """Alias for ``filter`` (the AST)."""
        return self.filter

    def matches(self, resource: Any) -> bool:
        """True iff ``resource`` (a candidate mapping, or an id string)
        matches this plan. Residual plans match nothing: callers must
        fall back to ``evaluate_ir`` per resource."""
        if self.kind == KIND_REQUIRES_EVALUATION or self.filter is None:
            return False
        return evaluate_filter(self.filter, resource) is True

    #: Short alias mirroring the ``check`` vocabulary.
    match = matches

    def to_dict(self) -> dict:
        """JSON-serialisable plan document."""
        return {
            "kind": self.kind,
            "filter": copy.deepcopy(self.filter),
            "residual": copy.deepcopy(self.residual),
            "reason": self.reason,
            "detail": self.detail,
            "requires_evaluation": self.requires_evaluation,
            "resource_type": self.resource_type,
        }

    def to_json(self) -> dict:
        """JSON-ready plan document (same as :meth:`to_dict`)."""
        return self.to_dict()

    def to_json_str(self) -> str:
        """The plan document as a JSON string."""
        return json.dumps(self.to_dict(), sort_keys=True)

    def to_sql_where(self, dialect: str = "sqlite") -> tuple:
        """Render ``(where_clause, params)`` with ``?`` placeholders.

        Values are only bound as parameters, never interpolated. Raises
        :class:`PlannerError` for residual plans (fail closed: a
        requires-evaluation plan must never become a permissive WHERE
        clause) and for unsupported dialects."""
        if self.kind == KIND_REQUIRES_EVALUATION or self.filter is None:
            raise PlannerError(
                "requires_evaluation plan cannot be rendered as SQL; "
                "fall back to per-resource evaluation"
            )
        params: list = []
        clause = _to_sql(self.filter, params, dialect)
        return clause, params


def to_json(plan: PlanResult) -> dict:
    return plan.to_json()


def to_sql_where(plan: PlanResult, dialect: str = "sqlite") -> tuple:
    return plan.to_sql_where(dialect=dialect)


# ----------------------------------------------------------------------
# Filter matching (three-valued, mirrors evaluate_ir condition semantics)
# ----------------------------------------------------------------------

def _lookup(candidate: Any, field: str) -> Any:
    """Resolve a dotted attribute path on a candidate, ``_MISSING`` if
    absent. A bare string candidate is its own ``id``."""
    if isinstance(candidate, str):
        return candidate if field == "id" else _MISSING
    current: Any = candidate
    for part in field.split("."):
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


def _bool_mismatch(actual: Any, expected: Any) -> bool:
    return isinstance(actual, bool) != isinstance(expected, bool)


def evaluate_filter(node: Mapping[str, Any], resource: Any) -> Optional[bool]:
    """Evaluate a filter AST against a candidate resource.

    Three-valued: ``True``/``False`` or ``None`` when a referenced field
    is missing (or a comparison is untypeable, mirroring evaluate_ir's
    INDETERMINATE). Only a top-level ``True`` counts as matching (see
    :meth:`PlanResult.matches`). The ``requires_evaluation`` marker
    evaluates to ``None`` -- never true. Unknown ops raise
    :class:`PlannerError`."""
    if not isinstance(node, Mapping):
        raise PlannerError(f"filter node must be an object, got {type(node).__name__}")
    op = node.get("op")
    if op == "true":
        return True
    if op == "false":
        return False
    if op == "requires_evaluation":
        return None
    if op == "and":
        result: Optional[bool] = True
        for child in node.get("args") or []:
            value = evaluate_filter(child, resource)
            if value is False:
                return False
            if value is None:
                result = None
        return result
    if op == "or":
        result = False
        for child in node.get("args") or []:
            value = evaluate_filter(child, resource)
            if value is True:
                return True
            if value is None:
                result = None
        return result
    if op == "not":
        value = evaluate_filter(node.get("arg") or {}, resource)
        return None if value is None else (not value)
    if op == "exists":
        return _lookup(resource, str(node.get("field", ""))) is not _MISSING
    if op in ("eq", "ne", "gt", "ge", "lt", "le", "in", "contains"):
        field = node.get("field")
        if not isinstance(field, str) or not field:
            raise PlannerError(f"comparison node needs a field, got {field!r}")
        actual = _lookup(resource, field)
        if actual is _MISSING:
            return None
        expected = node.get("value")
        try:
            if op == "eq":
                return bool(actual == expected and not _bool_mismatch(actual, expected))
            if op == "ne":
                return bool(actual != expected or _bool_mismatch(actual, expected))
            if op == "gt":
                return bool(actual > expected)
            if op == "ge":
                return bool(actual >= expected)
            if op == "lt":
                return bool(actual < expected)
            if op == "le":
                return bool(actual <= expected)
            if op == "in":
                return bool(actual in expected)
            # contains
            return bool(isinstance(actual, (list, tuple)) and expected in actual)
        except TypeError:
            return None
    raise PlannerError(f"unsupported filter op {op!r}")


def filter_matches(node: Mapping[str, Any], resource: Any) -> bool:
    """Boolean wrapper: True only when :func:`evaluate_filter` is True."""
    return evaluate_filter(node, resource) is True


def matches(plan_or_filter: Any, resource: Any) -> bool:
    """Match a :class:`PlanResult` or a bare filter AST against a resource."""
    if isinstance(plan_or_filter, PlanResult):
        return plan_or_filter.matches(resource)
    return filter_matches(plan_or_filter, resource)


# ----------------------------------------------------------------------
# SQL rendering (parameterised; values are never interpolated)
# ----------------------------------------------------------------------

def _quote_field(field: Any) -> str:
    if not isinstance(field, str) or not _PATH_RE.fullmatch(field):
        raise PlannerError(f"invalid field path for SQL rendering: {field!r}")
    return '"' + field + '"'


def _sql_param(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        raise PlannerError("non-finite numeric values cannot be SQL parameters")
    return value


_SQL_COMPARE = {"eq": "=", "ne": "<>", "gt": ">", "ge": ">=", "lt": "<", "le": "<="}


def _to_sql(node: Any, params: list, dialect: str) -> str:
    if dialect != "sqlite":
        raise PlannerError(
            f"unsupported SQL dialect {dialect!r}; only 'sqlite' (qmark "
            "placeholders, json_each for contains) is implemented"
        )
    if not isinstance(node, Mapping):
        raise PlannerError(f"filter node must be an object, got {type(node).__name__}")
    op = node.get("op")
    if op == "true":
        return "1 = 1"
    if op == "false":
        return "1 = 0"
    if op == "requires_evaluation":
        raise PlannerError(
            "requires_evaluation residual cannot be rendered as SQL; "
            "fall back to per-resource evaluation"
        )
    if op in ("and", "or"):
        args = node.get("args") or []
        if not args:
            return "1 = 1" if op == "and" else "1 = 0"
        joiner = " AND " if op == "and" else " OR "
        return "(" + joiner.join(
            "(" + _to_sql(child, params, dialect) + ")" for child in args
        ) + ")"
    if op == "not":
        return "NOT (" + _to_sql(node.get("arg") or {}, params, dialect) + ")"
    if op == "exists":
        return _quote_field(node.get("field")) + " IS NOT NULL"
    if op in _SQL_COMPARE:
        field_sql = _quote_field(node.get("field"))
        value = node.get("value")
        if value is None and op == "eq":
            return field_sql + " IS NULL"
        if value is None and op == "ne":
            return field_sql + " IS NOT NULL"
        if value is None:
            raise PlannerError(f"cannot render {op!r} against NULL as SQL")
        params.append(_sql_param(copy.deepcopy(value)))
        return f"{field_sql} {_SQL_COMPARE[op]} ?"
    if op == "in":
        field_sql = _quote_field(node.get("field"))
        values = node.get("value")
        if not isinstance(values, (list, tuple)):
            raise PlannerError("'in' node value must be a list")
        if not values:
            return "1 = 0"
        if any(v is None for v in values):
            raise PlannerError("cannot render 'in' with a NULL element as SQL")
        placeholders = ", ".join("?" for _ in values)
        for value in values:
            params.append(_sql_param(copy.deepcopy(value)))
        return f"{field_sql} IN ({placeholders})"
    if op == "contains":
        field_sql = _quote_field(node.get("field"))
        value = node.get("value")
        if value is None:
            raise PlannerError("cannot render 'contains' against NULL as SQL")
        params.append(_sql_param(copy.deepcopy(value)))
        return " ".join((
            "EXISTS",
            "(SELECT 1 FROM json_each(",
            field_sql,
            ") WHERE \"value\" = ?)",
        ))
    raise PlannerError(f"unsupported filter op {op!r}")


# ----------------------------------------------------------------------
# Planning
# ----------------------------------------------------------------------

def _residual(reason: str, detail: str, resource_type: Optional[str],
              ir_format: Any = None) -> PlanResult:
    marker = {"op": "requires_evaluation", "reason": reason, "detail": detail}
    return PlanResult(
        kind=KIND_REQUIRES_EVALUATION,
        filter=copy.deepcopy(marker),
        residual=marker,
        reason=reason,
        detail=detail,
        resource_type=resource_type,
    )


def _scope_shape_problem(scope: Any) -> Optional[str]:
    """None when the planner fully understands this scope shape.

    Accepted: ``None``, a string (``any``/``*``/exact), or a mapping with
    operator ``any``/``None``, ``==`` with a string value, or ``in`` with
    a list/tuple of strings -- exactly the shapes the frontends emit."""
    if scope is None or isinstance(scope, str):
        return None
    if not isinstance(scope, Mapping):
        return f"scope must be an object or string, got {type(scope).__name__}"
    operator = scope.get("operator", "any")
    if operator in ("any", None):
        return None
    if operator == "==":
        if not isinstance(scope.get("value"), str):
            return "'==' scope needs a string value"
        return None
    if operator == "in":
        value = scope.get("value")
        if not isinstance(value, (list, tuple)) or not all(
            isinstance(v, str) for v in value
        ):
            return "'in' scope needs a list of string values"
        return None
    return f"unsupported scope operator {operator!r}"


def _structural_problem(ir: Any) -> Optional[str]:
    """Mirror evaluate_ir's fail-closed validation pass (any malformed
    rule/condition poisons the whole evaluation, scope aside) plus the
    scope shapes this planner understands. Returns a residual reason
    detail, or None when the IR is plannable in shape."""
    if not isinstance(ir, Mapping):
        return f"policy IR must be an object, got {type(ir).__name__}"
    rules = ir.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        return "policy IR needs a 'rules' list"
    for index, rule in enumerate(rules):
        label = rule.get("id") if isinstance(rule, Mapping) else index
        if not isinstance(rule, Mapping):
            return f"rule {label!r} is not an object"
        if rule.get("verdict", rule.get("effect")) not in (ALLOW, REFUSE):
            return f"rule {label!r} has an unknown verdict"
        for scope_name in ("principal", "action", "resource"):
            problem = _scope_shape_problem(rule.get(scope_name))
            if problem:
                return f"rule {label!r} {scope_name} scope: {problem}"
        conditions = rule.get("conditions") or []
        if not isinstance(conditions, Sequence) or isinstance(conditions, (str, bytes)):
            return f"rule {label!r} conditions must be a list"
        for condition in conditions:
            if not isinstance(condition, Mapping):
                return f"rule {label!r} has a non-object condition"
            operand = condition.get("operand")
            if not isinstance(operand, str) or not operand:
                return f"rule {label!r} has a condition without an operand"
            if condition.get("operator") not in _CONDITION_OPS:
                return (
                    f"rule {label!r} condition on {operand!r} has unknown "
                    f"operator {condition.get('operator')!r}"
                )
    return None


def _known_values(principal: Any, action: Any, context: Any) -> dict:
    """Build the values mapping evaluate_ir resolves operands against,
    minus the per-resource value. Mirrors evaluate_ir's own assembly so
    constant folding cannot drift from evaluation."""
    ctx: dict = dict(context) if isinstance(context, Mapping) else {}
    input_ctx: dict = {}
    if isinstance(ctx.get("input"), Mapping):
        input_ctx.update(ctx["input"])
    nested = ctx.get("context")
    context_values: dict = dict(nested) if isinstance(nested, Mapping) else {
        key: value for key, value in ctx.items() if key not in ("input", "context")
    }
    supplied_principal = principal if principal is not None else input_ctx.get(
        "principal", context_values.get("principal"))
    supplied_action = action if action is not None else input_ctx.get(
        "action", context_values.get("action"))
    for name, value in (("principal", supplied_principal), ("action", supplied_action)):
        if value is not None:
            input_ctx.setdefault(name, value)
            context_values.setdefault(name, value)
    return {
        "principal": supplied_principal,
        "action": supplied_action,
        # Sentinel: any resource-rooted resolution against known inputs
        # must miss, so folding never consumes a per-resource operand.
        "resource": _MISSING,
        "input": input_ctx,
        "context": context_values,
    }, supplied_principal, supplied_action


def _resource_path(operand: str) -> Optional[str]:
    """Map an operand to a candidate attribute path, or None when the
    operand is not a per-resource attribute under the planning bridge
    (see module docstring)."""
    parts = operand.split(".")
    head, rest = parts[0], parts[1:]
    if head == "resource":
        path = ".".join(rest) if rest else "id"
    elif head in ("input", "context"):
        if not rest:
            return None
        if rest[0] == "resource":
            path = ".".join(rest[1:]) if len(rest) > 1 else "id"
        elif rest[0] in ("principal", "action"):
            return None
        else:
            path = ".".join(rest)
    else:
        return None
    if not _PATH_RE.fullmatch(path):
        return None
    return path


def _scalar_ok(value: Any, *, allow_none: bool) -> bool:
    if value is None:
        return allow_none
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    return isinstance(value, str)


def _condition_to_filter(condition: Mapping[str, Any], path: str) -> Optional[dict]:
    """Build the AST comparison for a resource-mapped condition, or None
    when its literal cannot be represented exactly (caller residuals)."""
    operator = condition.get("operator")
    value = condition.get("value")
    ast_op = _OP_MAP.get(operator)
    if ast_op is None:
        return None
    if operator == "in":
        if not isinstance(value, (list, tuple)):
            return None
        if not all(_scalar_ok(v, allow_none=False) for v in value):
            return None
        node: dict = {"op": "in", "field": path, "value": list(value)}
    elif operator == "contains":
        if not _scalar_ok(value, allow_none=False):
            return None
        node = {"op": "contains", "field": path, "value": copy.deepcopy(value)}
    elif operator in ("==", "!="):
        if not _scalar_ok(value, allow_none=True):
            return None
        node = {"op": ast_op, "field": path, "value": copy.deepcopy(value)}
    else:  # ordering comparisons
        if not _scalar_ok(value, allow_none=False):
            return None
        node = {"op": ast_op, "field": path, "value": copy.deepcopy(value)}
    if condition.get("negated"):
        node = _not(node)
    return node


def _resource_scope_constraint(scope: Any, base_type: Optional[str]) -> tuple:
    """(status, ast) for a rule's resource scope against this type:
    ``any`` (no constraint), ``constraint``, ``never`` (cannot match
    resources of this type), or ``unsupported`` (shape was pre-validated,
    so this is defensive)."""
    if scope is None:
        return "any", None
    if isinstance(scope, str):
        if scope in ("any", "*"):
            return "any", None
        return "constraint", {"op": "eq", "field": "id", "value": scope}
    operator = scope.get("operator", "any")
    if operator in ("any", None):
        return "any", None
    if operator == "==":
        value = scope.get("value")
        if not isinstance(value, str):
            return "unsupported", None
        if base_type and "::" in value and value.split("::", 1)[0] != base_type:
            return "never", None
        return "constraint", {"op": "eq", "field": "id", "value": value}
    if operator == "in":
        values = scope.get("value")
        if not isinstance(values, (list, tuple)):
            return "unsupported", None
        kept: list = []
        for value in values:
            if not isinstance(value, str):
                return "unsupported", None
            if base_type and "::" in value and value.split("::", 1)[0] != base_type:
                continue
            if value not in kept:
                kept.append(value)
        if not kept:
            return "never", None
        return "constraint", {"op": "in", "field": "id", "value": kept}
    return "unsupported", None


def plan_resources(policy_ir: Any, principal: Any = None,
                   resource_type: Any = None, action: Any = None,
                   *, context: Any = None) -> PlanResult:
    """Plan "which resources of ``resource_type`` may ``principal``
    perform ``action`` on" over canonical Lokahi IR.

    ``principal``/``action`` are the values ``evaluate_ir`` scopes compare
    against (strings like ``"User::alice"`` / ``"Action::read_meter"``, or
    mappings when conditions read their attributes). ``context`` is the
    optional known request context used to fold conditions that do not
    vary per resource; ``None`` means only principal/action/rooted
    operands fold. Returns an exact plan or a ``requires_evaluation``
    residual -- see the module docstring for the equivalence contract."""
    if resource_type is not None and not isinstance(resource_type, str):
        return _residual(
            "invalid_resource_type",
            f"resource_type must be a string, got {type(resource_type).__name__}",
            None,
        )
    base_type = None
    if isinstance(resource_type, str) and resource_type.strip():
        base_type = resource_type.strip().split("::", 1)[0] or None
    if context is not None and not isinstance(context, Mapping):
        return _residual(
            "invalid_context",
            f"context must be an object, got {type(context).__name__}",
            resource_type,
        )
    problem = _structural_problem(policy_ir)
    if problem is not None:
        return _residual("malformed_ir", problem, resource_type)

    values, supplied_principal, supplied_action = _known_values(
        principal, action, context)
    rules = policy_ir["rules"]

    allow_asts: list = []
    refuse_asts: list = []
    exists_fields: set = set()

    for rule in rules:
        verdict = rule.get("verdict", rule.get("effect"))
        if not _scope_matches(rule.get("principal"), supplied_principal):
            continue
        if not _scope_matches(rule.get("action"), supplied_action):
            continue
        status, scope_ast = _resource_scope_constraint(
            rule.get("resource"), base_type)
        if status == "unsupported":
            return _residual(
                "unsupported_resource_scope",
                f"rule {rule.get('id')!r} resource scope cannot be planned",
                resource_type,
            )
        if status == "never":
            continue

        comparisons: list = []
        rule_fields: set = set()
        if scope_ast is not None:
            comparisons.append(scope_ast)
            rule_fields.add("id")
        dead = False
        for condition in rule.get("conditions") or []:
            folded = _condition_matches(condition, values)
            if folded is not None:
                if not folded:
                    dead = True
                continue
            path = _resource_path(condition["operand"])
            if path is None:
                return _residual(
                    "unmappable_operand",
                    f"rule {rule.get('id')!r} condition operand "
                    f"{condition['operand']!r} is neither known at plan "
                    "time nor a resource attribute",
                    resource_type,
                )
            if condition.get("operator") in _EXTENDED_CONDITION_OPS:
                return _residual(
                    "unsupported_operator",
                    f"rule {rule.get('id')!r} condition on "
                    f"{condition['operand']!r} uses operator "
                    f"{condition.get('operator')!r}, which the planner "
                    "cannot represent exactly",
                    resource_type,
                )
            node = _condition_to_filter(condition, path)
            if node is None:
                return _residual(
                    "unrepresentable_literal",
                    f"rule {rule.get('id')!r} condition on "
                    f"{condition['operand']!r} has a literal the planner "
                    "cannot represent exactly",
                    resource_type,
                )
            comparisons.append(node)
            rule_fields.add(path)
        if dead:
            continue
        exists_fields.update(rule_fields)
        rule_ast = _and(comparisons)
        if verdict == REFUSE:
            refuse_asts.append(rule_ast)
        else:
            allow_asts.append(rule_ast)

    if not allow_asts:
        return PlanResult(
            kind=KIND_DENY_ALL, filter=_false(),
            reason="no_applicable_allow",
            detail="no ALLOW rule can match this principal/action/resource type",
            resource_type=resource_type,
        )
    parts: list = [_or(allow_asts)]
    parts.extend(_not(ast) for ast in refuse_asts)
    parts.extend({"op": "exists", "field": name} for name in sorted(exists_fields))
    plan_filter = _and(parts)
    if _is_op(plan_filter, "true"):
        return PlanResult(
            kind=KIND_ALLOW_ALL, filter=_true(),
            reason="unconditional_allow",
            detail="an ALLOW rule matches unconditionally and no REFUSE rule applies",
            resource_type=resource_type,
        )
    if _is_op(plan_filter, "false"):
        return PlanResult(
            kind=KIND_DENY_ALL, filter=_false(),
            reason="no_applicable_allow",
            detail="the combining rules reduce to never matching",
            resource_type=resource_type,
        )
    return PlanResult(
        kind=KIND_FILTER, filter=plan_filter,
        resource_type=resource_type,
    )


# ----------------------------------------------------------------------
# Plan request parsing (AuthZEN-shaped; used by the HTTP route)
# ----------------------------------------------------------------------

@dataclass
class PlanRequest:
    """A validated plan query: principal, action, resource type, and the
    optional known context. ``subject_id`` echoes the evaluated principal
    for axis-aligned responses (None for mapping principals)."""

    principal: Any
    action: Any
    resource_type: str
    context: dict = _dc_field(default_factory=dict)
    subject_id: Optional[str] = None


def _plan_entity(value: Any, name: str, *, id_required: bool) -> dict:
    if not isinstance(value, Mapping):
        raise PlannerError(f"{name} must be an object")
    unknown = sorted(set(value) - {"type", "id", "properties"})
    if unknown:
        raise PlannerError(f"{name} has unsupported fields: {', '.join(unknown)}")
    if id_required:
        entity_id = value.get("id")
        if not isinstance(entity_id, str) or not entity_id.strip():
            raise PlannerError(f"{name}.id must be a non-empty string")
    if "type" in value and value["type"] is not None:
        if not isinstance(value["type"], str) or not value["type"].strip():
            raise PlannerError(f"{name}.type must be a non-empty string")
    if "properties" in value and value["properties"] is not None:
        if not isinstance(value["properties"], Mapping):
            raise PlannerError(f"{name}.properties must be an object")
    return dict(value)


def parse_plan_request(payload: Any) -> PlanRequest:
    """Validate a plan query and freeze it into a :class:`PlanRequest`.

    Two accepted shapes:

    * AuthZEN-shaped: ``{"subject": {"id": ...}, "action": {"name": ...},
      "resource": {"type": ...}, "context": {...}}`` -- resource ``id``
      is optional (planning is per type) and action ``properties`` are
      validated but not planning inputs (use ``context`` for known
      attributes).
    * Shortcut: ``{"principal": ..., "action": ..., "resource_type": ...,
      "context": {...}}`` mirroring :func:`plan_resources` arguments.
    """
    if not isinstance(payload, Mapping):
        raise PlannerError("request must be an object")
    allowed = {"subject", "action", "resource", "context",
               "principal", "resource_type"}
    unknown = sorted(set(payload) - allowed)
    if unknown:
        raise PlannerError(f"request has unsupported fields: {', '.join(unknown)}")

    context = payload.get("context") or {}
    if not isinstance(context, Mapping):
        raise PlannerError("context must be an object")

    if "subject" in payload or "resource" in payload or (
        "action" in payload and isinstance(payload.get("action"), Mapping)
    ):
        subject = _plan_entity(payload.get("subject"), "subject", id_required=True)
        resource = _plan_entity(payload.get("resource"), "resource", id_required=False)
        action_obj = payload.get("action")
        if not isinstance(action_obj, Mapping):
            raise PlannerError("action must be an object")
        unknown_action = sorted(set(action_obj) - {"name", "properties"})
        if unknown_action:
            raise PlannerError(
                f"action has unsupported fields: {', '.join(unknown_action)}")
        action_name = action_obj.get("name")
        if not isinstance(action_name, str) or not action_name.strip():
            raise PlannerError("action.name must be a non-empty string")
        resource_type = resource.get("type")
        if not isinstance(resource_type, str) or not resource_type.strip():
            raise PlannerError("resource.type must be a non-empty string")
        return PlanRequest(
            principal=subject["id"].strip(),
            action=action_name.strip(),
            resource_type=resource_type.strip(),
            context=dict(context),
            subject_id=subject["id"].strip(),
        )

    principal = payload.get("principal")
    if principal is None or (isinstance(principal, str) and not principal.strip()):
        raise PlannerError("principal must be supplied (or an AuthZEN subject)")
    action = payload.get("action")
    if isinstance(action, Mapping):
        action_name = action.get("name")
        if not isinstance(action_name, str) or not action_name.strip():
            raise PlannerError("action.name must be a non-empty string")
        action_value: Any = action_name.strip()
    elif isinstance(action, str) and action.strip():
        action_value = action.strip()
    else:
        raise PlannerError("action must be supplied (or an AuthZEN action object)")
    resource_type = payload.get("resource_type")
    if not isinstance(resource_type, str) or not resource_type.strip():
        raise PlannerError("resource_type must be a non-empty string")
    subject_id = principal.strip() if isinstance(principal, str) else None
    return PlanRequest(
        principal=principal,
        action=action_value,
        resource_type=resource_type.strip(),
        context=dict(context),
        subject_id=subject_id,
    )
