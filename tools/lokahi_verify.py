# -*- coding: utf-8 -*-
"""Bounded offline policy verification (Cedar validation-triad item 3).

The affordable analog of Cedar's SMT-backed policy verification
(``cedar-policy-symcc``): instead of a solver, enumerate a *finite*
attribute domain exhaustively and check properties over every
assignment. Stdlib only, no solver on the decision path, no new
dependencies. The verdict applies **only** to the declared finite
domain -- it is a proof over that domain, never an approximation of a
larger space:

* If the domain's combination count exceeds ``--max-combinations``
  (default 100_000) verification is *refused* (fail closed, exit 2).
  It never samples, truncates or approximates silently.
* Every property is re-derived independently of the evaluator's
  combining logic: this module computes which permit/forbid rules
  match each assignment itself (mirroring ``evaluate_ir``'s tri-state
  condition semantics, including its fail-closed validation pass)
  and compares that derivation against the decision ``evaluate_ir``
  actually returned. A combiner that lets an ALLOW out while a forbid
  matches, with no permit matching, or past an INDETERMINATE operand
  is caught with the exact assignment as counterexample.

Properties checked on every assignment:

* P1 ``forbid-precedence`` -- no ALLOW while any forbid rule matches.
* P2 ``no-allow-without-match`` -- every ALLOW has >= 1 matching permit.
* P3 ``fail-closed`` -- an INDETERMINATE situation (missing/malformed
  operand in a scope-matching rule, or a malformed rule anywhere) is
  never returned as ALLOW.
* P4 ``invariant`` -- a user-supplied small expression over the
  decision and the assignment (see below), when given.

Policy input is canonical Lokahi rule IR (``lokahi-rule-ir/1``), the
same document ``lokahi_policy_frontends.evaluate_ir`` evaluates.
A rule classified by ``kind`` (``forbid``/``deny``/...) *or* by
``verdict``/``effect`` (``REFUSE``) counts as a forbid, and likewise
for permits, so an IR whose ``kind`` and ``verdict`` disagree is
checked against both readings and fails P1/P3 rather than slipping
through on the favourable one.

Domain document (JSON). Primary form::

    {
      "format": "lokahi-verify-domain/1",
      "attributes": {
        "principal": ["User::alice", "User::bob"],
        "action": ["Action::read_meter"],
        "context.amount": [0, 500, 2000],
        "context.clearance": ["approved", {"__missing__": true}]
      }
    }

Attribute names are the operand paths policies use (``principal``,
``context.amount``, ``input.amount``, ``principal.department``, ...);
a bare name (``amount``) feeds both the ``context`` and ``input``
views. Accepted variants (never guessed beyond these):

* flat: ``{"context.amount": [0, 2000], ...}`` (a bare scalar is a
  one-candidate domain);
* ``"domains"`` / ``"variables"`` in place of ``"attributes"``, and
  per-attribute ``{"values": [...]}`` / ``{"candidates": [...]}`` /
  ``{"enum": [...]}`` wrappers;
* a ``lokahi_schema``-style document: ``namespaces`` (or the top-level
  ``context`` alias) whose attribute specs carry a ``values`` /
  ``candidates`` / ``enum`` list, e.g.
  ``{"namespaces": {"context": {"attributes":
  {"amount": {"type": "number", "values": [0, 2000]}}}}}``.
  ``entity_types`` attributes are *not* mapped to a namespace for you
  (that mapping is ambiguous -- declare them under
  ``namespaces.principal`` / ``namespaces.resource`` instead); a
  candidate-bearing ``entity_types`` block is refused, not guessed.

A candidate of ``{"__missing__": true}`` (or the reserved string
``"__MISSING__"``) means the attribute is *absent* for that
assignment -- this is how missing-operand / INDETERMINATE behaviour
is enumerated. Candidate lists are de-duplicated (order preserved);
non-finite numbers and empty candidate lists are refused.

``principal`` / ``resource`` / ``action`` may be given both as an
identity (``"principal": ["User::alice"]``) and with attributes
(``"principal.department": ["eng"]``): the identity is passed to the
evaluator as a string that also carries the attributes, so an
identity scope and an attribute condition can both match, exactly as
a policy author would expect.

Invariant expressions (P4) are a small, safely-interpreted language
parsed with ``ast`` and evaluated node-by-node (never ``eval``):
comparisons (``== != < <= > >= in``, chained), ``and`` / ``or`` /
``not``, arithmetic on numbers, list literals, and dotted attribute
references resolved against the assignment (``input.amount``,
``context.amount``, ``principal.department``, bare ``amount``;
``input.X`` and ``context.X`` alias each other, and ``input.principal.X``
aliases ``principal.X``, mirroring ``lokahi_schema`` operand
resolution). ``decision`` is the decision string (``"ALLOW"`` /
``"REFUSE"`` / ``"INDETERMINATE"``) and ``allowed`` is
``decision == "ALLOW"``. Two shorthands are recognised:

* ``never allow when <cond>`` -- holds iff not (ALLOW and cond);
* ``allow only when <cond>`` -- holds iff ALLOW implies cond.

Any other expression is a predicate that must hold on every
assignment. An invariant that cannot be evaluated on an assignment
(missing operand, type error) does not hold there: fail closed, as
an ``invariant_indeterminate`` counterexample -- except that the two
shorthands above hold vacuously on non-ALLOW decisions without
evaluating their condition. Unknown attributes, calls, subscripts
and every other construct are refused at compile time, before any
assignment is checked.

CLI::

    python tools/lokahi_verify.py check <policy.json> \\
        --domain <domain.json> [--invariant '<expr>'] [--json]
        [--max-combinations N]

Exit codes (Wave 5A-1 contract): 0 = every property holds over the
whole domain, 1 = at least one counterexample, 2 = inconclusive /
bounded (the combination bound would be exceeded, so no verdict over
the whole domain was established), 3 = usage/infra error (unreadable
input, invalid domain/policy/invariant, argparse errors). With
``--json`` the refusal is also emitted as a JSON report with
``"valid": false`` on stdout.

Report (``lokahi-verify-report/1``): per-property
``checked`` assignment counts and counterexample lists (each entry
carries the exact ``assignment``, the ``decision`` returned, and the
matching rule ids), a decision histogram, and the bound actually
applied. Stdlib only.
"""
from __future__ import annotations

import argparse
import ast
import itertools
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from typing import Any, Callable, Optional

try:
    from lokahi_policy_frontends import ALLOW, INDETERMINATE, REFUSE, evaluate_ir
except Exception:  # noqa: BLE001 - importable when run from tools/ or imported in tests
    import os as _os

    _here = _os.path.dirname(_os.path.abspath(__file__))
    if _here not in sys.path:
        sys.path.insert(0, _here)
    from lokahi_policy_frontends import ALLOW, INDETERMINATE, REFUSE, evaluate_ir

__all__ = [
    "DOMAIN_FORMAT",
    "REPORT_FORMAT",
    "DEFAULT_MAX_COMBINATIONS",
    "PROPERTY_FORBID_PRECEDENCE",
    "PROPERTY_NO_ALLOW_WITHOUT_MATCH",
    "PROPERTY_FAIL_CLOSED",
    "PROPERTY_INVARIANT",
    "MISSING",
    "VerifyError",
    "DomainError",
    "BoundExceededError",
    "InvariantError",
    "InvariantPredicate",
    "normalize_domain",
    "domain_combinations",
    "enumerate_assignments",
    "compile_invariant",
    "verify_policy",
    "verify",
    "main",
]

DOMAIN_FORMAT = "lokahi-verify-domain/1"
REPORT_FORMAT = "lokahi-verify-report/1"
DEFAULT_MAX_COMBINATIONS = 100_000

PROPERTY_FORBID_PRECEDENCE = "forbid-precedence"
PROPERTY_NO_ALLOW_WITHOUT_MATCH = "no-allow-without-match"
PROPERTY_FAIL_CLOSED = "fail-closed"
PROPERTY_INVARIANT = "invariant"

_CONDITION_OPS = frozenset({
    "==", "!=", "in", "contains", "<", "<=", ">", ">=",
    "startswith", "endswith", "str_contains", "matches",
    "count_eq", "count_ne", "count_lt", "count_le", "count_gt", "count_ge",
})
_COUNT_OPS = frozenset({"count_eq", "count_ne", "count_lt", "count_le",
                        "count_gt", "count_ge"})
_FORBID_KINDS = frozenset({"forbid", "deny", "refuse", "forbidden", "fail_closed"})
_PERMIT_KINDS = frozenset({"permit", "allow", "permitted"})
_SPEC_KEYS = frozenset({
    "type", "required", "item_type", "items", "element_type", "fields",
})
_CANDIDATE_KEYS = ("values", "candidates", "enum", "domain")
_ATTR_NAME_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_INVARIANT_NEVER_RE = re.compile(
    r"^\s*never\s+allow\s+when\s+(.+?)\s*$", re.IGNORECASE | re.DOTALL)
_INVARIANT_ONLY_RE = re.compile(
    r"^\s*allow\s+only\s+when\s+(.+?)\s*$", re.IGNORECASE | re.DOTALL)
_MISSING_ATTR_STRING = "__MISSING__"
_MAX_CANDIDATE_DEPTH = 32

#: Sentinel for "attribute absent in this assignment". In JSON reports
#: (and accepted as a candidate on input) it serialises as
#: ``{"__missing__": true}``.
class _MissingSentinel:
    __slots__ = ()

    def __repr__(self) -> str:
        return "<missing>"

    def __bool__(self) -> bool:
        return False


MISSING = _MissingSentinel()


class VerifyError(ValueError):
    """Verification was refused: bad input, never a verdict."""

    code = "verify_error"

    def __init__(self, message: str, code: Optional[str] = None) -> None:
        super().__init__(message)
        if code is not None:
            self.code = code


class DomainError(VerifyError):
    code = "invalid_domain"


class BoundExceededError(VerifyError):
    """The finite domain exceeds the combination bound; fail closed."""

    code = "bound_exceeded"

    def __init__(self, message: str, combinations: int, maximum: int) -> None:
        super().__init__(message)
        self.combinations = combinations
        self.max_combinations = maximum


class InvariantError(VerifyError):
    code = "invalid_invariant"


# ----------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------

def _is_missing_candidate(value: Any) -> bool:
    if value is MISSING:
        return True
    if isinstance(value, str):
        return value == _MISSING_ATTR_STRING
    if isinstance(value, Mapping):
        return set(value.keys()) == {"__missing__"} and value.get("__missing__") is True
    return False


def _copy_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {key: _copy_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_copy_value(item) for item in value]
    return value


def _check_finite(value: Any, label: str, depth: int = 0) -> Optional[str]:
    if depth > _MAX_CANDIDATE_DEPTH:
        return f"{label}: candidate value nested too deeply"
    if isinstance(value, float):
        if not math.isfinite(value):
            return f"{label}: candidate values must be finite numbers"
        return None
    if isinstance(value, Mapping):
        for item in value.values():
            problem = _check_finite(item, label, depth + 1)
            if problem:
                return problem
        return None
    if isinstance(value, (list, tuple)):
        for item in value:
            problem = _check_finite(item, label, depth + 1)
            if problem:
                return problem
        return None
    if value is None or isinstance(value, (str, int, bool)):
        return None
    return f"{label}: unsupported candidate value type {type(value).__name__}"


def _json_safe(value: Any) -> Any:
    """JSON-serialisable rendering of a value (MISSING -> marker object)."""
    if value is MISSING:
        return {"__missing__": True}
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_json_safe(item) for item in sorted(value, key=repr)]
    if isinstance(value, str):
        return str(value)
    if isinstance(value, float) and not math.isfinite(value):
        return repr(value)
    if value is None or isinstance(value, (int, float, bool)):
        return value
    return str(value)


def _dedupe_key(value: Any) -> str:
    if value is MISSING:
        return "\x00missing"
    try:
        return json.dumps(_json_safe(value), sort_keys=True)
    except (TypeError, ValueError):
        return repr(value)


# ----------------------------------------------------------------------
# Domain normalisation
# ----------------------------------------------------------------------

def _sanitize_candidates(raw_values: list, label: str,
                         problems: list[str]) -> Optional[tuple]:
    out: list[Any] = []
    seen: set[str] = set()
    for raw in raw_values:
        if _is_missing_candidate(raw):
            candidate: Any = MISSING
        else:
            problem = _check_finite(raw, label)
            if problem:
                problems.append(problem)
                return None
            candidate = _copy_value(raw)
        key = _dedupe_key(candidate)
        if key in seen:
            continue
        seen.add(key)
        out.append(candidate)
    if not out:
        problems.append(f"{label}: candidate list must not be empty")
        return None
    return tuple(out)


def _candidates_primary(raw: Any, label: str,
                        problems: list[str]) -> Optional[tuple]:
    """Candidates from a primary/flat attribute entry."""
    if isinstance(raw, (list, tuple)):
        return _sanitize_candidates(list(raw), label, problems)
    if isinstance(raw, Mapping):
        for key in _CANDIDATE_KEYS:
            if key in raw:
                values = raw[key]
                if not isinstance(values, (list, tuple)):
                    problems.append(f"{label}: {key!r} must be a list of candidates")
                    return None
                return _sanitize_candidates(list(values), label, problems)
        if set(raw.keys()) & _SPEC_KEYS:
            problems.append(
                f"{label}: attribute spec has no candidate values "
                f"(add one of {', '.join(_CANDIDATE_KEYS)})")
            return None
        return _sanitize_candidates([raw], label, problems)
    return _sanitize_candidates([raw], label, problems)


def _candidates_schema_spec(raw: Any, label: str,
                            problems: list[str]) -> Optional[tuple]:
    """Candidates from a lokahi_schema-style attribute spec (values required)."""
    if isinstance(raw, Mapping):
        for key in _CANDIDATE_KEYS:
            if key in raw:
                values = raw[key]
                if not isinstance(values, (list, tuple)):
                    problems.append(f"{label}: {key!r} must be a list of candidates")
                    return None
                return _sanitize_candidates(list(values), label, problems)
    problems.append(
        f"{label}: schema attribute carries no candidate values "
        f"(add one of {', '.join(_CANDIDATE_KEYS)} to its spec)")
    return None


def _add_attribute(attributes: dict, name: Any, candidates: Optional[tuple],
                   problems: list[str], label_prefix: str = "") -> None:
    if not isinstance(name, str) or not _ATTR_NAME_RE.match(name):
        problems.append(
            f"{label_prefix}attribute name {name!r} is not a dotted "
            f"identifier path")
        return
    if candidates is None:
        return
    if name in attributes:
        problems.append(f"attribute {name!r} is declared more than once")
        return
    attributes[name] = candidates


def _schema_attributes_of(spec: Any, label: str,
                          problems: list[str]) -> dict:
    """Attribute mapping of a schema namespace/entity spec (wrapper optional)."""
    if not isinstance(spec, Mapping):
        problems.append(f"{label} must be an object")
        return {}
    if "attributes" in spec:
        attrs = spec["attributes"]
        if not isinstance(attrs, Mapping):
            problems.append(f"{label}: 'attributes' must be an object")
            return {}
        return dict(attrs)
    return {key: value for key, value in spec.items() if key != "description"}


def _normalize_schema_style(doc: Mapping) -> dict:
    problems: list[str] = []
    attributes: dict = {}

    namespaces = doc.get("namespaces")
    raw_namespaces: dict = {}
    if namespaces is not None:
        if not isinstance(namespaces, Mapping):
            problems.append("'namespaces' must be an object")
        else:
            raw_namespaces = dict(namespaces)
    if "context" in doc:
        if "context" in raw_namespaces:
            problems.append(
                "domain declares context both top-level and under "
                "'namespaces'; keep exactly one")
        else:
            raw_namespaces["context"] = doc["context"]

    for ns_name, ns_spec in raw_namespaces.items():
        if ns_name == "pack":
            # Pack attributes are not request attributes; the evaluator
            # never reads them, so they are not enumerated.
            continue
        if ns_name not in ("principal", "resource", "action", "context", "input"):
            problems.append(f"unknown domain namespace {ns_name!r}")
            continue
        label = f"namespaces.{ns_name}"
        for attr_name, attr_spec in _schema_attributes_of(
                ns_spec, label, problems).items():
            full = attr_name if ns_name == "input" and isinstance(attr_name, str) \
                and attr_name.startswith("input.") else (
                    f"{ns_name}.{attr_name}" if isinstance(attr_name, str) else attr_name)
            candidates = _candidates_schema_spec(attr_spec, full, problems)
            _add_attribute(attributes, full, candidates, problems)

    entity_candidates: list[str] = []
    entity_types = doc.get("entity_types")
    if entity_types is not None:
        if not isinstance(entity_types, Mapping):
            problems.append("'entity_types' must be an object")
        else:
            for type_name, type_spec in entity_types.items():
                entity_problems: list[str] = []
                for attr_name, attr_spec in _schema_attributes_of(
                        type_spec, f"entity_types.{type_name}", entity_problems).items():
                    if isinstance(attr_spec, Mapping) and any(
                            key in attr_spec for key in _CANDIDATE_KEYS):
                        entity_candidates.append(f"{type_name}.{attr_name}")
                problems.extend(entity_problems)
    if entity_candidates:
        problems.append(
            "entity_types attributes carry candidate values "
            f"({', '.join(sorted(entity_candidates))}) but no namespace says "
            "whether they describe principal or resource; declare them under "
            "'namespaces.principal' / 'namespaces.resource' (or use the "
            "primary 'attributes' form) instead of guessing")
    if problems:
        raise DomainError("invalid domain: " + "; ".join(problems))
    return dict(sorted(attributes.items()))


def normalize_domain(domain: Any) -> dict:
    """Normalise any accepted domain document to ``{attribute: candidates}``.

    Candidates are a tuple of JSON values, with the module-level
    ``MISSING`` sentinel for absent attributes. Keys are sorted for
    deterministic enumeration. Raises :class:`DomainError` (fail
    closed) on any malformed, ambiguous or value-less declaration.
    """
    if not isinstance(domain, Mapping):
        raise DomainError(
            f"domain must be a JSON object, got {type(domain).__name__}")
    doc = dict(domain)

    has_attributes = any(
        isinstance(doc.get(key), Mapping)
        for key in ("attributes", "domains", "variables"))
    has_schema = any(
        key in doc for key in ("namespaces", "entity_types", "context"))
    if has_attributes and has_schema:
        raise DomainError(
            "domain mixes the primary 'attributes' form with a "
            "lokahi_schema-style 'namespaces'/'entity_types' form; keep one")

    if has_schema:
        return _normalize_schema_style(doc)

    problems: list[str] = []
    attributes: dict = {}
    if has_attributes:
        for key in ("attributes", "domains", "variables"):
            if isinstance(doc.get(key), Mapping):
                source = doc[key]
                break
        else:  # pragma: no cover - guarded by has_attributes
            source = {}
        for name, raw in source.items():
            candidates = _candidates_primary(raw, str(name), problems)
            _add_attribute(attributes, name, candidates, problems)
    else:
        # Flat form: every key except metadata is an attribute name.
        for name, raw in doc.items():
            if name in ("format", "description", "name"):
                continue
            candidates = _candidates_primary(raw, str(name), problems)
            _add_attribute(attributes, name, candidates, problems)
    if problems:
        raise DomainError("invalid domain: " + "; ".join(problems))
    return dict(sorted(attributes.items()))


def _count_capped(normalized: Mapping, cap: int) -> int:
    """Combination count, stopping as soon as it exceeds ``cap``."""
    total = 1
    for candidates in normalized.values():
        total *= len(candidates)
        if total > cap:
            return total
    return total


def _validate_bound(max_combinations: Any) -> int:
    if isinstance(max_combinations, bool) or not isinstance(max_combinations, int):
        raise VerifyError(
            f"max_combinations must be an integer, got {max_combinations!r}")
    if max_combinations < 1:
        raise VerifyError(
            f"max_combinations must be >= 1, got {max_combinations}")
    return max_combinations


def domain_combinations(normalized: Mapping) -> int:
    """Exact number of assignments in a normalised domain."""
    total = 1
    for candidates in normalized.values():
        total *= len(candidates)
    return total


def enumerate_assignments(normalized: Mapping,
                          max_combinations: int = DEFAULT_MAX_COMBINATIONS):
    """Yield every assignment of a normalised domain, deterministically.

    Each assignment is a dict over *all* domain attributes; an absent
    attribute has the ``MISSING`` sentinel as its value. Raises
    :class:`BoundExceededError` before yielding anything when the
    combination count exceeds ``max_combinations`` -- never silently
    approximates. (This is a generator: the bound check runs on first
    advance, which ``verify_policy`` does explicitly up front.)
    """
    bound = _validate_bound(max_combinations)
    if not isinstance(normalized, Mapping):
        raise DomainError("normalized domain must be a mapping of attribute -> candidates")
    for name, candidates in normalized.items():
        if not isinstance(candidates, (list, tuple)):
            raise DomainError(
                f"attribute {name!r}: pass normalize_domain() output to "
                f"enumerate_assignments (candidates must be a list/tuple, "
                f"got {type(candidates).__name__})")
        if not candidates:
            raise DomainError(f"attribute {name!r}: candidate list must not be empty")
    total = _count_capped(normalized, bound)
    if total > bound:
        raise BoundExceededError(
            f"domain exceeds the verification bound: partial combination "
            f"count {total} already exceeds max_combinations={bound}; "
            f"refusing to enumerate (fail closed, no approximation)",
            combinations=total, maximum=bound)
    keys = list(normalized.keys())
    pools = [list(normalized[key]) for key in keys]
    for combo in itertools.product(*pools) if pools else [()]:
        yield {
            key: (MISSING if value is MISSING else _copy_value(value))
            for key, value in zip(keys, combo)
        }


# ----------------------------------------------------------------------
# Invariant expressions (P4)
# ----------------------------------------------------------------------

_UNKNOWN = object()
_INVARIANT_ALLOWED_NODES = (
    ast.Expression, ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Compare,
    ast.Name, ast.Attribute, ast.Constant, ast.List, ast.Tuple, ast.Load,
    ast.And, ast.Or, ast.Not, ast.USub, ast.UAdd,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod,
    ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE, ast.In, ast.NotIn,
)
_INVARIANT_CONSTANTS = {"true": True, "false": False, "null": None, "none": None}


def _ref_candidates(path: tuple) -> list:
    """Domain attribute names an invariant reference may resolve against."""
    dotted = ".".join(path)
    out: list[str] = []

    def add(item: str) -> None:
        if item not in out:
            out.append(item)

    add(dotted)
    if len(path) >= 2 and path[0] in ("input", "context"):
        rest = ".".join(path[1:])
        add(rest)
        add("context." + rest)
        add("input." + rest)
        if len(path) == 2:
            add(path[1])
    if len(path) == 1:
        add("context." + path[0])
        add("input." + path[0])
    return out


def _path_of(node: ast.AST) -> Optional[tuple]:
    parts: list[str] = []
    current: ast.AST = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return tuple(reversed(parts))
    return None


def _collect_refs(node: ast.AST, refs: list) -> None:
    if isinstance(node, ast.Attribute):
        path = _path_of(node)
        if path is not None:
            refs.append(path)
            return
    if isinstance(node, ast.Name) and node.id not in _INVARIANT_CONSTANTS:
        refs.append((node.id,))
        return
    for child in ast.iter_child_nodes(node):
        _collect_refs(child, refs)


def _parse_invariant_expr(text: str, full_expression: str) -> ast.Expression:
    try:
        tree = ast.parse(text, mode="eval")
    except (SyntaxError, ValueError, MemoryError, RecursionError) as exc:
        raise InvariantError(
            f"invariant {full_expression!r} does not parse: {exc}") from exc
    for node in ast.walk(tree):
        if not isinstance(node, _INVARIANT_ALLOWED_NODES):
            raise InvariantError(
                f"invariant {full_expression!r} uses unsupported construct "
                f"{type(node).__name__}; allowed: comparisons, and/or/not, "
                f"arithmetic on numbers, list literals, dotted references")
        if isinstance(node, ast.Constant):
            value = node.value
            if isinstance(value, float) and not math.isfinite(value):
                raise InvariantError(
                    f"invariant {full_expression!r} uses a non-finite number")
            if value is not None and not isinstance(value, (str, int, float, bool)):
                raise InvariantError(
                    f"invariant {full_expression!r} uses an unsupported "
                    f"literal of type {type(value).__name__}")
    return tree


def _resolve_ref(path: tuple, decision: str, assignment: Mapping) -> Any:
    if path == ("decision",):
        return decision
    if path == ("allowed",):
        return decision == ALLOW
    if path and path[0] in ("decision", "allowed"):
        return _UNKNOWN
    for candidate in _ref_candidates(path):
        if candidate in assignment:
            value = assignment[candidate]
            return _UNKNOWN if value is MISSING else value
    return _UNKNOWN


def _equals(left: Any, right: Any) -> bool:
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    try:
        return bool(left == right)
    except Exception:  # noqa: BLE001 - uncomparable values are simply unequal
        return False


def _truthy(value: Any) -> bool:
    if value is _UNKNOWN:
        return False
    try:
        return bool(value)
    except Exception:  # noqa: BLE001
        return False


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _eval_invariant(node: ast.AST, decision: str, assignment: Mapping) -> Any:
    if isinstance(node, ast.Expression):
        return _eval_invariant(node.body, decision, assignment)
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.Name):
        if node.id in _INVARIANT_CONSTANTS:
            return _INVARIANT_CONSTANTS[node.id]
        return _resolve_ref((node.id,), decision, assignment)
    if isinstance(node, ast.Attribute):
        path = _path_of(node)
        if path is None:
            return _UNKNOWN
        return _resolve_ref(path, decision, assignment)
    if isinstance(node, (ast.List, ast.Tuple)):
        values = []
        for element in node.elts:
            value = _eval_invariant(element, decision, assignment)
            if value is _UNKNOWN:
                return _UNKNOWN
            values.append(value)
        return values
    if isinstance(node, ast.UnaryOp):
        value = _eval_invariant(node.operand, decision, assignment)
        if value is _UNKNOWN:
            return _UNKNOWN
        if isinstance(node.op, ast.Not):
            return not _truthy(value)
        if _is_number(value):
            return -value if isinstance(node.op, ast.USub) else value
        return _UNKNOWN
    if isinstance(node, ast.BoolOp):
        values = [_eval_invariant(item, decision, assignment) for item in node.values]
        if isinstance(node.op, ast.And):
            if any(v is not _UNKNOWN and not _truthy(v) for v in values):
                return False
            if any(v is _UNKNOWN for v in values):
                return _UNKNOWN
            return True
        if any(v is not _UNKNOWN and _truthy(v) for v in values):
            return True
        if any(v is _UNKNOWN for v in values):
            return _UNKNOWN
        return False
    if isinstance(node, ast.BinOp):
        left = _eval_invariant(node.left, decision, assignment)
        right = _eval_invariant(node.right, decision, assignment)
        if left is _UNKNOWN or right is _UNKNOWN:
            return _UNKNOWN
        if not (_is_number(left) and _is_number(right)):
            return _UNKNOWN
        try:
            if isinstance(node.op, ast.Add):
                result = left + right
            elif isinstance(node.op, ast.Sub):
                result = left - right
            elif isinstance(node.op, ast.Mult):
                result = left * right
            elif isinstance(node.op, ast.Div):
                result = left / right
            elif isinstance(node.op, ast.FloorDiv):
                result = left // right
            elif isinstance(node.op, ast.Mod):
                result = left % right
            else:  # pragma: no cover - whitelist enforced at compile time
                return _UNKNOWN
        except (ZeroDivisionError, OverflowError):
            return _UNKNOWN
        if isinstance(result, float) and not math.isfinite(result):
            return _UNKNOWN
        return result
    if isinstance(node, ast.Compare):
        values = [_eval_invariant(node.left, decision, assignment)]
        values.extend(
            _eval_invariant(item, decision, assignment) for item in node.comparators)
        if any(value is _UNKNOWN for value in values):
            return _UNKNOWN
        for index, op in enumerate(node.ops):
            left, right = values[index], values[index + 1]
            if isinstance(op, ast.Eq):
                outcome = _equals(left, right)
            elif isinstance(op, ast.NotEq):
                outcome = not _equals(left, right)
            elif isinstance(op, (ast.In, ast.NotIn)):
                if isinstance(right, str):
                    if not isinstance(left, str):
                        return _UNKNOWN
                    outcome = left in right
                elif isinstance(right, (list, tuple)):
                    outcome = any(_equals(left, item) for item in right)
                else:
                    return _UNKNOWN
                if isinstance(op, ast.NotIn):
                    outcome = not outcome
            else:
                if isinstance(left, bool) != isinstance(right, bool):
                    return _UNKNOWN
                try:
                    if isinstance(op, ast.Lt):
                        outcome = left < right
                    elif isinstance(op, ast.LtE):
                        outcome = left <= right
                    elif isinstance(op, ast.Gt):
                        outcome = left > right
                    else:
                        outcome = left >= right
                except TypeError:
                    return _UNKNOWN
                outcome = bool(outcome)
            if not outcome:
                return False
        return True
    return _UNKNOWN  # pragma: no cover - whitelist enforced at compile time


class InvariantPredicate:
    """A compiled invariant. ``evaluate`` returns True / False / None.

    None means the invariant could not be evaluated on that
    assignment (missing operand or type error) -- callers must treat
    it as *not holding* (fail closed).
    """

    def __init__(self, expression: str, mode: str, tree: ast.Expression,
                 references: tuple) -> None:
        self.expression = expression
        self.mode = mode  # "predicate" | "never_allow" | "allow_only_when"
        self._tree = tree
        self.references = references

    def evaluate(self, decision: str, assignment: Mapping) -> Optional[bool]:
        if self.mode == "never_allow":
            if decision != ALLOW:
                return True
            value = _eval_invariant(self._tree, decision, assignment)
            return None if value is _UNKNOWN else not _truthy(value)
        if self.mode == "allow_only_when":
            if decision != ALLOW:
                return True
            value = _eval_invariant(self._tree, decision, assignment)
            return None if value is _UNKNOWN else _truthy(value)
        value = _eval_invariant(self._tree, decision, assignment)
        return None if value is _UNKNOWN else _truthy(value)

    __call__ = evaluate

    def __repr__(self) -> str:
        return f"InvariantPredicate({self.expression!r}, mode={self.mode!r})"


def compile_invariant(expression: Any,
                      known_attributes: Optional[Sequence[str]] = None
                      ) -> InvariantPredicate:
    """Compile a user invariant expression (see module docstring).

    Raises :class:`InvariantError` on unparseable input, unsupported
    constructs, or -- when ``known_attributes`` (the domain's
    attribute names) is given -- references to attributes the domain
    does not declare.
    """
    if not isinstance(expression, str) or not expression.strip():
        raise InvariantError("invariant expression must be a non-empty string")
    text = expression.strip()
    mode = "predicate"
    match = _INVARIANT_NEVER_RE.match(text)
    if match:
        mode, text = "never_allow", match.group(1)
    else:
        match = _INVARIANT_ONLY_RE.match(text)
        if match:
            mode, text = "allow_only_when", match.group(1)
    tree = _parse_invariant_expr(text, expression)
    refs: list = []
    _collect_refs(tree, refs)
    references = tuple(dict.fromkeys(refs))
    if known_attributes is not None:
        known = set(known_attributes)
        for path in references:
            if path in (("decision",), ("allowed",)):
                continue
            if not any(candidate in known for candidate in _ref_candidates(path)):
                raise InvariantError(
                    f"invariant {expression!r} references unknown attribute "
                    f"{'.'.join(path)!r}; domain declares: "
                    f"{', '.join(sorted(known)) or '(nothing)'}")
    return InvariantPredicate(expression.strip(), mode, tree, references)


# ----------------------------------------------------------------------
# Assignment -> evaluator request (+ mirrored matcher values)
# ----------------------------------------------------------------------

class _EntityStr(str, Mapping):
    """A scope identity string carrying entity attributes.

    ``evaluate_ir`` compares a supplied principal/resource/action
    against scope values as a string, and resolves
    ``principal.department`` by walking a mapping -- a plain string
    cannot do both. This str subclass also behaves as a mapping over
    its attributes, so ``principal == User::"alice"`` scopes and
    ``principal.department`` conditions resolve in the same request.
    """

    def __new__(cls, identity: str, attrs: Mapping):
        obj = super().__new__(cls, identity)
        obj._attrs = dict(attrs)
        return obj

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, str):
            return self._attrs[key]
        return super().__getitem__(key)

    def __contains__(self, key: Any) -> bool:
        # Explicit (str.__contains__ would otherwise win the MRO and
        # turn attribute resolution into a substring test).
        if isinstance(key, str):
            return key in self._attrs
        return False

    def __iter__(self):
        return iter(self._attrs)

    def __len__(self) -> int:
        return str.__len__(self)

    def __bool__(self) -> bool:
        return str.__len__(self) > 0

    __hash__ = str.__hash__  # type: ignore[assignment]


def _set_nested(root: dict, path: Sequence[str], value: Any, label: str) -> None:
    current = root
    for segment in path[:-1]:
        if segment not in current:
            current[segment] = {}
        nxt = current[segment]
        if not isinstance(nxt, dict):
            raise DomainError(
                f"attribute {label!r} conflicts with a scalar value at "
                f"{segment!r} in the same domain")
        current = nxt
    last = path[-1]
    copied = _copy_value(value)
    if last in current and current[last] != copied:
        raise DomainError(
            f"attribute {label!r} assigns conflicting values to the same "
            f"request field")
    current[last] = copied


def _merge_into(root: dict, extra: Mapping, label: str) -> None:
    for key, value in extra.items():
        if isinstance(value, Mapping) and isinstance(root.get(key), dict):
            _merge_into(root[key], value, label)
        else:
            _set_nested(root, (str(key),), value, label)


class _Request:
    __slots__ = ("principal", "action", "resource", "context", "values")

    def __init__(self, principal, action, resource, context, values):
        self.principal = principal
        self.action = action
        self.resource = resource
        self.context = context
        self.values = values


def _supplied(identities: dict, attrs: dict, namespace: str) -> Any:
    has_identity = namespace in identities
    namespace_attrs = attrs.get(namespace) or {}
    if has_identity and namespace_attrs:
        identity = identities[namespace]
        if isinstance(identity, Mapping):
            merged = _copy_value(dict(identity))
            _merge_into(merged, namespace_attrs, namespace)
            return merged
        if isinstance(identity, str):
            return _EntityStr(identity, namespace_attrs)
        raise DomainError(
            f"attribute {namespace!r} has a non-string, non-record identity "
            f"but {namespace}.* attributes are also declared; cannot "
            f"combine them into one request value")
    if has_identity:
        return identities[namespace]
    if namespace_attrs:
        return dict(namespace_attrs)
    return None


def _build_request(assignment: Mapping) -> _Request:
    identities: dict = {}
    attrs: dict = {"principal": {}, "action": {}, "resource": {}}
    context_nested: dict = {}
    input_nested: dict = {}

    for key in sorted(assignment):
        value = assignment[key]
        if value is MISSING:
            continue
        parts = key.split(".")
        head = parts[0]
        if len(parts) == 1 and head in attrs:
            identities[head] = _copy_value(value)
        elif head in attrs and len(parts) > 1:
            _set_nested(attrs[head], parts[1:], value, key)
        elif key == "context":
            if not isinstance(value, Mapping):
                raise DomainError("attribute 'context' must be a record value")
            _merge_into(context_nested, value, key)
        elif key == "input":
            if not isinstance(value, Mapping):
                raise DomainError("attribute 'input' must be a record value")
            _merge_into(input_nested, value, key)
        elif head == "context":
            _set_nested(context_nested, parts[1:], value, key)
        elif head == "input":
            rest = parts[1:]
            if len(rest) == 1 and rest[0] in attrs:
                identities[rest[0]] = _copy_value(value)
            elif len(rest) > 1 and rest[0] in attrs:
                _set_nested(attrs[rest[0]], rest[1:], value, key)
            elif len(rest) == 1 and rest[0] == "context":
                if not isinstance(value, Mapping):
                    raise DomainError("attribute 'input.context' must be a record value")
                _merge_into(context_nested, value, key)
            elif len(rest) > 1 and rest[0] == "context":
                _set_nested(context_nested, rest[1:], value, key)
            else:
                _set_nested(input_nested, rest, value, key)
        elif len(parts) == 1:
            # Bare attribute name: feeds both the context and input views
            # (mirrors lokahi_schema's operand resolution).
            _set_nested(context_nested, parts, value, key)
            _set_nested(input_nested, parts, value, key)
        else:
            # Unrecognised root: treated as a context path, deterministically.
            _set_nested(context_nested, parts, value, key)

    supplied = {
        name: _supplied(identities, attrs, name)
        for name in ("principal", "action", "resource")
    }
    context_for_evaluate = _copy_value(context_nested)
    if input_nested:
        existing_input = context_for_evaluate.get("input")
        if isinstance(existing_input, Mapping):
            merged_input = _copy_value(dict(existing_input))
            _merge_into(merged_input, input_nested, "input")
            context_for_evaluate["input"] = merged_input
        else:
            context_for_evaluate["input"] = _copy_value(input_nested)

    # Mirror evaluate_ir's internal values assembly so the independent
    # matcher resolves operands over exactly what the evaluator sees.
    input_ctx = _copy_value(input_nested)
    context_values = {
        key: value for key, value in context_for_evaluate.items()
        if key not in ("input", "context")
    }
    for name in ("principal", "action", "resource"):
        if supplied[name] is not None:
            input_ctx.setdefault(name, supplied[name])
            context_values.setdefault(name, supplied[name])
    values = {
        "principal": supplied["principal"],
        "action": supplied["action"],
        "resource": supplied["resource"],
        "input": input_ctx,
        "context": context_values,
    }
    return _Request(
        supplied["principal"], supplied["action"], supplied["resource"],
        context_for_evaluate, values)


# ----------------------------------------------------------------------
# Independent rule matching (re-derivation, mirroring evaluate_ir)
# ----------------------------------------------------------------------

def _normalize_supplied(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return re.sub(r'::"([^"]*)"', r"::\1", value.strip())


_SCOPE_OPERATORS = ("any", "==", "in")


def _scope_problem(scope: Any) -> Optional[str]:
    """Return why ``scope`` is malformed, or None when it is a valid scope.

    Mirrors the frontends' fail-closed validation: a malformed scope is not a
    non-match, so a malformed deny/refuse scope must poison the evaluation
    instead of silently making the rule inapplicable.
    """
    if scope is None or isinstance(scope, str):
        return None
    if not isinstance(scope, Mapping):
        return "scope is not an object"
    operator = scope.get("operator", "any")
    if operator is None:
        return None
    if not isinstance(operator, str) or operator not in _SCOPE_OPERATORS:
        return f"unknown scope operator {operator!r}"
    if operator == "in" and not isinstance(scope.get("value"), (list, tuple)):
        return "scope 'in' value is not a list"
    return None


def _scope_matches(scope: Any, supplied: Any) -> bool:
    if scope is None:
        return True
    if isinstance(scope, str):
        return scope in ("any", "*") or (
            supplied is not None and _normalize_supplied(supplied) == scope)
    if not isinstance(scope, Mapping):
        return False
    operator = scope.get("operator", "any")
    if operator in ("any", None):
        return True
    if supplied is None:
        return False
    expected = scope.get("value")
    actual = _normalize_supplied(supplied)
    if operator == "==":
        return actual == expected
    if operator == "in":
        return isinstance(expected, (list, tuple)) and actual in expected
    return False


def _resolve_operand(operand: str, values: Mapping) -> Any:
    parts = operand.split(".")
    head, rest = parts[0], parts[1:]
    if head in ("principal", "action", "resource") and not rest:
        return values.get(head, MISSING)
    bases = {
        "input": values.get("input") or {},
        "context": values.get("context") or {},
        "principal": values.get("principal"),
        "action": values.get("action"),
        "resource": values.get("resource"),
    }
    current = bases.get(head, MISSING)
    if current is MISSING:
        current = values.get(head, MISSING)
    for part in rest:
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return MISSING
    return current


def _condition_matches(condition: Mapping, values: Mapping) -> Optional[bool]:
    """Tri-state: True/False, or None when the condition is indeterminate."""
    operand = condition.get("operand")
    if not isinstance(operand, str) or not operand:
        return None
    actual = _resolve_operand(operand, values)
    if actual is MISSING:
        return None
    operator = condition.get("operator")
    if operator not in _CONDITION_OPS:
        return None
    expected = condition.get("value")
    try:
        if operator == "==":
            result = actual == expected and not (
                isinstance(actual, bool) != isinstance(expected, bool))
        elif operator == "!=":
            result = actual != expected or isinstance(actual, bool) != isinstance(expected, bool)
        elif operator == "in":
            if not isinstance(expected, (list, tuple, dict)):
                return None
            result = actual in expected
        elif operator == "contains":
            result = isinstance(actual, (list, tuple, dict)) and expected in actual
        elif operator in ("str_contains", "startswith", "endswith"):
            if not isinstance(actual, str) or not isinstance(expected, str):
                return None
            if operator == "str_contains":
                result = expected in actual
            elif operator == "startswith":
                result = actual.startswith(expected)
            else:
                result = actual.endswith(expected)
        elif operator == "matches":
            if not isinstance(actual, str) or not isinstance(expected, str):
                return None
            try:
                result = re.search(expected, actual) is not None
            except re.error:
                return None
        elif operator in _COUNT_OPS:
            if not isinstance(actual, (list, tuple, dict, str)):
                return None
            if isinstance(expected, bool) or not isinstance(expected, int):
                return None
            size = len(actual)
            if operator == "count_eq":
                result = size == expected
            elif operator == "count_ne":
                result = size != expected
            elif operator == "count_lt":
                result = size < expected
            elif operator == "count_le":
                result = size <= expected
            elif operator == "count_gt":
                result = size > expected
            else:
                result = size >= expected
        elif operator == "<":
            result = actual < expected
        elif operator == "<=":
            result = actual <= expected
        elif operator == ">":
            result = actual > expected
        else:
            result = actual >= expected
    except TypeError:
        return None
    return (not result) if condition.get("negated") else result


def _rule_id(rule: Any, index: int) -> str:
    if isinstance(rule, Mapping):
        rule_id = rule.get("id")
        if isinstance(rule_id, str) and rule_id:
            return rule_id
    return f"rules[{index}]"


def _classify_rules(rules: Sequence):
    """Precompute per-rule flags: (index, is_permit, is_forbid, poisoned, conditions).

    A rule is a permit if its verdict/effect is ALLOW *or* its kind is
    a permit kind; likewise for forbid -- a kind/verdict disagreement
    therefore counts as both and is caught by P1 rather than trusted.
    ``poisoned`` mirrors evaluate_ir's validation pass: a malformed
    rule anywhere makes the whole evaluation INDETERMINATE.
    """
    classified = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            classified.append((index, False, False, True, []))
            continue
        verdict = rule.get("verdict", rule.get("effect"))
        kind = rule.get("kind")
        kind_word = kind.strip().lower() if isinstance(kind, str) else ""
        is_forbid = verdict == REFUSE or kind_word in _FORBID_KINDS
        is_permit = verdict == ALLOW or kind_word in _PERMIT_KINDS
        poisoned = verdict not in (ALLOW, REFUSE)
        if any(_scope_problem(rule.get(name)) for name in ("principal", "action", "resource")):
            poisoned = True
        raw_conditions = rule.get("conditions")
        if raw_conditions is None:
            conditions: list = []
        elif isinstance(raw_conditions, (str, bytes)) or not isinstance(
                raw_conditions, Sequence):
            classified.append((index, is_permit, is_forbid, True, []))
            continue
        else:
            conditions = list(raw_conditions)
        for condition in conditions:
            if not isinstance(condition, Mapping):
                poisoned = True
                continue
            operand = condition.get("operand")
            if not isinstance(operand, str) or not operand:
                poisoned = True
            operator = condition.get("operator")
            if not isinstance(operator, str) or operator not in _CONDITION_OPS:
                poisoned = True
            if "negated" in condition and not isinstance(condition["negated"], bool):
                poisoned = True
        classified.append((index, is_permit, is_forbid, poisoned, conditions))
    return classified


def _rule_matches(rule: Mapping, conditions: list, supplied: Mapping,
                  values: Mapping) -> Optional[bool]:
    if not (_scope_matches(rule.get("principal"), supplied["principal"])
            and _scope_matches(rule.get("action"), supplied["action"])
            and _scope_matches(rule.get("resource"), supplied["resource"])):
        return False
    for condition in conditions:
        if not isinstance(condition, Mapping):
            return None
        matched = _condition_matches(condition, values)
        if matched is None:
            return None
        if not matched:
            return False
    return True


def _derive_matches(rules: Sequence, classified: list, request: _Request):
    """(poisoned, matching_permit_ids, matching_forbid_ids, indeterminate_ids)."""
    poisoned = False
    permit_ids: list[str] = []
    forbid_ids: list[str] = []
    indeterminate_ids: list[str] = []
    supplied = {
        "principal": request.principal,
        "action": request.action,
        "resource": request.resource,
    }
    for index, is_permit, is_forbid, rule_poisoned, conditions in classified:
        if rule_poisoned:
            poisoned = True
            continue
        rule = rules[index]
        matched = _rule_matches(rule, conditions, supplied, request.values)
        if matched is None:
            indeterminate_ids.append(_rule_id(rule, index))
        elif matched:
            if is_permit:
                permit_ids.append(_rule_id(rule, index))
            if is_forbid:
                forbid_ids.append(_rule_id(rule, index))
    return poisoned, permit_ids, forbid_ids, indeterminate_ids


# ----------------------------------------------------------------------
# Verification
# ----------------------------------------------------------------------

def _normalize_decision(raw: Any) -> str:
    if isinstance(raw, bool):
        return ALLOW if raw else REFUSE
    if isinstance(raw, str):
        word = raw.strip().upper()
        if word in (ALLOW, REFUSE, INDETERMINATE):
            return word
        return word or INDETERMINATE
    return INDETERMINATE


def verify_policy(policy_ir: Any, domain: Any, invariant: Any = None, *,
                  max_combinations: int = DEFAULT_MAX_COMBINATIONS,
                  evaluator: Optional[Callable] = None) -> dict:
    """Exhaustively verify ``policy_ir`` over a finite ``domain``.

    ``domain`` is any accepted domain document (see module
    docstring); ``invariant`` is an optional expression string;
    ``evaluator`` defaults to ``lokahi_policy_frontends.evaluate_ir``
    and is called as ``evaluator(ir, principal=..., action=...,
    resource=..., context=...)`` -- injectable so a *different*
    combiner can be checked against the same independent derivation.
    Returns the ``lokahi-verify-report/1`` dict. Raises
    :class:`VerifyError` subclasses (fail closed) on invalid input
    or when the domain exceeds ``max_combinations``.
    """
    bound = _validate_bound(max_combinations)
    if not isinstance(policy_ir, Mapping):
        raise VerifyError(
            f"policy IR must be a JSON object, got {type(policy_ir).__name__}")
    rules = policy_ir.get("rules")
    if not isinstance(rules, (list, tuple)):
        raise VerifyError(
            "policy IR must carry a 'rules' list (lokahi-rule-ir/1)")
    normalized = normalize_domain(domain)
    # Fail closed up front, before enumerating anything.
    total = _count_capped(normalized, bound)
    if total > bound:
        raise BoundExceededError(
            f"domain exceeds the verification bound: partial combination "
            f"count {total} already exceeds max_combinations={bound}; "
            f"refusing to enumerate (fail closed, no approximation)",
            combinations=total, maximum=bound)
    predicate = (
        compile_invariant(invariant, known_attributes=normalized.keys())
        if invariant is not None else None)
    evaluate = evaluator if evaluator is not None else evaluate_ir
    evaluator_name = getattr(evaluate, "__name__", None) or type(evaluate).__name__

    classified = _classify_rules(rules)
    properties = {
        PROPERTY_FORBID_PRECEDENCE: {
            "checked": 0, "violation_count": 0, "counterexamples": []},
        PROPERTY_NO_ALLOW_WITHOUT_MATCH: {
            "checked": 0, "violation_count": 0, "counterexamples": []},
        PROPERTY_FAIL_CLOSED: {
            "checked": 0, "violation_count": 0, "counterexamples": []},
        PROPERTY_INVARIANT: {
            "checked": 0, "violation_count": 0, "counterexamples": [],
            "expression": predicate.expression if predicate else None,
            "applicable": predicate is not None},
    }
    all_counterexamples: list[dict] = []
    decision_counts: dict[str, int] = {}
    evaluator_errors = 0
    checked = 0

    def record(prop: str, entry: dict) -> None:
        properties[prop]["counterexamples"].append(entry)
        all_counterexamples.append(entry)

    for assignment in enumerate_assignments(normalized, bound):
        checked += 1
        report_assignment = {
            key: _json_safe(value) for key, value in assignment.items()}
        request = _build_request(assignment)
        try:
            raw_decision = evaluate(
                policy_ir,
                principal=request.principal,
                action=request.action,
                resource=request.resource,
                context=request.context)
            decision = _normalize_decision(raw_decision)
        except Exception:  # noqa: BLE001 - an evaluator that raises has not allowed
            decision = INDETERMINATE
            evaluator_errors += 1
        decision_counts[decision] = decision_counts.get(decision, 0) + 1

        poisoned, permit_ids, forbid_ids, indeterminate_ids = _derive_matches(
            rules, classified, request)
        is_allow = decision == ALLOW

        properties[PROPERTY_FORBID_PRECEDENCE]["checked"] += 1
        if is_allow and forbid_ids:
            record(PROPERTY_FORBID_PRECEDENCE, {
                "property": PROPERTY_FORBID_PRECEDENCE,
                "assignment": report_assignment,
                "decision": decision,
                "matching_forbid_rules": list(forbid_ids),
                "matching_permit_rules": list(permit_ids),
                "reason": "ALLOW returned while a forbid rule matches",
            })

        properties[PROPERTY_NO_ALLOW_WITHOUT_MATCH]["checked"] += 1
        if is_allow and not permit_ids:
            record(PROPERTY_NO_ALLOW_WITHOUT_MATCH, {
                "property": PROPERTY_NO_ALLOW_WITHOUT_MATCH,
                "assignment": report_assignment,
                "decision": decision,
                "matching_forbid_rules": list(forbid_ids),
                "matching_permit_rules": list(permit_ids),
                "reason": "ALLOW returned with no matching permit rule",
            })

        properties[PROPERTY_FAIL_CLOSED]["checked"] += 1
        if is_allow and (poisoned or indeterminate_ids):
            if poisoned:
                reason = (
                    "ALLOW returned although a malformed rule makes the "
                    "evaluation INDETERMINATE")
            else:
                reason = (
                    "ALLOW returned although a scope-matching rule has an "
                    "indeterminate (missing/malformed) operand")
            record(PROPERTY_FAIL_CLOSED, {
                "property": PROPERTY_FAIL_CLOSED,
                "assignment": report_assignment,
                "decision": decision,
                "matching_forbid_rules": list(forbid_ids),
                "matching_permit_rules": list(permit_ids),
                "indeterminate_rules": list(indeterminate_ids),
                "malformed_rule": poisoned,
                "reason": reason,
            })

        if predicate is not None:
            properties[PROPERTY_INVARIANT]["checked"] += 1
            outcome = predicate.evaluate(decision, assignment)
            if outcome is not True:
                record(PROPERTY_INVARIANT, {
                    "property": PROPERTY_INVARIANT,
                    "assignment": report_assignment,
                    "decision": decision,
                    "expression": predicate.expression,
                    "reason": (
                        "invariant is indeterminate on this assignment "
                        "(missing or malformed operand); fail closed"
                        if outcome is None else
                        "invariant violated on this assignment"),
                })

    for prop in properties.values():
        prop["violation_count"] = len(prop["counterexamples"])
        prop["passed"] = prop["violation_count"] == 0
    valid = all(prop["passed"] for prop in properties.values())

    return {
        "format": REPORT_FORMAT,
        "valid": valid,
        "passed": valid,
        "bound": {
            "max_combinations": bound,
            "combinations": checked,
            "checked": checked,
        },
        "checked": checked,
        "domain_sizes": {key: len(vals) for key, vals in normalized.items()},
        "invariant": predicate.expression if predicate else None,
        "evaluator": evaluator_name,
        "evaluator_errors": evaluator_errors,
        "decisions": dict(sorted(decision_counts.items())),
        "properties": properties,
        "counterexamples": all_counterexamples,
    }


#: Short alias matching the CLI verb.
verify = verify_policy


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def _load_json_document(path: str, label: str) -> Any:
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError, RecursionError) as exc:
        raise VerifyError(f"cannot load {label} {path!r}: {exc}") from exc


def _positive_int(text: str) -> int:
    try:
        value = int(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"max-combinations must be an integer, got {text!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(
            f"max-combinations must be >= 1, got {value}")
    return value


def _print_report(report: dict, as_json: bool) -> int:
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        verdict = "PASS" if report["valid"] else "FAIL"
        print(f"lokahi-verify: {verdict} "
              f"(checked {report['checked']} assignment(s), "
              f"bound {report['bound']['max_combinations']})")
        for name, prop in report["properties"].items():
            state = "pass" if prop["passed"] else "FAIL"
            print(f"  {name}: {state} (checked {prop['checked']}, "
                  f"violations {prop['violation_count']})")
        for entry in report["counterexamples"]:
            print(f"  counterexample [{entry['property']}] "
                  f"decision={entry['decision']} "
                  f"assignment={json.dumps(entry['assignment'], sort_keys=True)}")
    return 0 if report["valid"] else 1


def _print_error(exc: VerifyError, as_json: bool) -> int:
    if as_json:
        report: dict[str, Any] = {
            "format": REPORT_FORMAT,
            "valid": False,
            "passed": False,
            "error": str(exc),
            "error_code": getattr(exc, "code", "verify_error"),
            "checked": 0,
        }
        if isinstance(exc, BoundExceededError):
            report["bound"] = {
                "max_combinations": exc.max_combinations,
                "combinations": exc.combinations,
            }
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(f"error: {exc}", file=sys.stderr)
    # Bound exceeded is bounded/inconclusive; every other refusal is
    # a usage/infra error in the input the caller supplied.
    return 2 if isinstance(exc, BoundExceededError) else 3


def main(argv: Optional[list[str]] = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - exotic streams keep their encoding
            pass
    parser = argparse.ArgumentParser(
        prog="lokahi_verify",
        description="Bounded offline verification of a Lokahi policy "
                    "(rule IR) over a finite attribute domain: every "
                    "assignment within the bound is enumerated and "
                    "checked; exceeding the bound is refused.")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser(
        "check", aliases=["verify"],
        help="verify a policy IR JSON file over a finite domain JSON file")
    check.add_argument("policy", help="policy IR JSON file (lokahi-rule-ir/1)")
    check.add_argument("--domain", required=True, help="finite domain JSON file")
    check.add_argument(
        "--invariant", default=None,
        help="invariant expression, e.g. \"never allow when "
             "input.amount > 1000\" or \"decision != 'ALLOW' or "
             "input.amount <= 1000\"")
    check.add_argument(
        "--max-combinations", type=_positive_int,
        default=DEFAULT_MAX_COMBINATIONS,
        help=f"refuse domains with more combinations than this "
             f"(default: {DEFAULT_MAX_COMBINATIONS})")
    check.add_argument("--json", dest="json_output", action="store_true",
                       help="print the full verification report as JSON")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc
    try:
        policy_ir = _load_json_document(args.policy, "policy")
        domain = _load_json_document(args.domain, "domain")
        report = verify_policy(
            policy_ir, domain, invariant=args.invariant,
            max_combinations=args.max_combinations)
    except VerifyError as exc:
        return _print_error(exc, args.json_output)
    except Exception as exc:  # noqa: BLE001 - the CLI fails closed, never tracebacks
        return _print_error(
            VerifyError(f"verification refused: {type(exc).__name__}: {exc}"),
            args.json_output)
    return _print_report(report, args.json_output)


if __name__ == "__main__":
    raise SystemExit(main())
