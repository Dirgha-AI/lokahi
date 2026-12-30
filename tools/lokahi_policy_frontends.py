# -*- coding: utf-8 -*-
"""Cedar and Rego subset frontends compiling into canonical Lokahi rule IR.

Integrate-first note (factory POLICY.md): this module is *not* a policy
language or a policy engine. It is a thin, deterministic, pure-Python
compiler for the small, commonly used subsets of Cedar (``permit`` /
``forbid`` with principal/action/resource scopes and ``when`` / ``unless``
conditions) and Rego (``package`` incl. quoted bracket segments,
``default allow = false``/``:=``, ``allow`` / ``deny`` rules with brace or
one-liner bodies, ``deny[msg]`` / ``deny contains msg`` message capture,
dotted and string-bracket ``input[...]`` refs) that existing deployments
already write. Anything outside
those subsets is reported as an error instead of being guessed at, and no
third-party parser dependency is added.

Canonical Lokahi rule IR (``format: "lokahi-rule-ir/1"``) mirrors the rule
shape the manifest diff already uses (``id`` / ``kind`` / ``verdict`` /
``detail``-style fields, see ``lokahi._policy_rules``)::

    {
      "format": "lokahi-rule-ir/1",
      "source_format": "cedar" | "rego",
      "profile": "robot" | "agent",
      "default": "REFUSE",
      "fail_closed": bool,
      "rules": [
        {"id": ..., "kind": "permit" | "forbid" | "allow" | "deny" |
                           "fail_closed",
         "effect": "ALLOW" | "REFUSE", "verdict": "ALLOW" | "REFUSE",
         "principal": {"operator": "any" | "==" | "in", "value": ...},
         "action": {...}, "resource": {...},
         "conditions": [{"operand": ..., "operator": ..., "value": ...,
                         "negated": bool}, ...],
         "source_format": ..., "index": int},
        ...
      ],
      "errors": [{"code": ..., "message": ...}, ...],
      "summary": {"ALLOW": n, "REFUSE": n, "errors": n},
    }

Rules are emitted with REFUSE rules (Cedar ``forbid``, Rego ``deny``)
before ALLOW rules, and :func:`evaluate_ir` re-applies that precedence
regardless of list order: a matching refuse always beats a matching
allow. The default verdict for a request matching no rule is REFUSE.

Fail-closed robot semantics (T-163): in ``profile="robot"`` *any* parse
error, unmapped scope or condition, or otherwise erroring policy discards
every parsed rule and emits a single fail-closed ``REFUSE`` rule. A robot
controller must never skip the broken statement and enforce only the
statements that happened to parse, so robot profiles never return a
partial rule set. In ``profile="agent"`` the successfully parsed rules are
kept, every error is reported in ``errors``, and the caller can see exactly
what was dropped; the default verdict is still REFUSE.

Example::

    ir = parse_cedar_to_ir(
        'permit(principal, action == Action::"read_meter", resource);',
        profile="robot",
    )
    evaluate_ir(ir, principal="User::alice",
                action="Action::read_meter", resource="Meter::M-104")
    # -> "ALLOW"
"""
from __future__ import annotations

import bisect
import copy
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence

__all__ = [
    "IR_FORMAT",
    "PROFILES",
    "ALLOW",
    "REFUSE",
    "INDETERMINATE",
    "PolicyFrontendError",
    "evaluate_ir",
    "evaluate_ir_explain",
    "evaluate_request",
    "capabilities",
    "parse_cedar_to_ir",
    "parse_rego_to_ir",
    # Rego lint (T-166): "undefined is not a denial".
    "LintFinding",
    "LINT_MISSING_DEFAULT",
    "LINT_UNDEFINED_REFERENCE",
    "LINT_DENY_MAY_BE_UNDEFINED",
    "LINT_UNDEFINED_UNDER_NEGATION",
    "lint_rego",
    "lint_rego_source",
]

IR_FORMAT = "lokahi-rule-ir/1"
PROFILES = ("robot", "agent")

ALLOW = "ALLOW"
REFUSE = "REFUSE"
#: ``evaluate_ir`` failed closed on input it could not evaluate (a missing
#: condition operand, a malformed condition or an unknown rule verdict).
#: Distinct from REFUSE (a rule said no): never permission, and never
#: skipped in favour of a later ALLOW rule.
INDETERMINATE = "INDETERMINATE"

_BASE_CONDITION_OPS = frozenset({"==", "!=", "in", "contains", "<", "<=", ">", ">="})
#: Builtin-backed operators with an exact IR mapping (see docs/REGO-COVERAGE.md).
#: ``startswith``/``endswith``/``str_contains``/``matches`` take a string
#: literal; ``count_*`` compare the length of a list, string, record or set
#: against an integer literal.
_EXTENDED_CONDITION_OPS = frozenset({
    "startswith", "endswith", "str_contains", "matches",
    "count_eq", "count_ne", "count_lt", "count_le", "count_gt", "count_ge",
})
_CONDITION_OPS = _BASE_CONDITION_OPS | _EXTENDED_CONDITION_OPS
_COUNT_OPS = {
    "==": "count_eq", "!=": "count_ne", "<": "count_lt",
    "<=": "count_le", ">": "count_gt", ">=": "count_ge",
}
_MAX_HELPER_DEPTH = 8
_MAX_HELPER_ALTERNATIVES = 32

_MISSING = object()
_OPERAND_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# Longest operators first so ``>=`` is not read as ``>`` plus ``=...``.
_COMPARISON_OPS = ("==", "!=", "<=", ">=", "<", ">")
_SCOPES = ("principal", "action", "resource")


class PolicyFrontendError(ValueError):
    """A policy frontend error carrying the errors and the IR it produced.

    The ``parse_*`` functions in the ``robot`` profile emit a fail-closed
    REFUSE IR instead of raising, so robot callers cannot accidentally
    catch-and-skip. This exception exists for callers (mostly ``agent``
    profile tooling) that prefer to turn a non-empty ``errors`` list into
    an exception themselves.
    """

    def __init__(self, message: str, errors: Optional[Sequence[Mapping[str, Any]]] = None,
                 ir: Optional[dict] = None) -> None:
        super().__init__(message)
        self.errors = list(errors or [])
        self.ir = ir


class _Unmapped(Exception):
    """Internal: a construct outside the supported deterministic subset."""


def _error(code: str, message: str) -> dict:
    return {"code": code, "message": message}


def _validate_profile(profile: Any) -> str:
    if profile not in PROFILES:
        raise ValueError(f"profile must be one of {PROFILES}, got {profile!r}")
    return profile


# ----------------------------------------------------------------------
# Lexical helpers (pure Python, string-aware, deterministic)
# ----------------------------------------------------------------------

def _strip_comments(source: str, line_marker: Optional[str],
                      block: bool = False) -> str:
    """Remove comments outside string literals, preserving newlines.

    Both double-quoted strings (with backslash escapes) and backtick raw
    strings (no escapes; Rego `` `...` `` literals may contain quotes)
    are tracked, so a quote inside a raw string cannot open a phantom
    string."""
    out: list[str] = []
    i = 0
    quote: Optional[str] = None
    while i < len(source):
        ch = source[i]
        if quote is not None:
            out.append(ch)
            if quote == '"' and ch == "\\" and i + 1 < len(source):
                out.append(source[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
            out.append(ch)
            i += 1
            continue
        if line_marker and source.startswith(line_marker, i):
            while i < len(source) and source[i] != "\n":
                i += 1
            continue
        if block and source.startswith("/*", i):
            end = source.find("*/", i + 2)
            if end == -1:
                raise _Unmapped("unterminated block comment")
            out.append("\n" * source[i:end].count("\n"))
            i = end + 2
            continue
        out.append(ch)
        i += 1
    if quote is not None:
        raise _Unmapped("unterminated string literal")
    return "".join(out)


def _split_top_level(text: str, separator: str) -> list[str]:
    """Split on ``separator`` outside strings and any bracket nesting."""
    parts: list[str] = []
    depth = 0
    quote: Optional[str] = None
    start = 0
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                raise _Unmapped("unbalanced closing bracket")
        elif depth == 0 and text.startswith(separator, i):
            parts.append(text[start:i])
            i += len(separator)
            start = i
            continue
        i += 1
    if quote is not None:
        raise _Unmapped("unterminated string literal")
    if depth != 0:
        raise _Unmapped("unbalanced brackets")
    parts.append(text[start:])
    return parts


def _contains_top_level(text: str, needle: str) -> bool:
    depth = 0
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(needle, i):
            return True
        i += 1
    return False


def _find_matching(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Index of the bracket matching ``text[start] == open_ch``."""
    depth = 0
    quote: Optional[str] = None
    i = start
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise _Unmapped(f"unterminated {open_ch!r} section")


def _parse_string_literal(token: str) -> str:
    token = token.strip()
    if len(token) < 2 or token[0] != '"' or token[-1] != '"':
        raise _Unmapped(f"expected a string literal, got {token!r}")
    body = token[1:-1]
    out: list[str] = []
    i = 0
    escapes = {'"': '"', "\\": "\\", "n": "\n", "t": "\t", "r": "\r", "/": "/"}
    while i < len(body):
        ch = body[i]
        if ch == "\\":
            if i + 1 >= len(body) or body[i + 1] not in escapes:
                raise _Unmapped(f"unsupported escape in string literal {token!r}")
            out.append(escapes[body[i + 1]])
            i += 2
            continue
        if ch == '"':
            raise _Unmapped(f"unescaped quote in string literal {token!r}")
        out.append(ch)
        i += 1
    return "".join(out)


def _find_top_level_char(text: str, needle: str) -> Optional[int]:
    """Index of ``needle`` outside strings and bracket nesting, else None."""
    depth = 0
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(needle, i):
            return i
        i += 1
    return None


def _parse_raw_string(token: str) -> str:
    token = token.strip()
    if len(token) < 2 or token[0] != "`" or token[-1] != "`":
        raise _Unmapped(f"unterminated raw string literal {token!r}")
    return token[1:-1]


def _parse_literal(token: str, constants: Optional[Mapping[str, Any]] = None) -> Any:
    """Parse a literal: string, raw string, number, boolean, null, list, set or object.

    ``constants`` resolves a bare identifier to a top-level constant value
    (Rego ``x := 1`` then ``input.a == x``). A set literal ``{"a", "b"}`` is
    represented as a canonically ordered list of unique elements so equality
    is order-insensitive and JSON-serialisable; ``{}`` is the empty object.
    """
    token = token.strip()
    if not token:
        raise _Unmapped("empty literal")
    if constants and _IDENT_RE.fullmatch(token) and token in constants:
        return copy.deepcopy(constants[token])
    if token.startswith('"'):
        return _parse_string_literal(token)
    if token.startswith("`"):
        return _parse_raw_string(token)
    if token == "true":
        return True
    if token == "false":
        return False
    if token == "null":
        return None
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_parse_literal(part, constants) for part in _split_top_level(inner, ",")]
    if token.startswith("{") and token.endswith("}"):
        inner = token[1:-1].strip()
        if not inner:
            return {}
        if _contains_top_level(inner, ":"):
            obj: dict[str, Any] = {}
            for part in _split_top_level(inner, ","):
                part = part.strip()
                if not part:
                    continue
                colon = _find_top_level_char(part, ":")
                if colon is None:
                    raise _Unmapped(f"malformed object literal {token!r}")
                key = _parse_literal(part[:colon].strip(), constants)
                if not isinstance(key, str):
                    raise _Unmapped(f"object literal key must be a string, got {part[:colon]!r}")
                obj[key] = _parse_literal(part[colon + 1:].strip(), constants)
            return obj
        items = [_parse_literal(part, constants) for part in _split_top_level(inner, ",")]
        unique: dict[str, Any] = {}
        for item in items:
            unique.setdefault(json.dumps(item, sort_keys=True, separators=(",", ":")), item)
        return [unique[key] for key in sorted(unique)]
    if re.fullmatch(r"-?[0-9]+", token):
        return int(token)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+(?:[eE][-+]?[0-9]+)?", token):
        return float(token)
    raise _Unmapped(f"unsupported literal {token!r}")


def _normalize_entity(raw: str) -> str:
    """Normalize an entity literal: ``User::"alice"`` -> ``User::alice``."""
    text = raw.strip()
    if text.startswith('"'):
        return _parse_string_literal(text)
    text = re.sub(r'::"([^"]*)"', r"::\1", text)
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*(?:::[^:\s]+)?", text):
        raise _Unmapped(f"unsupported entity literal {raw!r}")
    return text


def _parse_scope_value(raw: str) -> Any:
    raw = raw.strip()
    if raw.startswith("[") and raw.endswith("]"):
        inner = raw[1:-1].strip()
        if not inner:
            return []
        return [_normalize_entity(part) for part in _split_top_level(inner, ",")]
    return _normalize_entity(raw)


def _parse_scope(text: str, expected: str) -> dict:
    """Parse one Cedar scope: bare name, ``name == entity``, ``name in [...]``."""
    stripped = text.strip()
    if stripped == expected:
        return {"operator": "any", "value": None}
    match = re.fullmatch(
        rf"{expected}\s*(==|in)\s*(.+)", stripped, flags=re.DOTALL)
    if not match:
        raise _Unmapped(f"unmapped {expected} scope {text!r}")
    operator, raw_value = match.group(1), match.group(2).strip()
    value = _parse_scope_value(raw_value)
    if operator == "in" and not isinstance(value, list):
        raise _Unmapped(f"{expected} 'in' scope needs a list value, got {raw_value!r}")
    if operator == "==" and isinstance(value, list):
        raise _Unmapped(f"{expected} '==' scope cannot take a list value")
    return {"operator": operator, "value": value}


def _find_comparison(text: str) -> Optional[tuple[int, str]]:
    """Locate a top-level comparison operator outside strings/brackets."""
    depth = 0
    in_string = False
    i = 0
    while i < len(text):
        ch = text[i]
        if in_string:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            for op in _COMPARISON_OPS:
                if text.startswith(op, i):
                    return i, op
            if re.match(r"in\b", text[i:]) and (i == 0 or text[i - 1].isspace()):
                return i, "in"
        i += 1
    return None


_REF_SEGMENT_RE = re.compile(
    r"\.([A-Za-z_][A-Za-z0-9_]*)|\[\"((?:[^\"\\]|\\.)*)\"\]")


def _normalize_operand(token: str, aliases: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Canonical dotted operand for ``token``, or None if not a plain ref.

    Accepts dotted refs (``input.user.role``) and mixes them with
    string-literal bracket segments (``input["user"].role``, ``input["a"]``)
    whose unquoted segment is a plain identifier. ``aliases`` maps a
    top-level or body-local name to an operand (``headers := input.headers``
    then ``headers.authorization`` -> ``input.headers.authorization``).
    Anything else (numeric or variable indexes, hyphenated segments, calls)
    returns None so the caller refuses the condition instead of guessing a
    mapping.
    """
    token = token.strip()
    if aliases:
        match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)(.*)$", token, re.DOTALL)
        if match and match.group(1) in aliases:
            base = aliases[match.group(1)]
            rest = match.group(2)
            if rest == "" or rest.startswith(".") or rest.startswith("["):
                token = base + rest
    if _OPERAND_RE.fullmatch(token):
        return token
    match = re.fullmatch(
        r"([A-Za-z_][A-Za-z0-9_]*)"
        r"((?:\.[A-Za-z_][A-Za-z0-9_]*|\[\"(?:[^\"\\]|\\.)*\"\])*)", token)
    if not match or not match.group(2):
        return None
    parts = [match.group(1)]
    for segment in _REF_SEGMENT_RE.finditer(match.group(2)):
        if segment.group(1) is not None:
            parts.append(segment.group(1))
            continue
        try:
            value = _parse_string_literal(f'"{segment.group(2)}"')
        except _Unmapped:
            return None
        if not _IDENT_RE.fullmatch(value):
            return None
        parts.append(value)
    return ".".join(parts)


def _parse_builtin_condition(stripped: str, negated: bool,
                             constants: Optional[Mapping[str, Any]],
                             aliases: Optional[Mapping[str, str]]) -> Optional[dict]:
    """Map a whole-condition builtin call to an IR condition, or None.

    Only builtins with an exact IR operator are mapped: ``startswith``,
    ``endswith``, ``contains`` (string), and ``regex.match``. Anything else
    (``sprintf``, ``object.get``, ``time.*``, ...) returns None and the
    caller refuses the condition.
    """
    match = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\((.*)\)$", stripped, re.DOTALL)
    if not match:
        return None
    name, inner = match.group(1), match.group(2)
    open_at = stripped.find("(")
    if _find_matching(stripped, open_at, "(", ")") != len(stripped) - 1:
        return None
    args = [arg.strip() for arg in _split_top_level(inner, ",")] if inner.strip() else []
    if name in ("startswith", "endswith", "contains"):
        if len(args) != 2:
            raise _Unmapped(f"unmapped condition {stripped!r} ({name}() needs two arguments)")
        operand = _normalize_operand(args[0], aliases)
        if operand is None:
            raise _Unmapped(
                f"unmapped condition {stripped!r} ({name}() first argument must be an operand)")
        value = _parse_literal(args[1], constants)
        if not isinstance(value, str):
            raise _Unmapped(
                f"unmapped condition {stripped!r} ({name}() second argument must be a string literal)")
        operator = "str_contains" if name == "contains" else name
        return {"operand": operand, "operator": operator, "value": value,
                "negated": negated}
    if name == "regex.match":
        if len(args) != 2:
            raise _Unmapped(f"unmapped condition {stripped!r} (regex.match() needs two arguments)")
        pattern = _parse_literal(args[0], constants)
        if not isinstance(pattern, str):
            raise _Unmapped(
                f"unmapped condition {stripped!r} (regex.match() pattern must be a string literal)")
        operand = _normalize_operand(args[1], aliases)
        if operand is None:
            raise _Unmapped(
                f"unmapped condition {stripped!r} (regex.match() value must be an operand)")
        return {"operand": operand, "operator": "matches", "value": pattern,
                "negated": negated}
    return None


def _parse_condition(text: str, negated: bool = False,
                     constants: Optional[Mapping[str, Any]] = None,
                     aliases: Optional[Mapping[str, str]] = None) -> dict:
    """Parse one comparison into a canonical condition, or raise _Unmapped."""
    stripped = text.strip()
    if not stripped:
        raise _Unmapped("empty condition")
    builtin = _parse_builtin_condition(stripped, negated, constants, aliases)
    if builtin is not None:
        return builtin
    found = _find_comparison(stripped)
    if found is None:
        # Bare boolean operand, e.g. `context.admin` or Rego `input.admin`.
        operand = _normalize_operand(stripped, aliases)
        if operand is not None:
            return {"operand": operand, "operator": "==", "value": True,
                    "negated": negated}
        raise _Unmapped(f"unmapped condition {text!r}")
    pos, operator = found
    left = stripped[:pos].strip()
    right = stripped[pos + len(operator):].strip()
    if operator == "in":
        # `operand in [literals]` or `"literal" in operand.list`.
        left_operand = _normalize_operand(left, aliases)
        if left_operand is not None:
            return {"operand": left_operand, "operator": "in",
                    "value": _parse_literal(right, constants), "negated": negated}
        right_operand = _normalize_operand(right, aliases)
        if right_operand is not None:
            return {"operand": right_operand, "operator": "contains",
                    "value": _parse_literal(left, constants), "negated": negated}
        raise _Unmapped(f"unmapped 'in' condition {text!r}")
    count_match = re.fullmatch(r"count\s*\((.*)\)", left, flags=re.DOTALL)
    if count_match:
        operand = _normalize_operand(count_match.group(1), aliases)
        if operand is None:
            raise _Unmapped(
                f"unmapped condition {text!r} (count() argument must be an operand)")
        value = _parse_literal(right, constants)
        if isinstance(value, bool) or not isinstance(value, int):
            raise _Unmapped(
                f"unsupported literal {right!r} for count() comparison")
        return {"operand": operand, "operator": _COUNT_OPS[operator],
                "value": value, "negated": negated}
    left_operand = _normalize_operand(left, aliases)
    if left_operand is not None:
        return {"operand": left_operand, "operator": operator,
                "value": _parse_literal(right, constants), "negated": negated}
    right_operand = _normalize_operand(right, aliases)
    if right_operand is not None:
        flipped = {"<": ">", ">": "<", "<=": ">=", ">=": "<=",
                   "==": "==", "!=": "!="}[operator]
        return {"operand": right_operand, "operator": flipped,
                "value": _parse_literal(left, constants), "negated": negated}
    raise _Unmapped(f"unmapped condition {text!r}")


def _parse_condition_list(text: str) -> list[dict]:
    if _contains_top_level(text, "||"):
        raise _Unmapped("disjunction (||) conditions are outside the supported subset")
    conjuncts = _split_top_level(text, "&&")
    conditions = [_parse_condition(part) for part in conjuncts]
    if not conditions:
        raise _Unmapped("empty condition block")
    return conditions


def _any_scope() -> dict:
    return {"operator": "any", "value": None}


def _make_rule(rule_id: str, kind: str, verdict: str,
               principal: dict, action: dict, resource: dict,
               conditions: list[dict], source_format: str, index: int) -> dict:
    return {
        "id": rule_id,
        "kind": kind,
        "effect": verdict,
        "verdict": verdict,
        "principal": principal,
        "action": action,
        "resource": resource,
        "conditions": conditions,
        "source_format": source_format,
        "index": index,
    }


def _sort_rules(rules: list[dict]) -> list[dict]:
    """REFUSE rules first (stable), so refuse always wins by order too."""
    refusals = [r for r in rules if r["verdict"] == REFUSE]
    allows = [r for r in rules if r["verdict"] != REFUSE]
    return refusals + allows


def _fail_closed_ir(source_format: str, profile: str, errors: list[dict]) -> dict:
    reason = errors[0]["message"] if errors else "policy could not be compiled"
    rule = _make_rule(
        "fail-closed:REFUSE", "fail_closed", REFUSE,
        _any_scope(), _any_scope(), _any_scope(), [], source_format, 0)
    rule["detail"] = {"reason": reason}
    return {
        "format": IR_FORMAT,
        "source_format": source_format,
        "profile": profile,
        "default": REFUSE,
        "fail_closed": True,
        "rules": [rule],
        "errors": errors,
        "summary": {ALLOW: 0, REFUSE: 1, "errors": len(errors)},
    }


def _finalize(source_format: str, profile: str, rules: list[dict],
              errors: list[dict]) -> dict:
    if profile == "robot" and errors:
        # T-163: never skip-on-error. Discard every parsed rule.
        return _fail_closed_ir(source_format, profile, errors)
    ordered = _sort_rules(rules)
    return {
        "format": IR_FORMAT,
        "source_format": source_format,
        "profile": profile,
        "default": REFUSE,
        "fail_closed": False,
        "rules": ordered,
        "errors": errors,
        "summary": {
            ALLOW: sum(1 for r in ordered if r["verdict"] == ALLOW),
            REFUSE: sum(1 for r in ordered if r["verdict"] == REFUSE),
            "errors": len(errors),
        },
    }


def _source_error(source: Any, source_format: str, profile: str) -> Optional[dict]:
    if isinstance(source, str):
        return None
    errors = [_error("invalid_source",
                     f"{source_format} source must be a string, got {type(source).__name__}")]
    return _finalize(source_format, profile, [], errors)


# ----------------------------------------------------------------------
# Cedar subset
# ----------------------------------------------------------------------

def _parse_cedar(source: str) -> tuple[list[dict], list[dict]]:
    text = _strip_comments(source, "//", block=True)
    rules: list[dict] = []
    errors: list[dict] = []
    seen_ids: set[str] = set()
    pos = 0
    index = 0

    def skip_to_next_statement(from_pos: int) -> int:
        match = re.search(r"\b(?:permit|forbid)\b|@", text[from_pos:])
        return from_pos + match.start() if match else len(text)

    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        statement_start = pos
        try:
            annotation_id: Optional[str] = None
            if text[pos] == "@":
                match = re.match(r'@id\s*\(\s*"([^"]*)"\s*\)', text[pos:])
                if not match:
                    raise _Unmapped("unsupported annotation (only @id(\"...\") is mapped)")
                annotation_id = match.group(1)
                pos += match.end()
                while pos < len(text) and text[pos].isspace():
                    pos += 1
            keyword_match = re.match(r"(permit|forbid)\b", text[pos:])
            if not keyword_match:
                raise _Unmapped(
                    f"unexpected text {text[pos:pos + 24]!r} outside a permit/forbid statement")
            kind = keyword_match.group(1)
            pos += keyword_match.end()
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos >= len(text) or text[pos] != "(":
                raise _Unmapped(f"{kind} statement is missing its (principal, action, resource) scope")
            scope_end = _find_matching(text, pos, "(", ")")
            scope_parts = _split_top_level(text[pos + 1:scope_end], ",")
            pos = scope_end + 1
            if len(scope_parts) != 3:
                raise _Unmapped(
                    f"{kind} scope must have principal, action and resource, "
                    f"got {len(scope_parts)} part(s)")
            principal = _parse_scope(scope_parts[0], "principal")
            action = _parse_scope(scope_parts[1], "action")
            resource = _parse_scope(scope_parts[2], "resource")
            conditions: list[dict] = []
            while True:
                while pos < len(text) and text[pos].isspace():
                    pos += 1
                clause = re.match(r"(when|unless)\b", text[pos:])
                if not clause:
                    break
                negated = clause.group(1) == "unless"
                pos += clause.end()
                while pos < len(text) and text[pos].isspace():
                    pos += 1
                if pos >= len(text) or text[pos] != "{":
                    raise _Unmapped(f"{clause.group(1)} clause is missing its {{...}} block")
                block_end = _find_matching(text, pos, "{", "}")
                block_text = text[pos + 1:block_end].strip()
                pos = block_end + 1
                if not block_text:
                    raise _Unmapped(f"empty {clause.group(1)} block")
                for condition in _parse_condition_list(block_text):
                    if negated:
                        condition = {**condition, "negated": True}
                    conditions.append(condition)
            while pos < len(text) and text[pos].isspace():
                pos += 1
            if pos >= len(text) or text[pos] != ";":
                raise _Unmapped(f"{kind} statement is not terminated by ';'")
            pos += 1
            rule_id = f"cedar:{annotation_id}" if annotation_id else f"cedar:{index}"
            if rule_id in seen_ids:
                raise _Unmapped(f"duplicate rule id {rule_id!r}")
            seen_ids.add(rule_id)
            verdict = REFUSE if kind == "forbid" else ALLOW
            rules.append(_make_rule(rule_id, kind, verdict, principal, action,
                                    resource, conditions, "cedar", index))
            index += 1
        except _Unmapped as exc:
            errors.append(_error("cedar_parse_error", str(exc)))
            index += 1
            semi = text.find(";", pos)
            next_pos = skip_to_next_statement(statement_start + 1)
            candidates = [p for p in (semi + 1 if semi != -1 else len(text), next_pos)
                          if p > statement_start]
            pos = min(candidates) if candidates else len(text)
            if semi != -1 and semi + 1 < next_pos:
                pos = semi + 1
    if not rules and not errors:
        errors.append(_error("cedar_parse_error", "no permit/forbid statements found"))
    return rules, errors


def parse_cedar_to_ir(source: str, profile: str = "robot") -> dict:
    """Compile the supported Cedar subset to Lokahi rule IR.

    ``forbid`` rules become REFUSE rules and take precedence over
    ``permit`` (ALLOW) rules. In the ``robot`` profile any error returns a
    fail-closed REFUSE IR with no ALLOW rules (see module docstring).
    """
    _validate_profile(profile)
    invalid = _source_error(source, "cedar", profile)
    if invalid is not None:
        return invalid
    try:
        rules, errors = _parse_cedar(source)
    except Exception as exc:  # a parser bug must still fail closed for robots
        return _finalize("cedar", profile, [],
                         [_error("cedar_parse_error", f"unparseable Cedar policy: {exc}")])
    return _finalize("cedar", profile, rules, errors)


# ----------------------------------------------------------------------
# Rego subset
# ----------------------------------------------------------------------

_REGO_SCOPES = {
    "input.principal": "principal",
    "principal": "principal",
    "input.action": "action",
    "action": "action",
    "input.resource": "resource",
    "resource": "resource",
}


def _rego_scope_from_conditions(conditions: list[dict]) -> tuple[dict, dict, dict]:
    scopes = {name: _any_scope() for name in _SCOPES}
    for condition in conditions:
        name = _REGO_SCOPES.get(condition["operand"])
        if name is None or condition.get("negated"):
            continue
        if condition["operator"] not in ("==", "in"):
            continue
        value = condition["value"]
        if name == "action" and isinstance(value, str):
            value = _normalize_entity(value) if "::" in value else value
        candidate = {"operator": condition["operator"], "value": value}
        existing = scopes[name]
        if existing["operator"] != "any" and existing != candidate:
            raise _Unmapped(f"conflicting {name} conditions cannot be mapped to one scope")
        scopes[name] = candidate
    return scopes["principal"], scopes["action"], scopes["resource"]


_NEVER_MATCHES = object()


def _unexpected(snippet: str) -> str:
    return f"unexpected top-level text '{snippet[:24]}'"


def _string_end(text: str) -> int:
    """Index just past the closing quote of a double-quoted string at 0."""
    i = 1
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == '"':
            return i + 1
        i += 1
    raise _Unmapped("unterminated string literal")


def _template_end(text: str) -> int:
    """Index just past the closing quote of a ``$"..."`` template at 0."""
    if not text.startswith('$"'):
        raise _Unmapped("expected a string template")
    return _string_end(text[1:]) + 1


def _scan_top_level_statement(text: str, start: int) -> int:
    """End index of the top-level statement starting at ``start``.

    A statement ends at a newline, ``;`` or ``}`` at bracket depth 0.
    """
    depth = 0
    quote: Optional[str] = None
    i = start
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                if ch == "}":
                    return i
                raise _Unmapped(f"unbalanced closing bracket {ch!r}")
            depth -= 1
        elif depth == 0 and ch in "\n;":
            return i
        i += 1
    if quote is not None:
        raise _Unmapped("unterminated string literal")
    if depth != 0:
        raise _Unmapped("unbalanced brackets")
    return len(text)


def _split_statements(body: str) -> list[str]:
    """Split a rule body into statements on ``;`` or newline at depth 0."""
    parts: list[str] = []
    depth = 0
    quote: Optional[str] = None
    start = 0
    i = 0
    while i < len(body):
        ch = body[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth < 0:
                raise _Unmapped("unbalanced closing bracket in rule body")
        elif depth == 0 and ch in ";\n":
            parts.append(body[start:i])
            start = i + 1
        i += 1
    if quote is not None:
        raise _Unmapped("unterminated string literal in rule body")
    if depth != 0:
        raise _Unmapped("unbalanced brackets in rule body")
    parts.append(body[start:])
    return [part.strip() for part in parts if part.strip()]


def _parse_function_call(expr: str) -> Optional[tuple[str, list[str]]]:
    """Parse a whole expression that is a plain function call ``f(a, b)``."""
    stripped = expr.strip()
    match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", stripped)
    if not match:
        return None
    open_at = stripped.find("(", match.start())
    try:
        close_at = _find_matching(stripped, open_at, "(", ")")
    except _Unmapped:
        return None
    if close_at != len(stripped) - 1:
        return None
    inner = stripped[open_at + 1:close_at]
    if not inner.strip():
        return match.group(1), []
    args = [arg.strip() for arg in _split_top_level(inner, ",")]
    if any(not arg for arg in args):
        return None
    return match.group(1), args


def _find_top_level_keyword(text: str, keyword: str) -> Optional[int]:
    """Index of ``keyword`` as a whole word outside strings/brackets."""
    depth = 0
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if quote == '"' and ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch == '"' or ch == "`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and text.startswith(keyword, i):
            before = text[i - 1] if i else ""
            after_idx = i + len(keyword)
            after = text[after_idx] if after_idx < len(text) else ""
            if not (before.isalnum() or before == "_") and not (
                    after.isalnum() or after == "_"):
                return i
        i += 1
    return None


def _substitute_params(text: str, bindings: Mapping[str, str]) -> str:
    """Replace function parameters with argument expressions outside strings.

    Tokens after a dot are field names and are never replaced; raw and
    double-quoted strings are copied verbatim.
    """
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in ('"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < len(text):
                c = text[i]
                out.append(c)
                if quote == '"' and c == "\\" and i + 1 < len(text):
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if (ch.isalpha() or ch == "_") and (i == 0 or not (
                text[i - 1].isalnum() or text[i - 1] in "_.")):
            match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
            token = match.group(0)
            if token in bindings:
                out.append(bindings[token])
            else:
                out.append(token)
            i += len(token)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _rewrite_value_function_calls(
        text: str, functions: Mapping[str, list[dict]],
        stack: frozenset[str] = frozenset(), depth: int = 0) -> str:
    """Inline pure ``f(x) := expr`` calls inside an expression."""
    out: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch in ('"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            while i < len(text):
                c = text[i]
                out.append(c)
                if quote == '"' and c == "\\" and i + 1 < len(text):
                    out.append(text[i + 1])
                    i += 2
                    continue
                i += 1
                if c == quote:
                    break
            continue
        if (ch.isalpha() or ch == "_") and (i == 0 or not (
                text[i - 1].isalnum() or text[i - 1] in "_.")):
            match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", text[i:])
            token = match.group(0)
            if token in functions:
                j = i + len(token)
                while j < len(text) and text[j].isspace():
                    j += 1
                if j < len(text) and text[j] == "(":
                    close_at = _find_matching(text, j, "(", ")")
                    inner = text[j + 1:close_at]
                    args = ([] if not inner.strip() else
                            [arg.strip() for arg in _split_top_level(inner, ",")])
                    if not args or all(args):
                        args = [_rewrite_value_function_calls(
                            arg, functions, stack, depth) for arg in args]
                        clauses = functions[token]
                        if (len(clauses) == 1
                                and clauses[0].get("body") is None
                                and clauses[0].get("value") is not None):
                            clause = clauses[0]
                            params = clause["params"]
                            if len(args) != len(params):
                                raise _Unmapped(
                                    f"function {token!r} expects {len(params)} "
                                    f"argument(s), got {len(args)}")
                            if token in stack:
                                raise _Unmapped(f"recursive function {token!r}")
                            if depth >= _MAX_HELPER_DEPTH:
                                raise _Unmapped("function inlining depth exceeded")
                            bindings = {
                                param: arg for param, arg in zip(params, args)
                                if param != "_"}
                            replaced = _substitute_params(
                                clause["value"], bindings)
                            out.append(_rewrite_value_function_calls(
                                replaced, functions, stack | {token}, depth + 1))
                        else:
                            out.append(token + "(" + ", ".join(args) + ")")
                        i = close_at + 1
                        continue
            out.append(token)
            i += len(token)
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _parse_function_tail(text: str) -> str:
    text = text.strip()
    if not text:
        raise _Unmapped("function body is missing")
    if text.startswith("{"):
        close = _find_matching(text, 0, "{", "}")
        if text[close + 1:].strip():
            raise _Unmapped(_unexpected(text))
        return text[1:close]
    return text


def _parse_function_definition(
        name: str, params: list[str], rest: str) -> dict:
    """Parse ``f(x) := expr`` / ``f(x) if { ... }`` into one clause."""
    rest = rest.strip()
    body: Optional[str] = None
    if re.match(r"if\b", rest):
        body = _parse_function_tail(rest[2:].strip())
        value = "true"
    elif rest.startswith("{") and not rest.startswith(":="):
        body = _parse_function_tail(rest)
        value = "true"
    elif rest.startswith(":=") or (
            rest.startswith("=") and not rest.startswith("==")):
        op_len = 2 if rest.startswith(":=") else 1
        rhs = rest[op_len:].strip()
        if not rhs:
            raise _Unmapped("function value is missing")
        if_pos = _find_top_level_keyword(rhs, "if")
        if if_pos is not None:
            value = rhs[:if_pos].strip()
            if not value:
                raise _Unmapped("function value is missing")
            body = _parse_function_tail(rhs[if_pos + 2:].strip())
        else:
            value = rhs
    else:
        raise _Unmapped(_unexpected(f"{name}({', '.join(params)}) {rest}"))
    return {"name": name, "params": params, "value": value, "body": body}


def _parse_rego_body(body: str, head_var: Optional[str],
                     constants: Optional[Mapping[str, Any]] = None,
                     aliases: Optional[Mapping[str, str]] = None,
                     *,
                     allow_message_capture: bool = False,
                     helper_names: Optional[set[str]] = None,
                     decision_names: Optional[set[str]] = None,
                     functions: Optional[Mapping[str, list[dict]]] = None) -> Any:
    """Parse one rule body into conditions (or ``_NEVER_MATCHES``).

    Body-local ``x := <literal>`` and ``x := <operand>`` assignments are
    resolved as constants/aliases for the rest of the body. A bare helper
    or decision name (``_is_release``, ``allow``) becomes a ``ref``
    condition expanded in a later pass; a call to a declared function
    becomes a ``func`` condition inlined in that pass.
    """
    local_constants: dict[str, Any] = dict(constants or {})
    local_aliases: dict[str, str] = dict(aliases or {})
    conditions: list[dict] = []
    saw_true = False
    for statement in _split_statements(body):
        if functions:
            statement = _rewrite_value_function_calls(statement, functions)
        assign = re.fullmatch(
            r"([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*(.+)", statement, flags=re.DOTALL)
        if assign is None:
            assign = re.fullmatch(
                r"([A-Za-z_][A-Za-z0-9_]*)\s*=(?!=)\s*(.+)", statement, flags=re.DOTALL)
        if assign:
            var, raw = assign.group(1), assign.group(2).strip()
            if head_var is not None and var == head_var:
                if allow_message_capture:
                    saw_true = True
                    continue
                _parse_literal(raw, local_constants)
                continue
            try:
                value = _parse_literal(raw, local_constants)
            except _Unmapped:
                value = _MISSING
            if value is not _MISSING:
                local_constants[var] = value
                continue
            operand = _normalize_operand(raw, local_aliases)
            if operand is not None:
                local_aliases[var] = operand
                continue
            count_match = re.fullmatch(r"count\s*\((.*)\)", raw, flags=re.DOTALL)
            if count_match:
                try:
                    inner = _parse_literal(count_match.group(1), local_constants)
                except _Unmapped:
                    inner = _MISSING
                if isinstance(inner, (list, tuple, dict, str)):
                    local_constants[var] = len(inner)
                    continue
            raise _Unmapped(
                f"variable assignment {var!r} is outside the supported Rego subset")
        if statement == "true":
            saw_true = True
            continue
        if statement == "false":
            return _NEVER_MATCHES
        negated = False
        expr = statement
        not_match = re.match(r"not\s+(.+)$", expr, flags=re.DOTALL)
        if not_match:
            negated = True
            expr = not_match.group(1).strip()
        if functions:
            call = _parse_function_call(expr)
            if call is not None and call[0] in functions:
                conditions.append({"func": call[0], "args": call[1],
                                   "negated": negated})
                continue
        if _IDENT_RE.fullmatch(expr):
            if (helper_names and expr in helper_names) or (
                    decision_names and expr in decision_names):
                conditions.append({"ref": expr, "negated": negated})
                continue
        condition = _parse_condition(
            expr, negated=negated, constants=local_constants, aliases=local_aliases)
        operand = condition["operand"]
        if operand == "data" or operand.startswith("data."):
            raise _Unmapped("data.* references are outside the supported Rego subset")
        conditions.append(condition)
    if not conditions and not saw_true:
        raise _Unmapped("allow/deny rule body has no mappable conditions")
    return conditions


def _parse_decision_statement(stmt: str, index: int) -> dict:
    """Parse one ``allow``/``deny`` rule head into its raw parts."""
    match = re.match(r"(allow|deny)\b", stmt)
    if not match:
        raise _Unmapped(_unexpected(stmt))
    kind = match.group(1)
    rest = stmt[match.end():].strip()
    head_var: Optional[str] = None
    explicit: Optional[str] = None
    message_capture = False
    if rest.startswith(":="):
        after = rest[2:].strip()
        token_match = re.match(
            r'^(true|false|[A-Za-z_][A-Za-z0-9_.]*(?:\["(?:[^"\\]|\\.)*"\])*)'
            r"(?=\s|$)(.*)$", after, flags=re.DOTALL)
        if token_match is None:
            raise _Unmapped(_unexpected(stmt))
        value_part, tail = token_match.group(1), token_match.group(2).strip()
        had_if = False
        if re.match(r"if\b", tail):
            had_if = True
            tail = tail[2:].strip()
        if tail and not tail.startswith("{"):
            if not had_if:
                raise _Unmapped(_unexpected(stmt))
            body = tail
        elif tail:
            close = _find_matching(tail, 0, "{", "}")
            if tail[close + 1:].strip():
                raise _Unmapped(_unexpected(stmt))
            body = tail[1:close]
        else:
            body = None
        if value_part == "true":
            return {"kind": kind, "head_var": None,
                    "body": body if body is not None else "true",
                    "explicit": "true", "index": index, "head_variant": None,
                    "message_capture": False}
        if value_part == "false":
            if kind == "allow":
                raise _Unmapped(
                    "'allow = false' heads are outside the supported subset; use deny")
            if body is None:
                return {"kind": kind, "head_var": None, "body": "false",
                        "explicit": "false", "index": index, "head_variant": None,
                        "message_capture": False}
            raise _Unmapped(
                "'deny = ...' heads are outside the supported subset; use deny[drink] if {...}")
        if kind == "deny":
            raise _Unmapped(
                "'deny = ...' heads are outside the supported subset; use deny[drink] if {...}")
        return {"kind": kind, "head_var": None, "body": body, "explicit": None,
                "index": index, "head_variant": value_part, "message_capture": False}
    if rest.startswith("["):
        close = _find_matching(rest, 0, "[", "]")
        var = rest[1:close].strip()
        if not _IDENT_RE.fullmatch(var):
            raise _Unmapped(f"malformed {kind} head capture {rest[:close + 1]!r}")
        if kind == "allow":
            raise _Unmapped("allow with a [value] head is outside the supported subset")
        head_var = var
        rest = rest[close + 1:].strip()
    elif re.match(r"contains\b", rest):
        rest = rest[len("contains"):].strip()
        if kind == "allow":
            raise _Unmapped(
                "'allow contains ...' heads are outside the supported subset; "
                "use allow if {...}")
        if rest.startswith('$"'):
            rest = rest[_template_end(rest):].strip()
            message_capture = True
        elif rest.startswith('"'):
            end = _string_end(rest)
            _parse_string_literal(rest[:end])
            rest = rest[end:].strip()
            message_capture = True
        else:
            ident = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\b", rest)
            if ident is None:
                raise _Unmapped(
                    f"'{kind} contains' with a template or call element is outside the supported subset")
            after = rest[ident.end():].lstrip()
            if after.startswith("("):
                open_at = rest.find("(", ident.end())
                close = _find_matching(rest, open_at, "(", ")")
                rest = rest[close + 1:].strip()
                message_capture = True
            else:
                head_var = ident.group(1)
                rest = rest[ident.end():].strip()
    value_match = re.match(r"(?::=|=)\s*(true|false)\b", rest)
    if value_match:
        explicit = value_match.group(1)
        rest = rest[value_match.end():].strip()
        if kind == "allow" and explicit == "false":
            raise _Unmapped("'allow = false' heads are outside the supported subset; use deny")
        if kind == "deny":
            raise _Unmapped(
                "'deny = ...' heads are outside the supported subset; use deny[drink] if {...}")
    if re.match(r"if\b", rest):
        rest = rest[2:].strip()
    if rest.startswith("{"):
        close = _find_matching(rest, 0, "{", "}")
        if rest[close + 1:].strip():
            raise _Unmapped(_unexpected(stmt))
        body = rest[1:close]
    else:
        if not rest:
            raise _Unmapped(_unexpected(stmt))
        body = rest
    return {"kind": kind, "head_var": head_var, "body": body,
            "explicit": explicit, "index": index, "head_variant": None,
            "message_capture": message_capture}


def _normalize_package_path(raw: str) -> str:
    """Dotted package name for ``a.b["c-d"].e``-style paths.

    Quoted bracket segments are unquoted (``policy["pr-check"]`` becomes
    ``policy.pr-check``); the result is metadata recorded on each rule,
    never matched against, so a segment containing a dot stays readable
    only as detail text.
    """
    parts: list[str] = []
    for segment in re.finditer(
            r"([A-Za-z_][A-Za-z0-9_]*)|\[\"((?:[^\"\\]|\\.)*)\"\]", raw):
        if segment.group(1) is not None:
            parts.append(segment.group(1))
        else:
            parts.append(_parse_string_literal(f'"{segment.group(2)}"'))
    if not parts:
        raise _Unmapped("malformed package declaration")
    return ".".join(parts)


def _resolve_top_level(raw_top: Mapping[str, str]) -> tuple[dict[str, Any], dict[str, str], list[dict]]:
    """Resolve top-level ``name := rhs`` into constants and operand aliases."""
    constants: dict[str, Any] = {}
    aliases: dict[str, str] = {}
    pending = dict(raw_top)
    while pending:
        progressed = False
        for name, raw in list(pending.items()):
            try:
                constants[name] = _parse_literal(raw, constants)
                del pending[name]
                progressed = True
                continue
            except _Unmapped:
                pass
            count_match = re.fullmatch(r"count\s*\((.*)\)", raw, flags=re.DOTALL)
            if count_match:
                try:
                    inner = _parse_literal(count_match.group(1), constants)
                except _Unmapped:
                    inner = _MISSING
                if isinstance(inner, (list, tuple, dict, str)):
                    constants[name] = len(inner)
                    del pending[name]
                    progressed = True
                    continue
            operand = _normalize_operand(raw, aliases)
            if operand is not None:
                aliases[name] = operand
                del pending[name]
                progressed = True
                continue
        if not progressed:
            break
    errors = [_error("rego_parse_error", _unexpected(f"{name} := {raw}"))
              for name, raw in pending.items()]
    return constants, aliases, errors


def _negate_condition(condition: dict) -> dict:
    if "ref" in condition:
        return {"ref": condition["ref"], "negated": not condition.get("negated", False)}
    if "func" in condition:
        return {**condition, "negated": not condition.get("negated", False)}
    return {**condition, "negated": not condition.get("negated", False)}


def _cross(left: list[list[dict]], right: list[list[dict]]) -> list[list[dict]]:
    if not left or not right:
        return []
    return [a + b for a in left for b in right]


def _expand_conditions(conditions: list[dict], helpers: Mapping[str, list[list[dict]]],
                       decision_bodies: Mapping[str, list[list[dict]]],
                       stack: frozenset[str], depth: int, *,
                       functions: Optional[Mapping[str, list[dict]]] = None,
                       constants: Optional[Mapping[str, Any]] = None,
                       aliases: Optional[Mapping[str, str]] = None,
                       helper_names: Optional[set[str]] = None,
                       decision_names: Optional[set[str]] = None) -> list[list[dict]]:
    """Expand helper/decision refs and bounded-inline function calls."""
    if depth > _MAX_HELPER_DEPTH:
        raise _Unmapped("helper rule expansion depth exceeded")
    alternatives: list[list[dict]] = [[]]
    for condition in conditions:
        if "func" in condition:
            name = condition["func"]
            args = condition["args"]
            negated = bool(condition.get("negated"))
            if name in stack:
                raise _Unmapped(f"recursive function {name!r}")
            clauses = (functions or {}).get(name)
            if not clauses:
                raise _Unmapped(f"unknown function {name!r}")
            arities = sorted({len(clause["params"]) for clause in clauses})
            clauses = [clause for clause in clauses
                       if len(clause["params"]) == len(args)]
            if not clauses:
                raise _Unmapped(
                    f"function {name!r} expects {arities[0]} argument(s), "
                    f"got {len(args)}")
            expanded_alts: list[list[dict]] = []
            for clause in clauses:
                params = clause["params"]
                bindings = {param: arg for param, arg in zip(params, args)
                            if param != "_"}
                clause_conditions: list[dict] = []
                if clause.get("body") is not None:
                    body_text = _substitute_params(clause["body"], bindings)
                    parsed = _parse_rego_body(
                        body_text, None, constants, aliases,
                        helper_names=helper_names, decision_names=decision_names,
                        functions=functions)
                    if parsed is _NEVER_MATCHES:
                        continue
                    clause_conditions.extend(parsed)
                value_text = _substitute_params(clause["value"], bindings).strip()
                if value_text == "false":
                    continue
                if value_text != "true":
                    parsed_value = _parse_rego_body(
                        value_text, None, constants, aliases,
                        helper_names=helper_names, decision_names=decision_names,
                        functions=functions)
                    if parsed_value is _NEVER_MATCHES:
                        continue
                    clause_conditions.extend(parsed_value)
                expanded_alts.extend(_expand_conditions(
                    clause_conditions, helpers, decision_bodies, stack | {name},
                    depth + 1, functions=functions, constants=constants,
                    aliases=aliases, helper_names=helper_names,
                    decision_names=decision_names))
            if negated:
                ref_alts: list[list[dict]] = [[]]
                for alt in expanded_alts:
                    neg_alts = _negate_body(
                        alt, helpers, decision_bodies, stack | {name}, depth + 1,
                        functions=functions, constants=constants, aliases=aliases,
                        helper_names=helper_names, decision_names=decision_names)
                    ref_alts = _cross(ref_alts, neg_alts)
            else:
                ref_alts = expanded_alts
            alternatives = _cross(alternatives, ref_alts)
            if len(alternatives) > _MAX_HELPER_ALTERNATIVES:
                raise _Unmapped(
                    "function inlining exceeds the supported rule count")
            continue
        if "ref" not in condition:
            for alt in alternatives:
                alt.append(condition)
            continue
        name = condition["ref"]
        negated = bool(condition.get("negated"))
        if name in stack:
            raise _Unmapped(f"recursive helper rule {name!r}")
        if name in helpers:
            bodies = helpers[name]
        elif name in decision_bodies:
            bodies = decision_bodies[name]
        else:
            raise _Unmapped(f"unknown helper rule {name!r}")
        if negated:
            ref_alts = [[]]
            for body in bodies:
                body_alts = _negate_body(
                    body, helpers, decision_bodies, stack | {name}, depth + 1,
                    functions=functions, constants=constants, aliases=aliases,
                    helper_names=helper_names, decision_names=decision_names)
                ref_alts = _cross(ref_alts, body_alts)
        else:
            ref_alts = []
            for body in bodies:
                ref_alts.extend(_expand_conditions(
                    body, helpers, decision_bodies, stack | {name}, depth + 1,
                    functions=functions, constants=constants, aliases=aliases,
                    helper_names=helper_names, decision_names=decision_names))
        alternatives = _cross(alternatives, ref_alts)
        if len(alternatives) > _MAX_HELPER_ALTERNATIVES:
            raise _Unmapped("helper rule expansion exceeds the supported rule count")
    return alternatives


def _negate_body(body: list[dict], helpers: Mapping[str, list[list[dict]]],
                 decision_bodies: Mapping[str, list[list[dict]]],
                 stack: frozenset[str], depth: int, *,
                 functions: Optional[Mapping[str, list[dict]]] = None,
                 constants: Optional[Mapping[str, Any]] = None,
                 aliases: Optional[Mapping[str, str]] = None,
                 helper_names: Optional[set[str]] = None,
                 decision_names: Optional[set[str]] = None) -> list[list[dict]]:
    """De Morgan negation of a body: not(c1 and c2) = not c1 or not c2."""
    if not body:
        return []
    alternatives: list[list[dict]] = []
    for condition in body:
        alternatives.extend(_expand_conditions(
            [_negate_condition(condition)], helpers, decision_bodies, stack, depth,
            functions=functions, constants=constants, aliases=aliases,
            helper_names=helper_names, decision_names=decision_names))
    return alternatives


def _parse_rego(source: str) -> tuple[list[dict], list[dict]]:
    text = _strip_comments(source, "#")
    errors: list[dict] = []
    package_name: Optional[str] = None
    seen_default_allow = False
    statements: list[str] = []
    pos = 0
    while pos < len(text):
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        try:
            end = _scan_top_level_statement(text, pos)
        except _Unmapped as exc:
            errors.append(_error("rego_parse_error", str(exc)))
            break
        stmt = text[pos:end].strip()
        if end < len(text) and text[end] == "}":
            errors.append(_error("rego_parse_error", _unexpected("}")))
            pos = end + 1
            continue
        pos = end + 1 if end < len(text) else end
        if stmt:
            statements.append(stmt)

    raw_top: dict[str, str] = {}
    helper_raw: dict[str, list[str]] = {}
    function_raw: dict[str, list[dict]] = {}
    decision_raw: list[dict] = []
    index = 0
    for stmt in statements:
        try:
            if re.match(r"package\b", stmt):
                match = re.fullmatch(
                    r"package\s+([A-Za-z_][A-Za-z0-9_]*"
                    r"(?:\.[A-Za-z_][A-Za-z0-9_]*|\[\"(?:[^\"\\]|\\.)*\"\])*)", stmt)
                if not match:
                    raise _Unmapped("malformed package declaration")
                if package_name is not None:
                    raise _Unmapped("duplicate package declaration")
                if (decision_raw or helper_raw or function_raw or raw_top
                        or seen_default_allow):
                    raise _Unmapped("package declaration must precede the rules")
                try:
                    package_name = _normalize_package_path(match.group(1))
                except _Unmapped:
                    raise _Unmapped("malformed package declaration") from None
                continue
            if re.match(r"import\b", stmt):
                if not re.fullmatch(
                        r"import\s+\S+(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?", stmt):
                    raise _Unmapped(f"malformed import {stmt!r}")
                continue
            if re.match(r"default\b", stmt):
                match = re.fullmatch(
                    r"default\s+(allow|deny)\s*(?::=|=)\s*(true|false)", stmt)
                if not match:
                    raise _Unmapped(f"unsupported default statement {stmt!r}")
                if match.group(1) != "allow" or match.group(2) != "false":
                    raise _Unmapped(
                        "only 'default allow = false' is supported (fail-closed default)")
                if seen_default_allow:
                    raise _Unmapped("duplicate default allow statement")
                seen_default_allow = True
                continue
            if re.match(r"(allow|deny)\b", stmt):
                decision_raw.append(_parse_decision_statement(stmt, index))
                index += 1
                continue
            function_match = re.match(
                r"([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)\s*(.*)$",
                stmt, flags=re.DOTALL)
            if function_match:
                name = function_match.group(1)
                raw_params = function_match.group(2).strip()
                params = ([] if not raw_params else
                          [param.strip() for param in _split_top_level(raw_params, ",")])
                if any(not _IDENT_RE.fullmatch(param) for param in params):
                    raise _Unmapped(_unexpected(stmt))
                if len(set(params)) != len(params):
                    raise _Unmapped(f"duplicate parameter in function {name!r}")
                clause = _parse_function_definition(
                    name, params, function_match.group(3))
                function_raw.setdefault(name, []).append(clause)
                continue
            helper_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s+if\b", stmt)
            if helper_match:
                name = helper_match.group(1)
                rest = stmt[helper_match.end():].strip()
                if rest.startswith("{"):
                    close = _find_matching(rest, 0, "{", "}")
                    if rest[close + 1:].strip():
                        raise _Unmapped(_unexpected(stmt))
                    body = rest[1:close]
                else:
                    if not rest:
                        raise _Unmapped(_unexpected(stmt))
                    body = rest
                helper_raw.setdefault(name, []).append(body)
                continue
            helper_assign = re.match(
                r"([A-Za-z_][A-Za-z0-9_]*)\s*(?::=|=)(?!=)\s*(.+)$", stmt,
                flags=re.DOTALL)
            if helper_assign:
                name, rhs = helper_assign.group(1), helper_assign.group(2).strip()
                helper_if = re.fullmatch(r"(true|false)\s+if\s+(.+)", rhs, flags=re.DOTALL)
                if helper_if:
                    rest = helper_if.group(2).strip()
                    if rest.startswith("{"):
                        close = _find_matching(rest, 0, "{", "}")
                        if rest[close + 1:].strip():
                            raise _Unmapped(_unexpected(stmt))
                        body = rest[1:close]
                    else:
                        body = rest
                    if helper_if.group(1) == "true":
                        helper_raw.setdefault(name, []).append(body)
                    continue
                raw_top[name] = rhs
                continue
            raise _Unmapped(_unexpected(stmt))
        except _Unmapped as exc:
            errors.append(_error("rego_parse_error", str(exc)))
            index += 1

    constants, aliases, resolve_errors = _resolve_top_level(raw_top)
    errors.extend(resolve_errors)
    helper_names = set(helper_raw)
    decision_names = {"allow", "deny"} if decision_raw else set()
    helpers: dict[str, list[list[dict]]] = {}
    for name, bodies in helper_raw.items():
        parsed_bodies: list[list[dict]] = []
        for body in bodies:
            try:
                parsed = _parse_rego_body(
                    body, None, constants, aliases,
                    helper_names=helper_names, decision_names=decision_names,
                    functions=function_raw)
            except _Unmapped as exc:
                errors.append(_error("rego_parse_error", str(exc)))
                continue
            if parsed is _NEVER_MATCHES:
                continue
            parsed_bodies.append(parsed)
        helpers[name] = parsed_bodies

    decision_bodies: dict[str, list[list[dict]]] = {"allow": [], "deny": []}
    parsed_decisions: list[dict] = []
    for raw in decision_raw:
        try:
            if raw.get("head_variant") is not None:
                operand = _normalize_operand(raw["head_variant"], aliases)
                if operand is None:
                    raise _Unmapped(_unexpected(f"{raw['kind']} := {raw['head_variant']}"))
                conditions = [{"operand": operand, "operator": "==", "value": True,
                               "negated": False}]
                if raw.get("body") is not None:
                    body_conditions = _parse_rego_body(
                        raw["body"], None, constants, aliases,
                        helper_names=helper_names, decision_names=decision_names,
                        functions=function_raw)
                    if body_conditions is _NEVER_MATCHES:
                        continue
                    conditions = body_conditions + conditions
            else:
                conditions = _parse_rego_body(
                    raw["body"], raw["head_var"], constants, aliases,
                    allow_message_capture=(raw["kind"] == "deny"),
                    helper_names=helper_names, decision_names=decision_names,
                    functions=function_raw)
                if conditions is _NEVER_MATCHES:
                    continue
            parsed_decisions.append({**raw, "conditions": conditions})
            decision_bodies[raw["kind"]].append(conditions)
        except _Unmapped as exc:
            errors.append(_error("rego_parse_error", str(exc)))

    rules: list[dict] = []
    for raw in parsed_decisions:
        kind = raw["kind"]
        verdict = REFUSE if kind == "deny" else ALLOW
        try:
            alternatives = _expand_conditions(
                raw["conditions"], helpers, decision_bodies, frozenset(), 0,
                functions=function_raw, constants=constants, aliases=aliases,
                helper_names=helper_names, decision_names=decision_names)
        except _Unmapped as exc:
            errors.append(_error("rego_parse_error", str(exc)))
            continue
        if not alternatives:
            continue
        for alt_index, conditions in enumerate(alternatives):
            try:
                principal, action, resource = _rego_scope_from_conditions(conditions)
            except _Unmapped as exc:
                errors.append(_error("rego_parse_error", str(exc)))
                continue
            rule_id = (f"rego:{raw['index']}" if len(alternatives) == 1
                       else f"rego:{raw['index']}.{alt_index}")
            rule = _make_rule(rule_id, kind, verdict, principal, action, resource,
                              conditions, "rego", raw["index"])
            if package_name is not None:
                rule["detail"] = {"package": package_name}
            rules.append(rule)
    if package_name is None:
        errors.append(_error("rego_parse_error", "missing package declaration"))
    if not rules and not errors:
        errors.append(_error("rego_parse_error", "no allow/deny rules found"))
    return rules, errors


def parse_rego_to_ir(source: str, profile: str = "robot") -> dict:
    """Compile the supported Rego subset to Lokahi rule IR.

    ``deny`` rules become REFUSE rules and take precedence over ``allow``
    rules. In the ``robot`` profile any error returns a fail-closed REFUSE
    IR with no ALLOW rules (see module docstring). Coverage of the wider
    Rego language (OPA's corpus) is measured by
    ``tools/measure_rego_coverage.py`` -- see ``docs/REGO-COVERAGE.md``.
    """
    _validate_profile(profile)
    invalid = _source_error(source, "rego", profile)
    if invalid is not None:
        return invalid
    try:
        rules, errors = _parse_rego(source)
    except Exception as exc:  # a parser bug must still fail closed for robots
        return _finalize("rego", profile, [],
                         [_error("rego_parse_error", f"unparseable Rego policy: {exc}")])
    return _finalize("rego", profile, rules, errors)


# ----------------------------------------------------------------------
# Rego lint (T-166): "undefined is not a denial"
# ----------------------------------------------------------------------
#
# In OPA a reference to a missing field does not make the enclosing
# expression ``false`` -- it makes it *undefined*, and undefined is not a
# denial: a caller checking ``allow == false`` never sees it, a ``deny``
# rule whose body goes undefined simply never denies, and ``not <ref>``
# *succeeds* when ``<ref>`` is undefined. Lokahi's fail-closed (robot)
# profile treats that outcome as REFUSE (see :func:`parse_rego_to_ir`
# and ``lokahi.outcome_for_verdict``: an indeterminate/REFUSED outcome,
# never a quiet ALLOW), but raw Rego read by other callers has no such
# safety net, so the trap is worth naming at authoring time.
#
# :func:`lint_rego` is a small, deterministic, stdlib-only textual lint
# over Rego source. It is deliberately a lint, not a verifier: it tracks
# rule heads, ``default`` statements, simple ``:=``/``some`` bindings and
# ``object.get(...)`` guards, and warns about constructs whose meaning
# changes when a field is absent:
#
# * LOK001 ``missing-default`` -- an ``allow`` head with no
#   ``default allow = ...``: when no allow body succeeds, ``allow`` is
#   undefined rather than ``false``.
# * LOK002 ``undefined-reference`` -- an allow/other rule body referencing
#   something that may be missing (a bare ref such as ``input.admin``, a
#   nested ref such as ``input.user.role``, a ``data.*`` or indexed ref,
#   or a variable never bound in the body): the body goes undefined and
#   the rule silently does not fire.
# * LOK003 ``deny-may-be-undefined`` -- the same may-be-missing references
#   (plus ``!=`` comparisons) inside a ``deny`` rule: the denial itself
#   silently disappears and the request falls through to allow/default.
# * LOK004 ``undefined-under-negation`` -- ``not <ref>`` where ``<ref>``
#   may be missing: negation succeeds on undefined, so a missing field is
#   treated as if the condition were satisfied.
#
# Plain ``input.field == literal`` comparisons are the supported subset's
# normal form -- in the compiled IR a missing operand is simply a
# non-match and the default REFUSE governs -- so they are not flagged.
# References bound through ``object.get(input, "field", default)`` are
# defined even when the field is absent and are likewise not flagged.
# Known limits: this is a heuristic over the source text (``else``
# chains and comprehensions are analysed as flat bodies), so treat a
# finding as "check this reference", and a clean result as "no trap of
# these shapes", not as a proof of totality.

LINT_MISSING_DEFAULT = "LOK001"
LINT_UNDEFINED_REFERENCE = "LOK002"
LINT_DENY_MAY_BE_UNDEFINED = "LOK003"
LINT_UNDEFINED_UNDER_NEGATION = "LOK004"

_LINT_NAMES = {
    LINT_MISSING_DEFAULT: "missing-default",
    LINT_UNDEFINED_REFERENCE: "undefined-reference",
    LINT_DENY_MAY_BE_UNDEFINED: "deny-may-be-undefined",
    LINT_UNDEFINED_UNDER_NEGATION: "undefined-under-negation",
}

_LINT_UNDEFINED_NOTE = (
    "under OPA this is undefined, and undefined is not a denial "
    "(it is not `false`); Lokahi's fail-closed profile turns it into REFUSE"
)

_LINT_KEYWORDS = frozenset({
    "true", "false", "null", "not", "if", "else", "in", "some", "every",
    "with", "as", "contains", "import", "package", "default", "and", "or",
})

_REGO_LINT_HEAD_RE = re.compile(
    r"(?m)^[ \t]*(allow|deny)\b[ \t]*(?:\[([^\]]*)\])?[^\n{]*?(?:\bif\b[ \t]*)?\{")
_REGO_LINT_HEAD_LINE_RE = re.compile(r"(?m)^[ \t]*(allow|deny)\b[^\n{]*$")
_REGO_LINT_DEFAULT_RE = re.compile(
    r"(?m)^[ \t]*default[ \t]+(allow|deny)\b[ \t]*(?::=|=)")
_REGO_LINT_ASSIGN_RE = re.compile(
    r"([A-Za-z_][A-Za-z0-9_]*)[ \t]*(:=|=(?!=))[ \t]*(.+)$", flags=re.DOTALL)
_REGO_LINT_OBJECT_GET_RE = re.compile(r"object\s*\.\s*get\s*\(")
_REGO_LINT_DOTTED_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
_REGO_LINT_BRACKET_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*(?:\[[^\]]*\])+")
_REGO_LINT_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_.])[A-Za-z_][A-Za-z0-9_]*(?![A-Za-z0-9_(])")


@dataclass(frozen=True)
class LintFinding:
    """One :func:`lint_rego` warning: a stable rule id, a 1-based line
    (and column), and a message explaining the undefined trap."""

    rule_id: str
    line: int
    message: str
    name: str = ""
    column: int = 1
    severity: str = "warning"
    suggestion: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "name": self.name,
            "line": self.line,
            "column": self.column,
            "severity": self.severity,
            "message": self.message,
            "suggestion": self.suggestion,
        }


def _lint_finding(rule_id: str, line: int, column: int,
                  message: str, suggestion: str) -> LintFinding:
    return LintFinding(
        rule_id=rule_id, line=line, column=column, severity="warning",
        name=_LINT_NAMES.get(rule_id, ""), message=message,
        suggestion=suggestion)


def _lint_blank_strings(text: str) -> str:
    """Blank string-literal characters (same length/offsets, newlines kept)."""
    out: list[str] = []
    quote: Optional[str] = None
    i = 0
    while i < len(text):
        ch = text[i]
        if quote is not None:
            if ch == "\n":
                out.append(ch)
            elif quote == '"' and ch == "\\" and i + 1 < len(text):
                out.append(" ")
                i += 1
                out.append("\n" if text[i] == "\n" else " ")
            elif ch == quote:
                quote = None
                out.append(" ")
            else:
                out.append(" ")
            i += 1
            continue
        if ch in ('"', "`"):
            quote = ch
            out.append(" ")
            i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _lint_line_starts(text: str) -> list[int]:
    starts = [0]
    for match in re.finditer("\n", text):
        starts.append(match.end())
    return starts


def _lint_line_col(line_starts: Sequence[int], offset: int) -> tuple[int, int]:
    index = bisect.bisect_right(line_starts, offset) - 1
    if index < 0:
        index = 0
    return index + 1, offset - line_starts[index] + 1


def _lint_blank_object_get(expr: str) -> str:
    """Blank ``object.get(...)`` calls (same length): their arguments are
    guarded by the get's own default, so they cannot go undefined here."""
    chars = list(expr)
    for match in _REGO_LINT_OBJECT_GET_RE.finditer(expr):
        paren_at = expr.find("(", match.start())
        if paren_at == -1:
            continue
        try:
            end = _find_matching(expr, paren_at, "(", ")")
        except _Unmapped:
            end = len(expr) - 1
        for pos in range(match.start(), end + 1):
            if chars[pos] != "\n":
                chars[pos] = " "
    return "".join(chars)


def _lint_statement_refs(expr: str, kind: str, bound: set, safe: set,
                         negated: bool) -> list[tuple[str, str, int]]:
    """May-be-undefined references in one (string-blanked) expression.

    Returns deduplicated ``(rule_id, reference, offset)`` triples, where
    ``offset`` is relative to ``expr``.
    """
    work = _lint_blank_object_get(expr)
    if negated:
        rule_id = LINT_UNDEFINED_UNDER_NEGATION
    elif kind == "deny":
        rule_id = LINT_DENY_MAY_BE_UNDEFINED
    else:
        rule_id = LINT_UNDEFINED_REFERENCE
    found: dict[tuple[str, str], int] = {}

    def add(ref: str, offset: int) -> None:
        key = (rule_id, ref)
        if key not in found:
            found[key] = offset

    bare = work.strip()
    deny_neq = kind == "deny" and "!=" in work

    bracket_root_spans: list[tuple[int, int]] = []
    for match in _REGO_LINT_BRACKET_RE.finditer(work):
        ref = match.group(0)
        root = re.match(r"[A-Za-z_][A-Za-z0-9_]*", ref).group(0)  # type: ignore[union-attr]
        bracket_root_spans.append((match.start(), match.start() + len(root)))
        if root not in safe:
            add(ref[:80], match.start())

    dotted_root_spans: list[tuple[int, int]] = []
    for match in _REGO_LINT_DOTTED_RE.finditer(work):
        ref = match.group(0)
        root = ref.split(".", 1)[0]
        dotted_root_spans.append((match.start(), match.start() + len(root)))
        if work[match.end():match.end() + 1] == "(":
            continue  # a builtin call such as glob.match(...): args are refs
        if any(start == match.start() for start, _ in bracket_root_spans):
            continue  # the bracket reference above already reports this path
        if root in safe:
            continue
        segments = ref.count(".") + 1
        if (negated or root == "data" or segments >= 3 or bare == ref
                or deny_neq or root in bound):
            # ``root in bound``: an attribute of a variable bound from the
            # request may itself be absent (``cfg.threshold``), which is
            # undefined in exactly the same way.
            add(ref, match.start())

    for match in _REGO_LINT_TOKEN_RE.finditer(work):
        token = match.group(0)
        if token in _LINT_KEYWORDS or token == "_":
            continue  # "_" is Rego's anonymous wildcard, not a field
        if any(start <= match.start() < end
               for start, end in bracket_root_spans + dotted_root_spans):
            continue  # root of a dotted/bracket reference, handled above
        if token in safe:
            continue
        if token in bound:
            if negated and token not in safe:
                add(token, match.start())
            continue
        add(token, match.start())

    return [(rid, ref, offset) for (rid, ref), offset in found.items()]


def _lint_split_statements(body: str) -> list[tuple[int, str, str]]:
    """Split a rule body on top-level ``;``/newlines.

    Returns ``(offset_in_body, original_text, string_blanked_text)``.
    """
    blanked = _lint_blank_strings(body)
    parts: list[tuple[int, str, str]] = []
    depth = 0
    start = 0
    for i, ch in enumerate(blanked):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0 and ch in ";\n":
            parts.append((start, body[start:i], blanked[start:i]))
            start = i + 1
    parts.append((start, body[start:], blanked[start:]))
    return parts


def _lint_rego_rules(scan: str, text: str) -> list[dict]:
    """Rule heads in string-blanked ``scan``; bodies sliced from ``text``
    (the two have identical offsets). A head with no ``{...}`` body is a
    no-body complete rule (``allow := true``) and gets an empty body."""
    rules: list[dict] = []
    brace_starts: set[int] = set()
    for match in _REGO_LINT_HEAD_RE.finditer(scan):
        brace_at = match.end() - 1
        try:
            end = _find_matching(scan, brace_at, "{", "}")
        except _Unmapped:
            end = len(scan)
        head_at = match.start()
        kind_match = re.search(r"(allow|deny)\b", scan[head_at:match.end()])
        if kind_match is not None:
            head_at += kind_match.start()
        brace_starts.add(head_at)
        rules.append({
            "kind": match.group(1),
            "head_var": (match.group(2) or "").strip(),
            "head_at": head_at,
            "body_start": brace_at + 1,
            "body": text[brace_at + 1:end],
        })
    for match in _REGO_LINT_HEAD_LINE_RE.finditer(scan):
        kind_match = re.search(r"(allow|deny)\b", match.group(0))
        if kind_match is None:
            continue
        head_at = match.start() + kind_match.start()
        if head_at in brace_starts:
            continue
        var_match = re.search(r"\[\s*([^\]]*)\]", match.group(0))
        rules.append({
            "kind": match.group(1),
            "head_var": (var_match.group(1).strip() if var_match else ""),
            "head_at": head_at,
            "body_start": match.end(),
            "body": "",
        })
    rules.sort(key=lambda rule: rule["head_at"])
    return rules


def _lint_message(rule_id: str, kind: str, ref: str) -> tuple[str, str]:
    if rule_id == LINT_DENY_MAY_BE_UNDEFINED:
        return (
            f"`deny` rule body references `{ref}`, which may be missing: "
            "if it is, the body is undefined and the denial silently "
            "disappears, so the request falls through to allow/default "
            "instead of being refused (" + _LINT_UNDEFINED_NOTE + "). "
            "A missing field is not a denial.",
            "Guard the reference (for example "
            "`object.get(input, \"field\", false)`) or deny on an explicit "
            "comparison instead.",
        )
    if rule_id == LINT_UNDEFINED_UNDER_NEGATION:
        return (
            f"`not {ref}` succeeds in OPA when `{ref}` is undefined, so "
            "this rule treats a missing field as if the condition were "
            "satisfied instead of requiring an explicit value (" +
            _LINT_UNDEFINED_NOTE + ").",
            "Bind the field with a default (for example "
            "`object.get(input, \"field\", false)`) and compare it "
            "explicitly instead of negating a possibly-missing reference.",
        )
    return (
        f"rule body references `{ref}`, which may be missing: if it is, "
        "the body is undefined and the rule silently does not fire (" +
        _LINT_UNDEFINED_NOTE + ").",
        "Guard the reference (for example "
        "`object.get(input, \"field\", default)`), bind it safely first, "
        "or flatten it to a top-level input field.",
    )


def lint_rego(source: str) -> list[LintFinding]:
    """Lint Rego ``source`` for the "undefined is not a denial" trap (T-166).

    Returns findings sorted by ``(line, column, rule_id)`` with stable
    rule ids ``LOK001``--``LOK004`` (see the section comment above).
    Every message states the trap in OPA terms -- undefined is not a
    denial, it is not ``false`` -- and the Lokahi consequence: the
    fail-closed profile turns it into REFUSE. A policy with
    ``default allow = false`` whose rules only compare flattened
    ``input.field`` values (or guard references with ``object.get``)
    lints clean. Pure standard library; raises ``TypeError`` for a
    non-string source.
    """
    if not isinstance(source, str):
        raise TypeError(
            f"Rego source must be a string, got {type(source).__name__}")
    try:
        text = _strip_comments(source, "#")
    except _Unmapped:
        text = source  # a lint is best-effort: never raise on odd input
    scan = _lint_blank_strings(text)
    line_starts = _lint_line_starts(text)
    rules = _lint_rego_rules(scan, text)
    defaults = {match.group(1)
                for match in _REGO_LINT_DEFAULT_RE.finditer(scan)}

    findings: list[LintFinding] = []

    allow_rules = [rule for rule in rules if rule["kind"] == "allow"]
    if allow_rules and "allow" not in defaults:
        line, column = _lint_line_col(line_starts, allow_rules[0]["head_at"])
        findings.append(_lint_finding(
            LINT_MISSING_DEFAULT, line, column,
            "`allow` has no default: when no allow rule body succeeds, "
            "OPA leaves `allow` undefined instead of `false` (" +
            _LINT_UNDEFINED_NOTE + "). A policy that relies on undefined "
            "as its denial is relying on callers guessing REFUSE.",
            "Add `default allow = false` so the decision head is always "
            "defined and the default refusal is explicit."))

    for rule in rules:
        kind = rule["kind"]
        bound: set[str] = set()
        safe: set[str] = set()
        head_var = rule["head_var"]
        if head_var and _IDENT_RE.fullmatch(head_var):
            bound.add(head_var)
        for stmt_offset, _stmt_text, stmt_blank in _lint_split_statements(rule["body"]):
            stripped = stmt_blank.strip()
            if not stripped:
                continue
            lead = len(stmt_blank) - len(stmt_blank.lstrip())
            stmt_at = rule["body_start"] + stmt_offset + lead

            def emit(refs: list[tuple[str, str, int]], base_at: int,
                     _kind: str = kind) -> None:
                for rule_id, ref, rel_offset in refs:
                    line, column = _lint_line_col(
                        line_starts, base_at + rel_offset)
                    message, suggestion = _lint_message(rule_id, _kind, ref)
                    findings.append(_lint_finding(
                        rule_id, line, column, message, suggestion))

            some_match = re.match(r"some\b(.+)$", stripped, flags=re.DOTALL)
            if some_match:
                decl = re.split(r"\bin\b", some_match.group(1))[0]
                for name in decl.split(","):
                    name = name.strip().split()[0] if name.strip() else ""
                    if _IDENT_RE.fullmatch(name):
                        bound.add(name)
                emit(_lint_statement_refs(
                    stripped, kind, bound, safe, negated=False), stmt_at)
                continue

            assign_match = _REGO_LINT_ASSIGN_RE.match(stripped)
            if assign_match:
                var = assign_match.group(1)
                rhs_blank = assign_match.group(3)
                emit(_lint_statement_refs(
                    rhs_blank, kind, bound, safe, negated=False),
                    stmt_at + assign_match.start(3))
                bound.add(var)
                if _REGO_LINT_OBJECT_GET_RE.match(rhs_blank.strip()):
                    safe.add(var)
                continue

            negated = False
            expr_blank = stripped
            expr_at = stmt_at
            not_match = re.match(r"not\b[ \t]*(.+)$", stripped, flags=re.DOTALL)
            if not_match:
                negated = True
                expr_blank = not_match.group(1)
                expr_at = stmt_at + not_match.start(1)
            emit(_lint_statement_refs(
                expr_blank, kind, bound, safe, negated=negated), expr_at)

    findings.sort(key=lambda f: (f.line, f.column, f.rule_id, f.message))
    # One finding per (rule, line, referenced name): the same reference
    # repeated on one line is one trap, not several.
    deduped: list[LintFinding] = []
    seen: set[tuple[str, int, str]] = set()
    for finding in findings:
        key = (finding.rule_id, finding.line, finding.message)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(finding)
    return deduped


#: Alias matching the ``lint_rego_source`` spelling some callers use.
lint_rego_source = lint_rego


# ----------------------------------------------------------------------
# IR evaluation (forbid/deny precedence, default REFUSE)
# ----------------------------------------------------------------------

def _normalize_supplied(value: Any) -> Any:
    if not isinstance(value, str):
        return value
    return re.sub(r'::"([^"]*)"', r"::\1", value.strip())


_SCOPE_OPERATORS = ("any", "==", "in")


def _scope_problem(scope: Any) -> Optional[str]:
    """Return why ``scope`` is malformed, or None when it is a valid scope.

    A malformed scope is not a non-match: silently treating it as one would let
    a later unconditional ALLOW win, so the evaluator fails closed on it.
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
        return scope in ("any", "*") or supplied is not None and _normalize_supplied(supplied) == scope
    if not isinstance(scope, Mapping):
        return False
    operator = scope.get("operator", "any")
    if operator in ("any", None):
        return True
    if supplied is None:
        # An unspecified request field can only match an 'any' scope.
        return False
    expected = scope.get("value")
    actual = _normalize_supplied(supplied)
    if operator == "==":
        return actual == expected
    if operator == "in":
        return isinstance(expected, (list, tuple)) and any(
            _strict_equal(actual, item) for item in expected)
    return False


def _strict_equal(left: Any, right: Any) -> bool:
    """JSON equality: booleans never equal numbers (True != 1)."""
    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return left == right


_MATCH_PATTERN_MAX = 1000
_MATCH_SUBJECT_MAX = 4096


def _has_ambiguous_quantifier(pattern: str) -> bool:
    """True when a quantified group can backtrack exponentially.

    A group followed by a quantifier (``*``, ``+``, ``?`` or ``{m,n}``) whose
    body itself contains a quantifier, an alternation or a nested group is the
    ``(a+)+$`` / ``(a|a)+$`` / ``((a+))+$`` class: when the tail fails, the
    engine retries every split. Such a group is refused before ``re.search``
    runs.
    """
    stack: list[bool] = []
    index = 0
    length = len(pattern)
    in_class = False
    while index < length:
        ch = pattern[index]
        if ch == "\\":
            index += 2
            continue
        if in_class:
            if ch == "]":
                in_class = False
            index += 1
            continue
        if ch == "[":
            in_class = True
        elif ch == "(":
            stack.append(False)
        elif ch == ")":
            body_meta = stack.pop() if stack else False
            index += 1
            quantified = index < length and pattern[index] in "*+?{"
            if quantified and body_meta:
                return True
            if stack and (body_meta or quantified):
                stack[-1] = True
            continue
        elif ch in "|*+?{" and stack:
            stack[-1] = True
        index += 1
    return False


def _regex_problem(pattern: str, subject: str) -> Optional[str]:
    """Why a `matches` evaluation is refused before running the regex, or None.

    Python's re backtracks; an ambiguous quantified group such as ``(a+)+$``
    takes exponential time, and an over-long subject multiplies it. A rejected
    pattern is indeterminate (fail closed), never a match.
    """
    if len(pattern) > _MATCH_PATTERN_MAX or len(subject) > _MATCH_SUBJECT_MAX:
        return "pattern or subject too long"
    if _has_ambiguous_quantifier(pattern):
        return "ambiguous quantifier"
    return None


def _resolve_operand(operand: str, values: Mapping[str, Any]) -> Any:
    parts = operand.split(".")
    head, rest = parts[0], parts[1:]
    if head in ("principal", "action", "resource") and not rest:
        return values.get(head, _MISSING)
    bases = {
        "input": values.get("input") or {},
        "context": values.get("context") or {},
        "principal": values.get("principal"),
        "action": values.get("action"),
        "resource": values.get("resource"),
    }
    current: Any = bases.get(head, _MISSING)
    if current is _MISSING:
        current = values.get(head, _MISSING)
    for part in rest:
        if isinstance(current, Mapping) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


def _condition_matches(
    condition: Mapping[str, Any], values: Mapping[str, Any]
) -> Optional[bool]:
    """Tri-state condition evaluation: True/False, or None when indeterminate.

    None (fail closed, never a quiet non-match) covers: a non-string or
    empty operand, an operand the request does not carry, an unknown
    operator, a malformed ``in`` expectation, and a comparison that raises
    ``TypeError``. ``evaluate_ir`` turns any None into INDETERMINATE rather
    than skipping the rule -- a condition that cannot be evaluated must not
    let an unconditional permit elsewhere win (LC-045/LC-046 semantics).
    """
    operand = condition.get("operand")
    if not isinstance(operand, str) or not operand:
        return None
    actual = _resolve_operand(operand, values)
    if actual is _MISSING:
        return None
    operator = condition.get("operator")
    if not isinstance(operator, str) or operator not in _CONDITION_OPS:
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
                return None  # malformed expectation, not a mismatch
            items = expected.keys() if isinstance(expected, dict) else expected
            result = any(_strict_equal(actual, item) for item in items)
        elif operator == "contains":
            if not isinstance(actual, (list, tuple, dict)):
                return None
            items = actual.keys() if isinstance(actual, dict) else actual
            result = any(_strict_equal(expected, item) for item in items)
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
            if _regex_problem(expected, actual):
                return None
            try:
                result = re.search(expected, actual) is not None
            except re.error:
                return None
        elif operator in _COUNT_OPS.values():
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
            else:  # "count_ge"
                result = size >= expected
        elif operator == "<":
            result = actual < expected
        elif operator == "<=":
            result = actual <= expected
        elif operator == ">":
            result = actual > expected
        else:  # ">="
            result = actual >= expected
    except TypeError:
        return None
    return (not result) if condition.get("negated") else result


def evaluate_ir_explain(ir: Mapping[str, Any], principal: Any = None,
                        action: Any = None, resource: Any = None,
                        context: Optional[Mapping[str, Any]] = None) -> dict:
    """Evaluate canonical IR and return the verdict plus per-rule details.

    Returns ``{"verdict", "matched_allow", "matched_refuse",
    "indeterminate", "malformed"}`` where the three lists hold rule ids
    (or ``rule:<index>`` when a rule has no id). ``evaluate_ir`` is a thin
    wrapper over this function, so the verdict semantics are identical.
    A ``context`` that is not a mapping is a malformed request: the
    verdict is INDETERMINATE with ``malformed`` set, never an exception.
    """
    result: dict[str, Any] = {
        "verdict": REFUSE, "matched_allow": [], "matched_refuse": [],
        "indeterminate": [], "malformed": False,
    }
    if context is not None and not isinstance(context, Mapping):
        result["verdict"] = INDETERMINATE
        result["malformed"] = True
        return result
    if not isinstance(ir, Mapping):
        return result
    rules = ir.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        return result
    ctx: dict[str, Any] = dict(context or {})
    input_ctx: dict[str, Any] = {}
    if isinstance(ctx.get("input"), Mapping):
        input_ctx.update(ctx["input"])
    nested_context = ctx.get("context")
    context_values: dict[str, Any] = dict(nested_context) if isinstance(nested_context, Mapping) else {
        key: value for key, value in ctx.items() if key not in ("input", "context")}

    supplied_principal = principal if principal is not None else input_ctx.get(
        "principal", context_values.get("principal"))
    supplied_action = action if action is not None else input_ctx.get(
        "action", context_values.get("action"))
    supplied_resource = resource if resource is not None else input_ctx.get(
        "resource", context_values.get("resource"))
    for name, value in (("principal", supplied_principal), ("action", supplied_action),
                        ("resource", supplied_resource)):
        if value is not None:
            input_ctx.setdefault(name, value)
            context_values.setdefault(name, value)
    values = {
        "principal": supplied_principal,
        "action": supplied_action,
        "resource": supplied_resource,
        "input": input_ctx,
        "context": context_values,
    }

    # Fail-closed validation pass: a malformed rule is never skipped just
    # because a later rule would ALLOW. Non-mapping rules, unknown verdicts
    # and malformed conditions (non-mapping condition, non-sequence
    # conditions, bad operand/operator) poison the whole evaluation to
    # INDETERMINATE, in both profiles.
    for rule in rules:
        if not isinstance(rule, Mapping):
            result["verdict"] = INDETERMINATE
            result["malformed"] = True
            return result
        if rule.get("verdict", rule.get("effect")) not in (ALLOW, REFUSE):
            result["verdict"] = INDETERMINATE
            result["malformed"] = True
            return result
        if any(_scope_problem(rule.get(name)) for name in ("principal", "action", "resource")):
            result["verdict"] = INDETERMINATE
            result["malformed"] = True
            return result
        conditions = rule.get("conditions")
        if conditions is None:
            conditions = []
        if not isinstance(conditions, Sequence) or isinstance(conditions, (str, bytes)):
            result["verdict"] = INDETERMINATE
            result["malformed"] = True
            return result
        for condition in conditions:
            if not isinstance(condition, Mapping):
                result["verdict"] = INDETERMINATE
                result["malformed"] = True
                return result
            operand = condition.get("operand")
            if not isinstance(operand, str) or not operand:
                result["verdict"] = INDETERMINATE
                result["malformed"] = True
                return result
            operator = condition.get("operator")
            if not isinstance(operator, str) or operator not in _CONDITION_OPS:
                result["verdict"] = INDETERMINATE
                result["malformed"] = True
                return result
            if "negated" in condition and not isinstance(condition["negated"], bool):
                result["verdict"] = INDETERMINATE
                result["malformed"] = True
                return result

    def rule_match(rule: Mapping[str, Any]) -> Optional[bool]:
        """True/False for a known verdict; None when a condition of a
        scope-matching rule cannot be evaluated (missing operand...)."""
        if not (_scope_matches(rule.get("principal"), supplied_principal)
                and _scope_matches(rule.get("action"), supplied_action)
                and _scope_matches(rule.get("resource"), supplied_resource)):
            return False
        conditions = rule.get("conditions")
        for condition in ([] if conditions is None else conditions):
            matched = _condition_matches(condition, values)
            if matched is None:
                return None
            if not matched:
                return False
        return True

    def rule_label(index: int, rule: Mapping[str, Any]) -> str:
        raw_id = rule.get("id")
        return raw_id if isinstance(raw_id, str) and raw_id else f"rule:{index}"

    matched_allow = False
    indeterminate = False
    # REFUSE first regardless of the order rules were emitted in.
    ordered = sorted(
        enumerate(rules),
        key=lambda pair: 0 if pair[1].get("verdict", pair[1].get("effect")) == REFUSE else 1)
    for index, rule in ordered:
        verdict = rule.get("verdict", rule.get("effect"))
        matched = rule_match(rule)
        label = rule_label(index, rule)
        if matched is None:
            indeterminate = True
            result["indeterminate"].append(label)
            continue
        if matched:
            if verdict == REFUSE:
                result["matched_refuse"].append(label)
                result["verdict"] = REFUSE
                return result
            matched_allow = True
            result["matched_allow"].append(label)
    if indeterminate:
        result["verdict"] = INDETERMINATE
        return result
    result["verdict"] = ALLOW if matched_allow else REFUSE
    return result


def capabilities() -> dict:
    """Machine-readable description of the supported policy subset."""
    return {
        "format": "lokahi-policy-capabilities/1",
        "ir_format": IR_FORMAT,
        "profiles": list(PROFILES),
        "source_formats": ["rego", "cedar", "json-ir"],
        "condition_operators": sorted(_CONDITION_OPS),
        "rego": {
            "supported": [
                "package (incl. quoted bracket segments)",
                "import (ignored: rego.v1 / future.keywords.*)",
                "default allow = false / default allow := false",
                "allow/deny brace and one-liner rules",
                "deny[msg] / deny contains msg|literal|template|call",
                "allow := <operand> / allow := true / deny := true|false",
                "helper rules (multiple bodies, := true if, not helper)",
                "bounded function definitions/calls (f(x) := expr, f(x) if {...}; inlined with recursion/depth/alternative limits)",
                "not allow / not deny (De Morgan expansion)",
                "top-level and body-local constants, aliases, count() folding",
                "raw strings, null, lists, sets, objects",
                "in (list/set/object keys), contains, startswith, endswith, regex.match",
                "count(...) comparisons (== != < <= > >=)",
            ],
            "refused": [
                "comprehensions, every, some x in, some x, else chains",
                "with ... as mocking, data.* references",
                "partial-set helper rules, allow contains, allow[value], allow = false",
                "deny = <value>, default deny := false",
                "numeric index operands, operand-vs-operand comparisons",
                "function calls in value positions that need conditional returns or multiple value clauses",
                "non-identifier bracket segments, arithmetic, infix and/or",
                "builtins without an exact IR operator (sprintf outside message capture, time.*, io.jwt.*, units.*, object.get, split, lower, ...)",
            ],
            "limits": {
                "helper_depth": _MAX_HELPER_DEPTH,
                "helper_alternatives": _MAX_HELPER_ALTERNATIVES,
            },
        },
        "cedar": {
            "supported": [
                "permit/forbid with principal/action/resource scopes (any, ==, in)",
                "when/unless clauses with && comparisons, in, contains",
                '@id("...") annotations',
            ],
            "refused": ["|| disjunction", "method calls", "other annotations"],
        },
        "export": {
            "formats": ["rego", "cedar", "opa-bundle"],
            "cedar_unsupported_operators": ["matches", "count_eq", "count_ne",
                                            "count_lt", "count_le", "count_gt", "count_ge"],
        },
    }


def evaluate_request(ir: Mapping[str, Any], request: Any) -> dict:
    """Evaluate IR against a request document.

    Accepts a flat request ``{"principal", "action", "resource",
    "context"}`` or an OPA-style ``{"input": {...}}`` document (with an
    optional top-level ``context``). Returns ``evaluate_ir_explain``'s
    dict. Raises ``ValueError`` for a non-object request.
    """
    if not isinstance(request, Mapping):
        raise ValueError("request must be a JSON object")
    if "input" in request and isinstance(request.get("input"), Mapping):
        doc = dict(request["input"])
        ctx = request.get("context")
        if not isinstance(ctx, Mapping):
            ctx = doc.get("context") if isinstance(doc.get("context"), Mapping) else None
    else:
        doc = dict(request)
        ctx = doc.get("context") if isinstance(doc.get("context"), Mapping) else None
    context: dict[str, Any] = {"input": doc}
    if isinstance(ctx, Mapping):
        context["context"] = dict(ctx)
    return evaluate_ir_explain(ir, context=context)


def evaluate_ir(ir: Mapping[str, Any], principal: Any = None, action: Any = None,
                resource: Any = None, context: Optional[Mapping[str, Any]] = None) -> str:
    """Evaluate canonical IR for one request: REFUSE beats ALLOW, default REFUSE.

    ``principal`` / ``action`` / ``resource`` are compared against scope
    values in their normalized form (e.g. ``"User::alice"``,
    ``"Action::read_meter"``). ``context`` supplies condition attributes
    (``context.meter_id``, or a Rego-style ``{"input": {...}}`` mapping).
    A request field that is not supplied only matches an ``any`` scope.
    Fail closed, never skip: a missing condition operand, a malformed
    condition (non-mapping, bad operand/operator, un-evaluable comparison)
    or an unknown rule verdict makes the whole evaluation ``INDETERMINATE``
    -- such a rule is never skipped in favour of a later ALLOW, even an
    unconditional one, in either profile (this mirrors
    ``lokahi.evaluate_rules`` and conformance cases LC-045/LC-046). A
    scope-matching rule whose condition operand is absent is likewise
    indeterminate; a rule whose scope does not match at all is simply
    inapplicable, as before.
    """
    return evaluate_ir_explain(
        ir, principal=principal, action=action, resource=resource,
        context=context)["verdict"]
