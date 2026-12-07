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

_CONDITION_OPS = frozenset({"==", "!=", "in", "contains", "<", "<=", ">", ">="})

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


def _parse_literal(token: str) -> Any:
    """Parse a literal: string, number, boolean, or list of literals."""
    token = token.strip()
    if not token:
        raise _Unmapped("empty literal")
    if token.startswith('"'):
        return _parse_string_literal(token)
    if token == "true":
        return True
    if token == "false":
        return False
    if token.startswith("[") and token.endswith("]"):
        inner = token[1:-1].strip()
        if not inner:
            return []
        return [_parse_literal(part) for part in _split_top_level(inner, ",")]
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


def _normalize_operand(token: str) -> Optional[str]:
    """Canonical dotted operand for ``token``, or None if not a plain ref.

    Accepts dotted refs (``input.user.role``) and mixes them with
    string-literal bracket segments (``input["user"].role``, ``input["a"]``)
    whose unquoted segment is a plain identifier. Anything else (numeric
    or variable indexes, hyphenated segments, calls) returns None so the
    caller refuses the condition instead of guessing a mapping.
    """
    token = token.strip()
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


def _parse_condition(text: str, negated: bool = False) -> dict:
    """Parse one comparison into a canonical condition, or raise _Unmapped."""
    stripped = text.strip()
    if not stripped:
        raise _Unmapped("empty condition")
    found = _find_comparison(stripped)
    if found is None:
        # Bare boolean operand, e.g. `context.admin` or Rego `input.admin`.
        operand = _normalize_operand(stripped)
        if operand is not None:
            return {"operand": operand, "operator": "==", "value": True,
                    "negated": negated}
        raise _Unmapped(f"unmapped condition {text!r}")
    pos, operator = found
    left = stripped[:pos].strip()
    right = stripped[pos + len(operator):].strip()
    if operator == "in":
        # `operand in [literals]` or `"literal" in operand.list`.
        left_operand = _normalize_operand(left)
        if left_operand is not None:
            return {"operand": left_operand, "operator": "in",
                    "value": _parse_literal(right), "negated": negated}
        right_operand = _normalize_operand(right)
        if right_operand is not None:
            return {"operand": right_operand, "operator": "contains",
                    "value": _parse_literal(left), "negated": negated}
        raise _Unmapped(f"unmapped 'in' condition {text!r}")
    left_operand = _normalize_operand(left)
    if left_operand is not None:
        return {"operand": left_operand, "operator": operator,
                "value": _parse_literal(right), "negated": negated}
    right_operand = _normalize_operand(right)
    if right_operand is not None:
        flipped = {"<": ">", ">": "<", "<=": ">=", ">=": "<=",
                   "==": "==", "!=": "!="}[operator]
        return {"operand": right_operand, "operator": flipped,
                "value": _parse_literal(left), "negated": negated}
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


def _parse_rego_body(body: str, head_var: Optional[str]) -> list[dict]:
    statements: list[str] = []
    for chunk in _split_top_level(body, ";"):
        statements.extend(part.strip() for part in chunk.splitlines() if part.strip())
    conditions: list[dict] = []
    for statement in statements:
        assign = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*:=\s*(.+)", statement, flags=re.DOTALL)
        if assign:
            var, raw = assign.group(1), assign.group(2).strip()
            if head_var is not None and var == head_var:
                _parse_literal(raw)  # message capture: must be a literal, adds no condition
                continue
            raise _Unmapped(f"variable assignment {var!r} is outside the supported Rego subset")
        negated = False
        expr = statement
        not_match = re.match(r"not\s+(.+)$", expr, flags=re.DOTALL)
        if not_match:
            negated = True
            expr = not_match.group(1).strip()
        condition = _parse_condition(expr, negated=negated)
        operand = condition["operand"]
        if operand == "data" or operand.startswith("data."):
            raise _Unmapped("data.* references are outside the supported Rego subset")
        conditions.append(condition)
    if not conditions:
        raise _Unmapped("allow/deny rule body has no mappable conditions")
    return conditions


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


def _parse_rego(source: str) -> tuple[list[dict], list[dict]]:
    text = _strip_comments(source, "#")
    rules: list[dict] = []
    errors: list[dict] = []
    package_name: Optional[str] = None
    seen_default_allow = False
    pos = 0
    index = 0

    def resync(from_pos: int) -> int:
        newline = text.find("\n", from_pos)
        return len(text) if newline == -1 else newline + 1

    while True:
        while pos < len(text) and text[pos].isspace():
            pos += 1
        if pos >= len(text):
            break
        statement_start = pos
        try:
            rest = text[pos:]
            if re.match(r"package\b", rest):
                match = re.match(
                    r"package\s+([A-Za-z_][A-Za-z0-9_]*"
                    r"(?:\.[A-Za-z_][A-Za-z0-9_]*|\[\"(?:[^\"\\]|\\.)*\"\])*)\s*(?:\n|$)",
                    rest)
                if not match:
                    raise _Unmapped("malformed package declaration")
                if package_name is not None:
                    raise _Unmapped("duplicate package declaration")
                if rules or seen_default_allow:
                    raise _Unmapped("package declaration must precede the rules")
                try:
                    package_name = _normalize_package_path(match.group(1))
                except _Unmapped:
                    raise _Unmapped("malformed package declaration") from None
                pos += match.end()
                continue
            if re.match(r"import\b", rest):
                newline = text.find("\n", pos)
                line = text[pos:newline if newline != -1 else len(text)].strip()
                if not re.fullmatch(
                        r"import\s+\S+(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?", line):
                    raise _Unmapped(f"malformed import {line!r}")
                # Imports naming only future/redundant keywords (rego.v1,
                # future.keywords.*) do not change the subset semantics:
                # every construct they would enable is still checked below.
                pos = len(text) if newline == -1 else newline + 1
                continue
            if re.match(r"default\b", rest):
                newline = text.find("\n", pos)
                line = text[pos:newline if newline != -1 else len(text)].strip()
                match = re.fullmatch(r"default\s+(allow|deny)\s*(?::=|=)\s*(true|false)", line)
                if not match:
                    raise _Unmapped(f"unsupported default statement {line!r}")
                if match.group(1) != "allow" or match.group(2) != "false":
                    raise _Unmapped("only 'default allow = false' is supported (fail-closed default)")
                if seen_default_allow:
                    raise _Unmapped("duplicate default allow statement")
                seen_default_allow = True
                pos = len(text) if newline == -1 else newline + 1
                continue
            # Brace-bodied head: allow/deny, optional [var] capture or
            # `contains <var-or-string-literal>` capture (the partial-set
            # spelling of deny[msg]), optional = true, optional `if`, `{`.
            head = re.match(
                r"(allow|deny)\b\s*"
                r"(?:\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\]"
                r"|contains\s+(?:([A-Za-z_][A-Za-z0-9_]*)"
                r"|(\"(?:[^\"\\]|\\.)*\")))?"
                r"\s*(?:(?::=|=)\s*(true|false)\b)?\s*(?:if\b)?\s*\{", rest)
            # One-liner head: same forms, `if <expr>` on one line, no braces.
            # Horizontal whitespace only, so the body cannot swallow the
            # following statement.
            oneline = None
            if not head:
                oneline = re.match(
                    r"(allow|deny)\b[ \t]*"
                    r"(?:\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\][ \t]*"
                    r"|contains[ \t]+(?:([A-Za-z_][A-Za-z0-9_]*)"
                    r"|(\"(?:[^\"\\]|\\.)*\"))[ \t]*)?"
                    r"(?:(?::=|=)[ \t]*(true|false)\b)?[ \t]*\bif\b[ \t]+"
                    r"([^\n]*?)[ \t]*(?:\n|\Z)", rest)
            if not head and not oneline:
                contains_head = re.match(r"(allow|deny)\s+contains\b", rest)
                if contains_head:
                    raise _Unmapped(
                        f"'{contains_head.group(1)} contains' with a template or call "
                        "element is outside the supported subset")
                raise _Unmapped(f"unexpected top-level text {rest[:24]!r}")
            matched = head if head is not None else oneline
            assert matched is not None  # for type checkers; guarded above
            kind = matched.group(1)
            bracket_var, contains_var = matched.group(2), matched.group(3)
            contains_literal, explicit = matched.group(4), matched.group(5)
            head_var = bracket_var or contains_var
            if contains_literal is not None:
                # Literal set element: validated, but its value does not
                # affect the verdict, so it is not kept in the IR.
                _parse_string_literal(contains_literal)
            if kind == "allow" and bracket_var is not None:
                raise _Unmapped("allow with a [value] head is outside the supported subset")
            if kind == "allow" and (contains_var is not None or contains_literal is not None):
                raise _Unmapped(
                    "'allow contains ...' heads are outside the supported subset; "
                    "use allow if {...}")
            if kind == "allow" and explicit == "false":
                raise _Unmapped("'allow = false' heads are outside the supported subset; use deny")
            if kind == "deny" and explicit is not None:
                raise _Unmapped("'deny = ...' heads are outside the supported subset; use deny[drink] if {...}")
            if head is not None:
                brace_at = pos + head.end() - 1
                block_end = _find_matching(text, brace_at, "{", "}")
                body = text[brace_at + 1:block_end]
                pos = block_end + 1
            else:
                assert oneline is not None
                body = oneline.group(6)
                if body.strip().startswith("{"):
                    raise _Unmapped(f"unexpected top-level text {rest[:24]!r}")
                pos += oneline.end()
            conditions = _parse_rego_body(body, head_var)
            principal, action, resource = _rego_scope_from_conditions(conditions)
            verdict = REFUSE if kind == "deny" else ALLOW
            rule = _make_rule(f"rego:{index}", kind, verdict, principal, action,
                              resource, conditions, "rego", index)
            if package_name is not None:
                rule["detail"] = {"package": package_name}
            rules.append(rule)
            index += 1
        except _Unmapped as exc:
            errors.append(_error("rego_parse_error", str(exc)))
            index += 1
            pos = resync(statement_start + 1)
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
        return isinstance(expected, (list, tuple)) and actual in expected
    return False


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
            if not isinstance(expected, (list, tuple)):
                return None  # malformed expectation, not a mismatch
            result = actual in expected
        elif operator == "contains":
            result = isinstance(actual, (list, tuple)) and expected in actual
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
    if not isinstance(ir, Mapping):
        return REFUSE
    rules = ir.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        return REFUSE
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
            return INDETERMINATE
        if rule.get("verdict", rule.get("effect")) not in (ALLOW, REFUSE):
            return INDETERMINATE
        conditions = rule.get("conditions") or []
        if not isinstance(conditions, Sequence) or isinstance(conditions, (str, bytes)):
            return INDETERMINATE
        for condition in conditions:
            if not isinstance(condition, Mapping):
                return INDETERMINATE
            operand = condition.get("operand")
            if not isinstance(operand, str) or not operand:
                return INDETERMINATE
            if condition.get("operator") not in _CONDITION_OPS:
                return INDETERMINATE

    def rule_match(rule: Mapping[str, Any]) -> Optional[bool]:
        """True/False for a known verdict; None when a condition of a
        scope-matching rule cannot be evaluated (missing operand...)."""
        if not (_scope_matches(rule.get("principal"), supplied_principal)
                and _scope_matches(rule.get("action"), supplied_action)
                and _scope_matches(rule.get("resource"), supplied_resource)):
            return False
        for condition in rule.get("conditions") or []:
            matched = _condition_matches(condition, values)
            if matched is None:
                return None
            if not matched:
                return False
        return True

    matched_allow = False
    indeterminate = False
    # REFUSE first regardless of the order rules were emitted in.
    ordered = sorted(
        rules,
        key=lambda r: 0 if r.get("verdict", r.get("effect")) == REFUSE else 1)
    for rule in ordered:
        verdict = rule.get("verdict", rule.get("effect"))
        matched = rule_match(rule)
        if matched is None:
            indeterminate = True
            continue
        if matched:
            if verdict == REFUSE:
                return REFUSE
            matched_allow = True
    if indeterminate:
        return INDETERMINATE
    return ALLOW if matched_allow else REFUSE
