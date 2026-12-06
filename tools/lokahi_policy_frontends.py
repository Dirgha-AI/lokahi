# -*- coding: utf-8 -*-
"""Cedar and Rego subset frontends compiling into canonical Lokahi rule IR.

Integrate-first note (factory POLICY.md): this module is *not* a policy
language or a policy engine. It is a thin, deterministic, pure-Python
compiler for the small, commonly used subsets of Cedar (``permit`` /
``forbid`` with principal/action/resource scopes and ``when`` / ``unless``
conditions) and Rego (``package``, ``default allow = false``, ``allow`` /
``deny`` rules) that existing deployments already write. Anything outside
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

import re
from typing import Any, Mapping, Optional, Sequence

__all__ = [
    "IR_FORMAT",
    "PROFILES",
    "PolicyFrontendError",
    "evaluate_ir",
    "parse_cedar_to_ir",
    "parse_rego_to_ir",
]

IR_FORMAT = "lokahi-rule-ir/1"
PROFILES = ("robot", "agent")

ALLOW = "ALLOW"
REFUSE = "REFUSE"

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
    """Remove comments outside string literals, preserving newlines."""
    out: list[str] = []
    i = 0
    in_string = False
    while i < len(source):
        ch = source[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < len(source):
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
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
    if in_string:
        raise _Unmapped("unterminated string literal")
    return "".join(out)


def _split_top_level(text: str, separator: str) -> list[str]:
    """Split on ``separator`` outside strings and any bracket nesting."""
    parts: list[str] = []
    depth = 0
    in_string = False
    start = 0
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
            if depth < 0:
                raise _Unmapped("unbalanced closing bracket")
        elif depth == 0 and text.startswith(separator, i):
            parts.append(text[start:i])
            i += len(separator)
            start = i
            continue
        i += 1
    if in_string:
        raise _Unmapped("unterminated string literal")
    if depth != 0:
        raise _Unmapped("unbalanced brackets")
    parts.append(text[start:])
    return parts


def _contains_top_level(text: str, needle: str) -> bool:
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
        elif depth == 0 and text.startswith(needle, i):
            return True
        i += 1
    return False


def _find_matching(text: str, start: int, open_ch: str, close_ch: str) -> int:
    """Index of the bracket matching ``text[start] == open_ch``."""
    depth = 0
    in_string = False
    i = start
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


def _parse_condition(text: str, negated: bool = False) -> dict:
    """Parse one comparison into a canonical condition, or raise _Unmapped."""
    stripped = text.strip()
    if not stripped:
        raise _Unmapped("empty condition")
    found = _find_comparison(stripped)
    if found is None:
        # Bare boolean operand, e.g. `context.admin` or Rego `input.admin`.
        if _OPERAND_RE.fullmatch(stripped):
            return {"operand": stripped, "operator": "==", "value": True,
                    "negated": negated}
        raise _Unmapped(f"unmapped condition {text!r}")
    pos, operator = found
    left = stripped[:pos].strip()
    right = stripped[pos + len(operator):].strip()
    if operator == "in":
        # `operand in [literals]` or `"literal" in operand.list`.
        if _OPERAND_RE.fullmatch(left):
            return {"operand": left, "operator": "in",
                    "value": _parse_literal(right), "negated": negated}
        if _OPERAND_RE.fullmatch(right):
            return {"operand": right, "operator": "contains",
                    "value": _parse_literal(left), "negated": negated}
        raise _Unmapped(f"unmapped 'in' condition {text!r}")
    if _OPERAND_RE.fullmatch(left):
        return {"operand": left, "operator": operator,
                "value": _parse_literal(right), "negated": negated}
    if _OPERAND_RE.fullmatch(right):
        flipped = {"<": ">", ">": "<", "<=": ">=", ">=": "<=",
                   "==": "==", "!=": "!="}[operator]
        return {"operand": right, "operator": flipped,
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
                match = re.match(r"package\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s*(?:\n|$)", rest)
                if not match:
                    raise _Unmapped("malformed package declaration")
                if package_name is not None:
                    raise _Unmapped("duplicate package declaration")
                if rules or seen_default_allow:
                    raise _Unmapped("package declaration must precede the rules")
                package_name = match.group(1)
                pos += match.end()
                continue
            if re.match(r"import\b", rest):
                newline = text.find("\n", pos)
                line = text[pos:newline if newline != -1 else len(text)].strip()
                if not re.fullmatch(r"import\s+\S+", line):
                    raise _Unmapped(f"malformed import {line!r}")
                # Imports naming only future/redundant keywords (rego.v1,
                # future.keywords.*) do not change the subset semantics:
                # every construct they would enable is still checked below.
                pos = len(text) if newline == -1 else newline + 1
                continue
            if re.match(r"default\b", rest):
                newline = text.find("\n", pos)
                line = text[pos:newline if newline != -1 else len(text)].strip()
                match = re.fullmatch(r"default\s+(allow|deny)\s*=\s*(true|false)", line)
                if not match:
                    raise _Unmapped(f"unsupported default statement {line!r}")
                if match.group(1) != "allow" or match.group(2) != "false":
                    raise _Unmapped("only 'default allow = false' is supported (fail-closed default)")
                if seen_default_allow:
                    raise _Unmapped("duplicate default allow statement")
                seen_default_allow = True
                pos = len(text) if newline == -1 else newline + 1
                continue
            head = re.match(
                r"(allow|deny)\b\s*(?:\[\s*([A-Za-z_][A-Za-z0-9_]*)\s*\])?"
                r"\s*(?:=\s*(true|false)\b)?\s*(?:if\b)?\s*\{", rest)
            if not head:
                raise _Unmapped(f"unexpected top-level text {rest[:24]!r}")
            kind, head_var, explicit = head.group(1), head.group(2), head.group(3)
            if kind == "allow" and head_var is not None:
                raise _Unmapped("allow with a [value] head is outside the supported subset")
            if kind == "allow" and explicit == "false":
                raise _Unmapped("'allow = false' heads are outside the supported subset; use deny")
            if kind == "deny" and explicit is not None:
                raise _Unmapped("'deny = ...' heads are outside the supported subset; use deny[drink] if {...}")
            brace_at = pos + head.end() - 1
            block_end = _find_matching(text, brace_at, "{", "}")
            body = text[brace_at + 1:block_end]
            pos = block_end + 1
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
    IR with no ALLOW rules (see module docstring).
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


def _condition_matches(condition: Mapping[str, Any], values: Mapping[str, Any]) -> bool:
    operand = condition.get("operand")
    if not isinstance(operand, str):
        return False
    actual = _resolve_operand(operand, values)
    if actual is _MISSING:
        return False
    operator = condition.get("operator")
    expected = condition.get("value")
    try:
        if operator == "==":
            result = actual == expected and not (
                isinstance(actual, bool) != isinstance(expected, bool))
        elif operator == "!=":
            result = actual != expected or isinstance(actual, bool) != isinstance(expected, bool)
        elif operator == "in":
            result = isinstance(expected, (list, tuple)) and actual in expected
        elif operator == "contains":
            result = isinstance(actual, (list, tuple)) and expected in actual
        elif operator == "<":
            result = actual < expected
        elif operator == "<=":
            result = actual <= expected
        elif operator == ">":
            result = actual > expected
        elif operator == ">=":
            result = actual >= expected
        else:
            return False
    except TypeError:
        return False
    return (not result) if condition.get("negated") else result


def evaluate_ir(ir: Mapping[str, Any], principal: Any = None, action: Any = None,
                resource: Any = None, context: Optional[Mapping[str, Any]] = None) -> str:
    """Evaluate canonical IR for one request: REFUSE beats ALLOW, default REFUSE.

    ``principal`` / ``action`` / ``resource`` are compared against scope
    values in their normalized form (e.g. ``"User::alice"``,
    ``"Action::read_meter"``). ``context`` supplies condition attributes
    (``context.meter_id``, or a Rego-style ``{"input": {...}}`` mapping).
    A request field that is not supplied only matches an ``any`` scope,
    and a condition whose operand cannot be resolved does not match, so
    an incomplete request fails closed rather than raising.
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

    def rule_matches(rule: Mapping[str, Any]) -> bool:
        if not (_scope_matches(rule.get("principal"), supplied_principal)
                and _scope_matches(rule.get("action"), supplied_action)
                and _scope_matches(rule.get("resource"), supplied_resource)):
            return False
        conditions = rule.get("conditions") or []
        return all(_condition_matches(c, values) for c in conditions
                   if isinstance(c, Mapping))

    matched_allow = False
    # REFUSE first regardless of the order rules were emitted in.
    ordered = sorted(
        (r for r in rules if isinstance(r, Mapping)),
        key=lambda r: 0 if r.get("verdict", r.get("effect")) == REFUSE else 1)
    for rule in ordered:
        verdict = rule.get("verdict", rule.get("effect"))
        if verdict not in (ALLOW, REFUSE):
            continue
        if rule_matches(rule):
            if verdict == REFUSE:
                return REFUSE
            matched_allow = True
    return ALLOW if matched_allow else REFUSE
