# -*- coding: utf-8 -*-
"""Export canonical Lokahi rule IR to Rego, Cedar and an OPA bundle.

The inverse direction of ``lokahi_policy_frontends``: a policy compiled to
``lokahi-rule-ir/1`` (from Rego, Cedar, or authored directly) can be
exported for use with OPA or Cedar tooling:

* :func:`export_ir_to_rego` -- Rego v1 source (``package``, ``default
  allow := false``, ``allow``/``deny`` rules) that evaluates the same
  requests when the OPA input document carries ``principal``, ``action``,
  ``resource`` and ``context`` (see the operand mapping below).
* :func:`export_ir_to_cedar` -- Cedar policy set (``permit``/``forbid``
  with ``when``/``unless`` clauses) for the comparison/string subset;
  regex and count conditions raise :class:`PolicyExportError` because
  Cedar has no equivalent.
* :func:`export_ir_to_opa_bundle` -- deterministic ``tar.gz`` OPA bundle
  (``.manifest`` + ``policy.rego`` + optional ``data.json``) that
  ``opa eval -b`` / ``opa run -s -b`` can load directly.

Operand mapping (IR -> Rego): ``input.x`` -> ``input.x``; ``context.x`` ->
``input.context.x``; ``principal``/``action``/``resource`` ->
``input.principal``/``input.action``/``input.resource``. Cedar: ``input.x``
and ``context.x`` -> ``context.x``; ``input.principal`` -> ``principal``
(and action/resource likewise).

Standard library only; deterministic output.
"""
from __future__ import annotations

import gzip
import hashlib
import io
import json
import re
import tarfile
from typing import Any, Mapping, Optional

__all__ = [
    "PolicyExportError",
    "export_ir_to_rego",
    "export_ir_to_cedar",
    "export_ir_to_opa_bundle",
]

_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_COUNT_SYMBOLS = {
    "count_eq": "==", "count_ne": "!=", "count_lt": "<",
    "count_le": "<=", "count_gt": ">", "count_ge": ">=",
}
_ORDERING = ("<", "<=", ">", ">=")


class PolicyExportError(ValueError):
    """The IR cannot be represented in the requested target format."""


def _rules_of(ir: Any) -> list[Mapping[str, Any]]:
    if not isinstance(ir, Mapping):
        raise PolicyExportError("policy IR must be a JSON object")
    rules = ir.get("rules")
    if not isinstance(rules, (list, tuple)):
        raise PolicyExportError("policy IR must carry a 'rules' list")
    for index, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            raise PolicyExportError(f"rule at index {index} must be an object")
        verdict = rule.get("verdict", rule.get("effect"))
        if verdict not in ("ALLOW", "REFUSE"):
            raise PolicyExportError(
                f"rule at index {index} has unsupported verdict {verdict!r}")
    return list(rules)


def _literal(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError) as exc:
        raise PolicyExportError(f"literal is not JSON-serialisable: {exc}") from None


# ----------------------------------------------------------------------
# Rego export
# ----------------------------------------------------------------------

def _rego_ref(operand: Any) -> str:
    if not isinstance(operand, str) or not operand:
        raise PolicyExportError(f"condition operand must be a non-empty string, got {operand!r}")
    parts = operand.split(".")
    head, rest = parts[0], parts[1:]
    if head == "input":
        base = "input"
    elif head == "context":
        base = "input.context"
    elif head in ("principal", "action", "resource"):
        base = "input." + head
    else:
        raise PolicyExportError(
            f"operand {operand!r} has no Rego input mapping (expected input.*, "
            "context.*, principal, action or resource)")
    out = base
    for part in rest:
        if _IDENT_RE.fullmatch(part):
            out += "." + part
        else:
            out += "[" + json.dumps(part, ensure_ascii=False) + "]"
    return out


def _rego_condition(condition: Mapping[str, Any]) -> str:
    operand = _rego_ref(condition.get("operand"))
    operator = condition.get("operator")
    value = condition.get("value")
    literal = _literal(value)
    if operator == "==":
        expr = f"{operand} == {literal}"
    elif operator == "!=":
        expr = f"{operand} != {literal}"
    elif operator in _ORDERING:
        expr = f"{operand} {operator} {literal}"
    elif operator == "in":
        if not isinstance(value, (list, tuple, dict)):
            raise PolicyExportError("'in' condition needs a list, set or object value")
        expr = f"{operand} in {literal}"
    elif operator == "contains":
        expr = f"{literal} in {operand}"
    elif operator == "str_contains":
        expr = f"contains({operand}, {literal})"
    elif operator == "startswith":
        expr = f"startswith({operand}, {literal})"
    elif operator == "endswith":
        expr = f"endswith({operand}, {literal})"
    elif operator == "matches":
        expr = f"regex.match({literal}, {operand})"
    elif operator in _COUNT_SYMBOLS:
        expr = f"count({operand}) {_COUNT_SYMBOLS[operator]} {literal}"
    else:
        raise PolicyExportError(f"unsupported condition operator {operator!r}")
    if condition.get("negated"):
        expr = f"not {expr}"
    return expr


def _rego_scope(scope: Any, name: str) -> list[str]:
    if scope is None:
        return []
    if not isinstance(scope, Mapping):
        raise PolicyExportError(f"{name} scope must be an object, got {type(scope).__name__}")
    operator = scope.get("operator", "any")
    if operator in ("any", "*", None):
        return []
    value = scope.get("value")
    if operator == "==":
        return [f"input.{name} == {_literal(value)}"]
    if operator == "in":
        if not isinstance(value, (list, tuple)):
            raise PolicyExportError(f"{name} 'in' scope needs a list value")
        return [f"input.{name} in {_literal(list(value))}"]
    raise PolicyExportError(f"unsupported {name} scope operator {operator!r}")


def export_ir_to_rego(ir: Mapping[str, Any], package: str = "lokahi.policy") -> str:
    """Render canonical rule IR as Rego v1 source."""
    if not isinstance(package, str) or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*", package):
        raise PolicyExportError(f"invalid Rego package name {package!r}")
    rules = _rules_of(ir)
    lines = [
        f"package {package}",
        "",
        "default allow := false",
        "",
    ]
    for rule in rules:
        verdict = rule.get("verdict", rule.get("effect"))
        head = "allow" if verdict == "ALLOW" else "deny"
        conditions: list[str] = []
        for scope_name in ("principal", "action", "resource"):
            conditions.extend(_rego_scope(rule.get(scope_name), scope_name))
        raw_conditions = rule.get("conditions") or []
        if not isinstance(raw_conditions, (list, tuple)):
            raise PolicyExportError("rule conditions must be a list")
        for condition in raw_conditions:
            if not isinstance(condition, Mapping):
                raise PolicyExportError("rule condition must be an object")
            conditions.append(_rego_condition(condition))
        if head == "allow":
            # IR semantics: a matching REFUSE rule always beats ALLOW, so
            # every allow rule also requires that no deny rule fired.
            conditions.append("not deny")
        rule_id = rule.get("id")
        if isinstance(rule_id, str) and rule_id:
            lines.append(f"# rule: {rule_id}")
        lines.append(f"{head} if {{")
        for condition in conditions:
            lines.append(f"\t{condition}")
        lines.append("}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ----------------------------------------------------------------------
# Cedar export
# ----------------------------------------------------------------------

def _cedar_operand(operand: Any) -> str:
    if not isinstance(operand, str) or not operand:
        raise PolicyExportError(f"condition operand must be a non-empty string, got {operand!r}")
    parts = operand.split(".")
    head, rest = parts[0], parts[1:]
    if head == "context":
        base = "context"
    elif head == "input":
        if rest and rest[0] in ("principal", "action", "resource"):
            base = rest[0]
            rest = rest[1:]
        elif rest and rest[0] == "context":
            base = "context"
            rest = rest[1:]
        else:
            base = "context"
    elif head in ("principal", "action", "resource"):
        base = head
    else:
        raise PolicyExportError(
            f"operand {operand!r} has no Cedar mapping (expected input.*, "
            "context.*, principal, action or resource)")
    out = base
    for part in rest:
        if not _IDENT_RE.fullmatch(part):
            raise PolicyExportError(
                f"operand {operand!r} has a non-identifier segment {part!r} "
                "that Cedar cannot address")
        out += "." + part
    return out


def _cedar_entity(value: Any, *, action: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise PolicyExportError(f"Cedar entity scope value must be a string, got {value!r}")
    if "::" in value:
        entity_type, entity_id = value.split("::", 1)
        if not _IDENT_RE.fullmatch(entity_type) or not entity_id:
            raise PolicyExportError(f"unsupported Cedar entity {value!r}")
        return f'{entity_type}::"{entity_id}"'
    if action:
        return f'Action::"{value}"'
    raise PolicyExportError(
        f"Cedar export needs an entity-typed scope value (Type::id), got {value!r}")


def _cedar_literal(value: Any, *, entity: bool = False) -> str:
    if entity:
        return _cedar_entity(value)
    if isinstance(value, Mapping):
        raise PolicyExportError("Cedar export does not support object literals")
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_cedar_literal(item) for item in value) + "]"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        raise PolicyExportError("Cedar has no null literal")
    if isinstance(value, (int, float)):
        return json.dumps(value)
    raise PolicyExportError(f"unsupported Cedar literal {value!r}")


def _cedar_like_pattern(text: str, *, prefix: bool, suffix: bool) -> str:
    escaped = text.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?")
    return '"' + ("*" if not prefix else "") + escaped + ("*" if not suffix else "") + '"'


def _cedar_condition(condition: Mapping[str, Any]) -> str:
    operand = _cedar_operand(condition.get("operand"))
    operator = condition.get("operator")
    value = condition.get("value")
    entity_operand = operand.split(".", 1)[0] in ("principal", "action", "resource") and (
        "." not in operand)
    if operator in ("==", "!=") or operator in _ORDERING:
        if entity_operand and isinstance(value, str):
            literal = _cedar_entity(value, action=(operand == "action"))
        else:
            literal = _cedar_literal(value)
        return f"{operand} {operator} {literal}"
    if operator == "in":
        if not isinstance(value, (list, tuple)):
            raise PolicyExportError("'in' condition needs a list value")
        if entity_operand:
            items = ", ".join(_cedar_entity(item) for item in value)
            return f"{operand} in [{items}]"
        literal = _cedar_literal(list(value))
        return f"{literal}.contains({operand})"
    if operator == "contains":
        return f"{operand}.contains({_cedar_literal(value)})"
    if operator == "str_contains":
        if not isinstance(value, str):
            raise PolicyExportError("str_contains needs a string literal")
        return f"{operand} like {_cedar_like_pattern(value, prefix=False, suffix=False)}"
    if operator == "startswith":
        if not isinstance(value, str):
            raise PolicyExportError("startswith needs a string literal")
        return f"{operand} like {_cedar_like_pattern(value, prefix=True, suffix=False)}"
    if operator == "endswith":
        if not isinstance(value, str):
            raise PolicyExportError("endswith needs a string literal")
        return f"{operand} like {_cedar_like_pattern(value, prefix=False, suffix=True)}"
    if operator == "matches":
        raise PolicyExportError("Cedar export has no equivalent for regex 'matches'")
    if operator in _COUNT_SYMBOLS:
        raise PolicyExportError("Cedar export has no equivalent for count() comparisons")
    raise PolicyExportError(f"unsupported condition operator {operator!r}")


def _cedar_scope(scope: Any, name: str) -> str:
    if scope is None:
        return name
    if not isinstance(scope, Mapping):
        raise PolicyExportError(f"{name} scope must be an object, got {type(scope).__name__}")
    operator = scope.get("operator", "any")
    if operator in ("any", "*", None):
        return name
    value = scope.get("value")
    if operator == "==":
        return f"{name} == {_cedar_entity(value, action=(name == 'action'))}"
    if operator == "in":
        if not isinstance(value, (list, tuple)):
            raise PolicyExportError(f"{name} 'in' scope needs a list value")
        items = ", ".join(_cedar_entity(item, action=(name == "action")) for item in value)
        return f"{name} in [{items}]"
    raise PolicyExportError(f"unsupported {name} scope operator {operator!r}")


def export_ir_to_cedar(ir: Mapping[str, Any]) -> str:
    """Render canonical rule IR as a Cedar policy set."""
    rules = _rules_of(ir)
    lines = ["// Exported from Lokahi rule IR (lokahi-rule-ir/1)"]
    for rule in rules:
        verdict = rule.get("verdict", rule.get("effect"))
        keyword = "permit" if verdict == "ALLOW" else "forbid"
        principal = _cedar_scope(rule.get("principal"), "principal")
        action = _cedar_scope(rule.get("action"), "action")
        resource = _cedar_scope(rule.get("resource"), "resource")
        lines.append(f"{keyword}(")
        lines.append(f"  {principal},")
        lines.append(f"  {action},")
        lines.append(f"  {resource}")
        lines.append(")")
        raw_conditions = rule.get("conditions") or []
        if not isinstance(raw_conditions, (list, tuple)):
            raise PolicyExportError("rule conditions must be a list")
        positive: list[str] = []
        negated: list[str] = []
        for condition in raw_conditions:
            if not isinstance(condition, Mapping):
                raise PolicyExportError("rule condition must be an object")
            expr = _cedar_condition(condition)
            if condition.get("negated"):
                negated.append(expr)
            else:
                positive.append(expr)
        if positive:
            lines.append("when {")
            lines.append("  " + " &&\n  ".join(positive))
            lines.append("}")
        for expr in negated:
            lines.append("unless {")
            lines.append(f"  {expr}")
            lines.append("}")
        lines[-1] = lines[-1] + ";"
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ----------------------------------------------------------------------
# OPA bundle export
# ----------------------------------------------------------------------

def export_ir_to_opa_bundle(ir: Mapping[str, Any], package: str = "lokahi.policy",
                            data: Optional[Mapping[str, Any]] = None,
                            revision: Optional[str] = None) -> bytes:
    """Build a deterministic OPA bundle (``tar.gz``) for ``opa eval -b``."""
    rego = export_ir_to_rego(ir, package=package)
    root = package.split(".", 1)[0]
    if revision is None:
        revision = hashlib.sha256(rego.encode("utf-8")).hexdigest()[:16]
    manifest = {"roots": [root], "revision": revision}
    files: dict[str, bytes] = {
        ".manifest": (json.dumps(manifest, sort_keys=True, separators=(",", ":"))
                      + "\n").encode("utf-8"),
        "policy.rego": rego.encode("utf-8"),
    }
    if data is not None:
        if not isinstance(data, Mapping):
            raise PolicyExportError("bundle data must be a JSON object")
        files["data.json"] = (json.dumps(data, sort_keys=True, indent=2)
                              + "\n").encode("utf-8")
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w") as tar:
            for name in sorted(files):
                payload = files[name]
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                info.mtime = 0
                info.mode = 0o644
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                tar.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()
