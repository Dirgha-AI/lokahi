# -*- coding: utf-8 -*-
"""Measure how much of the real Rego language Lokahi's frontend covers.

Ground truth is OPA's own tree (read-only): every ``*.rego`` file under the
clone is fed to :func:`lokahi_policy_frontends.parse_rego_to_ir` and the
result is classified as *parsed* (zero errors and at least one rule -- the
condition under which the ``robot`` profile accepts the file) or *refused*,
with a construct-level reason code taken from the frontend's first error.

Two complementary views are reported:

* **Primary refusal reasons** -- each refused file is assigned the reason
  code of its *first* error. Later errors in the same file are resync noise
  (the parser recovers line by line), so they are only used for the
  secondary "files affected" column, and pure resync artifacts
  (``resync_cascade``: a stray ``}``/``]``/``)`` after recovery) are
  excluded there and reported separately.
* **Construct feature scan** -- a heuristic textual scan (comments stripped,
  string literals blanked) counts how many files use each Rego construct
  (comprehensions, ``every``, ``some ... in``, functions, ``else``, ...).
  This is parser-independent evidence for ranking what to build next, and
  is also computed over the subset of files that actually define
  ``allow``/``deny`` decision rules -- the policies this subset frontend
  exists to compile. Most of the OPA corpus is formatter fixtures, library
  modules and fragments that are *correctly* refused; the stratification
  by corpus bucket keeps that honest.

Stdlib only, deterministic output. Usage::

    python tools/measure_rego_coverage.py \
        [--opa-root D:\\...\\competitive\\opa\\repo] \
        [--report docs/REGO-COVERAGE.md] [--json results.json] \
        [--baseline before.json]

``--baseline`` takes a JSON file written by an earlier run (``--json``) and
adds a before/after improvement section to the report.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from collections import Counter
from typing import Any, Optional

_TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_TOOLS_DIR)
if _TOOLS_DIR not in sys.path:
    sys.path.insert(0, _TOOLS_DIR)

from lokahi_policy_frontends import parse_rego_to_ir  # noqa: E402

DEFAULT_OPA_ROOT = os.environ.get(
    "REGO_COVERAGE_OPA_ROOT",
    r"D:\Programs\Capy\workspace\competitive\opa\repo")

# ----------------------------------------------------------------------
# Reason codes: frontend error message -> construct-level code
# ----------------------------------------------------------------------

REASON_LABELS = {
    "default_assign_operator": "default with := (Rego v1 spelling)",
    "unsupported_default": "unsupported default statement",
    "unsupported_default_value": "default other than 'default allow = false'",
    "duplicate_default": "duplicate default statement",
    "malformed_package": "malformed package declaration",
    "missing_package": "missing package declaration",
    "duplicate_package": "duplicate package declaration",
    "package_after_rules": "package declaration after rules",
    "malformed_import": "malformed import line",
    "variable_assignment_in_body": ":= assignment inside a rule body",
    "data_reference": "data.* reference in a condition",
    "empty_or_unmappable_body": "allow/deny body with no mappable conditions",
    "allow_value_head": "allow rule with a [value]/contains head",
    "allow_false_head": "'allow = false' head",
    "deny_value_head": "deny rule with a = value head",
    "contains_head": "allow/deny contains head with element outside the subset",
    "condition_function_call": "function/builtin call as a condition",
    "unmapped_condition": "condition outside the comparison subset",
    "unsupported_literal": "unsupported literal (object/set/null/ref value)",
    "disjunction_condition": "|| disjunction in a condition block",
    "conflicting_scope_conditions": "conflicting principal/action/resource conditions",
    "function_definition_or_call": "function definition or bare call at top level",
    "top_level_assignment": "top-level := / = assignment or rule value",
    "non_decision_rule_head": "rule head that is not allow/deny",
    "decision_rule_head_variant": "allow/deny head variant outside the subset",
    "unexpected_top_level": "other unexpected top-level text",
    "lexical_unbalanced": "unterminated string/bracket/comment",
    "no_decision_rules": "no allow/deny rules found",
    "parser_internal_error": "frontend internal error (bug: investigate)",
    "resync_cascade": "resync artifact after an earlier error (not a construct)",
    "other": "unclassified frontend error",
}

_UNEXPECTED_RE = re.compile(r"^unexpected top-level text '(.*)'$", re.DOTALL)


def _classify_unexpected(snippet: str) -> str:
    snippet = snippet.strip()
    if snippet[:1] in ("}", "]", ")"):
        return "resync_cascade"
    if re.match(r"(?:allow|deny)\s+contains\b", snippet):
        return "contains_head"
    if re.match(r"(?:allow|deny)\b", snippet):
        return "decision_rule_head_variant"
    if re.match(r"[A-Za-z_][A-Za-z0-9_.]*\s*\(", snippet):
        return "function_definition_or_call"
    if re.match(r"[A-Za-z_][A-Za-z0-9_.]*(?:\[[^\]]*\])?\s*(?::=|=)", snippet):
        return "top_level_assignment"
    if re.match(r"[A-Za-z_][A-Za-z0-9_.]*", snippet):
        return "non_decision_rule_head"
    return "unexpected_top_level"


def classify_error(message: str) -> str:
    """Map one frontend error ``message`` to a construct-level reason code."""
    if message.startswith("unsupported default statement"):
        return "default_assign_operator" if ":=" in message else "unsupported_default"
    if "only 'default allow = false' is supported" in message:
        return "unsupported_default_value"
    if message == "duplicate default allow statement":
        return "duplicate_default"
    if message == "malformed package declaration":
        return "malformed_package"
    if message == "missing package declaration":
        return "missing_package"
    if message == "duplicate package declaration":
        return "duplicate_package"
    if message == "package declaration must precede the rules":
        return "package_after_rules"
    if message.startswith("malformed import"):
        return "malformed_import"
    if message.startswith("variable assignment"):
        return "variable_assignment_in_body"
    if message.startswith("data.* references"):
        return "data_reference"
    if message == "allow/deny rule body has no mappable conditions":
        return "empty_or_unmappable_body"
    if "heads are outside the supported subset" in message:
        if message.startswith("allow with a"):
            return "allow_value_head"
        if message.startswith("'allow contains"):
            return "allow_value_head"
        if message.startswith("'allow = false'"):
            return "allow_false_head"
        if message.startswith("'deny ="):
            return "deny_value_head"
        if "with a template or call element" in message:
            return "contains_head"
        return "other"
    if "with a template or call element" in message:
        return "contains_head"
    if message.startswith("disjunction (||)"):
        return "disjunction_condition"
    if "cannot be mapped to one scope" in message:
        return "conflicting_scope_conditions"
    if message.startswith(("unmapped condition", "unmapped 'in' condition")):
        return "condition_function_call" if "(" in message else "unmapped_condition"
    if message.startswith("unsupported literal") or "expected a string literal" in message:
        return "unsupported_literal"
    if message.startswith("unsupported escape"):
        return "unsupported_literal"
    unexpected = _UNEXPECTED_RE.match(message)
    if unexpected:
        return _classify_unexpected(unexpected.group(1))
    if message == "no allow/deny rules found":
        return "no_decision_rules"
    if message.startswith(("unterminated", "unbalanced")):
        return "lexical_unbalanced"
    if message.startswith("unparseable Rego policy"):
        if "unterminated" in message or "unbalanced" in message:
            return "lexical_unbalanced"
        return "parser_internal_error"
    return "other"


# ----------------------------------------------------------------------
# Heuristic construct feature scan (comments/strings blanked first)
# ----------------------------------------------------------------------

_FEATURES: list[tuple[str, str, re.Pattern]] = [
    ("decision_rules", "allow/deny decision rules",
     re.compile(r"(?m)^[ \t]*(?:allow|deny)\b")),
    ("test_rules", "test_* rules",
     re.compile(r"(?m)^[ \t]*test_[A-Za-z0-9_]+\b")),
    ("contains_heads", "allow/deny contains heads",
     re.compile(r"(?m)^[ \t]*(?:allow|deny)[ \t]+contains\b")),
    ("one_liner_rules", "one-liner rule bodies (if <expr>)",
     re.compile(r"(?m)^[ \t]*(?:allow|deny)\b[^\n{]*\bif[ \t]+[^\s{]")),
    ("default_assign_operator", "default with :=",
     re.compile(r"(?m)^[ \t]*default[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:=")),
    ("comprehensions", "comprehensions ([x | ...] / {x | ...})",
     re.compile(r"[\[{][^\]\n{}]*\|[^\]\n{}]*[\]}]")),
    ("every", "every ... in",
     re.compile(r"\bevery[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+in\b")),
    ("some_in", "some x in ... iteration",
     re.compile(r"\bsome[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+in\b")),
    ("some_decl", "some x declarations",
     re.compile(r"\bsome[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*(?:,|\n|$)")),
    ("else_chains", "else chains",
     re.compile(r"(?:^|\})[ \t]*else\b", re.M)),
    ("function_definitions", "function definitions f(x) :=/= ...",
     re.compile(r"(?m)^[ \t]*[A-Za-z_][A-Za-z0-9_.]*\([^()\n]*\)[ \t]*(?::=|=)")),
    ("with_keyword", "with ... as mocking",
     re.compile(r"\bwith[ \t]+(?:input|data)\b")),
    ("assignments", ":= assignments",
     re.compile(r":=")),
    ("builtin_calls", "builtin calls (count/startswith/sprintf/...)",
     re.compile(r"\b(?:startswith|endswith|count|sum|max|min|sprintf|glob\.match|"
                r"regex\.match|object\.get|array\.concat|semver\.|time\.|io\.jwt\.|"
                r"json\.|net\.cidr_|strings\.|http\.send)\b")),
    ("data_refs", "data.* references",
     re.compile(r"\bdata\.")),
    ("bracket_refs", "bracket references input[\"...\"] / x[i]",
     re.compile(r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*\[")),
    ("string_templates", 'string templates $"..."',
     re.compile(r'\$"')),
    ("arithmetic", "arithmetic in expressions (+ - * / %)",
     re.compile(r"[A-Za-z0-9_\)\]][ \t]*[-+*/%][ \t]*[A-Za-z0-9_\(\[]")),
    ("infix_and_or", "infix and/or operators",
     re.compile(r"\b(?:and|or)\b")),
]

def _blank_strings_and_comments(source: str) -> tuple[str, bool]:
    """Blank string-literal and comment characters, preserving offsets/newlines.

    Also reports whether a ``$"..."`` string template was seen (the ``$``
    survives blanking but the quote does not, so the pattern cannot be
    matched against the blanked text afterwards)."""
    out: list[str] = []
    i = 0
    quote: Optional[str] = None
    has_template = False
    while i < len(source):
        ch = source[i]
        if quote is not None:
            if ch == "\n":
                out.append(ch)
            elif quote == '"' and ch == "\\" and i + 1 < len(source):
                out.append(" ")
                i += 1
                out.append("\n" if source[i] == "\n" else " ")
            elif ch == quote:
                quote = None
                out.append(" ")
            else:
                out.append(" ")
            i += 1
            continue
        if ch == "$" and source[i + 1:i + 2] == '"':
            has_template = True
        if ch in ('"', "`"):
            quote = ch
            out.append(" ")
            i += 1
            continue
        if ch == "#":
            while i < len(source) and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out), has_template


def scan_features(source: str) -> dict[str, bool]:
    """Heuristic construct presence per feature (see ``_FEATURES``)."""
    blanked, has_template = _blank_strings_and_comments(source)
    found = {name: bool(pattern.search(blanked)) for name, _label, pattern in _FEATURES}
    if "string_templates" in found:
        found["string_templates"] = has_template
    return found


# ----------------------------------------------------------------------
# Corpus walk and measurement
# ----------------------------------------------------------------------

def corpus_bucket(rel_posix: str) -> str:
    parts = rel_posix.split("/")
    if parts[0] == "docs":
        return "docs examples"
    if "format" in parts and "testfiles" in parts:
        return "formatter fixtures"
    if "testdata" in parts:
        return "testdata"
    if parts[0] == "build":
        return "repo own policies (build/)"
    if parts[-1].endswith("_test.rego") or "test" in parts:
        return "tests"
    return "library/other"


def collect_rego_files(opa_root: str) -> list[str]:
    found: list[str] = []
    for dirpath, dirs, names in os.walk(opa_root):
        dirs.sort()
        for name in sorted(names):
            if name.endswith(".rego"):
                found.append(os.path.join(dirpath, name))
    return sorted(found)


def _opa_head_sha(opa_root: str) -> Optional[str]:
    try:
        result = subprocess.run(
            ["git", "-C", opa_root, "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    sha = result.stdout.strip()
    return sha or None


def measure(opa_root: str) -> dict[str, Any]:
    files = collect_rego_files(opa_root)
    records: list[dict[str, Any]] = []
    for path in files:
        rel = os.path.relpath(path, opa_root).replace(os.sep, "/")
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                source = handle.read()
            read_error = None
        except OSError as exc:
            source, read_error = "", str(exc)
        # Agent profile keeps parsed rules alongside errors; "parsed" below
        # (zero errors) is exactly the robot-profile acceptance condition.
        ir = parse_rego_to_ir(source, profile="agent") if read_error is None else {
            "rules": [], "errors": [{"code": "read_error", "message": read_error}]}
        errors = ir.get("errors", [])
        codes = [classify_error(str(e.get("message", ""))) for e in errors]
        primary = next((c for c in codes if c != "resync_cascade"),
                       codes[0] if codes else None)
        features = scan_features(source)
        records.append({
            "path": rel,
            "bucket": corpus_bucket(rel),
            "parsed": not errors and bool(ir.get("rules")),
            "partial": bool(errors and ir.get("rules")),
            "rules": len(ir.get("rules", [])),
            "error_codes": codes,
            "primary_reason": primary,
            "first_message": str(errors[0].get("message", "")) if errors else "",
            "decision_policy": bool(features.get("decision_rules")),
            "features": features,
        })

    refused = [r for r in records if not r["parsed"]]
    primary_counts = Counter(r["primary_reason"] for r in refused)
    any_counts: Counter = Counter()
    examples: dict[str, str] = {}
    messages: dict[str, str] = {}
    for record in records:  # records are in sorted-path order: stable examples
        for code in set(record["error_codes"]):
            if code != "resync_cascade":
                any_counts[code] += 1
        primary = record["primary_reason"]
        if primary and primary not in examples:
            examples[primary] = record["path"]
            messages[primary] = record["first_message"]
    cascade_files = sum(1 for r in records if "resync_cascade" in r["error_codes"])

    buckets: dict[str, dict[str, int]] = {}
    for record in records:
        bucket = buckets.setdefault(record["bucket"], {"files": 0, "parsed": 0})
        bucket["files"] += 1
        bucket["parsed"] += int(record["parsed"])

    decision = [r for r in records if r["decision_policy"]]
    refusal_by_code = []
    for code, count in primary_counts.most_common():
        refusal_by_code.append({
            "code": code,
            "label": REASON_LABELS.get(code, code),
            "primary_files": count,
            "any_files": any_counts.get(code, 0),
            "example": examples.get(code, ""),
            "message": messages.get(code, ""),
        })
    refusal_by_code.sort(key=lambda row: (-row["primary_files"], row["code"]))

    def feature_totals(subset: list[dict[str, Any]]) -> dict[str, int]:
        totals = Counter()
        for record in subset:
            for name, present in record["features"].items():
                if present:
                    totals[name] += 1
        return dict(totals)

    refused_decision = [r for r in decision if not r["parsed"]]
    reasons_decision_refused: Counter = Counter()
    primary_decision_refused: Counter = Counter()
    for record in refused_decision:
        for code in set(record["error_codes"]):
            if code != "resync_cascade":
                reasons_decision_refused[code] += 1
        if record["primary_reason"]:
            primary_decision_refused[record["primary_reason"]] += 1
    return {
        "opa_root": opa_root,
        "opa_head": _opa_head_sha(opa_root),
        "total_files": len(records),
        "parsed_files": sum(1 for r in records if r["parsed"]),
        "partial_files": sum(1 for r in records if r["partial"] and not r["parsed"]),
        "refused_files": len(refused),
        "cascade_files": cascade_files,
        "decision_files": len(decision),
        "decision_parsed": sum(1 for r in decision if r["parsed"]),
        "buckets": buckets,
        "refusals": refusal_by_code,
        "features_overall": feature_totals(records),
        "features_decision_refused": feature_totals(refused_decision),
        "reasons_decision_refused": dict(reasons_decision_refused),
        "primary_decision_refused": dict(primary_decision_refused),
        "parsed_paths": sorted(r["path"] for r in records if r["parsed"]),
        "records": records,
    }


# ----------------------------------------------------------------------
# Report rendering
# ----------------------------------------------------------------------

def _pct(part: int, whole: int) -> str:
    return f"{(100.0 * part / whole):.1f}%" if whole else "n/a"


# Effort/rationale keyed by primary reason code (first blocker per file).
PRIMARY_NOTES: dict[str, tuple[str, str]] = {
    "top_level_assignment": ("M", "top-level := constants and helper rule "
                                   "values feeding decision rules; needs an "
                                   "environment or literal-constant propagation"),
    "non_decision_rule_head": ("L", "helper predicates called from decision "
                                     "rules; needs helper-rule evaluation"),
    "function_definition_or_call": ("L", "bounded function inlining ships; "
                                          "remaining calls need conditional "
                                          "returns or multi-clause inlining"),
    "condition_function_call": ("M", "builtin calls in conditions "
                                     "(startswith/count/sprintf/...); only "
                                     "exact-match builtins can map to IR operators"),
    "unmapped_condition": ("M", "conditions outside the comparison subset "
                                "(every/some/arithmetic/infix and-or); see the "
                                "feature scan for the split"),
    "variable_assignment_in_body": ("M", "body := bindings need an environment; "
                                         "literal-only bindings could propagate"),
    "unsupported_literal": ("S", "object/set/null literal values in comparisons"),
    "contains_head": ("M", "contains elements that are templates or calls "
                           "need expression evaluation"),
    "data_reference": ("L", "data.* joins are outside a single-request gate"),
    "decision_rule_head_variant": ("M", "allow/deny head variants "
                                        "(allow := <ref>, deny = ...)"),
    "empty_or_unmappable_body": ("M", "rule bodies with no mappable comparison"),
    "default_assign_operator": ("S", "defaults for heads other than allow "
                                     "(the := spelling itself is supported)"),
    "unsupported_default": ("S", "defaults for heads other than allow"),
    "unsupported_default_value": ("M", "non-fail-closed defaults change "
                                       "decision semantics; needs a design decision"),
    "missing_package": ("S", "package-less fragments; accepting them changes "
                             "the module contract"),
    "malformed_package": ("S", "package paths outside ident/quoted-segment form"),
    "package_after_rules": ("S", "package declaration after other statements"),
    "duplicate_package": ("-", "duplicate package declarations"),
    "duplicate_default": ("-", "duplicate default statements"),
    "malformed_import": ("S", "import lines outside ref[ as name] form"),
    "conflicting_scope_conditions": ("M", "several values for one scope in a rule"),
    "disjunction_condition": ("M", "|| needs rule splitting or an OR condition form"),
    "allow_false_head": ("-", "deliberately refused; rewrite as deny"),
    "deny_value_head": ("-", "deliberately refused; rewrite as deny[...]/deny contains"),
    "allow_value_head": ("-", "deliberately refused; rewrite as allow if {...}"),
    "no_decision_rules": ("-", "no allow/deny rules present; refusal is correct"),
    "lexical_unbalanced": ("S", "lexer edge: unterminated string/bracket"),
    "parser_internal_error": ("-", "frontend bug: investigate before anything else"),
    "unexpected_top_level": ("?", "unclassified top-level text; inspect the example"),
    "other": ("?", "unclassified frontend error; inspect the example"),
}


def _ranked_next_constructs(result: dict[str, Any]) -> list[tuple[str, int, str, str]]:
    """Rank missing constructs by first blocker among refused decision files.

    One row per reason code: the count is how many refused allow/deny
    files hit that construct first. Feature prevalence (previous section)
    is context only -- a file can *contain* a supported construct and
    still be refused for a later one, so presence must not rank here."""
    rows: list[tuple[str, int, str, str]] = []
    for code, count in result.get("primary_decision_refused", {}).items():
        if code == "resync_cascade":
            continue
        effort, note = PRIMARY_NOTES.get(code, ("?", ""))
        rows.append((REASON_LABELS.get(code, code), count, effort, note))
    rows.sort(key=lambda item: (-item[1], item[0]))
    return rows[:12]


def render_report(result: dict[str, Any], baseline: Optional[dict[str, Any]] = None) -> str:
    total = result["total_files"]
    parsed = result["parsed_files"]
    refused = result["refused_files"]
    lines: list[str] = []
    lines.append("# Rego coverage of the Lokahi frontend, measured against OPA")
    lines.append("")
    lines.append("Generated by `tools/measure_rego_coverage.py`; re-running it "
                 "regenerates this file. Do not hand-edit counts here.")
    lines.append("")
    lines.append(f"- OPA corpus: `{result['opa_root']}`"
                 + (f" at `{result['opa_head']}`" if result["opa_head"] else "")
                 + f" ({total} `*.rego` files)")
    lines.append("- Parser under test: `tools/lokahi_policy_frontends.py` "
                 "`parse_rego_to_ir` (agent profile used only to count "
                 "partially parsed rules; *parsed* means zero errors, which "
                 "is exactly the robot-profile acceptance condition)")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append("| | files | share |")
    lines.append("|---|---|---|")
    lines.append(f"| total `.rego` files | {total} | 100.0% |")
    lines.append(f"| fully parsed | {parsed} | {_pct(parsed, total)} |")
    lines.append(f"| refused (≥1 error) | {refused} | {_pct(refused, total)} |")
    lines.append(f"| partially parsed (some rules kept in agent profile; "
                 f"the robot profile refuses these wholesale) | "
                 f"{result['partial_files']} | {_pct(result['partial_files'], total)} |")
    lines.append("")
    lines.append(f"Of the corpus, {result['decision_files']} files define "
                 f"`allow`/`deny` decision rules — the policies this subset "
                 f"frontend exists to compile. Of those, "
                 f"{result['decision_parsed']} parse fully "
                 f"({_pct(result['decision_parsed'], result['decision_files'])}). "
                 "The rest of the corpus is formatter fixtures, library "
                 "modules, fragments and tests that are correctly refused: "
                 "they are not decision policies, so a refusal there is the "
                 "fail-closed frontend working as designed, not a missing "
                 "construct. The construct rankings below separate the two.")
    lines.append("")
    if result.get("parsed_paths"):
        lines.append("Parsed files: " + ", ".join(
            f"`{path}`" for path in result["parsed_paths"][:20])
            + ("" if len(result["parsed_paths"]) <= 20
               else f" (+{len(result['parsed_paths']) - 20} more)"))
        lines.append("")
    lines.append("## Corpus stratification")
    lines.append("")
    lines.append("| bucket | files | parsed |")
    lines.append("|---|---|---|")
    for bucket in sorted(result["buckets"]):
        row = result["buckets"][bucket]
        lines.append(f"| {bucket} | {row['files']} | {row['parsed']} |")
    lines.append("")
    lines.append("## Refusal reasons (construct level)")
    lines.append("")
    lines.append("Each refused file contributes one *primary* reason (its first "
                 "frontend error, mapped to a construct code) plus any-errors "
                 "counts (a file appears once per distinct code it triggered; "
                 "pure resync artifacts after recovery are excluded and "
                 "counted separately).")
    lines.append("")
    lines.append("| primary reason | primary files | files affected (any error) | example |")
    lines.append("|---|---|---|---|")
    for row in result["refusals"]:
        lines.append(f"| {row['label']} (`{row['code']}`) | {row['primary_files']} "
                     f"| {row['any_files']} | `{row['example']}` |")
    lines.append("")
    lines.append(f"({result['cascade_files']} files also produced resync-cascade "
                 "artifacts — stray closing brackets seen after line recovery. "
                 "These are parser-recovery noise, not language constructs, "
                 "and are excluded above.)")
    lines.append("")
    lines.append("## Construct prevalence (heuristic source scan)")
    lines.append("")
    lines.append("Parser-independent textual scan (comments stripped, strings "
                 "blanked). Counts overlap; a file using several constructs "
                 "appears in several rows. The right column restricts to "
                 "refused files that define allow/deny rules — the population "
                 "where a missing construct actually blocks a decision policy.")
    lines.append("")
    lines.append("| construct | all files | refused decision files |")
    lines.append("|---|---|---|")
    labels = {name: label for name, label, _pattern in _FEATURES}
    for name, _label, _pattern in sorted(
            _FEATURES, key=lambda item: -result["features_overall"].get(item[0], 0)):
        overall = result["features_overall"].get(name, 0)
        if not overall:
            continue
        lines.append(f"| {labels[name]} (`{name}`) | {overall} "
                     f"| {result['features_decision_refused'].get(name, 0)} |")
    lines.append("")
    lines.append("## Ranked next constructs to implement")
    lines.append("")
    lines.append("Ranked by first blocker (primary reason) among refused "
                 "decision-policy files: each refused file counts once, "
                 "against the first unsupported construct it hits. "
                 "(effort: S = small syntax addition, M = needs evaluator "
                 "support, L = new evaluation semantics). Fail-closed robot "
                 "semantics are not negotiable: a construct is only added "
                 "when its IR mapping is exact.")
    lines.append("")
    lines.append("| # | construct (first blocker) | refused decision files | effort | note |")
    lines.append("|---|---|---|---|---|")
    for rank, (label, count, effort, note) in enumerate(
            _ranked_next_constructs(result), start=1):
        lines.append(f"| {rank} | {label} | {count} | {effort} | {note} |")
    lines.append("")
    if baseline is not None:
        lines.append("## Improvement over baseline")
        lines.append("")
        before_codes = {row["code"]: row["primary_files"] for row in baseline.get("refusals", [])}
        lines.append(f"- Fully parsed files: {baseline.get('parsed_files', '?')} → "
                     f"{parsed} (of {total})")
        lines.append(f"- Decision-policy files parsed: "
                     f"{baseline.get('decision_parsed', '?')} → "
                     f"{result['decision_parsed']} (of {result['decision_files']})")
        lines.append("")
        lines.append("Counts that rise are files whose first blocker moved "
                     "past a newly supported construct to the next "
                     "unsupported one — progress in sequence, not regressions. "
                     "File-level parsed counts stay low while any single "
                     "unsupported construct anywhere in a file refuses the "
                     "whole file (fail-closed), so construct-level primary "
                     "reasons are the honest progress signal.")
        lines.append("")
        lines.append("| primary reason | before | after |")
        lines.append("|---|---|---|")
        after_codes = {row["code"]: row["primary_files"] for row in result["refusals"]}
        for code in sorted(set(before_codes) | set(after_codes),
                           key=lambda c: -before_codes.get(c, 0)):
            if before_codes.get(code, 0) == after_codes.get(code, 0):
                continue
            label = REASON_LABELS.get(code, code)
            lines.append(f"| {label} (`{code}`) | {before_codes.get(code, 0)} "
                         f"| {after_codes.get(code, 0)} |")
        lines.append("")
    lines.append("## Method and limits")
    lines.append("")
    lines.append("- Corpus: every `*.rego` file in the OPA clone (docs "
                 "examples, formatter testfiles, testdata, the repo's own "
                 "CI policies). Paths are reported relative to the clone.")
    lines.append("- A file is *parsed* iff the frontend returns zero errors "
                 "and at least one rule; anything else is *refused* (in the "
                 "robot profile the whole file becomes one fail-closed "
                 "REFUSE rule).")
    lines.append("- Primary reasons use the first error only; the frontend "
                 "recovers per line, so later errors cascade and are only "
                 "counted in the any-error column. Resync artifacts "
                 "(`resync_cascade`) are excluded from both.")
    lines.append("- Feature prevalence is a heuristic regex scan over "
                 "comment-stripped, string-blanked source; treat counts as "
                 "evidence for ranking, not as a formal grammar audit.")
    lines.append("- Refusal of a non-decision module (helpers, functions, "
                 "formatter fixtures, fragments) is correct behaviour for a "
                 "fail-closed decision frontend, not a coverage defect.")
    lines.append("")
    return "\n".join(lines)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure Rego coverage of the Lokahi frontend against OPA's corpus.")
    parser.add_argument("--opa-root", default=DEFAULT_OPA_ROOT,
                        help="OPA clone to measure (default: %(default)s)")
    parser.add_argument("--report", default=os.path.join(_REPO_ROOT, "docs", "REGO-COVERAGE.md"),
                        help="report markdown output path")
    parser.add_argument("--json", dest="json_out", default=None,
                        help="optional machine-readable results JSON output path")
    parser.add_argument("--baseline", default=None,
                        help="earlier --json results to diff against in the report")
    parser.add_argument("--opa-label", default=None,
                        help="corpus label shown in the report (default: --opa-root)")
    args = parser.parse_args(argv)

    if not os.path.isdir(args.opa_root):
        print(f"OPA corpus not found: {args.opa_root}", file=sys.stderr)
        return 2

    baseline = None
    if args.baseline:
        with open(args.baseline, encoding="utf-8") as handle:
            baseline = json.load(handle)

    result = measure(args.opa_root)
    if args.opa_label:
        result["opa_root"] = args.opa_label
        result["opa_head"] = None
    report_dir = os.path.dirname(os.path.abspath(args.report))
    os.makedirs(report_dir, exist_ok=True)
    with open(args.report, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(render_report(result, baseline))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(result, handle, indent=1, sort_keys=True)
            handle.write("\n")
    print(f"files={result['total_files']} parsed={result['parsed_files']} "
          f"refused={result['refused_files']} "
          f"decision={result['decision_files']} "
          f"decision_parsed={result['decision_parsed']}")
    top = result["refusals"][:3]
    for row in top:
        print(f"  primary[{row['code']}]={row['primary_files']} e.g. {row['example']}")
    print(f"report: {args.report}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
