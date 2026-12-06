# -*- coding: utf-8 -*-
"""Rego lint for "undefined is not a denial" (T-166), with a small CLI.

The analysis itself lives in :mod:`lokahi_policy_frontends` next to the
Rego parser it complements (:func:`lint_rego`); this module re-exports it
and adds the command-line surface so a policy can be checked before it is
compiled::

    python tools/lokahi_rego_lint.py policy.rego [more.rego ...]
    python tools/lokahi_rego_lint.py --format json policy.rego
    python tools/lokahi_rego_lint.py - < policy.rego

Text output is one finding per line, ``path:line:column: LOK001
missing-default [warning] message``. JSON output is a list of finding
objects (each ``path`` plus the :class:`LintFinding` fields). Exit code is
``1`` when any finding is reported, ``0`` when every file lints clean,
and ``2`` on a usage or I/O error. Pure standard library.

Under OPA a missing field makes the referencing expression undefined --
undefined is not a denial and not ``false`` -- while Lokahi's fail-closed
(robot) profile turns that undefined into REFUSE. The lint flags the
shapes where that gap can bite (missing ``default allow``, bare/nested/
``data.*``/indexed/unbound references, may-be-undefined ``deny`` bodies,
and negation of possibly-missing references); see ``lint_rego`` for the
rule list and its documented limits.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Optional, Sequence, TextIO

try:  # when run as a script from the tools/ directory
    from lokahi_policy_frontends import (
        LINT_DENY_MAY_BE_UNDEFINED,
        LINT_MISSING_DEFAULT,
        LINT_UNDEFINED_REFERENCE,
        LINT_UNDEFINED_UNDER_NEGATION,
        LintFinding,
        lint_rego,
        lint_rego_source,
    )
except ImportError:  # pragma: no cover - package-style import
    from tools.lokahi_policy_frontends import (  # type: ignore[no-redef]
        LINT_DENY_MAY_BE_UNDEFINED,
        LINT_MISSING_DEFAULT,
        LINT_UNDEFINED_REFERENCE,
        LINT_UNDEFINED_UNDER_NEGATION,
        LintFinding,
        lint_rego,
        lint_rego_source,
    )

__all__ = [
    "LintFinding",
    "LINT_MISSING_DEFAULT",
    "LINT_UNDEFINED_REFERENCE",
    "LINT_DENY_MAY_BE_UNDEFINED",
    "LINT_UNDEFINED_UNDER_NEGATION",
    "lint_rego",
    "lint_rego_source",
    "main",
]


def _format_text(path: str, findings: Sequence[LintFinding]) -> list[str]:
    return [
        f"{path}:{finding.line}:{finding.column}: {finding.rule_id} "
        f"{finding.name} [{finding.severity}] {finding.message}"
        for finding in findings
    ]


def main(argv: Optional[Sequence[str]] = None,
         stdin: Optional[TextIO] = None,
         stdout: Optional[TextIO] = None,
         stderr: Optional[TextIO] = None) -> int:
    """CLI entry point. Returns 1 if any finding, 0 if clean, 2 on error."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    stderr = stderr if stderr is not None else sys.stderr
    parser = argparse.ArgumentParser(
        prog="lokahi-rego-lint",
        description="Lint Rego for 'undefined is not a denial' (T-166): "
                    "warn where a rule can evaluate to undefined instead "
                    "of an explicit allow/deny.")
    parser.add_argument("paths", nargs="+", metavar="PATH",
                        help="Rego file(s) to lint; '-' reads stdin")
    parser.add_argument("--format", choices=("text", "json"), default="text",
                        help="output format (default: text)")
    args = parser.parse_args(argv)

    collected: list[tuple[str, LintFinding]] = []
    for path in args.paths:
        try:
            if path == "-":
                source = stdin.read()
            else:
                with open(path, encoding="utf-8") as handle:
                    source = handle.read()
        except OSError as exc:
            print(f"lokahi-rego-lint: cannot read {path}: {exc}",
                  file=stderr)
            return 2
        for finding in lint_rego(source):
            collected.append((path, finding))

    if args.format == "json":
        payload = [{"path": path, **finding.to_dict()}
                   for path, finding in collected]
        print(json.dumps(payload, indent=2), file=stdout)
    else:
        grouped: dict[str, list[LintFinding]] = {}
        for path, finding in collected:
            grouped.setdefault(path, []).append(finding)
        for path in args.paths:
            for line in _format_text(path, grouped.get(path, [])):
                print(line, file=stdout)
    return 1 if collected else 0


if __name__ == "__main__":
    raise SystemExit(main())
