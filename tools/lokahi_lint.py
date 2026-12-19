# -*- coding: utf-8 -*-
"""CLI for Lokahi policy static analysis lint (L4).

The analyzer lives in :mod:`lokahi_policy_lint`; this module re-exports its
public surface and adds the command-line entry point::

    python tools/lokahi_lint.py policy.json
    python tools/lokahi_lint.py --format json policy.json manifest.json
    python tools/lokahi_lint.py --schema schema.json --actions read_meter,write_meter ir.json
    python tools/lokahi_lint.py - < policy.json

Text output is one finding per line::

    path: rule_id: code [severity] message

JSON output is one object with ``format``, per-file ``reports``, flattened
``findings`` (each carrying its ``path``), and ``summary`` counts.  Exit code
is ``1`` when any finding has error severity, ``0`` when clean or warnings
only, and ``2`` on a usage or I/O error.  Pure standard library.
"""
from __future__ import annotations

try:  # when run as a script from the tools/ directory
    from lokahi_policy_lint import (
        CODE_CONFLICTING_RULES,
        CODE_DEAD_CONDITION,
        CODE_DUPLICATE_ID,
        CODE_MALFORMED_RULE,
        CODE_MISSING_TYPED_INPUT,
        CODE_MISTYPED_ACTION,
        CODE_MISTYPED_EFFECT,
        CODE_MISTYPED_FIELD,
        CODE_SHADOWED_RULE,
        CODE_UNKNOWN_ACTION,
        CODE_UNKNOWN_EFFECT,
        CODE_UNKNOWN_FIELD,
        CODE_UNREACHABLE_RULE,
        DEFECT_CLASSES,
        REPORT_FORMAT,
        SEVERITY_ERROR,
        SEVERITY_WARNING,
        LintFinding,
        LintReport,
        lint_document,
        lint_file,
        lint_policy,
        main,
    )
except ImportError:  # pragma: no cover - package-style import
    from tools.lokahi_policy_lint import (  # type: ignore[no-redef]
        CODE_CONFLICTING_RULES,
        CODE_DEAD_CONDITION,
        CODE_DUPLICATE_ID,
        CODE_MALFORMED_RULE,
        CODE_MISSING_TYPED_INPUT,
        CODE_MISTYPED_ACTION,
        CODE_MISTYPED_EFFECT,
        CODE_MISTYPED_FIELD,
        CODE_SHADOWED_RULE,
        CODE_UNKNOWN_ACTION,
        CODE_UNKNOWN_EFFECT,
        CODE_UNKNOWN_FIELD,
        CODE_UNREACHABLE_RULE,
        DEFECT_CLASSES,
        REPORT_FORMAT,
        SEVERITY_ERROR,
        SEVERITY_WARNING,
        LintFinding,
        LintReport,
        lint_document,
        lint_file,
        lint_policy,
        main,
    )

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


if __name__ == "__main__":
    raise SystemExit(main())
