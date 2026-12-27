# -*- coding: utf-8 -*-
"""tools/measure_rego_coverage.py: reason-code classifier, feature scan,
and an end-to-end measurement over a synthetic mini-corpus.

Run: python -m pytest tests/test_measure_rego_coverage.py -q
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from measure_rego_coverage import (  # noqa: E402
    classify_error,
    main,
    measure,
    render_report,
    scan_features,
)


def test_classify_error_codes():
    cases = {
        "unsupported default statement 'default allow := false'":
            "default_assign_operator",
        "unsupported default statement 'default foo = false'":
            "unsupported_default",
        "only 'default allow = false' is supported (fail-closed default)":
            "unsupported_default_value",
        "malformed package declaration": "malformed_package",
        "missing package declaration": "missing_package",
        "malformed import 'import data.not as foo1'": "malformed_import",
        "unexpected top-level text 'deny contains msg if {\\n\\t'": "contains_head",
        "unexpected top-level text 'p if {'": "non_decision_rule_head",
        "unexpected top-level text 'x := 1'": "top_level_assignment",
        "unexpected top-level text 'f(x) = x'": "function_definition_or_call",
        "unexpected top-level text '}\\n'": "resync_cascade",
        "'allow contains ...' heads are outside the supported subset; "
        "use allow if {...}": "allow_value_head",
        "'deny contains' with a template or call element is outside the "
        "supported subset": "contains_head",
        "unmapped condition 'startswith(input.x, \"a\")'":
            "condition_function_call",
        "unmapped condition 'input.x + 1 > 2'": "unmapped_condition",
        "variable assignment 'x' is outside the supported Rego subset":
            "variable_assignment_in_body",
        "data.* references are outside the supported Rego subset":
            "data_reference",
        "no allow/deny rules found": "no_decision_rules",
        "unparseable Rego policy: unterminated string literal":
            "lexical_unbalanced",
        "unparseable Rego policy: boom": "parser_internal_error",
        "something entirely new": "other",
    }
    for message, expected in cases.items():
        assert classify_error(message) == expected, message


def test_scan_features_blanks_strings_but_sees_templates():
    source = (
        "package play\n"
        'allow if { input.role == "every x in input.y" }\n'
        "deny if { every x in input.xs { x > 1 } }\n"
        "some y in input.ys\n"
        'p := [v | v := input.zs[_]]\n'
        'deny contains $"tool {input.tool} denied" if { input.tool }\n'
    )
    features = scan_features(source)
    assert features["decision_rules"] is True
    assert features["every"] is True
    assert features["some_in"] is True
    assert features["comprehensions"] is True
    assert features["string_templates"] is True
    # The string literal mentioning the construct must not count as using it.
    only_string = 'allow if { input.role == "every x in input.y" }\n'
    assert scan_features(only_string)["every"] is False


def _write(root, rel, text):
    path = os.path.join(str(root), rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def test_measure_end_to_end(tmp_path):
    _write(tmp_path, "good.rego",
           "package play\n"
           "default allow := false\n"
           'allow if input.role == "admin"\n'
           'deny contains "under 18" if input.age < 18\n')
    _write(tmp_path, "bad.rego",
           "package play\n"
           "allow if { every x in input.xs { x > 1 } }\n")
    _write(tmp_path, "helper.rego",
           "package play\n"
           "p := lower(input.role)\n")

    result = measure(str(tmp_path))
    assert result["total_files"] == 3
    assert result["parsed_files"] == 1
    assert result["decision_files"] == 2
    assert result["decision_parsed"] == 1
    codes = {row["code"]: row["primary_files"] for row in result["refusals"]}
    assert codes["unmapped_condition"] == 1
    assert codes["top_level_assignment"] == 1

    report = render_report(result)
    assert "fully parsed | 1 |" in report
    assert "`good.rego`" in report  # named in the parsed-files list
    assert "unmapped_condition" in report


def test_main_missing_corpus_and_writes_report(tmp_path):
    assert main(["--opa-root", str(tmp_path / "nope")]) == 2
    _write(tmp_path, "corpus/good.rego",
           "package play\n"
           'allow if { input.role == "admin" }\n')
    report = tmp_path / "out" / "REGO-COVERAGE.md"
    assert main(["--opa-root", str(tmp_path / "corpus"),
                 "--report", str(report)]) == 0
    text = report.read_text(encoding="utf-8")
    assert "fully parsed | 1 |" in text
