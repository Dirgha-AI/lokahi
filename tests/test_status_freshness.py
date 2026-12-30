"""STATUS.md must describe the current test tree.

tools/status_report.py generates STATUS.md from a real pytest run. If the
recorded commit or collected count drifts from the checkout, the status page
is stale and misleads readers about how much of the suite actually ran.
"""
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
STATUS = os.path.join(ROOT, "STATUS.md")


def _read_status():
    with open(STATUS, encoding="utf-8") as handle:
        return handle.read()


def _count(text, label):
    match = re.search(r"^\|\s*" + re.escape(label) + r"\s*\|\s*(\d+)\s*\|$", text, re.M)
    assert match, f"STATUS.md has no {label} row"
    return int(match.group(1))


def _git(*args):
    result = subprocess.run(
        ["git", "-C", ROOT, *args],
        capture_output=True, text=True, check=True,
    )
    return result.stdout.strip()


def _accepted_commits():
    head = _git("rev-parse", "--short", "HEAD")
    accepted = {head}
    changed = _git("diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD")
    if "STATUS.md" in changed.splitlines():
        accepted.add(_git("rev-parse", "--short", "HEAD^"))
    return accepted


def _collected_count():
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "tests", "-q", "--collect-only",
         "-p", "no:cacheprovider"],
        cwd=ROOT, capture_output=True, text=True,
    )
    assert result.returncode == 0, (
        "pytest collection failed while checking STATUS.md freshness:\n"
        + result.stdout[-2000:] + result.stderr[-2000:]
    )
    match = re.search(r"^(\d+) tests? collected", result.stdout, re.M)
    if match:
        return int(match.group(1))
    nodes = sum(1 for line in result.stdout.splitlines() if line.startswith("tests/"))
    assert nodes, "could not determine collected test count"
    return nodes


def _summary_counts(text):
    fence = re.search(r"```text\n(.*?)\n```", text, re.S)
    assert fence, "STATUS.md has no quoted pytest summary"
    summary = {}
    for label in ("passed", "failed", "errors", "error", "skipped"):
        match = re.search(r"(\d+)\s+" + label + r"\b", fence.group(1))
        if match:
            key = "errors" if label == "error" else label
            summary[key] = int(match.group(1))
    subtests = re.search(r"(\d+)\s+subtests passed", fence.group(1))
    if subtests:
        summary["subtests"] = int(subtests.group(1))
    return summary


def test_status_md_names_the_current_commit():
    text = _read_status()
    match = re.search(r"^- \*\*Commit:\*\* `([0-9a-f]+)`", text, re.M)
    assert match, "STATUS.md has no commit row"
    accepted = _accepted_commits()
    assert match.group(1) in accepted, (
        f"STATUS.md records commit {match.group(1)}, expected one of {sorted(accepted)}"
    )


def test_status_md_counts_match_the_current_test_tree():
    text = _read_status()
    collected = _count(text, "Collected")
    passed = _count(text, "Passed")
    failed = _count(text, "Failed")
    errors = _count(text, "Errors")
    skipped = _count(text, "Skipped")
    actual = _collected_count()
    assert collected == actual, (
        f"STATUS.md says {collected} tests collected, current tree collects {actual}; "
        "re-run tools/status_report.py"
    )
    assert passed + failed + errors + skipped == collected, (
        "STATUS.md counts do not reconcile with its Collected row"
    )
    summary = _summary_counts(text)
    assert summary.get("passed") == passed, (
        f"STATUS.md table says {passed} passed, quoted run says {summary.get('passed')}"
    )
    for label, key, count in (
        ("skipped", "skipped", skipped),
        ("failed", "failed", failed),
        ("errors", "errors", errors),
    ):
        if key in summary:
            assert summary[key] == count, (
                f"STATUS.md table says {count} {label}, "
                f"quoted run says {summary[key]}"
            )
    if "Subtest" in text and "subtests" in summary:
        assert _count(text, "Subtests (inside the tests above)") == summary["subtests"]
