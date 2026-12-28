# -*- coding: utf-8 -*-
"""Generate STATUS.md from a real test run. Standard library only.

The counts come from pytest's own JUnit XML report, not from scraping the
console: ``--junitxml`` is pytest's maintained machine-readable contract
(MIT-licensed, no extra dependency), so the summary line's wording is free to
change without taking this script with it. Console output is kept only as
quoted evidence.

Run it where the suite is meant to run - on the build host, not a laptop:

    python3 tools/status_report.py

It writes ``STATUS.md`` at the repository root and exits 0 only if the suite
ran, the collected count matched the executed count, and the collection floor
in ``.github/workflows/ci-heavy.yml`` was met. A failing suite still writes the
report; the exit code is the gate. Exit codes (Wave 5A-1 contract):
0 = gate clean, 1 = gate failed, 3 = usage/infra (argparse errors, or
pytest produced no JUnit report so no verdict could be established).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import os
import platform
import re
import subprocess
import sys
import tempfile

import lokahi_xml

DEFAULT_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CI_WORKFLOW = os.path.join(".github", "workflows", "ci-heavy.yml")

# The collect step asserts `test "$total" -ge 757` and `test "$vla" -ge 353`.
_FLOOR_RE = re.compile(r'test\s+"\$total"\s+-ge\s+(\d+)')
_VLA_FLOOR_RE = re.compile(r'test\s+"\$vla"\s+-ge\s+(\d+)')
_COLLECTED_LINE_RE = re.compile(r"^(\d+) tests? collected", re.MULTILINE)


def _git(repo: str, *args: str) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", repo, *args], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def _tail(output: str, lines: int = 3) -> str:
    kept = [line for line in output.splitlines() if line.strip()]
    return "\n".join(kept[-lines:])


def _read_ci_floor(repo: str) -> tuple[int | None, int | None]:
    try:
        with open(os.path.join(repo, CI_WORKFLOW), encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        return None, None
    total = _FLOOR_RE.search(text)
    vla = _VLA_FLOOR_RE.search(text)
    return (int(total.group(1)) if total else None, int(vla.group(1)) if vla else None)


def _junit_counts(path: str) -> dict[str, int]:
    """Count testcase elements, not the suites' ``tests`` attribute.

    pytest writes one <testcase> per collected test plus one marker per module
    that skips itself at import time (``pytest.skip(allow_module_level=True)``);
    the attribute also counts ``unittest`` subtests, which are not collected
    nodes. Counting elements and splitting the two kinds back out is the only
    way the numbers reconcile with the collection count.
    """
    root = lokahi_xml.parse(path)
    totals = {
        "tests": 0, "passed": 0, "failures": 0, "errors": 0,
        "skipped": 0, "module_skips": 0, "subtests": 0,
    }
    reported = 0
    elements = 0
    for suite in root.iter("testsuite"):
        reported += int(suite.get("tests", 0) or 0)
    for case in root.iter("testcase"):
        elements += 1
        skipped = case.find("skipped") is not None
        errored = case.find("error") is not None
        failed = case.find("failure") is not None
        if skipped and not case.get("classname"):
            totals["module_skips"] += 1
            continue
        totals["tests"] += 1
        if errored:
            totals["errors"] += 1
        elif failed:
            totals["failures"] += 1
        elif skipped:
            totals["skipped"] += 1
        else:
            totals["passed"] += 1
    # The suites' `tests` attribute counts unittest subtests; their <testcase>
    # rows are not written, so the difference is the subtest count.
    totals["subtests"] = max(0, reported - elements)
    return totals


def _run(argv: list[str], repo: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=repo, capture_output=True, text=True)


def _collected_from_console(stdout: str) -> int | None:
    match = _COLLECTED_LINE_RE.search(stdout)
    if match:
        return int(match.group(1))
    # The summary line is the contract; fall back to counting node lines if a
    # pytest version omits it.
    nodes = sum(1 for line in stdout.splitlines() if line.startswith("tests/"))
    return nodes or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=DEFAULT_REPO, help="repository root")
    parser.add_argument("--out", default=None, help="output path (default REPO/STATUS.md)")
    parser.add_argument(
        "--python", default=sys.executable,
        help="interpreter used to run pytest (default: this one)",
    )
    parser.add_argument(
        "targets", nargs="*", default=["tests"], help="pytest targets (default: tests)",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse usage errors exit 3, not 2
        raise SystemExit(3 if exc.code == 2 else exc.code) from exc

    repo = os.path.abspath(args.repo)
    out_path = os.path.abspath(args.out or os.path.join(repo, "STATUS.md"))
    py = args.python
    py_label = os.path.basename(py) if os.path.isabs(py) else py

    collect_cmd = [
        py, "-m", "pytest", *args.targets, "-q", "--collect-only",
        "-p", "no:cacheprovider",
    ]
    collect = _run(collect_cmd, repo)
    collected = _collected_from_console(collect.stdout)

    with tempfile.TemporaryDirectory(prefix="lokahi-status-") as tmp:
        junit_path = os.path.join(tmp, "junit.xml")
        run_cmd = [
            py, "-m", "pytest", *args.targets, "-q",
            "--junitxml=<junit.xml>", "-p", "no:cacheprovider",
        ]
        actual_cmd = [
            py, "-m", "pytest", *args.targets, "-q",
            f"--junitxml={junit_path}", "-p", "no:cacheprovider",
        ]
        run = _run(actual_cmd, repo)
        if not os.path.exists(junit_path):
            sys.stderr.write("pytest produced no JUnit report\n")
            sys.stderr.write(run.stdout[-4000:])
            sys.stderr.write(run.stderr[-2000:])
            return 3
        counts = _junit_counts(junit_path)

    total_floor, vla_floor = _read_ci_floor(repo)
    commit = _git(repo, "rev-parse", "--short", "HEAD") or "unknown"
    dirty = bool(_git(repo, "status", "--porcelain", "--untracked-files=no"))
    version = sys.version.split()[0]
    if args.python != sys.executable:
        try:
            probe = subprocess.run(
                [py, "-c", "import platform; print(platform.python_version())"],
                capture_output=True, text=True, timeout=30,
            )
            if probe.returncode == 0 and probe.stdout.strip():
                version = probe.stdout.strip()
            else:
                version = ""
        except (OSError, subprocess.SubprocessError):
            version = ""
    interpreter = f"{version} ({py_label})" if version else py_label

    gate: list[str] = []
    if collected is None:
        gate.append("collection count could not be parsed")
    elif collected != counts["tests"]:
        gate.append(f"collected {collected} != executed {counts['tests']}")
    if total_floor is not None and counts["tests"] < total_floor:
        gate.append(f"{counts['tests']} executed is below the CI floor of {total_floor}")
    if run.returncode not in (0, 1):
        gate.append(f"pytest exited {run.returncode}")
    if counts["failures"] or counts["errors"]:
        gate.append(
            f"{counts['failures']} failed and {counts['errors']} errored"
        )

    generated = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    if total_floor is not None:
        floor_text = f"{total_floor} collected (asserted in `{CI_WORKFLOW}`)"
        floor_verdict = "met" if counts["tests"] >= total_floor else "NOT met"
    else:
        floor_text = f"not stated in `{CI_WORKFLOW}`"
        floor_verdict = "unknown"

    def command_block(command: list[str]) -> str:
        return "```bash\n" + " ".join(command) + "\n```"

    commit_line = f"- **Commit:** `{commit}`"
    if commit == "unknown":
        commit_line = "- **Commit:** unavailable (not a git checkout)"
    elif dirty:
        commit_line += (
            " (working tree had uncommitted tracked changes: this report now"
            " describes the tree committed immediately after generation)"
        )

    blocks = [
        "# Lokahi status",
        "",
        "Generated by `tools/status_report.py` from a real test run. Do not edit",
        "this file by hand; re-run the script. The README carries no counts so it",
        "does not change every release.",
        "",
        commit_line,
        f"- **Generated:** {generated}",
        f"- **Interpreter:** {interpreter}",
        f"- **Platform:** {platform.system()} {platform.release()} ({platform.machine()})",
        "",
        "## Test run",
        "",
        "Collection:",
        "",
        command_block([py_label, *collect_cmd[1:]]),
        "",
        "Full suite (counts are read from the JUnit XML report):",
        "",
        command_block([py_label, *run_cmd[1:]]),
        "",
        "| Result | Count |",
        "| --- | --- |",
        f"| Collected | {collected if collected is not None else 'unparsed'} |",
        f"| Passed | {counts['passed']} |",
        f"| Failed | {counts['failures']} |",
        f"| Errors | {counts['errors']} |",
        f"| Skipped | {counts['skipped']} |",
        f"| Modules skipped at import | {counts['module_skips']} |",
    ]
    if counts["subtests"]:
        blocks.append(f"| Subtests (inside the tests above) | {counts['subtests']} |")
    blocks += [
        "",
        f"Reconciliation: {counts['passed']} passed + {counts['failures']} failed + "
        f"{counts['errors']} errored + {counts['skipped']} skipped = "
        f"{counts['tests']} executed"
        + (
            f"; {counts['module_skips']} further modules skipped at import and are"
            " not collected tests"
            if counts["module_skips"]
            else ""
        )
        + ".",
        "",
        f"- **CI threshold:** {floor_text} — {floor_verdict}"
        + (f" at {counts['tests']}." if total_floor is not None else "."),
    ]
    if vla_floor is not None:
        blocks.append(f"- **VLA collection floor:** {vla_floor} (asserted in `{CI_WORKFLOW}`).")
    blocks += [
        "",
        "Last lines of the run, kept as quoted evidence:",
        "",
        "```text",
        _tail(run.stdout) or "(no stdout)",
        "```",
        "",
        f"pytest exit code: {run.returncode}."
        + (" Gate: " + "; ".join(gate) + "." if gate else " Gate: clean."),
        "",
    ]

    text = "\n".join(blocks)
    tmp_out = out_path + ".tmp"
    with open(tmp_out, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(tmp_out, out_path)
    sys.stdout.write(text)
    return 0 if not gate else 1


if __name__ == "__main__":
    raise SystemExit(main())
