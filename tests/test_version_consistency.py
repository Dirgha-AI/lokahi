"""One release version, declared the same way everywhere the repository states it.

`version` in `pyproject.toml` and `lokahi.__version__` are the two declarations the
packaged artefact carries; the newest dated CHANGELOG entry is the one a reader
trusts. They have disagreed before: the v1.3.1 entry records `__version__` trailing
at 1.1.0 and then 1.3.0 while the package released as something else. This test
makes the next drift fail on the tree instead of in a downstream release.

The README stopped carrying a version in lokahi-M1-hygiene. A status line that
repeated the version was one more place to keep in sync, and it drifted; the
generated `STATUS.md` now records the commit and the counts instead. The README
is held to that contract here: no version string, and a status line that points
at the generated file and the changelogs.

A CHANGELOG entry that has not been released says so in its heading, so an
untagged draft cannot be read as a shipped date.
"""
import os
import re
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

import lokahi  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
VERSION_RE = r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as handle:
        return handle.read()


def declared_version():
    return re.search(r'^version = "(' + VERSION_RE + ')"', read("pyproject.toml"), re.M).group(1)


def readme_status_line():
    match = re.search(r"^\*\*Status:\*\*.*$", read("README.md"), re.M)
    assert match, "README.md has no Status: line"
    return match.group(0)


def newest_dated_release():
    for line in read("CHANGELOG.md").splitlines():
        match = re.match(r"## v(" + VERSION_RE + r") \(([0-9]{4}-[0-9]{2}-[0-9]{2})\)", line)
        if match:
            return match.group(1)
    raise AssertionError("CHANGELOG.md has no dated release entry")


def test_package_and_pyproject_declare_the_same_version():
    assert lokahi.__version__ == declared_version()


def test_readme_states_no_version():
    found = re.search(r"\bv" + VERSION_RE + r"\b", read("README.md"))
    assert found is None, f"README.md still states a version: {found.group(0)}"


def test_readme_status_links_generated_status_bugs_and_changelog():
    line = readme_status_line()
    for target in ("STATUS.md", "BUGS.md", "CHANGELOG.md"):
        assert f"]({target})" in line, f"README status line does not link {target}"


def test_newest_dated_changelog_entry_is_the_declared_version():
    assert newest_dated_release() == declared_version()
