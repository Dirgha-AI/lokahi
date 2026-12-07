"""Hermetic subprocess tests for the `lokahi-scan-mcp` wrapper (T-357).

The wrapper (tools/lokahi_mcp_scan.py) execs an external scanner binary
found via shutil.which(). These tests put a fake scanner on a temp PATH and
assert (a) arguments are forwarded verbatim and the exit code propagates
exactly (the fake exits 7), (b) with no scanner on PATH the wrapper exits 2
with install guidance, and (c) --help survives a cp1252 stdout (same pattern
as tests/test_cli_help_encoding.py).

No existing lokahi test fakes an executable on PATH, so the fake is built
per-platform here: a tiny Python script behind a `.cmd` shim on Windows
(PATH lookup + subprocess both understand it) or an extensionless
`#!/bin/sh` script on POSIX. The wrapper itself is stdlib-only and is run
by absolute path, so it works even with an otherwise-empty PATH.
"""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WRAPPER = ROOT / "tools" / "lokahi_mcp_scan.py"

FAKE_SCANNER_SRC = """\
import json
import sys

print(json.dumps(sys.argv[1:]))
print("fake-scanner stderr", file=sys.stderr)
sys.exit(7)
"""


def _write_fake_scanner(directory: Path, name: str = "agent-scan") -> Path:
    """Write a fake `name` scanner (exits 7, echoes its argv) into directory."""
    script = directory / "fake_scanner.py"
    script.write_text(FAKE_SCANNER_SRC, encoding="utf-8")
    if sys.platform == "win32":
        shim = directory / f"{name}.cmd"
        shim.write_bytes(
            (
                "@echo off\r\n"
                f'"{sys.executable}" "%~dp0fake_scanner.py" %*\r\n'
                "exit /b %ERRORLEVEL%\r\n"
            ).encode("utf-8")
        )
        return shim
    executable = directory / name
    executable.write_bytes(
        f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n'.encode("utf-8")
    )
    executable.chmod(executable.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return executable


def _run_wrapper(*args, path, extra_env=None):
    env = {**os.environ, "PATH": path}
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [sys.executable, str(WRAPPER), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )


def _path_with_fake_first(fake_dir: Path) -> str:
    # Fake first so it always wins; keep the inherited PATH after it only so
    # platform shim plumbing (cmd.exe / sh helpers) still resolves.
    return os.pathsep.join([str(fake_dir), os.environ.get("PATH", "")])


def test_forwards_args_and_propagates_exit_code(tmp_path):
    _write_fake_scanner(tmp_path)
    path = _path_with_fake_first(tmp_path)

    # Bare passthrough, including --json and an argument containing a space.
    result = _run_wrapper("--json", "target with space", path=path)
    assert result.returncode == 7, result.stdout + result.stderr
    assert json.loads(result.stdout) == ["--json", "target with space"]
    assert "fake-scanner stderr" in result.stderr

    # Everything after `--` forwards verbatim; the separator is dropped.
    result = _run_wrapper("--", "--json", "./some-server", path=path)
    assert result.returncode == 7, result.stdout + result.stderr
    assert json.loads(result.stdout) == ["--json", "./some-server"]


def test_double_dash_help_reaches_scanner_not_wrapper(tmp_path):
    _write_fake_scanner(tmp_path)
    result = _run_wrapper("--", "--help", path=_path_with_fake_first(tmp_path))
    assert result.returncode == 7, result.stdout + result.stderr
    assert json.loads(result.stdout) == ["--help"]


def test_legacy_mcp_scan_binary_is_found(tmp_path):
    _write_fake_scanner(tmp_path, name="mcp-scan")
    result = _run_wrapper("some-server", path=_path_with_fake_first(tmp_path))
    assert result.returncode == 7, result.stdout + result.stderr
    assert json.loads(result.stdout) == ["some-server"]


def test_missing_scanner_exits_2_with_install_hint(tmp_path):
    empty_dir = tmp_path / "empty-path"
    empty_dir.mkdir()
    result = _run_wrapper("--json", path=str(empty_dir))
    assert result.returncode == 2, result.stdout + result.stderr
    assert "agent-scan" in result.stderr
    assert "mcp-scan" in result.stderr
    assert "https://github.com/snyk/agent-scan" in result.stderr
    assert "https://github.com/invariantlabs-ai/mcp-scan" in result.stderr
    assert result.stdout == ""


def test_help_survives_cp1252_stdout():
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    result = subprocess.run(
        [sys.executable, str(WRAPPER), "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "lokahi-scan-mcp" in result.stdout
    assert "agent-scan" in result.stdout
    assert "Traceback" not in result.stderr
