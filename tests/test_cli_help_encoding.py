"""Regression: `--help` must not crash on a cp1252 console (audit F6).

The gateway help text contains arrows/box characters. On Windows the
default stdout encoding is cp1252, and argparse died with
UnicodeEncodeError while printing its own help. main() now reconfigures
stdout/stderr to UTF-8 (errors="replace"); this test forces cp1252 via
PYTHONIOENCODING so the regression is exercised on every platform.
"""

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROXY = ROOT / "tools" / "mcp_stdio_proxy.py"


def test_gateway_help_survives_cp1252_stdout():
    env = {**os.environ, "PYTHONIOENCODING": "cp1252"}
    result = subprocess.run(
        [sys.executable, str(PROXY), "--help"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "--self-test" in result.stdout
    assert "Traceback" not in result.stderr
