"""Regression: the README quickstart runs as written, and startup refusals
name the option and the key file that carried the bad path.

Found by the 2027-01-02 ecosystem CLI user test: the quickstart pointed
--approvers at examples/approvers.example.json, whose key files are not
shipped, and the refusal printed only a bare errno.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
PROXY = TOOLS / "mcp_stdio_proxy.py"


def _run(script, *args, cwd, stdin=""):
    return subprocess.run(
        [sys.executable, str(TOOLS / script), *args],
        cwd=cwd,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=120,
    )


def _readme_quickstart_approvers(tmp_path):
    """Write the approvers file exactly as the README quickstart step 1 does."""
    approvers = tmp_path / "approvers.json"
    approvers.write_text(json.dumps({"reviewer:alice": "reviewer.key"}) + "\n", encoding="utf-8")
    return approvers


def test_readme_quickstart_gate_runs_with_the_approvers_file_it_creates(tmp_path):
    examples = tmp_path / "examples"
    examples.mkdir()
    source = ROOT / "examples" / "editorial-desk.manifest.json"
    (examples / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")

    for key in ("manifest.key", "reviewer.key"):
        generated = _run("lokahi_sign.py", "keygen", "--ed25519", "--out", key, cwd=tmp_path)
        assert generated.returncode == 0, generated.stderr
    _readme_quickstart_approvers(tmp_path)
    signed = _run(
        "lokahi_sign.py", "manifest", "--key-file", "manifest.key",
        "--in", "examples/editorial-desk.manifest.json", "--out", "manifest.json",
        cwd=tmp_path,
    )
    assert signed.returncode == 0, signed.stderr

    gate = _run(
        "mcp_stdio_proxy.py",
        "--manifest", "manifest.json",
        "--key-file", "manifest.key",
        "--approvers", "approvers.json",
        "--approvals", "approvals.jsonl",
        "--ledger", "lokahi-ledger.jsonl",
        "--requester", "agent:coding-agent",
        "--operator", "ops:salik",
        cwd=tmp_path,
    )
    assert gate.returncode == 0, gate.stderr
    assert "refusing to start" not in gate.stderr


def test_approvers_file_with_a_missing_key_names_the_operator_and_the_fix(tmp_path):
    (tmp_path / "reviewer.key").write_text("x", encoding="utf-8")
    approvers = tmp_path / "approvers.json"
    approvers.write_text(
        json.dumps({"editor:fiction": "editor-fiction.key"}) + "\n", encoding="utf-8"
    )
    (tmp_path / "examples").mkdir()
    source = ROOT / "examples" / "editorial-desk.manifest.json"
    (tmp_path / "examples" / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    generated = _run("lokahi_sign.py", "keygen", "--ed25519", "--out", "manifest.key", cwd=tmp_path)
    assert generated.returncode == 0, generated.stderr
    signed = _run(
        "lokahi_sign.py", "manifest", "--key-file", "manifest.key",
        "--in", "examples/editorial-desk.manifest.json", "--out", "manifest.json",
        cwd=tmp_path,
    )
    assert signed.returncode == 0, signed.stderr

    gate = _run(
        "mcp_stdio_proxy.py",
        "--manifest", "manifest.json",
        "--key-file", "manifest.key",
        "--approvers", "approvers.json",
        "--ledger", "lokahi-ledger.jsonl",
        cwd=tmp_path,
    )
    assert gate.returncode == 2
    err = gate.stderr
    assert "refusing to start" in err
    assert "approvers.json" in err
    assert "editor:fiction" in err
    assert "editor-fiction.key" in err
    assert "lokahi-sign keygen --ed25519 --out" in err


def test_missing_key_file_names_the_option(tmp_path):
    source = ROOT / "examples" / "editorial-desk.manifest.json"
    (tmp_path / "manifest.json").write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    gate = _run(
        "mcp_stdio_proxy.py",
        "--manifest", "manifest.json",
        "--key-file", "no-such.key",
        "--ledger", "lokahi-ledger.jsonl",
        cwd=tmp_path,
    )
    assert gate.returncode == 2
    assert "--key-file no-such.key could not be read" in gate.stderr


def test_missing_manifest_names_the_option(tmp_path):
    generated = _run("lokahi_sign.py", "keygen", "--ed25519", "--out", "manifest.key", cwd=tmp_path)
    assert generated.returncode == 0, generated.stderr
    gate = _run(
        "mcp_stdio_proxy.py",
        "--manifest", "no-such.json",
        "--key-file", "manifest.key",
        "--ledger", "lokahi-ledger.jsonl",
        cwd=tmp_path,
    )
    assert gate.returncode == 2
    assert "--manifest no-such.json could not be loaded" in gate.stderr


def test_unwritable_window_db_names_the_option(tmp_path):
    examples = tmp_path / "examples"
    examples.mkdir()
    source = ROOT / "examples" / "editorial-desk.manifest.json"
    (examples / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
    generated = _run("lokahi_sign.py", "keygen", "--ed25519", "--out", "manifest.key", cwd=tmp_path)
    assert generated.returncode == 0, generated.stderr
    signed = _run(
        "lokahi_sign.py", "manifest", "--key-file", "manifest.key",
        "--in", "examples/editorial-desk.manifest.json", "--out", "manifest.json",
        cwd=tmp_path,
    )
    assert signed.returncode == 0, signed.stderr
    # A directory that is a regular file cannot hold the window store.
    blocker = tmp_path / "not-a-dir"
    blocker.write_text("x", encoding="utf-8")
    gate = _run(
        "mcp_stdio_proxy.py",
        "--manifest", "manifest.json",
        "--key-file", "manifest.key",
        "--ledger", "lokahi-ledger.jsonl",
        "--window-db", str(blocker / "win.db"),
        cwd=tmp_path,
    )
    assert gate.returncode == 2
    assert f"--window-db {blocker / 'win.db'} could not be opened" in gate.stderr
