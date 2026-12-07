# -*- coding: utf-8 -*-
"""Thin wrapper around the external MCP security scanner (`lokahi-scan-mcp`).

Forwards to a locally installed ``agent-scan`` (current upstream:
https://github.com/snyk/agent-scan, Apache-2.0) or, failing that, the legacy
``mcp-scan`` binary (https://github.com/invariantlabs-ai/mcp-scan). This
module never downloads or installs anything: if neither binary is on PATH it
prints install guidance to stderr and exits 2.

Usage -- scanner arguments are forwarded verbatim, in order:

    lokahi-scan-mcp --json ./my-mcp-server        # bare passthrough
    lokahi-scan-mcp -- --verbose ./my-mcp-server  # everything after `--`
    lokahi-scan-mcp -- --help                     # the scanner's own help

``--help``/``-h`` as the first argument (before any ``--``) shows this
wrapper's help instead. Use ``-- --help`` for the scanner's help.

Exit codes: the scanner's exit code, propagated exactly, when it runs;
2 when no scanner is found on PATH or the found scanner cannot be executed.

    python tools/lokahi_mcp_scan.py --help
    python tools/lokahi_mcp_scan.py --json ./my-mcp-server
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from typing import Sequence

# Current name first, legacy name second (see module docstring).
SCANNER_NAMES = ("agent-scan", "mcp-scan")

_MISSING_HINT = """\
lokahi-scan-mcp: no MCP security scanner found on PATH.
Looked for: agent-scan, mcp-scan
Install one of them and retry (see the upstream README for the current
install instructions):
  agent-scan (current): https://github.com/snyk/agent-scan
  mcp-scan (legacy):    https://github.com/invariantlabs-ai/mcp-scan
lokahi-scan-mcp does not download or install scanners itself."""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokahi-scan-mcp",
        usage="lokahi-scan-mcp [-h] [--] [SCANNER_ARGS ...]",
        description=(
            "Run the external MCP security scanner (agent-scan, or the "
            "legacy mcp-scan) with arguments forwarded verbatim"
        ),
        epilog=(
            "examples:\n"
            "  lokahi-scan-mcp --json ./my-mcp-server\n"
            "  lokahi-scan-mcp -- --verbose ./my-mcp-server\n"
            "  lokahi-scan-mcp -- --help    (the scanner's own help)\n"
            "\n"
            "If neither agent-scan nor mcp-scan is on PATH, this wrapper "
            "prints install guidance and exits 2; it never downloads or "
            "installs anything."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "scanner_args",
        nargs=argparse.REMAINDER,
        metavar="SCANNER_ARGS",
        help=(
            "arguments forwarded verbatim to the scanner: everything after "
            "--, or all bare passthrough arguments (e.g. --json, a path)"
        ),
    )
    return parser


def _find_scanner() -> str | None:
    """First of agent-scan / mcp-scan found on PATH, or None."""
    for name in SCANNER_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return None


def main(argv: Sequence[str] | None = None) -> int:
    # Copied from tools/mcp_stdio_proxy.py main() (its first lines): help and
    # status text can carry characters a cp1252 console cannot encode, and
    # argparse died with UnicodeEncodeError printing --help there. UTF-8 with
    # replacement is the agent-safe floor. This must run before argparse.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass

    args = list(sys.argv[1:] if argv is None else argv)
    parser = _build_parser()

    # Wrapper help owns --help/-h only as the first token before any `--`
    # separator, so `lokahi-scan-mcp -- --help` still reaches the scanner.
    # Everything else forwards verbatim (order preserved), like
    # lokahi_policy_dryrun.main(argv) passthrough entry points.
    if "--" in args:
        separator = args.index("--")
        before, after = args[:separator], args[separator + 1 :]
    else:
        before, after = args, []
    if before and before[0] in ("-h", "--help"):
        parser.print_help()
        return 0
    forwarded = before + after

    scanner = _find_scanner()
    if scanner is None:
        print(_MISSING_HINT, file=sys.stderr)
        return 2

    try:
        completed = subprocess.run([scanner, *forwarded])
    except OSError as exc:
        print(f"lokahi-scan-mcp: cannot execute {scanner}: {exc}", file=sys.stderr)
        return 2
    return completed.returncode


if __name__ == "__main__":
    sys.exit(main())
