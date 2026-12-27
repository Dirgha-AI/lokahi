"""CI supply-chain hygiene: actions pinned to full SHAs, composite action inputs via env.

The lokahi-verify composite action used to interpolate ${{ inputs.* }} directly
inside run: scripts (run-shell-injection); inputs must reach the shell through
env: and every uses: must stay pinned to a 40-hex commit SHA.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)@([A-Za-z0-9_./-]+)")
SHA = re.compile(r"^[0-9a-f]{40}$")
ACTION = ROOT / ".github" / "actions" / "lokahi-verify" / "action.yml"


def workflow_files():
    files = []
    for pattern in (
        ".github/workflows/*.yml",
        ".github/actions/*/action.yml",
        ".forgejo/workflows/*.yml",
        ".gitea/workflows/*.yml",
    ):
        files.extend(sorted(ROOT.glob(pattern)))
    return files


def run_blocks(text):
    blocks = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if re.match(r"^\s*run:\s*\|", line):
            indent = len(line) - len(line.lstrip())
            block = []
            i += 1
            while i < len(lines) and (lines[i].strip() == "" or len(lines[i]) - len(lines[i].lstrip()) > indent):
                block.append(lines[i])
                i += 1
            blocks.append("\n".join(block))
            continue
        i += 1
    return blocks


def test_every_action_is_pinned_to_a_full_commit_sha():
    unpinned = []
    for path in workflow_files():
        for lineno, line in enumerate(path.read_text().splitlines(), 1):
            match = USES.match(line)
            if match and not SHA.match(match.group(2)):
                unpinned.append(f"{path.relative_to(ROOT)}:{lineno}: {match.group(0).strip()}")
    assert unpinned == []


def test_composite_action_passes_inputs_through_env_not_run_interpolation():
    blocks = run_blocks(ACTION.read_text())
    assert blocks
    for block in blocks:
        assert "${{ inputs." not in block
