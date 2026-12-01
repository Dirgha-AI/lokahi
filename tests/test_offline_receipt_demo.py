"""The canonical demo must hold in CI, not only when a human runs it.

`demo/offline_receipt.py` is the artifact a stranger is pointed at. If it breaks,
the claim it makes is false — so it is run here rather than described in a README.
"""
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
DEMO = os.path.join(ROOT, "demo", "offline_receipt.py")


def test_the_offline_receipt_demo_holds_end_to_end():
    proc = subprocess.run(
        [sys.executable, DEMO],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ALL STEPS HELD" in proc.stdout, proc.stdout


def test_the_demo_refuses_and_then_rejects_the_tamper():
    """The two facts the demo exists to establish, asserted on its own output."""
    proc = subprocess.run(
        [sys.executable, DEMO],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=120,
    )
    assert "the call is refused" in proc.stdout
    assert "the pack verifies" in proc.stdout
    assert "the tampered pack FAILS verification" in proc.stdout
    # No step of the demo itself failed. The word FAIL appears legitimately in
    # "the tampered pack FAILS verification", so match the marker, not the word.
    assert "[FAIL]" not in proc.stdout
    assert "ALL STEPS HELD" in proc.stdout
