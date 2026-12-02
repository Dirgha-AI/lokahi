"""The tamper harness must find every tamper in CI, not only when run by hand.

`tools/tamper_harness.py` is what gives the receipts their meaning: an artifact that
verifies proves nothing unless a mutated one is rejected. If it stops detecting
something, every signed artifact in the tree silently means less, so it is run here.
"""
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
HARNESS = os.path.join(ROOT, "tools", "tamper_harness.py")


def _run():
    return subprocess.run(
        [sys.executable, HARNESS],
        capture_output=True,
        text=True,
        cwd=ROOT,
        timeout=180,
    )


def test_every_tamper_is_detected():
    proc = _run()
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "EVERY TAMPER DETECTED" in proc.stdout, proc.stdout
    assert "UNDETECTED TAMPERING" not in proc.stdout, proc.stdout


def test_the_harness_covers_both_signed_artifacts():
    """The receipt and the evidence pack, and the receipt under both algorithms."""
    proc = _run()
    assert "rollout_receipt" in proc.stdout
    assert "evidence_pack" in proc.stdout
    assert "ed25519" in proc.stdout


def test_the_baseline_verifies_before_anything_is_mutated():
    """A harness that reports detection because nothing verified is a false pass."""
    proc = _run()
    assert "baseline_ok=True" in proc.stdout, proc.stdout
    assert "baseline_ok=False" not in proc.stdout, proc.stdout
