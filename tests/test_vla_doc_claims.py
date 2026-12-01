"""The VLA document must not promise more than the gate does, or less.

Audit F16 (2026-11-27) found stale claims in `docs/LOKAHI_VLA.md`, three of them
stale in the *unsafe* direction to read — the document promised more than the code
delivered. Each was corrected. These assertions pin the corrections so a later edit
cannot quietly restore a claim the code does not support.

This is a doc-drift guard, not a documentation test: it is deliberately narrow, and
it fails when the document and the code disagree about a specific named behaviour.
"""
import os

import pytest

DOC = os.path.join(os.path.dirname(__file__), "..", "docs", "LOKAHI_VLA.md")


@pytest.fixture(scope="module")
def doc():
    with open(DOC, encoding="utf-8") as handle:
        return handle.read()


# Behaviour the code now has, so the document must say so. Each entry names the
# finding that closed it: a claim that silently disappears from the document is
# the same drift in the other direction.
@pytest.mark.parametrize("claim", [
    "no_bounds",                              # F6b — a bounds-free section is refused
    "structural:robot_state_missing_ee_pos",  # F2  — the missing-pose refusal is named
    "structural:robot_state_missing_ee_quat", # F14 — a missing orientation is refused
    "SOFT_STOP --> CLAMPED",                  # F10 — the second exit is in the diagram
    "declared, not verified",                 # F12 — the receipt states its own limit
    "do not deploy one",                      # F11 — the mesh defect is stated, not hidden
])
def test_the_document_states_what_the_code_now_does(doc, claim):
    assert claim in doc, f"docs/LOKAHI_VLA.md no longer states {claim!r}"


# Behaviour the code never had, so the document must not claim it.
@pytest.mark.parametrize("stale", [
    "never evaluated",                  # joint velocity and acceleration ARE evaluated
    "planned for v1.4.0",               # receipts ship in this tree
    "disables checks 6 and 7 silently", # a missing ee_pos is a structural refusal
])
def test_the_document_no_longer_claims_what_the_code_contradicts(doc, stale):
    assert stale not in doc, f"docs/LOKAHI_VLA.md still claims {stale!r}"
