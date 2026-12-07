"""Receipt-profile alignment (T-173): ``input_unmeasurable`` + partial bound.

Covers the two profile requirements proposed upstream in
``docs/upstream/receipt-profile-proposal.md``:

* the unmeasurable-input / REFUSED case carries the named reason code
  ``input_unmeasurable`` on the emitted receipt (and classifies REFUSED /
  XACML Indeterminate, never a policy DENY/FORBIDDEN);
* a ``status="partial"`` receipt ALWAYS carries a validated
  ``bound{limit, unit, consumed, remainder}`` -- the issuer refuses to
  emit one without it, refuses an invalid bound, and the offline verifiers
  (DAK chain and SCITT statement) reject profile violations.
"""
from __future__ import annotations

import copy
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
from lokahi import BoundedObligation  # noqa: E402
from lokahi_xacml import decision_to_xacml  # noqa: E402

BASE_NOW = 1_700_000_000.0
HMAC_KEY = b"dak-profile-test-hmac-key-0123456789"
KEY_ID = "dak-profile-test-1"

VALID_BOUND = {"limit": 100, "unit": "USD", "consumed": 30, "remainder": 70}


def make_pack(**overrides):
    data = {
        "pack_id": "dak-profile-pack",
        "version": "1",
        "tool_class_map": {
            "charge_card": "money",
            "read_file": "read",
            "blocked_write": "write_reversible",
        },
        "deny_tools": ["blocked_write"],
        "allowlisted_code_exec_tools": [],
        "obligations_by_tool_class": {"money": ["log"], "read": ["log"]},
        "flood": {"max_irreversible_in_window": 100},
        "money_cap_minor": None,
        "expires_at": "2030-01-01T00:00:00Z",
    }
    data.update(overrides)
    return dak.PolicyPack.from_dict(data)


def make_issuer():
    return dak.ReceiptIssuer(hmac_key=HMAC_KEY, key_id=KEY_ID)


def valid_facts(**overrides):
    fields = {
        "tool_name": "charge_card",
        "tool_class": "money",
        "principal_kind": "agent",
        "approval": "verified",
        "residency": "allowed",
        "provenance": "capability_token",
        "args_schema_valid": "yes",
    }
    fields.update(overrides)
    return dak.Facts(**fields)


def issue(issuer, facts, pack, **kwargs):
    decision = dak.decide_pdp(facts, pack)
    return issuer.issue(facts=facts, decision=decision, pack=pack, now=BASE_NOW, **kwargs)


def resign(receipt, signer):
    """Recompute hash+sig over a tampered body (test-only forgery helper)."""
    body = {k: v for k, v in receipt.items() if k not in ("hash", "sig")}
    forged = dict(body)
    forged["hash"] = dak.body_hash(body)
    forged["sig"] = dak.sign_body(body, signer)
    return forged


def verify_chain(issuer):
    return dak.verify_receipt_chain(
        issuer.receipts, issuer.checkpoints,
        keys={KEY_ID: HMAC_KEY}, now=BASE_NOW + 10,
    )


# ---------------------------------------------------------------------------
# input_unmeasurable
# ---------------------------------------------------------------------------

def test_input_unmeasurable_emitted_for_unmeasurable_case():
    pack, issuer = make_pack(), make_issuer()
    # Unknown principal_kind on an irreversible class: step-1 REFUSE.
    receipt = issue(issuer, valid_facts(principal_kind="unknown"), pack)
    assert receipt["decision"] == "REFUSE"
    assert receipt["outcome"] == "REFUSED"
    reasons = receipt["decision_detail"]["reasons"]
    assert "input_unmeasurable" in reasons
    # Specific detail reasons are kept alongside the named code.
    assert "unknown_fact:principal_kind" in reasons
    # The XACML view agrees: REFUSED -> Indeterminate, never Deny.
    xacml = decision_to_xacml(receipt["decision_detail"])
    assert xacml["lokahi_outcome"] == "REFUSED"
    assert xacml["decision"] == "Indeterminate"


def test_input_unmeasurable_for_unknown_schema_and_tool_class():
    pack = make_pack()
    decision = dak.decide_pdp(valid_facts(tool_class="executable"), pack)
    assert (decision.decision, decision.step) == ("REFUSE", 1)
    assert "input_unmeasurable" in decision.reasons
    decision = dak.decide_pdp(valid_facts(args_schema_valid="maybe"), pack)
    assert "input_unmeasurable" in decision.reasons


def test_input_unmeasurable_not_emitted_for_policy_denial_or_measured_invalid():
    pack = make_pack()
    # Deny-list: a policy said no (FORBIDDEN) -- not unmeasurable.
    denied = dak.decide_pdp(
        valid_facts(tool_name="blocked_write", tool_class="write_reversible"), pack,
    )
    assert denied.decision == "REFUSE"
    assert denied.outcome == "FORBIDDEN"
    assert "input_unmeasurable" not in denied.reasons
    # Measured-invalid schema: known-bad input, not an unmeasurable one.
    invalid = dak.decide_pdp(valid_facts(args_schema_valid="no"), pack)
    assert invalid.decision == "REFUSE"
    assert "input_unmeasurable" not in invalid.reasons


# ---------------------------------------------------------------------------
# Partial bound: emission
# ---------------------------------------------------------------------------

def test_partial_receipt_with_valid_bound_emitted_and_verifies():
    pack, issuer = make_pack(), make_issuer()
    receipt = issue(issuer, valid_facts(), pack, status="partial", bound=VALID_BOUND)
    assert receipt["status"] == "partial"
    assert receipt["bound"] == {"limit": 100, "unit": "USD", "consumed": 30, "remainder": 70}
    issuer.checkpoint(now=BASE_NOW + 1, force=True)
    report = verify_chain(issuer)
    assert report.ok, report.render()
    assert report.check("receipt profile")["passed"] is True


def test_partial_receipt_via_evaluator_and_remaining_alias():
    pack = make_pack()
    evaluator = dak.DAKEvaluator(pack, issuer=make_issuer())
    bound = {"limit": 10, "unit": "calls", "consumed": 4, "remaining": 6}
    result = evaluator.evaluate_tool_call(
        "charge_card", {"amount": 1},
        principal_kind="agent", approval="verified", residency="allowed",
        provenance="capability_token", args_schema_valid="yes",
        now=BASE_NOW, status="partial", bound=bound,
    )
    assert result.receipt["status"] == "partial"
    # ``remaining`` normalises to the profile spelling ``remainder``.
    assert result.receipt["bound"] == {"limit": 10, "unit": "calls", "consumed": 4, "remainder": 6}


def test_bound_accepts_bounded_obligation_shape():
    normalised = dak.validate_receipt_bound(
        BoundedObligation(limit=50, consumed=20, unit="USD")
    )
    assert normalised == {"limit": 50, "unit": "USD", "consumed": 20, "remainder": 30}


def test_partial_receipt_without_bound_refused_and_no_state_burned():
    pack, issuer = make_pack(), make_issuer()
    with pytest.raises(dak.ReceiptProfileError, match="partial receipt"):
        issue(issuer, valid_facts(), pack, status="partial")
    # Nothing emitted: no receipt, head still genesis, seq untouched.
    assert issuer.receipts == []
    assert issuer.head_hash == dak.GENESIS_HASH
    receipt = issue(issuer, valid_facts(), pack)
    assert receipt["seq"] == 0


@pytest.mark.parametrize("bound", [
    {"limit": 100, "unit": "USD", "consumed": 130, "remainder": 0},          # consumed > limit
    {"limit": 100, "unit": "USD", "consumed": 30, "remainder": 71},          # remainder mismatch
    {"limit": 100, "unit": "USD", "consumed": 30},                           # missing remainder
    {"limit": 100, "consumed": 30, "remainder": 70},                         # missing unit
    {"limit": 100, "unit": "", "consumed": 30, "remainder": 70},             # empty unit
    {"limit": float("inf"), "unit": "USD", "consumed": 30, "remainder": 70}, # non-finite limit
    {"limit": 100, "unit": "USD", "consumed": float("nan"), "remainder": 70},
    {"limit": -1, "unit": "USD", "consumed": 0, "remainder": 0},             # negative limit
    {"limit": True, "unit": "USD", "consumed": 0, "remainder": 1},           # bool is not a number
    {"limit": 100, "unit": "USD", "consumed": 30, "remainder": 70, "extra": 1},
])
def test_invalid_bound_refused(bound):
    pack, issuer = make_pack(), make_issuer()
    with pytest.raises(dak.ReceiptProfileError):
        issue(issuer, valid_facts(), pack, status="partial", bound=bound)
    assert issuer.receipts == []


def test_unknown_status_refused():
    pack, issuer = make_pack(), make_issuer()
    with pytest.raises(dak.ReceiptProfileError, match="unknown receipt status"):
        issue(issuer, valid_facts(), pack, status="almost-done", bound=VALID_BOUND)
    assert issuer.receipts == []


def test_plain_receipt_unchanged_shape():
    pack, issuer = make_pack(), make_issuer()
    receipt = issue(issuer, valid_facts(), pack)
    assert "status" not in receipt
    assert "bound" not in receipt
    issuer.checkpoint(now=BASE_NOW + 1, force=True)
    assert verify_chain(issuer).ok


# ---------------------------------------------------------------------------
# Verifiers reject profile violations (even with a valid signature)
# ---------------------------------------------------------------------------

def test_chain_verifier_rejects_partial_without_bound():
    pack, issuer = make_pack(), make_issuer()
    receipt = issue(issuer, valid_facts(), pack, status="partial", bound=VALID_BOUND)
    tampered = copy.deepcopy(receipt)
    del tampered["bound"]
    forged = resign(tampered, issuer.signer)
    issuer._receipts = [forged]  # test-only: present the forged chain head
    issuer._prev_hash = forged["hash"]
    issuer.checkpoint(now=BASE_NOW + 1, force=True)
    report = verify_chain(issuer)
    assert report.check("receipt profile")["passed"] is False
    assert not report.ok


def test_chain_verifier_rejects_invalid_bound():
    pack, issuer = make_pack(), make_issuer()
    receipt = issue(issuer, valid_facts(), pack, status="partial", bound=VALID_BOUND)
    tampered = copy.deepcopy(receipt)
    tampered["bound"]["remainder"] = 999
    forged = resign(tampered, issuer.signer)
    issuer._receipts = [forged]
    issuer._prev_hash = forged["hash"]
    issuer.checkpoint(now=BASE_NOW + 1, force=True)
    report = verify_chain(issuer)
    assert report.check("receipt profile")["passed"] is False
    assert not report.ok


def test_scitt_wraps_valid_partial_and_refuses_boundless_one():
    pack, issuer = make_pack(), make_issuer()
    receipt = issue(issuer, valid_facts(), pack, status="partial", bound=VALID_BOUND)
    checkpoint = issuer.checkpoint(now=BASE_NOW + 1, force=True)
    assert checkpoint is not None
    statement = scitt.build_statement(
        receipt, signer=issuer.signer, key_id=KEY_ID, checkpoint=checkpoint,
    )
    report = scitt.verify_statement(
        statement, keys={KEY_ID: HMAC_KEY}, now=BASE_NOW + 10,
    )
    assert report.check("receipt profile")["passed"] is True

    boundless = copy.deepcopy(receipt)
    del boundless["bound"]
    with pytest.raises(scitt.ScittError, match="receipt profile"):
        scitt.build_statement(
            boundless, signer=issuer.signer, key_id=KEY_ID, checkpoint=checkpoint,
        )
