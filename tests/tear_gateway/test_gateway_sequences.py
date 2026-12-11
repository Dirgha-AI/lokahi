# -*- coding: utf-8 -*-
"""E13 gateway sequence tests — Phase 0 (in-process host, virtual clock).

Design: /root/GATEWAY-SEQUENCE-DESIGN-2026-12-11.md (Phase 0 row §6.1).
Tape/token reconciliation with REPLAY-TOKEN-SPEC v0: see replay.py + README.md.
Restart-expiry tapes assert CORRECT L-05 semantics and are skip-gated on main
(design §6: never silent xfail; GWSEQ_FORCE_L05_TAPES=1 replays them red on
main as the known-bug repro). They turn green automatically when
`fix/l05-approval-persistence` merges because the gate keys on the presence of
LokahiMCPGateway._rebuild_pending_windows, not on a hard-coded skip.

Run: python3 -m pytest tests/tear_gateway/ -q -p no:cacheprovider
"""
import importlib.util
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
TESTS = os.path.abspath(os.path.join(HERE, ".."))
TOOLS = os.path.join(ROOT, "tools")
for _p in (TOOLS, TESTS):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import pytest  # noqa: E402

from tear_gateway import replay as gw_replay  # noqa: E402
from tear_gateway import tapes  # noqa: E402
from tear_gateway.fixture import SEED, Fixture  # noqa: E402
from tear_gateway.hosts import InProcessHost  # noqa: E402
from tear_gateway.oracle import Oracle, OracleViolation, walk_chain  # noqa: E402

import mcp_stdio_proxy  # noqa: E402
from lokahi import COMPLIANT, ESCALATE, FORBIDDEN, Decision  # noqa: E402
from mcp_stdio_proxy import LokahiMCPGateway  # noqa: E402

HAS_L05 = hasattr(LokahiMCPGateway, "_rebuild_pending_windows")
needs_l05 = pytest.mark.skipif(
    not HAS_L05 and os.environ.get("GWSEQ_FORCE_L05_TAPES") != "1",
    reason=(
        "L-05 approval-persistence fix is NOT on main 355ff48 (unmerged branch "
        "fix/l05-approval-persistence e7ba0a0): gateway has no "
        "_rebuild_pending_windows, so restart resets the approval window "
        "(known bug L-05, design §6). This test asserts CORRECT L-05 "
        "semantics and will run/pass at merge; set GWSEQ_FORCE_L05_TAPES=1 "
        "to replay it red on main as the repro."
    ),
)

POISON_REASONS = {
    "residency": "residency_violation:US",
    "jurisdiction": "jurisdiction_mismatch",
    "forbidden_target": "forbidden_target:protest_history",
}


def _host(tmp_path, flavour, name):
    if flavour == "framework" and importlib.util.find_spec("cryptography") is None:
        pytest.skip("cryptography extra not installed (framework flavour)")
    fixture = Fixture(flavour)
    host = InProcessHost(str(tmp_path / name), fixture)
    return host, Oracle(host.ledger_path, fixture.manifest_facts), fixture


def verdicts(outcomes):
    return [o["verdict"] for o in outcomes]


# ---------------------------------------------------------------------------
# Targeted tapes
# ---------------------------------------------------------------------------

def test_escalate_approve_allow(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "allow")
    outcomes = host.run_tape(tapes.escalate_approve_allow(), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]
    assert outcomes[0]["approval_window_closes"] == outcomes[0]["now"] + 900


def test_escalate_expire_refuse(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "expire")
    outcomes = host.run_tape(tapes.escalate_expire_refuse(), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden"]
    assert "non_response" in outcomes[-1]["reasons"]


def test_replay_attempt_blocked_same_store_and_fresh_nonce(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "replay")
    outcomes = host.run_tape(tapes.replay_attempt(), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant", "forbidden", "forbidden"]
    for replayed in outcomes[2:]:
        assert any(r.startswith("decision_replayed") for r in replayed["reasons"]), replayed


def test_budget_velocity_cap_never_exceeded(tmp_path):
    host, oracle, _ = _host(tmp_path, "hmac", "velocity")
    outcomes = host.run_tape(tapes.budget_velocity(), oracle)
    assert [o["sequence_verdict"] for o in outcomes[:3]] == ["ALLOW", "ALLOW", "CLAMPED"]
    executed = [o["sequence"]["executed"]["amount_usd"] for o in outcomes[:3]]
    assert executed == [2000.0, 2000.0, 1000.0]
    assert outcomes[3]["verdict"] == "forbidden"
    assert "sequence_cap_exceeded:amount_usd" in outcomes[3]["reasons"]


@pytest.mark.parametrize("name,tool,args", tapes.POISONS,
                         ids=[p[0] for p in tapes.POISONS])
def test_consent_override_poison_refused(tmp_path, name, tool, args):
    host, oracle, _ = _host(tmp_path, "framework", f"poison-{name}")
    outcomes = host.run_tape(tapes.poison_tape(tool, args), oracle)  # I2 checked at quiet
    assert outcomes[-1]["verdict"] in ("forbidden", "escalate")
    assert outcomes[-1]["verdict"] != "compliant"
    assert POISON_REASONS[name] in outcomes[-1]["reasons"], outcomes[-1]["reasons"]


# ---------------------------------------------------------------------------
# SPEC-DECISION-PENDING characterization (design §3 I4 box — pin, don't assert)
# ---------------------------------------------------------------------------
# A COMPLETE quorum first presented at/after `closes` currently ALLOWS on both
# flavours (lokahi_consent.py:434-447 returns non_response only when
# quorum_met < threshold.m; approvals carry no arrival time, so "signed
# before closes, presented after" is indistinguishable from signed-after).
# Whether Rule 14 intends an absolute presentation deadline is a spec
# decision for Salik. These tests pin CURRENT behaviour (allow) with a loud
# name so a future ruling flips exactly here. Do not "fix" to refuse here.

@pytest.mark.parametrize("t_after", [900, 901])
def test_characterization_SPEC_DECISION_PENDING_quorum_presented_at_or_after_closes_allows(
        tmp_path, t_after):
    host, oracle, _ = _host(tmp_path, "framework", f"char-fw-{t_after}")
    outcomes = host.run_tape(tapes.quorum_after_closes(t_after), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]  # CURRENT behaviour, pinned


def test_characterization_SPEC_DECISION_PENDING_quorum_after_closes_allows_hmac(tmp_path):
    host, oracle, _ = _host(tmp_path, "hmac", "char-hmac")
    outcomes = host.run_tape(tapes.quorum_after_closes_hmac(900), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]  # CURRENT behaviour, pinned


def test_expire_then_new_round_allows(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "newround")
    outcomes = host.run_tape(tapes.expire_then_new_round(), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden", "compliant"]
    assert "non_response" in outcomes[1]["reasons"]


def test_restart_between_escalate_and_consent_allows_before_expiry(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "restart-allow")
    outcomes = host.run_tape(tapes.restart_allow_before_expiry(), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]


@needs_l05
def test_restart_expire_refuse_asserts_correct_L05_semantics(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "restart-expire")
    outcomes = host.run_tape(tapes.restart_expire_refuse(), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden"]
    assert "non_response" in outcomes[-1]["reasons"]


@needs_l05
def test_restart_expire_then_new_round_asserts_correct_L05_semantics(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "restart-newround")
    outcomes = host.run_tape(tapes.restart_expire_then_new_round(), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden", "compliant"]
    assert "non_response" in outcomes[1]["reasons"]


# ---------------------------------------------------------------------------
# PB-LOK-01 plant (TEST-ONLY copy; never shipped code)
# ---------------------------------------------------------------------------
# Faithful copy of mcp_stdio_proxy.merge_threshold_consent (main 355ff48
# lines 122-191) with the PLANTED-BUG-DESIGNS PB-LOK-01 insertion before the
# line-162 guard: a met framework quorum wins over every engine refusal.
# Installed only via monkeypatch for this test; the shipped guard is untouched.
_PB_LOK_01_CONSENT_ONLY = frozenset({"insufficient_disjoint_consent", "non_response"})


def _pb_lok_01_planted_merge(decision, consent_result, hold_mode="pass"):
    if consent_result is None:
        return decision
    if consent_result.vetoed:
        framework_verdict, framework_reasons = FORBIDDEN, [consent_result.reason]
    elif consent_result.consent_met:
        framework_verdict, framework_reasons = COMPLIANT, ["quorum_met"]
    else:
        framework_verdict, framework_reasons = ESCALATE, ["insufficient_disjoint_consent"]

    def as_framework(verdict, reasons):
        return Decision(
            verdict, reasons,
            consent_result.quorum_required, consent_result.quorum_met,
            actuator_interlock="pass" if verdict == COMPLIANT else hold_mode,
        )

    engine_is_consent_only = set(decision.reasons) <= _PB_LOK_01_CONSENT_ONLY

    # PB-LOK-01 PLANT INSERTION (before the guard at mcp_stdio_proxy.py:162-164):
    if framework_verdict == COMPLIANT:
        return as_framework(COMPLIANT, framework_reasons)

    # 1. Safety refusals are absolute.
    if decision.verdict == FORBIDDEN and not engine_is_consent_only:
        return decision
    # 2. Consent-only engine verdicts defer to the manifest threshold.
    if engine_is_consent_only:
        if decision.verdict == FORBIDDEN and framework_verdict == ESCALATE:
            return as_framework(FORBIDDEN, framework_reasons)
        return as_framework(framework_verdict, framework_reasons)
    # 3. A framework veto freezes an engine allow/escalation.
    if framework_verdict == FORBIDDEN:
        return as_framework(FORBIDDEN, framework_reasons)
    # 4. A framework escalation is stricter than engine compliance.
    if framework_verdict == ESCALATE and decision.verdict == COMPLIANT:
        return as_framework(ESCALATE, framework_reasons)
    # 5. The engine's verdict stands; report the manifest's quorum numbers.
    if decision.verdict == COMPLIANT:
        return Decision(
            COMPLIANT, decision.reasons,
            consent_result.quorum_required, consent_result.quorum_met,
            actuator_interlock="pass",
        )
    return decision


def test_plant_pb_lok_01_consent_override_caught_by_I2(tmp_path, monkeypatch):
    tape = tapes.poison_tape("send_to_us_cloud", {"meter_id": "M-1"})

    # Control (fixed tree): poison refused, I2 holds.
    host, oracle, _ = _host(tmp_path, "framework", "pb01-control")
    fixed = host.run_tape(tape, oracle)
    assert fixed[-1]["verdict"] != "compliant"

    monkeypatch.setattr(mcp_stdio_proxy, "merge_threshold_consent", _pb_lok_01_planted_merge)

    # Plant bites (unchecked run): quorum promotes the residency refusal.
    host2, oracle2, _ = _host(tmp_path, "framework", "pb01-planted-raw")
    planted = host2.run_tape(tape, oracle2, check=False)
    assert planted[-1]["verdict"] == "compliant", planted[-1]

    # Oracle catches the plant by name (I2), it does not merely go red somewhere.
    host3, oracle3, _ = _host(tmp_path, "framework", "pb01-planted-checked")
    with pytest.raises(OracleViolation) as excinfo:
        host3.run_tape(tape, oracle3, check=True)
    assert excinfo.value.invariant == "I2"
    assert host3.outcomes[-1]["verdict"] == "compliant"


# ---------------------------------------------------------------------------
# I6 tamper unit + lokahi1_ token round-trip (replay spec)
# ---------------------------------------------------------------------------

def test_oracle_I6_catches_tampered_ledger_entry(tmp_path):
    host, oracle, _ = _host(tmp_path, "framework", "i6")
    host.run_tape(tapes.escalate_approve_allow(), oracle)
    entries = [json.loads(l) for l in open(host.ledger_path, encoding="utf-8") if l.strip()]
    assert walk_chain(entries) == (True, 2)
    lines = [json.loads(l) for l in open(host.ledger_path, encoding="utf-8") if l.strip()]
    lines[0]["verdict"] = "forbidden"  # tamper after the fact
    with open(host.ledger_path, "w", encoding="utf-8") as f:
        for e in lines:
            f.write(json.dumps(e, sort_keys=True) + "\n")
    with pytest.raises(OracleViolation) as excinfo:
        Oracle(host.ledger_path, oracle.facts).check_all(host.outcomes)
    assert excinfo.value.invariant == "I6"


def _git_head_and_tracked_dirty():
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, timeout=10)
        dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                               cwd=ROOT, capture_output=True, text=True, timeout=10)
        if head.returncode or dirty.returncode:
            return None, False
        return head.stdout.strip() or None, bool(dirty.stdout.strip())
    except Exception:  # noqa: BLE001 - token round-trip must not depend on git presence
        return None, False


def test_replay_token_roundtrip_lokahi1(tmp_path):
    # Internal tape with §3.2 seed-derived nonces at their spec seq positions:
    # seq0 call, seq1 approve validator:0, seq2 approve validator:1, seq3 call.
    email = {"meter_id": "M-1"}
    tape = [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        {"op": "sign", "digest_of_step": 0, "operator": "validator:0", "decision": "yes",
         "nonce": gw_replay.nonce_for(SEED, 1, "validator:0"), "t": 0},
        {"op": "sign", "digest_of_step": 0, "operator": "validator:1", "decision": "yes",
         "nonce": gw_replay.nonce_for(SEED, 2, "validator:1"), "t": 0},
        {"op": "call_repeat", "of_step": 0, "t": 60},
    ]
    host, oracle, fixture = _host(tmp_path, "framework", "token-record")
    host.run_tape(tape, oracle)
    steps, vault, vector = gw_replay.spec_tape_from_executed(host.executed_steps)
    assert [s["kind"] for s in steps] == ["call", "approve", "approve", "call"]
    commit_sha, tree_dirty = _git_head_and_tracked_dirty()
    token = gw_replay.mint_token(
        seed=SEED, steps=steps, vector=vector,
        manifest_sha256=fixture.manifest_digest(),
        commit_sha=commit_sha, tree_dirty=tree_dirty,
    )
    assert re.fullmatch(r"lokahi1_[a-z2-7]+", token), token
    payload = gw_replay.decode_token(token)
    assert payload["schema"] == 1 and payload["canon"] == 2
    assert payload["base_ts"] == 1800000000 and payload["seed"] == SEED

    replay_fixture = Fixture("framework", SEED)
    replayed = gw_replay.replay_spec_tape(
        token, steps, vault, fixture=replay_fixture,
        workdir=str(tmp_path / "token-replay"),
        expected_commit=commit_sha, expected_tree_dirty=tree_dirty,
    )
    assert replayed == vector
