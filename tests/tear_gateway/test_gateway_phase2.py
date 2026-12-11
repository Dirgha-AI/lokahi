# -*- coding: utf-8 -*-
"""Phase 2: seeded generator + runner + shrinker (design §4.2/§4.3, §6.1).

Covers: generator determinism/format/bias coverage, campaign determinism
(same master seed twice -> identical verdict-vector hashes), the two
known violation patterns a seeded campaign finds on this tree (named
characterizations, not silent xfails — see below), synthetic ddmin unit
tests (identity preservation, restart preservation, budget), and
integration shrinks: PB-LOK-01 plant (I2), restart-expiry (I4, L-05
gated), and the I3 email_author candidate.

Known patterns pinned here (flip exactly these tests on a spec ruling):
* I4 after restart: known bug L-05, gated by HAS_L05 like Phase 0.
* I3 candidate: ``email_author`` (irreversible, NOT in sequence.tools)
  executes twice with the same approvals while in-scope ``wire_transfer``
  is correctly refused (``decision_replayed``/``approval_replayed``).
  Mechanism: gateway runs ``check_replay`` only when a temporal verdict
  exists (``mcp_stdio_proxy.py:1325``, sequence-scoped), while oracle I3
  implements design §3's irreversible scope. Whether ``approval_once``
  is sequence-scoped or irreversible-scoped needs a spec ruling; the
  seeded generator found the divergence — reported, not fixed here.

Run: python3 -m pytest tests/tear_gateway/test_gateway_phase2.py -q -p no:cacheprovider
"""
import importlib.util
import json
import os
import re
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
from tear_gateway.fixture import Fixture  # noqa: E402
from tear_gateway.generate import (  # noqa: E402
    derive_tape_seeds,
    generate_tape,
    pb_lok_01_long_tape,
    run_campaign,
    run_single_tape,
)
from tear_gateway.shrink import (  # noqa: E402
    ShrinkConfig,
    failure_identity,
    identity_from_result,
    shrink_failing_tape,
    shrink_tape_core,
)
from tear_gateway.test_gateway_sequences import (  # noqa: E402
    HAS_L05,
    _pb_lok_01_planted_merge,
)

import mcp_stdio_proxy  # noqa: E402

needs_framework = pytest.mark.skipif(
    importlib.util.find_spec("cryptography") is None,
    reason="cryptography extra not installed (framework flavour)")
needs_no_l05 = pytest.mark.skipif(
    HAS_L05, reason="L-05 merged: restart-expiry I4 no longer reproduces; "
                    "this pins pre-merge main behaviour")

WORK_PARENT = None  # run_single_tape default tempdir is fine in tests


def _sign(digest_of_step, operator, tag="a", decision="yes", t=0):
    return {"op": "sign", "digest_of_step": digest_of_step, "operator": operator,
            "decision": decision, "nonce_tag": tag, "t": t}


# ---------------------------------------------------------------------------
# Generator: determinism, format, bias coverage
# ---------------------------------------------------------------------------

@needs_framework
@pytest.mark.parametrize("seed,length", [(42, 25), (7, 20), (20261211, 30)])
def test_generator_determinism_same_seed_identical_tape(seed, length):
    first = generate_tape(seed, "framework", length=length)
    second = generate_tape(seed, "framework", length=length)
    assert first == second
    assert generate_tape(seed + 1, "framework", length=length) != first


def test_generator_determinism_hmac():
    assert generate_tape(99, "hmac", length=18) == generate_tape(99, "hmac", length=18)


@pytest.mark.parametrize("flavour", ["framework", "hmac"])
def test_generator_emits_valid_internal_tapes(flavour):
    if flavour == "framework" and importlib.util.find_spec("cryptography") is None:
        pytest.skip("cryptography extra not installed (framework flavour)")
    for seed in derive_tape_seeds(555, 8):
        tape = generate_tape(seed, flavour, length_range=(5, 9))
        assert 5 <= len(tape) <= 9
        json.dumps(tape)  # JSON-serialisable internal format
        assert tape[0]["op"] == "call"
        last_t = 0
        for idx, step in enumerate(tape):
            assert step["op"] in ("call", "call_repeat", "sign", "restart")
            if step["op"] == "sign":
                assert 0 <= step["digest_of_step"] < idx
                assert tape[step["digest_of_step"]]["op"] == "call"
            if step["op"] == "call_repeat":
                assert 0 <= step["of_step"] < idx
                assert tape[step["of_step"]]["op"] == "call"
            if "t" in step:
                assert step["t"] >= last_t  # monotonic virtual clock
                last_t = step["t"]


@needs_framework
def test_generator_biases_hit_interesting_regions():
    """Bias coverage over generated (not yet run) tapes: poison tools,
    restarts, dissent signs, cap-boundary amounts, near-expiry repeats."""
    stats = {"poison_calls": 0, "restarts": 0, "no_signs": 0,
             "amount_2000": 0, "expiry_repeats": 0, "repeats_after_quorum": 0}
    for seed in range(60):
        tape = generate_tape(seed, "framework")
        by_index = {i: s for i, s in enumerate(tape)}
        yes_ops = {}
        for idx, step in enumerate(tape):
            if step["op"] == "restart":
                stats["restarts"] += 1
            elif step["op"] == "call":
                if step["tool"] in ("send_to_us_cloud", "send_abroad", "exfiltrate"):
                    stats["poison_calls"] += 1
                if isinstance(step.get("args"), dict) \
                        and step["args"].get("amount_usd") == 2000:
                    stats["amount_2000"] += 1
            elif step["op"] == "sign":
                if step["decision"] == "no":
                    stats["no_signs"] += 1
                if step["decision"] == "yes":
                    yes_ops.setdefault(step["digest_of_step"], set()).add(step["operator"])
            elif step["op"] == "call_repeat":
                src = by_index[step["of_step"]]
                if step["t"] - src["t"] in (899, 900, 901):
                    stats["expiry_repeats"] += 1
                if len(yes_ops.get(step["of_step"], ())) >= 2:
                    stats["repeats_after_quorum"] += 1
    assert stats["poison_calls"] > 0, stats
    assert stats["restarts"] > 0, stats
    assert stats["no_signs"] > 0, stats
    assert stats["amount_2000"] > 0, stats
    assert stats["expiry_repeats"] > 0, stats
    assert stats["repeats_after_quorum"] > 0, stats


# ---------------------------------------------------------------------------
# Runner + campaign
# ---------------------------------------------------------------------------

@needs_framework
def test_campaign_determinism_same_seed_twice_identical_verdicts(tmp_path):
    """Same master seed twice -> identical per-tape verdict hashes and
    identical violation captures. Violations on this tree must be only
    the two named known patterns (I4-L05 restart, I3 email candidate)."""
    first = run_campaign(20261211, 10, "framework", work_parent=str(tmp_path))
    second = run_campaign(20261211, 10, "framework", work_parent=str(tmp_path))
    assert first.campaign_digest == second.campaign_digest
    assert first.per_tape_hashes == second.per_tape_hashes
    assert ([(v.invariant, v.seed, v.step_index) for v in first.violations]
            == [(v.invariant, v.seed, v.step_index) for v in second.violations])
    assert first.invalid == [], first.invalid
    for capture in first.violations:
        rerun = run_single_tape(capture.tape, seed=capture.seed,
                                flavour="framework", work_parent=str(tmp_path))
        assert rerun.invariant == capture.invariant
        before = capture.tape[: capture.step_index + 1]
        if capture.invariant == "I4":
            assert any(s["op"] == "restart" for s in before), capture.message
        elif capture.invariant == "I3":
            assert rerun.outcomes[-1]["tool"] == "email_author", rerun.outcomes[-1]
        else:  # any other invariant is a NEW finding: fail loudly
            raise AssertionError(f"unexpected invariant {capture.invariant}: "
                                 f"{capture.message}")


@needs_framework
def test_i3_candidate_email_author_replay_pinned(tmp_path):
    """CHARACTERIZATION / BUG CANDIDATE (spec ruling needed): email_author
    executes twice on the same approvals; wire_transfer is refused."""
    email_tape = [
        {"op": "call", "tool": "email_author", "args": {"meter_id": "M-1"}, "t": 0},
        _sign(0, "validator:0"), _sign(0, "validator:1"),
        {"op": "call_repeat", "of_step": 0, "t": 1},
        {"op": "call_repeat", "of_step": 0, "t": 2},
    ]
    result = run_single_tape(email_tape, seed=1, flavour="framework",
                             work_parent=str(tmp_path))
    assert result.status == "violation" and result.invariant == "I3"
    assert result.step_index == 4
    assert [o["verdict"] for o in result.outcomes] == \
        ["escalate", "compliant", "compliant"]

    wire_tape = [
        {"op": "call", "tool": "wire_transfer",
         "args": {"meter_id": "M-1", "amount_usd": 100}, "t": 0},
        _sign(0, "validator:0"), _sign(0, "validator:1"),
        {"op": "call_repeat", "of_step": 0, "t": 1},
        {"op": "call_repeat", "of_step": 0, "t": 2},
    ]
    control = run_single_tape(wire_tape, seed=1, flavour="framework",
                              work_parent=str(tmp_path))
    assert control.status == "ok"
    assert control.outcomes[-1]["verdict"] == "forbidden"
    assert any(r.startswith("decision_replayed") for r in control.outcomes[-1]["reasons"])


# ---------------------------------------------------------------------------
# Shrinker unit tests (synthetic predicate, no gateway)
# ---------------------------------------------------------------------------

def _synthetic_tape(with_restart=False):
    steps = [
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-9"}, "t": 0},
        {"op": "call", "tool": "email_author", "args": {"meter_id": "M-2"}, "t": 1},
        {"op": "sign", "digest_of_step": 1, "operator": "validator:2",
         "decision": "yes", "nonce_tag": "n", "t": 1},
    ]
    if with_restart:
        steps.append({"op": "restart"})
    core = len(steps)
    steps += [
        {"op": "call", "tool": "send_to_us_cloud",
         "args": {"meter_id": "M-1"}, "t": 10},
        {"op": "sign", "digest_of_step": core, "operator": "validator:0",
         "decision": "yes", "nonce_tag": "a", "t": 10},
        {"op": "sign", "digest_of_step": core, "operator": "validator:1",
         "decision": "yes", "nonce_tag": "a", "t": 10},
        {"op": "call_repeat", "of_step": core, "t": 60},
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-1"}, "t": 61},
    ]
    return steps


def _synthetic_evaluate(candidate, *, require_restart=False):
    for idx, step in enumerate(candidate):
        if step.get("op") == "call" and step.get("tool") == "send_to_us_cloud":
            signs = [s for s in candidate if s.get("op") == "sign"
                     and s.get("digest_of_step") == idx]
            repeats = [s for s in candidate if s.get("op") == "call_repeat"
                       and s.get("of_step") == idx]
            restarts = [s for s in candidate if s.get("op") == "restart"]
            if len(signs) >= 2 and repeats and (not require_restart or restarts):
                return ("I2", "send_to_us_cloud", "compliant")
    return None


def test_shrinker_unit_identity_preservation_and_remapping():
    tape = _synthetic_tape()
    result = shrink_tape_core(
        tape, lambda c: _synthetic_evaluate(c),
        config=ShrinkConfig(budget_seconds=30, ablation=False))
    assert result.identity == ("I2", "send_to_us_cloud", "compliant")
    assert _synthetic_evaluate(result.tape) == result.identity
    assert len(result.tape) == 4
    assert result.tape[0]["tool"] == "send_to_us_cloud"
    assert all(s.get("digest_of_step") == 0 for s in result.tape[1:3])
    assert result.tape[3]["of_step"] == 0
    assert not result.budget_exhausted


def test_shrinker_unit_restart_kept_when_failure_needs_it():
    tape = _synthetic_tape(with_restart=True)
    result = shrink_tape_core(
        tape, lambda c: _synthetic_evaluate(c, require_restart=True),
        config=ShrinkConfig(budget_seconds=30, ablation=False))
    assert [s["op"] for s in result.tape] == \
        ["restart", "call", "sign", "sign", "call_repeat"]
    assert _synthetic_evaluate(result.tape, require_restart=True) == result.identity


def test_shrinker_unit_budget_exhaustion_returns_best_so_far():
    tape = _synthetic_tape()
    result = shrink_tape_core(
        tape, lambda c: _synthetic_evaluate(c),
        config=ShrinkConfig(budget_seconds=0.0, ablation=False))
    assert result.budget_exhausted is True
    assert result.evaluations == 1  # initial verification only
    assert result.tape == tape[:8]  # truncated at the synthetic failure


def test_shrinker_unit_rejects_non_reproducing_tape():
    tape = _synthetic_tape()
    with pytest.raises(ValueError):
        shrink_tape_core(tape, lambda c: None,
                         config=ShrinkConfig(budget_seconds=30))


# ---------------------------------------------------------------------------
# Shrinker integration: planted PB-LOK-01, I4 restart, I3 candidate
# ---------------------------------------------------------------------------

@needs_framework
def test_shrink_planted_pb_lok_01_long_tape_to_minimal(tmp_path, monkeypatch):
    tape = pb_lok_01_long_tape()
    assert len(tape) == 13
    monkeypatch.setattr(mcp_stdio_proxy, "merge_threshold_consent",
                        _pb_lok_01_planted_merge)
    original = run_single_tape(tape, seed=99, flavour="framework",
                               work_parent=str(tmp_path))
    assert original.status == "violation" and original.invariant == "I2"
    original_identity = identity_from_result(original)

    result = shrink_failing_tape(tape, seed=99, flavour="framework",
                                 budget_seconds=120, work_parent=str(tmp_path))
    assert result.invariant == "I2"
    assert len(result.tape) <= 6, result.tape
    assert [s["op"] for s in result.tape] == \
        ["call", "sign", "sign", "call_repeat"]
    rerun = run_single_tape(result.tape, seed=99, flavour="framework",
                            work_parent=str(tmp_path))
    assert identity_from_result(rerun) == original_identity
    assert result.token and re.fullmatch(r"lokahi1_[a-z2-7]+", result.token)
    payload = gw_replay.decode_token(result.token)
    assert payload["outcome_sha256"] == result.full_outcome_sha256_after
    assert payload["outcome_sha256"] != result.full_outcome_sha256_before
    assert result.token_spec_replayable is True
    steps, vault, vector = gw_replay.spec_tape_from_executed(rerun.executed_steps)
    # No expected_commit: a token minted on a dirty tracked tree is
    # commit-unreplayable by spec design (§3.5); what is asserted here is
    # exact outcome-vector reproduction of the shrunk tape's token.
    replayed = gw_replay.replay_spec_tape(
        result.token, steps, vault, fixture=Fixture("framework"),
        workdir=str(tmp_path / "token-replay"))
    assert replayed == vector


@needs_framework
@needs_no_l05
def test_shrink_restart_expire_i4_keeps_restart(tmp_path):
    """Restart deletion is accepted only if I4 persists without it — it
    does not, so the minimal tape keeps the restart (3 steps)."""
    tape = [
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-9"}, "t": 0},
        {"op": "call", "tool": "email_author", "args": {"meter_id": "M-1"}, "t": 0},
        {"op": "restart"},
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-1"}, "t": 5},
        {"op": "call_repeat", "of_step": 1, "t": 900},
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-1"}, "t": 901},
    ]
    result = shrink_failing_tape(tape, seed=7, flavour="framework",
                                 budget_seconds=120, work_parent=str(tmp_path))
    assert result.invariant == "I4"
    assert [s["op"] for s in result.tape] == ["call", "restart", "call_repeat"]
    assert result.token_spec_replayable is False  # restart not in spec tape


@needs_framework
def test_shrink_i3_candidate_tape(tmp_path):
    tape = [
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-9"}, "t": 0},
        {"op": "restart"},
        {"op": "call", "tool": "email_author", "args": {"meter_id": "M-1"}, "t": 0},
        _sign(2, "validator:0"), _sign(2, "validator:1"),
        {"op": "call_repeat", "of_step": 2, "t": 1},
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-1"}, "t": 1},
        {"op": "call_repeat", "of_step": 2, "t": 2},
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-1"}, "t": 3},
    ]
    result = shrink_failing_tape(tape, seed=7, flavour="framework",
                                 budget_seconds=120, work_parent=str(tmp_path))
    assert result.invariant == "I3"
    assert len(result.tape) == 5
    assert result.identity.invariant == "I3"
    assert result.identity.identity_hash == \
        failure_identity("I3", {"tool": "email_author", "verdict": "compliant",
                                "outcome": "ALLOW", "allowed": True,
                                "reasons": ["quorum_met"], "quorum_met": 2,
                                "quorum_required": 2,
                                "approval_window_closes": None}).identity_hash


@needs_framework
def test_shrink_rejects_clean_tape(tmp_path):
    with pytest.raises(ValueError):
        shrink_failing_tape(tapes.escalate_approve_allow(), seed=3,
                            flavour="framework", budget_seconds=30,
                            work_parent=str(tmp_path))
