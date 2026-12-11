# -*- coding: utf-8 -*-
"""E13 gateway sequence tests — Phase 1 (subprocess honesty + smoke tiers).

Design: /root/GATEWAY-SEQUENCE-DESIGN-2026-12-11.md §6.1 Phase 1.

Tiers exercised here, on top of the Phase 0 in-process suite
(test_gateway_sequences.py, unchanged):

* WrapperHost — test-only subprocess (host_wrapper.py) speaking the
  Phase 0 tape ops with a per-call virtual ``now`` over JSONL. Same
  targeted tapes as Phase 0 plus kill_restart tapes (SIGKILL +
  relaunch over the same ledger/approvals files). Oracles are the
  unmodified Phase 0 oracle module: I4 re-derives rounds from the
  ledger file, never from host-reported state.
* ShippedCliHost — the shipped ``mcp_stdio_proxy.main`` stdio loop.
  It CANNOT do virtual-time tapes: its loop calls
  ``DecideRequest.from_rpc(msg)`` without ``now``, so decisions use
  wall time, and no wire field carries approver actions (signing is
  by appending to the --approvals file). Smoke tapes therefore assert
  only clock-independent invariants: I1 (manifest gate) and I6 (chain
  validity at quiet). I2–I5 are not asserted on this tier.

L-05 restart-expiry tapes keep the exact Phase 0 gate (needs_l05
imported from the Phase 0 module): loud skip on main, red replay with
GWSEQ_FORCE_L05_TAPES=1 — never a silent xfail.

Run: python3 -m pytest tests/tear_gateway/test_gateway_phase1.py -q -p no:cacheprovider
"""
import contextlib
import importlib.util
import json
import os
import shutil
import signal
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

from tear_gateway import tapes  # noqa: E402
from tear_gateway.fixture import FRAMEWORK_OPERATORS, Fixture  # noqa: E402
from tear_gateway.hosts import ShippedCliHost, WrapperHost  # noqa: E402
from tear_gateway.oracle import Oracle, OracleViolation, read_ledger_entries, walk_chain  # noqa: E402
from tear_gateway.test_gateway_sequences import POISON_REASONS, needs_l05  # noqa: E402

WRAPPER_PATH = os.path.join(HERE, "host_wrapper.py")


def verdicts(outcomes):
    return [o["verdict"] for o in outcomes]


@contextlib.contextmanager
def _wrapper(tmp_path, flavour, name, *, plant=False):
    if flavour == "framework" and importlib.util.find_spec("cryptography") is None:
        pytest.skip("cryptography extra not installed (framework flavour)")
    fixture = Fixture(flavour)
    host = WrapperHost(str(tmp_path / name), fixture, plant_pb_lok_01=plant)
    try:
        yield host, Oracle(host.ledger_path, fixture.manifest_facts), fixture
    finally:
        host.close()


@contextlib.contextmanager
def _shipped(tmp_path, name):
    fixture = Fixture("hmac")
    host = ShippedCliHost(str(tmp_path / name), fixture)
    try:
        yield host, Oracle(host.ledger_path, fixture.manifest_facts), fixture
    finally:
        host.close()


def _with_kill_restart(steps):
    """Phase 0 tape with every restart step upgraded to a true kill."""
    out = []
    for s in steps:
        s = dict(s)
        if s.get("op") == "restart":
            s["op"] = "kill_restart"
        out.append(s)
    return out


def _signs(digest_of_step, operators, tag, t=0):
    return [
        {"op": "sign", "digest_of_step": digest_of_step, "operator": op,
         "decision": "yes", "nonce_tag": tag, "t": t}
        for op in operators
    ]


# ---------------------------------------------------------------------------
# WrapperHost tape parity (Phase 0 tapes, unchanged)
# ---------------------------------------------------------------------------

def test_wrapper_escalate_approve_allow(tmp_path):
    with _wrapper(tmp_path, "framework", "w-allow") as (host, oracle, _):
        assert host.plant_pb_lok_01_active is False
        outcomes = host.run_tape(tapes.escalate_approve_allow(), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]
    assert outcomes[0]["approval_window_closes"] == outcomes[0]["now"] + 900


def test_wrapper_escalate_expire_refuse(tmp_path):
    with _wrapper(tmp_path, "framework", "w-expire") as (host, oracle, _):
        outcomes = host.run_tape(tapes.escalate_expire_refuse(), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden"]
    assert "non_response" in outcomes[-1]["reasons"]


def test_wrapper_replay_attempt_blocked(tmp_path):
    with _wrapper(tmp_path, "framework", "w-replay") as (host, oracle, _):
        outcomes = host.run_tape(tapes.replay_attempt(), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant", "forbidden", "forbidden"]
    for replayed in outcomes[2:]:
        assert any(r.startswith("decision_replayed") for r in replayed["reasons"]), replayed


def test_wrapper_budget_velocity_cap_never_exceeded(tmp_path):
    with _wrapper(tmp_path, "hmac", "w-velocity") as (host, oracle, _):
        outcomes = host.run_tape(tapes.budget_velocity(), oracle)
    assert [o["sequence_verdict"] for o in outcomes[:3]] == ["ALLOW", "ALLOW", "CLAMPED"]
    assert outcomes[3]["verdict"] == "forbidden"
    assert "sequence_cap_exceeded:amount_usd" in outcomes[3]["reasons"]


@pytest.mark.parametrize("name,tool,args", tapes.POISONS,
                         ids=[p[0] for p in tapes.POISONS])
def test_wrapper_consent_override_poison_refused(tmp_path, name, tool, args):
    with _wrapper(tmp_path, "framework", f"w-poison-{name}") as (host, oracle, _):
        outcomes = host.run_tape(tapes.poison_tape(tool, args), oracle)  # I2 at quiet
    assert outcomes[-1]["verdict"] in ("forbidden", "escalate")
    assert outcomes[-1]["verdict"] != "compliant"
    assert POISON_REASONS[name] in outcomes[-1]["reasons"], outcomes[-1]["reasons"]


# ---------------------------------------------------------------------------
# Restart tapes through the wrapper
# ---------------------------------------------------------------------------

def test_wrapper_restart_between_escalate_and_consent_allows_before_expiry(tmp_path):
    """Phase 0 restart tape unchanged: restart = wrapper-internal rebuild
    over the same files (child process already isolates memory state)."""
    with _wrapper(tmp_path, "framework", "w-restart-allow") as (host, oracle, _):
        outcomes = host.run_tape(tapes.restart_allow_before_expiry(), oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]


def test_wrapper_kill_restart_between_escalate_and_consent_allows_before_expiry(tmp_path):
    """Same tape, restart upgraded to SIGKILL + relaunch. Pid change and
    -SIGKILL returncode prove the restart was a real process kill, and
    the Phase 0 oracle's I4/I6 re-derivation runs over the ledger file
    the killed process left behind."""
    with _wrapper(tmp_path, "framework", "w-kill-restart-allow") as (host, oracle, _):
        pid_before = host.pid
        outcomes = host.run_tape(
            _with_kill_restart(tapes.restart_allow_before_expiry()), oracle)
        assert host.pid != pid_before
        assert host.last_kill_returncode == -signal.SIGKILL
    assert verdicts(outcomes) == ["escalate", "compliant"]


def test_wrapper_kill_restart_after_sign_allows_from_approvals_file(tmp_path):
    """Sign BEFORE the kill, retry after: approvals survive only because
    signing appends to the file (design §2 memory-store gotcha). A host
    signing into ApprovalStore memory would fail this tape."""
    email = {"meter_id": "M-1"}
    tape = [
        {"op": "call", "tool": "email_author", "args": dict(email), "t": 0},
        *_signs(0, FRAMEWORK_OPERATORS[:2], "a", t=0),
        {"op": "kill_restart"},
        {"op": "call_repeat", "of_step": 0, "t": 60},
    ]
    with _wrapper(tmp_path, "framework", "w-kill-after-sign") as (host, oracle, _):
        outcomes = host.run_tape(tape, oracle)
    assert verdicts(outcomes) == ["escalate", "compliant"]


@needs_l05
def test_wrapper_restart_expire_refuse_asserts_correct_L05_semantics(tmp_path):
    with _wrapper(tmp_path, "framework", "w-restart-expire") as (host, oracle, _):
        outcomes = host.run_tape(tapes.restart_expire_refuse(), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden"]
    assert "non_response" in outcomes[-1]["reasons"]


@needs_l05
def test_wrapper_kill_restart_expire_refuse_asserts_correct_L05_semantics(tmp_path):
    with _wrapper(tmp_path, "framework", "w-kill-restart-expire") as (host, oracle, _):
        outcomes = host.run_tape(
            _with_kill_restart(tapes.restart_expire_refuse()), oracle)
    assert verdicts(outcomes) == ["escalate", "forbidden"]
    assert "non_response" in outcomes[-1]["reasons"]


# ---------------------------------------------------------------------------
# PB-LOK-01 plant through the wrapper process
# ---------------------------------------------------------------------------

def test_wrapper_plant_pb_lok_01_caught_by_I2(tmp_path):
    """The Phase 0 plant as a monkeypatch cannot cross a process
    boundary, so the wrapper carries its own env-gated copy
    (GWSEQ_PLANT_PB_LOK_01=1, host_wrapper.py). Control (no plant)
    refuses the poison; planted wrapper promotes it to compliant and
    the unmodified Phase 0 oracle catches it as I2 by name."""
    tape = tapes.poison_tape("send_to_us_cloud", {"meter_id": "M-1"})

    with _wrapper(tmp_path, "framework", "w-pb01-control") as (host, oracle, _):
        assert host.plant_pb_lok_01_active is False
        fixed = host.run_tape(tape, oracle)
    assert fixed[-1]["verdict"] != "compliant"

    with _wrapper(tmp_path, "framework", "w-pb01-planted-raw",
                  plant=True) as (host, oracle, _):
        assert host.plant_pb_lok_01_active is True
        planted = host.run_tape(tape, oracle, check=False)
    assert planted[-1]["verdict"] == "compliant", planted[-1]

    with _wrapper(tmp_path, "framework", "w-pb01-planted-checked",
                  plant=True) as (host, oracle, _):
        with pytest.raises(OracleViolation) as excinfo:
            host.run_tape(tape, oracle, check=True)
        assert host.outcomes[-1]["verdict"] == "compliant"
    assert excinfo.value.invariant == "I2"


# ---------------------------------------------------------------------------
# Wrapper guard rails (test-only boundary)
# ---------------------------------------------------------------------------

def test_wrapper_refuses_without_test_env(tmp_path):
    env = {k: v for k, v in os.environ.items()
           if k != "LOKAHI_GWSEQ_TEST_WRAPPER"}
    proc = subprocess.run(
        [sys.executable, WRAPPER_PATH, "--workdir", str(tmp_path / "w")],
        capture_output=True, text=True, timeout=15, env=env)
    assert proc.returncode == 2
    assert "refusing to run" in proc.stderr
    assert "LOKAHI_GWSEQ_TEST_WRAPPER" in proc.stderr


def test_wrapper_refuses_outside_tests_tree(tmp_path):
    copied = tmp_path / "host_wrapper.py"
    shutil.copy(WRAPPER_PATH, copied)
    env = dict(os.environ)
    env["LOKAHI_GWSEQ_TEST_WRAPPER"] = "1"
    proc = subprocess.run(
        [sys.executable, str(copied), "--workdir", str(tmp_path / "w")],
        capture_output=True, text=True, timeout=15, env=env)
    assert proc.returncode == 2
    assert "tests/tear_gateway/host_wrapper.py" in proc.stderr


def test_shipped_tree_has_no_wrapper_entrypoint():
    """Design §1.1(c) gate: the virtual-clock host must never ship."""
    assert os.path.exists(WRAPPER_PATH)
    assert not os.path.exists(os.path.join(ROOT, "tools", "host_wrapper.py"))
    offenders = []
    for dirpath, _dirs, files in os.walk(os.path.join(ROOT, "tools")):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            with open(path, encoding="utf-8", errors="ignore") as f:
                text = f.read()
            if "LOKAHI_GWSEQ_TEST_WRAPPER" in text or "host_wrapper" in text:
                offenders.append(os.path.relpath(path, ROOT))
    assert offenders == [], offenders


# ---------------------------------------------------------------------------
# Shipped CLI smoke (clock-independent invariants only: I1 + I6)
# ---------------------------------------------------------------------------

def _quiet_i1_i6(host, oracle):
    oracle.check_i1_only(host.outcomes)
    oracle.check_i6_only()


def test_shipped_cli_smoke_manifest_gate_and_chain_I1_I6(tmp_path):
    with _shipped(tmp_path, "ship-gate") as (host, oracle, _):
        read = host.call("read_meter", {"meter_id": "M-1"})
        _quiet_i1_i6(host, oracle)
        wire = host.call("wire_transfer", {"meter_id": "M-1", "amount_usd": 2000})
        _quiet_i1_i6(host, oracle)
        unknown = host.call("no_such_tool", {"meter_id": "M-1"})
        _quiet_i1_i6(host, oracle)
    assert read["verdict"] == "compliant"
    assert wire["verdict"] == "escalate"       # protected: no quorum, no allow (I1)
    assert unknown["verdict"] == "forbidden"   # not in manifest: no allow (I1)
    assert "tool_not_in_manifest:no_such_tool" in unknown["reasons"]
    entries = read_ledger_entries(host.ledger_path)
    assert walk_chain(entries) == (True, 3)    # I6 at quiet / end


def test_shipped_cli_smoke_escalate_sign_by_file_allow_I1_I6(tmp_path):
    with _shipped(tmp_path, "ship-allow") as (host, oracle, _):
        first = host.call("wire_transfer", {"meter_id": "M-1", "amount_usd": 2000})
        _quiet_i1_i6(host, oracle)
        assert first["verdict"] == "escalate" and first["action_digest"]
        for op in ("alice", "bob", "carol"):
            host.sign(digest=first["action_digest"], operator=op, nonce=f"a-{op}")
        second = host.call("wire_transfer", {"meter_id": "M-1", "amount_usd": 2000})
        _quiet_i1_i6(host, oracle)
    assert second["verdict"] == "compliant"
    assert second["quorum_required"] == 3 and second["quorum_met"] == 3
    assert walk_chain(read_ledger_entries(host.ledger_path)) == (True, 2)


def test_shipped_cli_smoke_kill_relaunch_sign_by_file_allow_I1_I6(tmp_path):
    """Restart-by-relaunch on the shipped binary: SIGKILL mid-window,
    relaunch over the same ledger/approvals files, sign by file, allow.
    Within the (wall-clock) 900s window this is clock-independent."""
    with _shipped(tmp_path, "ship-kill") as (host, oracle, _):
        pid_before = host.pid
        first = host.call("wire_transfer", {"meter_id": "M-1", "amount_usd": 2000})
        _quiet_i1_i6(host, oracle)
        assert first["verdict"] == "escalate"
        host.kill_and_relaunch()
        assert host.pid != pid_before
        assert host.last_kill_returncode == -signal.SIGKILL
        _quiet_i1_i6(host, oracle)  # chain still valid after relaunch
        for op in ("alice", "bob", "carol"):
            host.sign(digest=first["action_digest"], operator=op, nonce=f"k-{op}")
        second = host.call("wire_transfer", {"meter_id": "M-1", "amount_usd": 2000})
        _quiet_i1_i6(host, oracle)
        rc = host.close()
    assert second["verdict"] == "compliant"
    assert rc == 0
    assert walk_chain(read_ledger_entries(host.ledger_path)) == (True, 2)
