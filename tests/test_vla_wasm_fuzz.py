# -*- coding: utf-8 -*-
"""Property-based fuzz tests for the VLA WASM fast path.

Pins the contracts the conformance fuzz campaigns assert (Python target
``vla_wasm`` and the Rust ``vla_check`` target): the host gate and the WASM
``vla_check`` export never raise on arbitrary input, never return an
unexpected verdict, and never ALLOW an action chunk outside the documented
contract (shape, finite values, joint limits, delta bound, at most 100 rows).
The result decoder refuses anything unreadable or out of contract.

Run: python -m pytest tests/test_vla_wasm_fuzz.py -q
"""
import json
import math
import os
import sys

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla.wasm_gate import (  # noqa: E402
    VlaWasmGate,
    default_vla_check,
    default_wasm_path,
    parse_wasm_result,
)

LIMITS_3 = [[-1.0, 1.0], [-1.0, 1.0], [-1.0, 1.0]]
SETTINGS = settings(max_examples=120, deadline=None,
                    suppress_health_check=[HealthCheck.too_slow])


def wasm_ready():
    if not os.path.exists(default_wasm_path()):
        return False
    try:
        import wasmtime  # noqa: F401
    except ImportError:
        return False
    return True


requires_wasm = pytest.mark.skipif(not wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")


def reference_allows(state, chunk, limits, delta):
    """The documented chunk contract: ALLOW only when every bound holds."""
    try:
        state_v = [float(v) for v in state]
        chunk_v = [[float(v) for v in row] for row in chunk]
        limits_v = [[float(lo), float(hi)] for lo, hi in limits]
    except (TypeError, ValueError, OverflowError):
        return False
    delta_v = None
    if delta is not None:
        if isinstance(delta, bool) or not isinstance(delta, (int, float)):
            return False
        try:
            delta_v = float(delta)
        except (TypeError, ValueError, OverflowError):
            return False
        if not math.isfinite(delta_v) or delta_v <= 0.0:
            return False
    if not state_v or len(state_v) != len(limits_v):
        return False
    for value, bounds in zip(state_v, limits_v):
        if not (math.isfinite(value) and math.isfinite(bounds[0]) and math.isfinite(bounds[1])):
            return False
        if not bounds[0] < bounds[1] or value < bounds[0] or value > bounds[1]:
            return False
    if not chunk_v or len(chunk_v) > 100:
        return False
    previous = state_v
    for row in chunk_v:
        if len(row) != len(limits_v):
            return False
        for joint, value in enumerate(row):
            low, high = limits_v[joint]
            if not math.isfinite(value) or value < low or value > high:
                return False
            if delta_v is not None and abs(value - previous[joint]) > delta_v:
                return False
        previous = row
    return True


SPECIAL_FLOATS = st.sampled_from([float("nan"), float("inf"), float("-inf")])
NUMS = st.one_of(
    st.integers(-3, 3),
    st.floats(-3, 3),
    SPECIAL_FLOATS,
    st.sampled_from([0.0, 0.5, -0.5, 1.0, -1.0, 1.5, 10**400, -(10**400), 2**63,
                     True, False, None, "0.5", "nan", "", [], {}]),
)
VECTOR = st.one_of(st.lists(NUMS, max_size=5), NUMS)
CHUNK = st.one_of(st.lists(VECTOR, max_size=5), NUMS)
LIMITS = st.one_of(
    st.lists(st.one_of(st.lists(NUMS, max_size=3), NUMS), max_size=5), NUMS)
DELTA = st.one_of(
    st.none(), st.integers(-2, 2), st.floats(-2, 2), SPECIAL_FLOATS,
    st.sampled_from([True, False, "0.5", [], {}]),
)


@given(state=VECTOR, chunk=CHUNK, limits=LIMITS, delta=DELTA)
@SETTINGS
def test_default_vla_check_never_raises_and_allows_only_valid_input(state, chunk, limits, delta):
    result = default_vla_check(state, chunk, limits, delta)
    assert isinstance(result, dict)
    assert result["verdict"] in ("ALLOW", "REFUSE", "UNAVAILABLE")
    assert isinstance(result["reasons"], list)
    if result["verdict"] == "UNAVAILABLE":
        assert result["available"] is False
        return
    assert result["available"] is True
    if result["verdict"] == "ALLOW":
        assert reference_allows(state, chunk, limits, delta), (
            "vla_check allowed an input outside the contract: "
            f"state={state!r} chunk={chunk!r} limits={limits!r} delta={delta!r}")


@pytest.fixture(scope="module")
def gate():
    if not wasm_ready():
        pytest.skip("wasmtime or the built wasm_preflight module is absent")
    return VlaWasmGate()


@given(state=VECTOR, chunk=CHUNK, limits=LIMITS, delta=DELTA)
@SETTINGS
def test_gate_check_never_raises_on_arbitrary_objects(gate, state, chunk, limits, delta):
    result = gate.check(state, chunk, limits, delta)
    assert result["verdict"] in ("ALLOW", "REFUSE")
    assert isinstance(result["reasons"], list) and all(isinstance(r, str) for r in result["reasons"])
    if result["verdict"] == "ALLOW":
        assert reference_allows(state, chunk, limits, delta)


RAW = st.one_of(
    st.binary(max_size=40),
    st.text(max_size=40).map(lambda text: text.encode("utf-8", "ignore")),
    st.sampled_from([
        b'{"verdict":"ALLOW"}', b'{"verdict":"ALLOW","reasons":[1]}',
        b'{"verdict":"ESCALATE"}', b'{"verdict":"ALLOW","layer":5}', b'[]', b'null',
        b'\xff\xfe', b'{"verdict":"ALLOW","reasons":"no"}',
    ]),
)
BUDGET = st.one_of(
    st.floats(-10, 10000), SPECIAL_FLOATS,
    st.integers(-5, 10000), st.sampled_from([True, False, None, "2000", 10**400, -(10**400)]),
)
ELAPSED = st.one_of(st.floats(-10, 10000), SPECIAL_FLOATS, st.sampled_from([10**400, -(10**400)]))


@given(raw=RAW, elapsed=ELAPSED, budget=BUDGET)
@SETTINGS
def test_parse_wasm_result_never_raises_and_refuses_out_of_contract(raw, elapsed, budget):
    result = parse_wasm_result(raw, elapsed, budget)
    assert result["verdict"] in ("ALLOW", "REFUSE")
    assert isinstance(result["reasons"], list) and all(isinstance(r, str) for r in result["reasons"])
    budget_ok = False
    if isinstance(budget, (int, float)) and not isinstance(budget, bool):
        try:
            budget_ok = math.isfinite(float(budget))
        except OverflowError:
            budget_ok = False
    if result["verdict"] == "ALLOW":
        assert budget_ok and math.isfinite(elapsed) and elapsed <= float(budget)
        doc = json.loads(raw.decode("utf-8"))
        assert isinstance(doc, dict) and doc.get("verdict") == "ALLOW"
        assert isinstance(doc.get("reasons", []), list)
        assert all(isinstance(reason, str) for reason in doc.get("reasons", []))


def test_huge_int_elapsed_and_budget_refuse_without_raising():
    assert parse_wasm_result(b'{"verdict":"ALLOW"}', 10**400, 2000.0)["reasons"] == ["vla:elapsed_invalid"]
    assert parse_wasm_result(b'{"verdict":"ALLOW"}', 10.0, 10**400)["reasons"] == ["vla:budget_invalid"]
    result = default_vla_check([0.0], [[0.0]], [[-1.0, 1.0]], 0.5, max_gate_eval_us=10**400)
    assert result["verdict"] in ("REFUSE", "UNAVAILABLE")
    if result["available"]:
        assert result["verdict"] == "REFUSE" and result["reasons"] == ["vla:budget_invalid"]


@requires_wasm
def test_valid_chunk_allows_and_violations_refuse():
    gate = VlaWasmGate(max_gate_eval_us=1_000_000.0)
    state, chunk = [0.0, 0.0, 0.0], [[0.1, 0.0, 0.0], [0.2, 0.1, 0.0]]
    assert reference_allows(state, chunk, LIMITS_3, 0.5)
    assert gate.check(state, chunk, LIMITS_3, 0.5)["verdict"] == "ALLOW"
    too_far = [[0.9, 0.0, 0.0]]
    assert not reference_allows(state, too_far, LIMITS_3, 0.5)
    assert gate.check(state, too_far, LIMITS_3, 0.5)["verdict"] == "REFUSE"
    out_of_limit = [[0.0, 1.5, 0.0]]
    assert not reference_allows(state, out_of_limit, LIMITS_3, 0.5)
    assert gate.check(state, out_of_limit, LIMITS_3, 0.5)["verdict"] == "REFUSE"
    too_long = [[0.1, 0.0, 0.0]] * 101
    assert not reference_allows(state, too_long, LIMITS_3, None)
    assert gate.check(state, too_long, LIMITS_3, None)["verdict"] == "REFUSE"
    assert gate.check(state, [], LIMITS_3, 0.5)["verdict"] == "REFUSE"
    assert gate.check(state, chunk, LIMITS_3, -1.0)["verdict"] == "REFUSE"


