"""Tests for the Layer 1 WASM fast path over action chunks."""
import os
import statistics
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from vla.wasm_gate import (
    DEFAULT_MAX_GATE_EVAL_US,
    VlaWasmGate,
    default_vla_check,
    default_wasm_path,
)

LIMITS_3 = [[-1.0, 1.0], [-1.0, 1.0], [-1.0, 1.0]]
LIMITS_27 = [[-3.2, 3.2]] * 27


def wasm_ready():
    if not os.path.exists(default_wasm_path()):
        return False
    try:
        import wasmtime  # noqa: F401
    except ImportError:
        return False
    return True


pytestmark = pytest.mark.skipif(not wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")


def test_valid_chunk_allows_and_reports_wasm_layer():
    result = default_vla_check([0.0, 0.0, 0.0], [[0.1, 0.0, 0.0], [0.2, 0.0, 0.0]], LIMITS_3, 0.5)
    assert result["available"] is True
    assert result["verdict"] == "ALLOW"
    assert result["reasons"] == []
    assert result["layer"] == "layer1_wasm_vla"
    assert result["gate_eval_us"] is not None and result["gate_eval_us"] > 0.0


def test_27_dof_100_step_chunk_is_sub_millisecond():
    state = [0.0] * 27
    chunk = [[0.0] * 27 for _ in range(100)]
    for _ in range(2):
        default_vla_check(state, chunk, LIMITS_27, 0.21, max_gate_eval_us=50_000.0)
    timings = []
    for _ in range(7):
        result = default_vla_check(state, chunk, LIMITS_27, 0.21, max_gate_eval_us=50_000.0)
        assert result["verdict"] == "ALLOW"
        timings.append(result["gate_eval_us"])
    assert statistics.median(timings) < 1000.0, timings
    assert DEFAULT_MAX_GATE_EVAL_US >= 1000.0


def test_structural_limit_delta_and_length_refusals():
    assert default_vla_check([0.0, 0.0, 0.0], [[1.5, 0.0, 0.0]], LIMITS_3, 0.5)["reasons"] == ["vla:joint_limit:0:0"]
    assert default_vla_check([0.0, 0.0, 0.0], [[0.9, 0.0, 0.0]], LIMITS_3, 0.5)["reasons"] == ["vla:delta:0:0"]
    assert default_vla_check([0.0, 0.0, 0.0], [[0.1, 0.0]], LIMITS_3, 0.5)["reasons"] == ["vla:row_shape:0"]
    assert default_vla_check([0.0, 0.0, 0.0], [], LIMITS_3, 0.5)["reasons"] == ["vla:empty_chunk"]
    assert default_vla_check([0.0, 0.0, 0.0], [[float("nan"), 0.0, 0.0]], LIMITS_3, 0.5)["verdict"] == "REFUSE"
    assert default_vla_check([0.0, 0.0], [[0.0, 0.0, 0.0]], LIMITS_3, 0.5)["reasons"] == ["vla:state_shape:2!=3"]
    long_chunk = [[0.0, 0.0, 0.0] for _ in range(101)]
    assert default_vla_check([0.0, 0.0, 0.0], long_chunk, LIMITS_3, 0.5)["reasons"] == ["vla:chunk_too_long:101>100"]
    assert default_vla_check([0.0, 0.0, 0.0], [[0.1, 0.0, 0.0]], [[1.0, -1.0], [-1.0, 1.0], [-1.0, 1.0]], 0.5)["reasons"] == ["vla:joint_limit_invalid"]


def test_budget_overrun_is_a_refusal():
    result = default_vla_check([0.0, 0.0, 0.0], [[0.1, 0.0, 0.0]], LIMITS_3, 0.5, max_gate_eval_us=0.001)
    assert result["verdict"] == "REFUSE"
    assert any(reason.startswith("vla:budget_exceeded") for reason in result["reasons"])


def test_missing_module_reports_unavailable_never_allows():
    result = default_vla_check([0.0, 0.0, 0.0], [[0.1, 0.0, 0.0]], LIMITS_3, 0.5, wasm_path="/nonexistent/lokahi.wasm")
    assert result["available"] is False
    assert result["verdict"] == "UNAVAILABLE"
    assert result["reasons"] == ["wasm_unavailable"]
    assert result["gate_eval_us"] is None


def test_gate_handles_a_chunk_that_is_not_a_list():
    gate = VlaWasmGate()
    result = gate.check([0.0, 0.0, 0.0], [[0.1, 0.0, 0.0]], LIMITS_3, 0.5)
    assert result["verdict"] == "ALLOW"
    assert gate.check([0.0, 0.0, 0.0], [[0.1, 0.0, 0.0]] * 2, LIMITS_3, None)["verdict"] == "ALLOW"
