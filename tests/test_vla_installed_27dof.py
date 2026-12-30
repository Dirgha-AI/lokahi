# -*- coding: utf-8 -*-
"""27-DoF DEX ARM 01 boundary tests against the installed distribution.

The rest of the VLA suite imports `tools/vla/` from the checkout; this module
imports the `lokahi` package the way a user does (from site-packages) and
refuses to run against the source tree. It skips when `lokahi` is not installed
or the built WASM module is absent, so it runs in the CI job that builds the
wheel and the module.

Run: python -m pytest tests/test_vla_installed_27dof.py -q
"""
import os
import sys

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")

try:
    import lokahi  # noqa: F401
    from lokahi.vla.adapters.dex_arm_01 import (
        ACT_CHUNK_HORIZON,
        DOF,
        JOINT_LIMITS_RAD,
        DexArmActBoundary,
        dex_arm_01_manifest,
    )
    from lokahi.vla.wasm_gate import default_vla_check, default_wasm_path
except (ImportError, ModuleNotFoundError) as exc:  # pragma: no cover - environment dependent
    pytest.skip(f"lokahi is not installed in this interpreter: {exc}", allow_module_level=True)

INSTALLED_PATH = os.path.realpath(lokahi.__file__)
if INSTALLED_PATH.startswith(os.path.realpath(TOOLS) + os.sep):
    pytest.skip("lokahi resolves to the source checkout, not an installed distribution",
                allow_module_level=True)


def wasm_ready():
    path = default_wasm_path()
    if not os.path.exists(path):
        return False
    try:
        import wasmtime  # noqa: F401
    except ImportError:
        return False
    return True


pytestmark = pytest.mark.skipif(not wasm_ready(), reason="wasmtime or the built wasm_preflight module is absent")

NOW = 2_000_000_000_000_000
WRENCH = {"force_n": 0.0, "torque_nm": 0.0}
MAX_DELTA_RAD = 0.21


def state():
    return [0.0] * DOF


def chunk(value=0.0, steps=ACT_CHUNK_HORIZON):
    return [[value] * DOF for _ in range(steps)]


def live_boundary(**kwargs):
    return DexArmActBoundary.from_manifest(
        dex_arm_01_manifest(), verifier=lambda document: True, **kwargs)


def test_installed_package_location_is_not_the_source_tree():
    assert INSTALLED_PATH != os.path.realpath(TOOLS)
    assert DOF == 27 and len(JOINT_LIMITS_RAD) == 27 and ACT_CHUNK_HORIZON == 100


def test_installed_27dof_compliant_chunk_and_wasm_refusals():
    live = live_boundary(max_gate_eval_us=50_000.0)
    ok = live.evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert ok["verdict"] == "COMPLIANT", ok["reasons"]
    assert ok["wasm"]["verdict"] == "ALLOW" and ok["wasm"]["layer"] == "layer1_wasm_vla"
    assert len(ok["allowed_rows_deg"]) == ACT_CHUNK_HORIZON and len(ok["allowed_rows_deg"][0]) == 27

    out_of_limit = chunk()
    out_of_limit[5][0] = 200.0
    refused = live.evaluate(out_of_limit, state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert refused["verdict"] == "FORBIDDEN"
    assert refused["reasons"] == ["wasm:vla:joint_limit:5:0"]
    assert len(refused["safe_hold"]["setpoints"]) >= 1

    deltas = chunk()
    deltas[1][0] = 20.0
    step = live.evaluate(deltas, state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert step["verdict"] == "FORBIDDEN"
    assert step["reasons"] == ["wasm:vla:delta:1:0"]


def test_installed_27dof_boundaries_allow_and_refuse():
    at_low = [low for low, _ in JOINT_LIMITS_RAD]
    at_high = [high for _, high in JOINT_LIMITS_RAD]
    from_low = [[low for low, _ in JOINT_LIMITS_RAD] for _ in range(ACT_CHUNK_HORIZON)]
    from_high = [[high for _, high in JOINT_LIMITS_RAD] for _ in range(ACT_CHUNK_HORIZON)]
    assert default_vla_check(at_low, from_low, JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "ALLOW"
    assert default_vla_check(at_high, from_high, JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "ALLOW"
    beyond_low = [[low - 1e-6 for low, _ in JOINT_LIMITS_RAD]]
    assert default_vla_check(at_low, beyond_low, JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "REFUSE"
    beyond_high = [[high + 1e-6 for _, high in JOINT_LIMITS_RAD]]
    assert default_vla_check(at_high, beyond_high, JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "REFUSE"
    at_delta = [[MAX_DELTA_RAD] + [0.0] * (DOF - 1)]
    assert default_vla_check(state(), at_delta, JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "ALLOW"
    over_delta = [[MAX_DELTA_RAD + 1e-6] + [0.0] * (DOF - 1)]
    assert default_vla_check(state(), over_delta, JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "REFUSE"
    too_long = chunk()
    assert default_vla_check(state(), too_long + [too_long[0]], JOINT_LIMITS_RAD, MAX_DELTA_RAD)["verdict"] == "REFUSE"


def test_installed_27dof_default_chunk_decision_under_default_budget():
    live = live_boundary()
    result = live.evaluate(chunk(), state(), obs_ts_ns=NOW - 5_000_000, now_ts_ns=NOW, wrench=WRENCH)
    assert result["verdict"] in ("COMPLIANT", "FORBIDDEN")
    if result["verdict"] == "FORBIDDEN":
        assert any(reason.startswith("wasm:vla:budget_exceeded") for reason in result["reasons"]), result["reasons"]
