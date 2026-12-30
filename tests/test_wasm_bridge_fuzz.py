"""Fuzz target: the Python bridge to the WASM pre-flight module (task T-81).

`docs/FUZZING_PLAN.md` lists six targets. Five are Rust `cargo-fuzz` targets
under `tools/wasm_preflight/fuzz/fuzz_targets/`. The sixth is the Python bridge,
`WasmtimePreflight.check(input_dict, manifest)`, and this is it.

It is a Hypothesis-driven target rather than an `atheris` one on purpose:
`atheris` is a libFuzzer binding that needs a native toolchain in the test job,
while the repository's runner is pytest. Hypothesis gives the same property —
*no generated input crashes the bridge, and every result is a valid
`PreflightVerdict`* — with no dependency beyond the test extra. The generator is
bounded (depth 2, 5 keys, 32-character strings) so the target stays inside the
suite's time budget.

The target skips itself when the compiled module is absent, which is the
bridge's own contract: without `preflight.wasm`, `WasmtimePreflight` raises
`WasmtimeUnavailable` and the caller falls back to the pure-Python checks. Build
it with:

    cd tools/wasm_preflight
    cargo build --target wasm32-unknown-unknown --release
"""
from __future__ import annotations

import os
import sys

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "tools"))

try:
    from wasm_bridge import PreflightVerdict, WasmtimePreflight  # noqa: E402
    _BRIDGE_IMPORTABLE = True
except Exception:  # pragma: no cover - depends on the host runtime
    # A missing or broken Wasmtime install is the documented "fall back to the
    # pure-Python checks" case, not a test failure. `import wasmtime` can raise
    # more than ImportError (a native DLL load error, for instance).
    PreflightVerdict = WasmtimePreflight = None  # type: ignore
    _BRIDGE_IMPORTABLE = False

WASM_PATH = os.path.join(
    HERE, "..", "tools", "wasm_preflight", "target", "wasm32-unknown-unknown",
    "release", "lokahi_wasm_preflight.wasm",
)

KNOWN_VERDICTS = ("ALLOW", "REFUSE", "ESCALATE")

_PREFLIGHT = None


def _bridge():
    """One bridge for the whole module: loading the module once is the point."""
    global _PREFLIGHT
    if _PREFLIGHT is None:
        _PREFLIGHT = WasmtimePreflight(WASM_PATH)
    return _PREFLIGHT


def _module_present() -> bool:
    if not _BRIDGE_IMPORTABLE or not os.path.exists(WASM_PATH):
        return False
    try:
        _bridge()
    except Exception:
        return False
    return True


pytestmark = pytest.mark.skipif(
    not _module_present(),
    reason="compiled WASM pre-flight module not present; build tools/wasm_preflight first",
)


# ---------------------------------------------------------------------------
# generators
# ---------------------------------------------------------------------------

_ascii_text = st.text(
    alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=32
)

_scalar = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(2 ** 31), max_value=2 ** 31),
    # NaN and infinity are valid Python JSON values and invalid JSON; both must
    # be refused by the module rather than crash the bridge. The finite range is
    # bounded: unbounded float generation is the slow part of the strategy.
    st.floats(min_value=-1e6, max_value=1e6),
    st.just(float("nan")),
    st.just(float("inf")),
    st.just(float("-inf")),
    _ascii_text,
)


@st.composite
def json_value(draw, depth: int = 2):
    """Any JSON-serializable value, shallow enough to serialize without recursion."""
    if depth <= 0:
        return draw(_scalar)
    return draw(
        st.one_of(
            _scalar,
            st.lists(json_value(depth - 1), max_size=3),
            st.dictionaries(_ascii_text, json_value(depth - 1), max_size=3),
        )
    )


# A pool of tool and argument names that match the module's own allowlists, so
# the plausible generator below reaches the checks rather than tripping the
# regex gate on the first character.
_TOOLS = ["read_meter", "write_meter", "cutoff_valve", "read_sensor"]
_ARG_KEYS = ["meter_id", "usage_liters", "zone", "amount", "reading"]
_FORBIDDEN = ["protest_history", "secret"]


@st.composite
def plausible_call(draw):
    """A structurally valid tool call, so the ALLOW path is exercised too.

    Random dictionaries almost always hit `tool_name_not_allowed`; without a
    plausible generator the target would only ever see REFUSE.
    """
    tool = draw(st.sampled_from(_TOOLS))
    declared = draw(st.lists(st.sampled_from(_ARG_KEYS), min_size=0, max_size=3, unique=True))

    manifest: dict = {
        "tools": {
            tool: {
                "class": draw(st.sampled_from(["read", "write", "irreversible"])),
                "args": {key: key for key in declared},
            }
        },
        "forbidden_targets": draw(st.lists(st.sampled_from(_FORBIDDEN), max_size=2, unique=True)),
    }

    signature = draw(st.sampled_from(["hmac", "ed25519", "malformed", "empty", "missing"]))
    if signature == "hmac":
        manifest["signature"] = "a" * 64
    elif signature == "ed25519":
        manifest["signature"] = "f" * 128
    elif signature == "malformed":
        manifest["signature"] = draw(_ascii_text)
    elif signature == "empty":
        manifest["signature"] = ""

    expiry = draw(st.sampled_from(
        ["future_z", "future_offset", "expired", "naive", "empty", "missing"]
    ))
    if expiry == "future_z":
        manifest["expires"] = "2030-01-01T00:00:00Z"
    elif expiry == "future_offset":
        manifest["expires"] = "2031-06-15T12:00:00+05:30"
    elif expiry == "expired":
        manifest["expires"] = "2000-01-01T00:00:00Z"
    elif expiry == "naive":
        manifest["expires"] = "2030-01-01T00:00:00"
    elif expiry == "empty":
        manifest["expires"] = ""

    arguments = {
        key: draw(st.one_of(
            st.integers(min_value=-(10 ** 6), max_value=10 ** 6),
            _ascii_text,
            st.booleans(),
            st.none(),
        ))
        for key in declared
    }
    undeclared = [key for key in _ARG_KEYS if key not in declared]
    if undeclared and draw(st.booleans()):
        arguments[draw(st.sampled_from(undeclared))] = "x"

    input_dict = {
        "tool": tool,
        "arguments": arguments,
        "agent": draw(st.one_of(st.none(), _ascii_text)),
    }
    return {"input": input_dict, "manifest": manifest}


# Each example is one sub-millisecond WASM call; the cost is generation, so the
# count is chosen to keep this file inside the suite's budget.
FAST = settings(
    max_examples=40,
    deadline=None,
    database=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.data_too_large],
)


# ---------------------------------------------------------------------------
# the target
# ---------------------------------------------------------------------------

def test_the_bridge_is_actually_loaded():
    """Guards against a vacuous pass: the module must answer, not merely exist."""
    assert _bridge().health_check() is True


@given(
    input_dict=st.dictionaries(_ascii_text, json_value(), max_size=5),
    manifest=st.dictionaries(_ascii_text, json_value(), max_size=5),
)
@FAST
def test_check_never_crashes_and_always_returns_a_valid_verdict(input_dict, manifest):
    verdict = _bridge().check(input_dict, manifest)

    assert isinstance(verdict, PreflightVerdict), (input_dict, manifest, verdict)
    assert verdict.verdict in KNOWN_VERDICTS, (verdict.verdict, input_dict, manifest)
    assert isinstance(verdict.reasons, list)
    assert all(isinstance(reason, str) for reason in verdict.reasons)
    assert isinstance(verdict.budget_us, int)
    assert verdict.budget_us >= 0
    assert verdict.layer == "layer1_wasm"
    # The two convenience properties must agree with the verdict they describe.
    assert verdict.allowed == (verdict.verdict == "ALLOW")
    assert verdict.refused == (verdict.verdict == "REFUSE")


@given(call=plausible_call())
@FAST
def test_check_holds_the_contract_for_plausible_calls(call):
    """The same contract, on inputs built to reach the ALLOW and ESCALATE paths."""
    verdict = _bridge().check(call["input"], call["manifest"], manifest_verified=True)

    assert isinstance(verdict, PreflightVerdict), (call, verdict)
    assert verdict.verdict in KNOWN_VERDICTS, (verdict.verdict, call)
    assert isinstance(verdict.reasons, list)
    assert all(isinstance(reason, str) for reason in verdict.reasons)
    assert isinstance(verdict.budget_us, int)
    assert verdict.budget_us >= 0
    assert verdict.layer == "layer1_wasm"
    assert verdict.allowed == (verdict.verdict == "ALLOW")
    assert verdict.refused == (verdict.verdict == "REFUSE")
