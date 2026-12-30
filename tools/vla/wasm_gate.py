"""Sub-millisecond WASM fast path for 27-DoF action chunks.

Loads the Layer 1 module built from ``tools/wasm_preflight`` and calls its
``vla_check`` export through Wasmtime. The host measures its own wall time and
enforces ``max_gate_eval_us``: a check that cannot answer inside the budget is
refused, never reported allowed. When Wasmtime or the module is unavailable the
result is ``UNAVAILABLE``; callers fail closed.

Every path returns a decision dict: malformed input, a Wasmtime fault, an
unreadable result or a non-finite budget is a ``REFUSE`` with a named reason,
never an exception and never an ``ALLOW``.
"""
from __future__ import annotations

import json
import math
import os
import threading
import time
from typing import Any, Mapping, Sequence

DEFAULT_MAX_GATE_EVAL_US = 2000.0
WARMUP_CALLS = 2
WARMUP_INPUT = {
    "state": [0.0, 0.0],
    "chunk": [[0.0, 0.0]],
    "joint_limits": [[-1.0, 1.0], [-1.0, 1.0]],
    "max_delta_rad": 0.5,
}
_WARMUP_BUDGET_US = 1e12
WASM_ENV = "LOKAHI_WASM_PREFLIGHT_PATH"
_GATES: dict[tuple[str, float], "VlaWasmGate"] = {}
_LOCK = threading.RLock()


class VlaWasmUnavailable(RuntimeError):
    """Raised when the Wasmtime runtime or the WASM module cannot be loaded."""


def default_wasm_path() -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    candidates = [
        os.environ.get(WASM_ENV, ""),
        os.path.join(here, "..", "wasm_preflight", "target", "wasm32-unknown-unknown", "release", "lokahi_wasm_preflight.wasm"),
        os.path.join(here, "wasm_preflight", "target", "wasm32-unknown-unknown", "release", "lokahi_wasm_preflight.wasm"),
    ]
    for candidate in candidates:
        if candidate and os.path.exists(candidate):
            return os.path.abspath(candidate)
    return os.path.abspath(candidates[1])


def _refusal(reason: str, elapsed_us: float | None = None) -> dict[str, Any]:
    return {
        "available": True,
        "verdict": "REFUSE",
        "reasons": [reason],
        "gate_eval_us": elapsed_us,
        "layer": "layer1_wasm_vla",
    }


def parse_wasm_result(raw: bytes, elapsed_us: float, max_gate_eval_us: float) -> dict[str, Any]:
    """Decode a WASM result buffer; anything unreadable or out of contract refuses."""
    elapsed_f: float | None = None
    if isinstance(elapsed_us, (int, float)) and not isinstance(elapsed_us, bool):
        try:
            elapsed_f = float(elapsed_us)
        except (OverflowError, ValueError):
            elapsed_f = None
    if elapsed_f is None or not math.isfinite(elapsed_f) or elapsed_f < 0.0:
        return _refusal("vla:elapsed_invalid")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - corrupt bytes must not raise out of the gate
        return _refusal(f"vla:wasm_result_unreadable:{type(exc).__name__}", elapsed_us)
    if not isinstance(doc, Mapping):
        return _refusal("vla:wasm_result_not_an_object", elapsed_us)
    verdict = doc.get("verdict")
    if verdict not in ("ALLOW", "REFUSE"):
        return _refusal(f"vla:invalid_verdict:{str(verdict)[:32]}", elapsed_us)
    raw_reasons = doc.get("reasons", [])
    if not isinstance(raw_reasons, list) or not all(isinstance(reason, str) for reason in raw_reasons):
        return _refusal("vla:wasm_reasons_invalid", elapsed_us)
    reasons = list(raw_reasons)
    layer = doc.get("layer")
    if not isinstance(layer, str) or not layer:
        layer = "layer1_wasm_vla"
    budget_f: float | None = None
    if isinstance(max_gate_eval_us, (int, float)) and not isinstance(max_gate_eval_us, bool):
        try:
            budget_f = float(max_gate_eval_us)
        except (OverflowError, ValueError):
            budget_f = None
    if budget_f is None or not math.isfinite(budget_f):
        verdict = "REFUSE"
        reasons.append("vla:budget_invalid")
    elif elapsed_f > budget_f:
        verdict = "REFUSE"
        reasons.append(f"vla:budget_exceeded:{elapsed_f:.1f}us>{budget_f:.1f}us")
    return {
        "available": True,
        "verdict": verdict,
        "reasons": reasons,
        "gate_eval_us": elapsed_us,
        "layer": layer,
    }


class VlaWasmGate:
    def __init__(self, wasm_path: str | None = None, max_gate_eval_us: float = DEFAULT_MAX_GATE_EVAL_US, max_input_bytes: int = 64 * 1024):
        try:
            import wasmtime
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise VlaWasmUnavailable("wasmtime Python package is not installed") from exc
        self.wasm_path = wasm_path or default_wasm_path()
        if not os.path.exists(self.wasm_path):
            raise VlaWasmUnavailable(f"WASM module not found: {self.wasm_path}")
        try:
            self.max_gate_eval_us = float(max_gate_eval_us)
        except (OverflowError, ValueError, TypeError):
            self.max_gate_eval_us = float("nan")
        self.max_input_bytes = max_input_bytes
        try:
            self._engine = wasmtime.Engine()
            self._module = wasmtime.Module.from_file(self._engine, self.wasm_path)
            self._store = wasmtime.Store(self._engine)
            self._instance = wasmtime.Instance(self._store, self._module, [])
            exports = self._instance.exports(self._store)
        except Exception as exc:  # noqa: BLE001 - a corrupt module is unavailable, not a crash
            raise VlaWasmUnavailable(f"WASM module could not be loaded: {type(exc).__name__}: {str(exc)[:160]}") from exc
        required = ("memory", "vla_check", "vla_check_len", "lokahi_alloc", "lokahi_free")
        missing = [name for name in required if exports.get(name) is None]
        if missing:
            raise VlaWasmUnavailable("WASM module is missing required exports: " + ", ".join(missing))
        self._memory = exports["memory"]
        self._vla_check = exports["vla_check"]
        self._vla_check_len = exports["vla_check_len"]
        self._alloc = exports["lokahi_alloc"]
        self._free = exports["lokahi_free"]
        self.warmup = self._warm_up()

    def _warm_up(self) -> dict[str, Any]:
        """Compile and run the module once before any measured check.

        Wasmtime compiles a function lazily on its first call, so without a
        warm-up the first boundary call after boot pays compilation inside the
        per-call budget and is refused as ``vla:budget_exceeded``. The warm-up
        runs here, outside the budget, and its cost is reported in the receipt.
        """
        payload = json.dumps(WARMUP_INPUT, separators=(",", ":")).encode("utf-8")
        started = time.perf_counter_ns()
        for _ in range(WARMUP_CALLS):
            raw, elapsed_us, early = self._run(payload)
            if early is not None:
                raise VlaWasmUnavailable(f"WASM module failed warm-up: {early['reasons'][0]}")
            result = parse_wasm_result(raw, elapsed_us, _WARMUP_BUDGET_US)
            if result["verdict"] != "ALLOW":
                raise VlaWasmUnavailable("WASM module failed warm-up: " + ", ".join(result["reasons"]))
        elapsed = round((time.perf_counter_ns() - started) / 1000.0, 3)
        return {"performed": True, "calls": WARMUP_CALLS, "elapsed_us": elapsed, "charged_to_budget": False}

    def _run(self, payload: bytes) -> tuple[bytes | None, float, dict[str, Any] | None]:
        """Run one check; return ``(raw_result, elapsed_us, early_refusal)``."""
        with _LOCK:
            started = time.perf_counter_ns()
            try:
                ptr = int(self._alloc(self._store, len(payload)))
                if ptr == 0:
                    return None, 0.0, _refusal("vla:alloc_failed", 0.0)
                try:
                    self._memory.write(self._store, payload, start=ptr)
                    result_ptr = int(self._vla_check(self._store, ptr, len(payload)))
                    result_len = int(self._vla_check_len(self._store))
                    elapsed_us = round((time.perf_counter_ns() - started) / 1000.0, 3)
                    if result_ptr == 0 or result_len <= 0:
                        return None, elapsed_us, _refusal("vla:result_unavailable", elapsed_us)
                    try:
                        raw = bytes(self._memory.read(self._store, start=result_ptr, stop=result_ptr + result_len))
                    finally:
                        self._free(self._store, result_ptr, result_len)
                finally:
                    self._free(self._store, ptr, len(payload))
            except Exception as exc:  # noqa: BLE001 - a Wasmtime fault is a refusal
                elapsed_us = round((time.perf_counter_ns() - started) / 1000.0, 3)
                return None, elapsed_us, _refusal(f"vla:wasm_error:{type(exc).__name__}:{str(exc)[:120]}", elapsed_us)
        return raw, elapsed_us, None

    def check(self, state: Sequence[float], chunk: Sequence[Sequence[float]], joint_limits: Sequence[Sequence[float]], max_delta_rad: float | None) -> dict[str, Any]:
        try:
            payload = json.dumps(
                {
                    "state": [float(v) for v in state],
                    "chunk": [[float(v) for v in row] for row in chunk],
                    "joint_limits": [[float(lo), float(hi)] for lo, hi in joint_limits],
                    "max_delta_rad": max_delta_rad,
                },
                separators=(",", ":"),
            ).encode("utf-8")
        except (TypeError, ValueError, OverflowError):
            return {"available": True, "verdict": "REFUSE", "reasons": ["vla:malformed_input"], "gate_eval_us": 0.0, "layer": "layer1_wasm_vla", "warmup": dict(self.warmup)}
        if len(payload) > self.max_input_bytes:
            return {"available": True, "verdict": "REFUSE", "reasons": ["vla:input_too_large"], "gate_eval_us": 0.0, "layer": "layer1_wasm_vla", "warmup": dict(self.warmup)}
        raw, elapsed_us, early = self._run(payload)
        if early is not None:
            early["warmup"] = dict(self.warmup)
            return early
        result = parse_wasm_result(raw, elapsed_us, self.max_gate_eval_us)
        result["warmup"] = dict(self.warmup)
        return result


def default_vla_check(
    state: Sequence[float],
    chunk: Sequence[Sequence[float]],
    joint_limits: Sequence[Sequence[float]],
    max_delta_rad: float | None,
    *,
    wasm_path: str | None = None,
    max_gate_eval_us: float = DEFAULT_MAX_GATE_EVAL_US,
) -> dict[str, Any]:
    """Run the WASM check, or return UNAVAILABLE (callers fail closed)."""
    path = wasm_path or default_wasm_path()
    budget_valid = False
    if isinstance(max_gate_eval_us, (int, float)) and not isinstance(max_gate_eval_us, bool):
        try:
            budget_valid = math.isfinite(float(max_gate_eval_us))
        except (OverflowError, ValueError):
            budget_valid = False
    key = (path, float(max_gate_eval_us)) if budget_valid else None
    with _LOCK:
        try:
            gate = _GATES.get(key) if key is not None else None
            if gate is None:
                gate = VlaWasmGate(wasm_path=path, max_gate_eval_us=max_gate_eval_us)
                if key is not None:
                    _GATES[key] = gate
        except Exception as exc:  # noqa: BLE001 - any load failure is UNAVAILABLE
            return {"available": False, "verdict": "UNAVAILABLE", "reasons": ["wasm_unavailable"], "detail": str(exc), "gate_eval_us": None, "layer": "layer1_wasm_vla"}
        try:
            return gate.check(state, chunk, joint_limits, max_delta_rad)
        except Exception as exc:  # noqa: BLE001 - a check fault is a refusal, never a crash
            return _refusal(f"vla:wasm_error:{type(exc).__name__}:{str(exc)[:120]}")
