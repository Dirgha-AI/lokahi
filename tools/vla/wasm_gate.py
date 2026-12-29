"""Sub-millisecond WASM fast path for 27-DoF action chunks.

Loads the Layer 1 module built from ``tools/wasm_preflight`` and calls its
``vla_check`` export through Wasmtime. The host measures its own wall time and
enforces ``max_gate_eval_us``: a check that cannot answer inside the budget is
refused, never reported allowed. When Wasmtime or the module is unavailable the
result is ``UNAVAILABLE``; callers fail closed.
"""
from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Sequence

DEFAULT_MAX_GATE_EVAL_US = 2000.0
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


class VlaWasmGate:
    def __init__(self, wasm_path: str | None = None, max_gate_eval_us: float = DEFAULT_MAX_GATE_EVAL_US, max_input_bytes: int = 64 * 1024):
        try:
            import wasmtime
        except ImportError as exc:  # pragma: no cover - depends on the environment
            raise VlaWasmUnavailable("wasmtime Python package is not installed") from exc
        self.wasm_path = wasm_path or default_wasm_path()
        if not os.path.exists(self.wasm_path):
            raise VlaWasmUnavailable(f"WASM module not found: {self.wasm_path}")
        self.max_gate_eval_us = float(max_gate_eval_us)
        self.max_input_bytes = max_input_bytes
        self._engine = wasmtime.Engine()
        self._module = wasmtime.Module.from_file(self._engine, self.wasm_path)
        self._store = wasmtime.Store(self._engine)
        self._instance = wasmtime.Instance(self._store, self._module, [])
        exports = self._instance.exports(self._store)
        required = ("memory", "vla_check", "vla_check_len", "lokahi_alloc", "lokahi_free")
        missing = [name for name in required if exports.get(name) is None]
        if missing:
            raise VlaWasmUnavailable("WASM module is missing required exports: " + ", ".join(missing))
        self._memory = exports["memory"]
        self._vla_check = exports["vla_check"]
        self._vla_check_len = exports["vla_check_len"]
        self._alloc = exports["lokahi_alloc"]
        self._free = exports["lokahi_free"]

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
        except (TypeError, ValueError):
            return {"available": True, "verdict": "REFUSE", "reasons": ["vla:malformed_input"], "gate_eval_us": 0.0, "layer": "layer1_wasm_vla"}
        if len(payload) > self.max_input_bytes:
            return {"available": True, "verdict": "REFUSE", "reasons": ["vla:input_too_large"], "gate_eval_us": 0.0, "layer": "layer1_wasm_vla"}
        with _LOCK:
            started = time.perf_counter_ns()
            ptr = int(self._alloc(self._store, len(payload)))
            if ptr == 0:
                return {"available": True, "verdict": "REFUSE", "reasons": ["vla:alloc_failed"], "gate_eval_us": 0.0, "layer": "layer1_wasm_vla"}
            try:
                self._memory.write(self._store, payload, start=ptr)
                result_ptr = int(self._vla_check(self._store, ptr, len(payload)))
                result_len = int(self._vla_check_len(self._store))
                elapsed_us = round((time.perf_counter_ns() - started) / 1000.0, 3)
                if result_ptr == 0 or result_len == 0:
                    return {"available": True, "verdict": "REFUSE", "reasons": ["vla:result_unavailable"], "gate_eval_us": elapsed_us, "layer": "layer1_wasm_vla"}
                try:
                    raw = bytes(self._memory.read(self._store, start=result_ptr, stop=result_ptr + result_len))
                finally:
                    self._free(self._store, result_ptr, result_len)
            finally:
                self._free(self._store, ptr, len(payload))
        doc = json.loads(raw.decode("utf-8"))
        verdict = str(doc.get("verdict", "REFUSE"))
        reasons = list(doc.get("reasons", []))
        if elapsed_us > self.max_gate_eval_us:
            verdict = "REFUSE"
            reasons.append(f"vla:budget_exceeded:{elapsed_us:.1f}us>{self.max_gate_eval_us:.1f}us")
        return {"available": True, "verdict": verdict, "reasons": reasons, "gate_eval_us": elapsed_us, "layer": str(doc.get("layer", "layer1_wasm_vla"))}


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
    key = (path, float(max_gate_eval_us))
    with _LOCK:
        try:
            gate = _GATES.get(key)
            if gate is None:
                gate = VlaWasmGate(wasm_path=path, max_gate_eval_us=max_gate_eval_us)
                _GATES[key] = gate
        except VlaWasmUnavailable as exc:
            return {"available": False, "verdict": "UNAVAILABLE", "reasons": ["wasm_unavailable"], "detail": str(exc), "gate_eval_us": None, "layer": "layer1_wasm_vla"}
        return gate.check(state, chunk, joint_limits, max_delta_rad)
