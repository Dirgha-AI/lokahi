# -*- coding: utf-8 -*-
"""ToolExecutor (T-179): one execution interface, sandbox selected by capability.

The policy engine decides whether a call may run; these tests pin what
happens after "yes": a wasm tool routes to Wasmtime/WASI (or a clean
refusal when wasmtime is absent), a command tool routes to the sandboxed
subprocess backend (bubblewrap/nsjail on Linux, refusal where there is no
sandbox), selection never downgrades, and the gateway runs allowed calls
through the executor without touching its policy path.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Manifest, Signer  # noqa: E402
import lokahi_executor as ex  # noqa: E402
import lokahi_ops as ops  # noqa: E402
from lokahi_executor import (  # noqa: E402
    ExecutionResult,
    RoutingToolExecutor,
    SubprocessToolExecutor,
    ToolSpec,
    UnavailableToolExecutor,
    UnavailableWasiExecutor,
    WasmtimeWasiExecutor,
    build_tool_executor,
    executor_for_capability,
    load_registrations,
)
from mcp_stdio_proxy import LokahiMCPGateway  # noqa: E402

KEY = b"tool-executor-manifest-key-0123456789"
NOW = 1_800_000_000.0

ECHO_SCRIPT = "import sys,json; d=json.load(sys.stdin); print('echo:' + str(d.get('meter_id','')))"
SLEEP_SCRIPT = "import time; time.sleep(30)"


def _no_bwrap(program):
    return None


def _trusted_echo(name="read_meter"):
    """A command tool the operator explicitly trusts to run unsandboxed."""
    return ToolSpec.command(
        name,
        [sys.executable, "-c", ECHO_SCRIPT],
        requires_isolation=False,
        allow_unsandboxed=True,
    )


def _isolated_echo(name="read_meter"):
    """A command tool that requires a sandbox (the default posture)."""
    return ToolSpec.command(name, [sys.executable, "-c", ECHO_SCRIPT])


def _routing(specs, **kwargs):
    kwargs.setdefault("system", "win32")
    kwargs.setdefault("which", _no_bwrap)
    return build_tool_executor(specs, **kwargs)


def _manifest(signer):
    return Manifest(
        node="executor-node",
        informational=["meter_id"],
        forbidden_targets=["protest_history"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="executor-steward",
        tools={"read_meter": {"class": "read", "args": {"meter_id": "meter_id"}}},
    ).sign(signer)


def _call(tool="read_meter", arguments=None, msg_id=1):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments or {"meter_id": "M-1"}},
    }


def _gateway(executor=None):
    signer = Signer(KEY)
    return LokahiMCPGateway(_manifest(signer), signer, tool_executor=executor)


class RecordingExecutor:
    """Delegates to a real executor while counting executions."""

    def __init__(self, inner):
        self.inner = inner
        self.calls = []

    def execute(self, tool, args=None, **kwargs):
        self.calls.append((tool, dict(args or {})))
        return self.inner.execute(tool, args, **kwargs)


# ---------------------------------------------------------------------------
# Selection by capability
# ---------------------------------------------------------------------------

class TestBackendSelection(unittest.TestCase):
    def test_wasm_capability_selects_wasi_backend(self):
        executor = executor_for_capability("wasm", wasmtime_module=None)
        self.assertIsInstance(executor, UnavailableWasiExecutor)
        self.assertFalse(executor.available())
        result = executor.execute("calc", {})
        self.assertFalse(result.ok)
        self.assertEqual(result.backend, "wasi-unavailable")
        self.assertIn("wasmtime_not_installed", result.reason)

    def test_command_capability_selects_subprocess_backend(self):
        executor = executor_for_capability("command")
        self.assertIsInstance(executor, SubprocessToolExecutor)
        self.assertEqual(executor.capabilities(), frozenset({"command"}))

    def test_unknown_capability_is_unavailable_not_a_guess(self):
        executor = executor_for_capability("firecracker")
        self.assertIsInstance(executor, UnavailableToolExecutor)
        result = executor.execute("anything", {})
        self.assertFalse(result.ok)
        self.assertIn("unknown_capability:firecracker", result.reason)

    def test_routing_selects_by_registered_kind(self):
        router = _routing(
            [_trusted_echo("echo_tool"), ToolSpec.wasm("calc", "calc.wasm")],
            wasmtime_module=None,
        )
        self.assertEqual(router.specification("calc").kind, "wasm")
        wasm_result = router.execute("calc", {})
        self.assertEqual(wasm_result.backend, "wasi-unavailable")
        command_result = router.execute("echo_tool", {"meter_id": "M-9"})
        self.assertTrue(command_result.ok)
        self.assertEqual(command_result.backend, "subprocess-unsandboxed")

    def test_capability_mismatch_refuses_instead_of_downgrading(self):
        router = _routing([ToolSpec.wasm("calc", "calc.wasm")], wasmtime_module=None)
        result = router.execute("calc", {}, capability="command")
        self.assertFalse(result.ok)
        self.assertIn("capability_mismatch:calc:command!=wasm", result.reason)

    def test_unregistered_tool_refuses(self):
        router = _routing([_trusted_echo()])
        result = router.execute("never_registered", {"meter_id": "M-1"})
        self.assertFalse(result.ok)
        self.assertIn("tool_not_registered:never_registered", result.reason)
        self.assertFalse(result.sandboxed)

    def test_load_registrations_parses_both_shapes(self):
        parsed = load_registrations({"tools": {
            "calc": {"kind": "wasm", "module_path": "calc.wasm"},
            "echoer": {"kind": "command", "argv": ["echo", "hi"],
                       "requires_isolation": False, "allow_unsandboxed": True},
        }})
        self.assertEqual(parsed["calc"].kind, "wasm")
        self.assertEqual(parsed["echoer"].argv, ("echo", "hi"))
        flat = load_registrations({"echoer": {"argv": ["echo"]}})
        self.assertIn("echoer", flat)
        with self.assertRaises(ValueError):
            load_registrations({"tools": {"bad": {"kind": "wasm"}}})
        with self.assertRaises(ValueError):
            load_registrations({"tools": {"bad": {"argv": ["echo"], "surprise": 1}}})


# ---------------------------------------------------------------------------
# Fail-closed behaviour
# ---------------------------------------------------------------------------

class TestFailClosed(unittest.TestCase):
    def test_missing_wasmtime_refuses_wasm_tool_cleanly(self):
        backend = WasmtimeWasiExecutor(wasmtime_module=None)
        self.assertFalse(backend.available())
        self.assertEqual(backend.capabilities(), frozenset())
        backend.register("calc", "calc.wasm")
        result = backend.execute("calc", {"x": 1})
        self.assertFalse(result.ok)
        self.assertEqual(result.backend, "wasi-unavailable")
        self.assertIn("sandbox_unavailable:wasmtime_not_installed:calc", result.reason)

    def test_missing_wasm_module_file_refuses(self):
        try:
            import wasmtime  # noqa: F401
        except Exception:
            self.skipTest("wasmtime not installed")
        router = build_tool_executor([ToolSpec.wasm("calc", "/nonexistent/calc.wasm")])
        result = router.execute("calc", {})
        self.assertFalse(result.ok)
        self.assertIn("wasm_module_not_found", result.reason)

    def test_isolation_required_command_refuses_without_sandbox(self):
        # win32/no-bwrap is the deterministic stand-in for "no sandbox here".
        router = _routing([_isolated_echo()])
        result = router.execute("read_meter", {"meter_id": "M-1"})
        self.assertFalse(result.ok)
        self.assertIn("sandbox_unavailable:win32:read_meter", result.reason)
        self.assertEqual(result.stdout, "")

    def test_linux_wrapper_selection_prefers_bwrap_then_nsjail(self):
        argv = ["echo", "hi"]
        with_bwrap = SubprocessToolExecutor(
            system="linux", which=lambda p: "/usr/bin/bwrap" if p == "bwrap" else None)
        wrapped, label = with_bwrap.sandbox_wrapper(argv, 5.0)
        self.assertEqual(label, "bubblewrap")
        self.assertEqual(wrapped[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-all", wrapped)
        self.assertEqual(wrapped[-2:], argv)

        with_nsjail = SubprocessToolExecutor(
            system="linux", which=lambda p: "/usr/bin/nsjail" if p == "nsjail" else None)
        wrapped, label = with_nsjail.sandbox_wrapper(argv, 5.0)
        self.assertEqual(label, "nsjail")
        self.assertEqual(wrapped[0], "/usr/bin/nsjail")

        bare = SubprocessToolExecutor(system="linux", which=_no_bwrap)
        self.assertIsNone(bare.sandbox_wrapper(argv, 5.0))
        # Non-Linux never claims a sandbox it does not implement.
        windows = SubprocessToolExecutor(system="win32", which=lambda p: "/usr/bin/bwrap")
        self.assertIsNone(windows.sandbox_wrapper(argv, 5.0))

    def test_spec_validation_refuses_contradictory_isolation(self):
        with self.assertRaises(ValueError):
            ToolSpec.command("x", ["echo"], requires_isolation=True, allow_unsandboxed=True)
        with self.assertRaises(ValueError):
            ToolSpec.command("x", ["echo"], requires_isolation=False, allow_unsandboxed=False)
        with self.assertRaises(ValueError):
            ToolSpec.wasm("x", "")


# ---------------------------------------------------------------------------
# Execution through the backends
# ---------------------------------------------------------------------------

class TestBackendExecution(unittest.TestCase):
    def test_sandboxed_command_gets_cleared_environment(self):
        # Nit: a sandboxed run must not inherit the parent environment
        # (which may carry credentials); only the spec's own env entries
        # are visible. The fake wrapper stands in for bubblewrap/nsjail,
        # which do not exist on this host.
        import unittest.mock as mock

        script = (
            "import os; "
            "print(os.environ.get('LOKAHI_LEAK_MARKER', 'absent')); "
            "print(os.environ.get('SPEC_MARK', 'absent'))"
        )
        spec = ToolSpec.command(
            "env_tool", [sys.executable, "-c", script],
            env=(("SPEC_MARK", "yes"),))
        backend = SubprocessToolExecutor(
            specs=[spec], system="win32", which=_no_bwrap)
        backend.sandbox_wrapper = lambda argv, timeout: (argv, "fake-sandbox")
        with mock.patch.dict(os.environ, {"LOKAHI_LEAK_MARKER": "leaked"}):
            result = backend.execute("env_tool", {})
        self.assertTrue(result.ok, result)
        self.assertTrue(result.sandboxed)
        self.assertEqual(result.stdout.strip().splitlines(), ["absent", "yes"])

    def test_trusted_command_runs_unsandboxed_and_labelled(self):
        router = _routing([_trusted_echo()])
        result = router.execute("read_meter", {"meter_id": "M-77"})
        self.assertTrue(result.ok)
        self.assertEqual(result.backend, "subprocess-unsandboxed")
        self.assertFalse(result.sandboxed)
        self.assertIn("echo:M-77", result.stdout)
        self.assertEqual(result.exit_code, 0)

    def test_argv_placeholders_fill_from_arguments(self):
        spec = ToolSpec.command(
            "say",
            [sys.executable, "-c", "import sys; print(sys.argv[1])", "{meter_id}"],
            requires_isolation=False, allow_unsandboxed=True,
        )
        result = _routing([spec]).execute("say", {"meter_id": "M-3"})
        self.assertTrue(result.ok)
        self.assertEqual(result.stdout.strip(), "M-3")

    def test_missing_placeholder_argument_refuses(self):
        spec = ToolSpec.command(
            "say",
            [sys.executable, "-c", "print(1)", "{nope}"],
            requires_isolation=False, allow_unsandboxed=True,
        )
        result = _routing([spec]).execute("say", {"meter_id": "M-3"})
        self.assertFalse(result.ok)
        self.assertIn("command_template_missing_argument:nope", result.reason)

    def test_nonzero_exit_and_timeout_are_results_not_exceptions(self):
        failing = ToolSpec.command(
            "boom", [sys.executable, "-c", "import sys; sys.exit(3)"],
            requires_isolation=False, allow_unsandboxed=True)
        result = _routing([failing]).execute("boom", {})
        self.assertFalse(result.ok)
        self.assertEqual(result.exit_code, 3)

        slow = ToolSpec.command(
            "slow", [sys.executable, "-c", SLEEP_SCRIPT],
            requires_isolation=False, allow_unsandboxed=True, timeout_seconds=1.0)
        result = _routing([slow]).execute("slow", {})
        self.assertFalse(result.ok)
        self.assertIn("timeout:slow", result.reason)

    def test_wasi_module_runs_sandboxed_when_wasmtime_present(self):
        try:
            import wasmtime
        except Exception:
            self.skipTest("wasmtime not installed")
        wat = r'''
(module
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (data (i32.const 8) "hi\n")
  (func (export "_start") (result)
    (i32.store (i32.const 0) (i32.const 8))
    (i32.store (i32.const 4) (i32.const 3))
    (drop (call $fd_write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 12)))
  )
)
'''
        try:
            wasmtime.Module(wasmtime.Engine(), wat.encode("utf-8"))
        except Exception:
            self.skipTest("this wasmtime build cannot parse WAT")
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "greeter.wat")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write(wat)
            router = build_tool_executor([ToolSpec.wasm("greeter", path)])
            result = router.execute("greeter", {"meter_id": "M-1"})
        self.assertTrue(result.ok, result.reason)
        self.assertEqual(result.backend, "wasmtime-wasi")
        self.assertTrue(result.sandboxed)
        self.assertEqual(result.stdout.strip(), "hi")


# ---------------------------------------------------------------------------
# Gateway integration: policy decides, executor runs, nothing forwards twice
# ---------------------------------------------------------------------------

class TestGatewayExecution(unittest.TestCase):
    def test_allowed_call_executes_and_is_not_forwarded(self):
        gateway = _gateway(_routing([_trusted_echo()]))
        result = gateway.intercept(_call(), now=NOW)
        self.assertTrue(result["allowed"])
        self.assertTrue(result["execution"]["ok"])
        self.assertIn("echo:M-1", result["execution"]["stdout"])
        self.assertNotIn("forwarded_request", result)
        self.assertIn("echo:M-1", result["lokahi_receipt"]["execution"]["stdout"])

    def test_policy_refused_call_never_reaches_executor(self):
        recorder = RecordingExecutor(_routing([_trusted_echo()]))
        gateway = _gateway(recorder)
        result = gateway.intercept(
            _call(arguments={"meter_id": "M-1", "protest_history": True}), now=NOW)
        self.assertFalse(result["allowed"])
        self.assertEqual(recorder.calls, [])
        self.assertNotIn("execution", result)

    def test_execution_refusal_is_receipt_data_not_a_policy_reversal(self):
        gateway = _gateway(_routing([_isolated_echo()]))
        result = gateway.intercept(_call(), now=NOW)
        # Policy allowed (verdict unchanged in the receipt) ...
        self.assertTrue(result["allowed"])
        self.assertEqual(result["lokahi_receipt"]["verdict"], "compliant")
        # ... but nothing executed, and nothing is forwarded to execute.
        self.assertFalse(result["execution"]["ok"])
        self.assertIn("sandbox_unavailable", result["execution"]["reason"])
        self.assertNotIn("forwarded_request", result)

        # On the wire that is a tool-execution error, not a success render.
        decision = ops.decide(
            _gateway(_routing([_isolated_echo()])),
            ops.DecideRequest(tool="read_meter", arguments={"meter_id": "M-1"}, now=NOW),
        )
        rendered = ops.tool_result(decision)
        self.assertTrue(rendered["isError"])
        self.assertTrue(rendered["content"][0]["text"].startswith("LOKAHI_EXECUTION_REFUSED"))

    def test_gateway_without_executor_keeps_legacy_forward(self):
        gateway = _gateway(None)
        result = gateway.intercept(_call(), now=NOW)
        self.assertTrue(result["allowed"])
        self.assertIn("forwarded_request", result)
        self.assertNotIn("execution", result)

    def test_raising_executor_refuses_instead_of_forwarding(self):
        class Boom:
            def execute(self, tool, args=None, **kwargs):
                raise RuntimeError("kaboom")

        gateway = _gateway(Boom())
        result = gateway.intercept(_call(), now=NOW)
        self.assertTrue(result["allowed"])  # policy verdict unchanged
        self.assertFalse(result["execution"]["ok"])
        self.assertIn("executor_error:RuntimeError", result["execution"]["reason"])
        self.assertNotIn("forwarded_request", result)

    def test_executor_must_provide_execute(self):
        with self.assertRaises(Exception):
            _gateway(object())


# ---------------------------------------------------------------------------
# HTTP transport binds the executor onto the gateway
# ---------------------------------------------------------------------------

class TestHttpExecution(unittest.TestCase):
    def _serve(self, gateway, executor=None):
        from lokahi_http import build_server

        server = build_server(gateway, "127.0.0.1", 0, tool_executor=executor)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        def _stop():
            server.shutdown()
            server.server_close()

        self.addCleanup(_stop)
        return server.server_address[1]

    def _post(self, port, message):
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}/mcp",
            data=json.dumps(message).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))

    def test_http_allowed_call_executes_through_bound_executor(self):
        gateway = _gateway(None)  # executor arrives via the HTTP binding
        port = self._serve(gateway, executor=_routing([_trusted_echo()]))
        body = self._post(port, _call())
        structured = body["result"]["structuredContent"]
        self.assertTrue(structured["execution"]["ok"])
        self.assertIn("echo:M-1", structured["execution"]["stdout"])

    def test_http_execution_refusal_is_a_tool_error(self):
        gateway = _gateway(_routing([_isolated_echo()]))
        port = self._serve(gateway)
        body = self._post(port, _call())
        result = body["result"]
        self.assertTrue(result["isError"])
        self.assertTrue(result["content"][0]["text"].startswith("LOKAHI_EXECUTION_REFUSED"))
        self.assertNotIn("structuredContent", result)

    def test_http_unbindable_executor_is_rejected(self):
        from lokahi_http import HttpTransportError, make_handler

        with self.assertRaises(HttpTransportError):
            make_handler(_gateway(), tool_executor=object())


if __name__ == "__main__":
    unittest.main()
