# -*- coding: utf-8 -*-
"""Lokahi — one tool-execution interface, with sandboxing hidden behind it.

Policy and execution stay separate. The gateway's decision path (manifest,
consent, ACL, kill switch, ...) decides *whether* a call may run; a
``ToolExecutor`` decides *how* an already-allowed call runs, and owns the
sandbox. Nothing in a transport or in the policy engine needs to know which
sandbox a tool landed in.

Backends, selected by capability — never downgraded silently:

``wasm`` / ``wasi``
    Wasmtime (``wasmtime-py``) running a WASI command module (an exported
    ``_start``). Arguments arrive as JSON on stdin, output is captured from
    stdout/stderr, no filesystem preopens, no inherited environment, and a
    memory limit is set on the store. This is the backend for code we can
    compile. If ``wasmtime`` is not importable the factory wires in an
    :class:`UnavailableToolExecutor` instead: the call is refused cleanly,
    never run some other way.
``command`` / ``subprocess``
    An argv-vector subprocess (never a shell). On Linux the command is
    wrapped with ``bubblewrap`` when present, else ``nsjail``; on any other
    platform — or Linux without either — there is correctly no sandbox, so
    a tool that requires isolation is *refused* (fail closed). Tools the
    host operator has explicitly marked trusted
    (``requires_isolation=False, allow_unsandboxed=True``) run directly and
    the result is labelled ``subprocess-unsandboxed`` with
    ``sandboxed=False``: the absence of a sandbox is visible in the output,
    never hidden. Windows AppContainer is deliberately not claimed here;
    until a backend implements it, Windows arbitrary commands fail closed
    under the same rule.
``unavailable``
    Refuses everything, with a reason. Used when a capability's backend
    cannot be provided on this host.

Routing (:class:`RoutingToolExecutor`) picks the backend from the tool's
registered capability. An unregistered tool, a capability mismatch, or an
unavailable backend is a refusal — the router never falls back from a
sandboxed capability to an unsandboxed one, and never guesses a command or
a module for a tool nobody registered. Firecracker / Kata / gVisor are
intentionally not used: the isolation above is proportionate to executing
agent tools on one host.

Pure standard library, plus optional ``wasmtime``.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Optional, Protocol, runtime_checkable

try:  # G-34: optional seccomp-BPF child filter on Linux
    import lokahi_seccomp
except Exception:  # pragma: no cover
    lokahi_seccomp = None  # type: ignore

__all__ = [
    "CAPABILITY_COMMAND",
    "CAPABILITY_WASM",
    "ExecutionRequest",
    "ExecutionResult",
    "ExecutorUnavailable",
    "RoutingToolExecutor",
    "SandboxUnavailable",
    "SubprocessToolExecutor",
    "ToolExecutor",
    "ToolExecutorProtocol",
    "ToolRegistration",
    "ToolSpec",
    "UnavailableToolExecutor",
    "UnavailableWasiExecutor",
    "WasmtimeWasiExecutor",
    "WasiToolExecutor",
    "build_tool_executor",
    "default_tool_executor",
    "executor_for_capability",
    "load_registrations",
    "normalize_capability",
    "select_executor",
]

CAPABILITY_WASM = "wasm"
CAPABILITY_COMMAND = "command"

_CAPABILITY_ALIASES = {
    "wasm": CAPABILITY_WASM,
    "wasi": CAPABILITY_WASM,
    "wasmtime": CAPABILITY_WASM,
    "command": CAPABILITY_COMMAND,
    "subprocess": CAPABILITY_COMMAND,
    "shell": CAPABILITY_COMMAND,
}

MAX_OUTPUT_CHARS = 64 * 1024
DEFAULT_TIMEOUT_SECONDS = 10.0
_UNSET = object()


def normalize_capability(capability: Any) -> Optional[str]:
    """Map a capability spelling to its canonical form, or None if unknown."""
    if not isinstance(capability, str):
        return None
    return _CAPABILITY_ALIASES.get(capability.strip().lower())


class ExecutorUnavailable(RuntimeError):
    """The requested execution backend is not available on this host."""


class SandboxUnavailable(ExecutorUnavailable):
    """No sandbox is available for a tool that requires isolation."""


# ---------------------------------------------------------------------------
# Requests, registrations, results
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ExecutionRequest:
    """One execution asked of an executor: a tool name plus its arguments."""

    tool: str
    arguments: dict[str, Any] = field(default_factory=dict)
    capability: Optional[str] = None


@dataclass(frozen=True)
class ToolSpec:
    """How one tool runs: its capability and the thing to run for it.

    ``kind`` is ``"wasm"`` (a WASI module path) or ``"command"`` (an argv
    vector; ``{key}`` placeholders are filled from the call arguments,
    ``{args_json}`` with the whole JSON object, and the JSON object is
    always also written to the child's stdin).

    Isolation is the default and is opt-out-only-by-explicit-flag:
    ``requires_isolation=True`` (the default) means the tool must run in a
    sandbox or not at all. ``requires_isolation=False`` requires
    ``allow_unsandboxed=True`` — one or the other must be said out loud,
    and asking for both isolation and unsandboxed execution is refused at
    registration time rather than resolved by guessing.
    """

    name: str
    kind: str = CAPABILITY_COMMAND
    module_path: Optional[str] = None
    argv: tuple[str, ...] = ()
    requires_isolation: bool = True
    allow_unsandboxed: bool = False
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    cwd: Optional[str] = None
    env: tuple[tuple[str, str], ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("tool name must be a non-empty string")
        kind = normalize_capability(self.kind)
        if kind is None:
            raise ValueError(f"unknown tool kind for {self.name!r}: {self.kind!r}")
        object.__setattr__(self, "kind", kind)
        object.__setattr__(self, "argv", tuple(self.argv or ()))
        if kind == CAPABILITY_WASM:
            if not self.module_path:
                raise ValueError(f"wasm tool {self.name!r} needs a module_path")
            if self.argv:
                raise ValueError(f"wasm tool {self.name!r} takes module_path, not argv")
        else:
            if not self.argv:
                raise ValueError(f"command tool {self.name!r} needs a non-empty argv")
            if any(not isinstance(part, str) or not part for part in self.argv):
                raise ValueError(f"command tool {self.name!r} argv entries must be non-empty strings")
            if self.module_path:
                raise ValueError(f"command tool {self.name!r} takes argv, not module_path")
        if self.requires_isolation and self.allow_unsandboxed:
            raise ValueError(
                f"tool {self.name!r} cannot both require isolation and allow "
                "unsandboxed execution; pick one"
            )
        if not self.requires_isolation and not self.allow_unsandboxed:
            raise ValueError(
                f"tool {self.name!r} does not require isolation but does not "
                "allow unsandboxed execution either; say which rule applies"
            )
        if not isinstance(self.timeout_seconds, (int, float)) or not self.timeout_seconds > 0:
            raise ValueError(f"tool {self.name!r} timeout_seconds must be positive")
        object.__setattr__(self, "env", tuple((str(k), str(v)) for k, v in (self.env or ())))

    @classmethod
    def wasm(cls, name: str, module_path: str, **kwargs: Any) -> "ToolSpec":
        return cls(name=name, kind=CAPABILITY_WASM, module_path=module_path, **kwargs)

    @classmethod
    def command(cls, name: str, argv: Any, **kwargs: Any) -> "ToolSpec":
        return cls(name=name, kind=CAPABILITY_COMMAND, argv=tuple(argv), **kwargs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "module_path": self.module_path,
            "argv": list(self.argv),
            "requires_isolation": self.requires_isolation,
            "allow_unsandboxed": self.allow_unsandboxed,
            "timeout_seconds": self.timeout_seconds,
            "cwd": self.cwd,
            "env": dict(self.env),
        }


#: Registration is the host-facing name for the same record.
ToolRegistration = ToolSpec


@dataclass(frozen=True)
class ExecutionResult:
    """The outcome of one execution attempt, refused or run.

    ``ok`` is False both for a clean refusal (no sandbox, not registered,
    backend unavailable — the tool never ran) and for a run that failed
    (non-zero exit, trap, timeout); ``reason`` says which. ``sandboxed``
    is only ever True when a real sandbox confined the run, so a caller
    can tell — and display — exactly what protected it.
    """

    ok: bool
    tool: str
    backend: str
    capability: str = ""
    sandboxed: bool = False
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    reason: str = ""
    duration_seconds: float = 0.0

    @property
    def output(self) -> str:
        """The tool's stdout (the common case is a text-producing tool)."""
        return self.stdout

    @classmethod
    def refused(
        cls,
        tool: str,
        backend: str,
        reason: str,
        *,
        capability: str = "",
        sandboxed: bool = False,
        duration_seconds: float = 0.0,
    ) -> "ExecutionResult":
        return cls(
            ok=False,
            tool=tool,
            backend=backend,
            capability=capability,
            sandboxed=sandboxed,
            reason=reason,
            duration_seconds=duration_seconds,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "tool": self.tool,
            "backend": self.backend,
            "capability": self.capability,
            "sandboxed": self.sandboxed,
            "exit_code": self.exit_code,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "output": self.stdout,
            "reason": self.reason,
            "duration_seconds": self.duration_seconds,
        }


# ---------------------------------------------------------------------------
# The interface
# ---------------------------------------------------------------------------

@runtime_checkable
class ToolExecutorProtocol(Protocol):
    """Structural form of the interface: anything with this shape executes."""

    def execute(
        self,
        tool: Any,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability: Optional[str] = None,
        spec: Optional[ToolSpec] = None,
    ) -> ExecutionResult:
        ...  # pragma: no cover - protocol body


class ToolExecutor(ABC):
    """The one execution interface every backend implements."""

    #: Stable backend label used in results and descriptions.
    backend_name: str = "abstract"

    @abstractmethod
    def execute(
        self,
        tool: Any,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability: Optional[str] = None,
        spec: Optional[ToolSpec] = None,
    ) -> ExecutionResult:
        """Execute ``tool`` with ``args`` and report the outcome.

        ``tool`` is a registered tool name, a :class:`ToolSpec`, or an
        :class:`ExecutionRequest`. Implementations return a refused
        :class:`ExecutionResult` — they do not raise — for every expected
        failure (unavailable sandbox, unregistered tool, non-zero exit);
        execution is untrusted work and its failures are data.
        """
        raise NotImplementedError

    def available(self) -> bool:
        """Whether this backend can run anything on this host right now."""
        return True

    def capabilities(self) -> frozenset[str]:
        """The capabilities this backend can serve (empty when unavailable)."""
        return frozenset()

    def describe(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "available": self.available(),
            "capabilities": sorted(self.capabilities()),
        }


def _truncate(text: Any) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    text = str(text)
    if len(text) > MAX_OUTPUT_CHARS:
        return text[:MAX_OUTPUT_CHARS] + "\n...[truncated]"
    return text


def _coerce_call(
    tool: Any,
    args: Optional[Mapping[str, Any]],
    capability: Optional[str],
    spec: Optional[ToolSpec],
) -> tuple[str, dict[str, Any], Optional[str], Optional[ToolSpec], Optional[str]]:
    """Normalise the flexible ``execute(tool, args)`` spellings.

    Returns ``(name, arguments, capability, spec, error)``; ``error`` is a
    refusal reason when the call itself is malformed.
    """
    name: Any = tool
    arguments: Any = args
    hint = capability
    if isinstance(tool, ExecutionRequest):
        name = tool.tool
        if arguments is None:
            arguments = tool.arguments
        if hint is None:
            hint = tool.capability
    elif isinstance(tool, ToolSpec):
        name = tool.name
        if spec is None:
            spec = tool
    elif hasattr(tool, "tool") and hasattr(tool, "arguments"):
        # Any request-shaped object a host hands us.
        name = getattr(tool, "tool")
        if arguments is None:
            arguments = getattr(tool, "arguments")
    if not isinstance(name, str) or not name:
        return "", {}, normalize_capability(hint), spec, "invalid_tool_name"
    if arguments is None:
        arguments = {}
    if not isinstance(arguments, Mapping):
        return name, {}, normalize_capability(hint), spec, f"invalid_arguments:{name}"
    return name, dict(arguments), normalize_capability(hint), spec, None


def _specs_from(
    specs: Any,
    *,
    modules: Optional[Mapping[str, str]] = None,
    commands: Optional[Mapping[str, Any]] = None,
) -> dict[str, ToolSpec]:
    """Build a name -> spec registry from specs / module map / command map."""
    registry: dict[str, ToolSpec] = {}
    for item in specs or ():
        if isinstance(item, ToolSpec):
            registry[item.name] = item
        elif isinstance(item, Mapping):
            registry[str(item["name"])] = ToolSpec(**{
                k: v for k, v in item.items()
                if k in ToolSpec.__dataclass_fields__  # type: ignore[attr-defined]
            })
        else:  # a bare (name, spec-ish) pair is a programming error, say so
            raise TypeError(f"tool spec must be a ToolSpec or mapping, got {type(item).__name__}")
    for name, path in (modules or {}).items():
        registry[str(name)] = ToolSpec.wasm(str(name), str(path))
    for name, argv in (commands or {}).items():
        if isinstance(argv, ToolSpec):
            registry[argv.name] = argv
        else:
            registry[str(name)] = ToolSpec.command(str(name), tuple(argv))
    return registry


# ---------------------------------------------------------------------------
# Unavailable backend — the clean refusal
# ---------------------------------------------------------------------------

class UnavailableToolExecutor(ToolExecutor):
    """A backend that refuses everything, cleanly and by name.

    This is what a capability gets on a host that cannot provide it (no
    ``wasmtime``, an unknown capability): the caller learns the sandbox is
    unavailable instead of the work silently running somewhere weaker.
    """

    def __init__(self, reason: str = "sandbox_unavailable", backend_name: str = "unavailable") -> None:
        self._reason = reason
        self.backend_name = backend_name

    @property
    def reason(self) -> str:
        return self._reason

    def available(self) -> bool:
        return False

    def capabilities(self) -> frozenset[str]:
        return frozenset()

    def execute(
        self,
        tool: Any,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability: Optional[str] = None,
        spec: Optional[ToolSpec] = None,
    ) -> ExecutionResult:
        started = time.perf_counter()
        name, _arguments, hint, _spec, error = _coerce_call(tool, args, capability, spec)
        reason = error or f"{self._reason}:{name or 'unknown_tool'}"
        return ExecutionResult.refused(
            name, self.backend_name, reason,
            capability=hint or "",
            duration_seconds=time.perf_counter() - started,
        )


class UnavailableWasiExecutor(UnavailableToolExecutor):
    """The WASI backend on a host without ``wasmtime``: refuses, by name."""

    def __init__(self, reason: str = "sandbox_unavailable:wasmtime_not_installed") -> None:
        super().__init__(reason, backend_name="wasi-unavailable")


# ---------------------------------------------------------------------------
# WASI backend (wasmtime-py): compiled tools
# ---------------------------------------------------------------------------

def _load_wasmtime(module: Any) -> Any:
    """Resolve an injected wasmtime module, the real one, or None."""
    if module is _UNSET:
        try:
            import wasmtime
            return wasmtime
        except Exception:  # noqa: BLE001 - any import failure means unavailable
            return None
    return module


class WasmtimeWasiExecutor(ToolExecutor):
    """Run WASI command modules under Wasmtime.

    The module runs as a ``_start`` command: the JSON arguments are its
    stdin, its stdout/stderr are captured, it gets no preopened directories
    and no inherited environment, and the store carries a memory limit.
    A module that calls ``proc_exit`` reports that exit code. Anything
    else a module tries to do has no host capability to do it with.
    """

    backend_name = "wasmtime-wasi"

    def __init__(
        self,
        modules: Optional[Mapping[str, str]] = None,
        *,
        specs: Any = None,
        wasmtime_module: Any = _UNSET,
        memory_limit_bytes: int = 256 * 1024 * 1024,
        default_timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        self._wasmtime = _load_wasmtime(wasmtime_module)
        self._specs = _specs_from(specs, modules=modules)
        self._memory_limit = int(memory_limit_bytes)
        self._default_timeout = float(default_timeout_seconds)

    # -- registry ------------------------------------------------------
    def register(self, name: str, module_path: str, **kwargs: Any) -> "WasmtimeWasiExecutor":
        self._specs[str(name)] = ToolSpec.wasm(str(name), str(module_path), **kwargs)
        return self

    def available(self) -> bool:
        return self._wasmtime is not None

    def capabilities(self) -> frozenset[str]:
        return frozenset({CAPABILITY_WASM}) if self.available() else frozenset()

    def describe(self) -> dict[str, Any]:
        out = super().describe()
        out["tools"] = sorted(self._specs)
        out["wasmtime_available"] = self.available()
        return out

    # -- execution -----------------------------------------------------
    def execute(
        self,
        tool: Any,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability: Optional[str] = None,
        spec: Optional[ToolSpec] = None,
    ) -> ExecutionResult:
        started = time.perf_counter()
        name, arguments, hint, asked, error = _coerce_call(tool, args, capability, spec)
        if error:
            return ExecutionResult.refused(
                name, "wasi-unavailable" if not self.available() else self.backend_name,
                error, capability=hint or "",
                duration_seconds=time.perf_counter() - started,
            )
        if not self.available():
            return ExecutionResult.refused(
                name, "wasi-unavailable",
                f"sandbox_unavailable:wasmtime_not_installed:{name}",
                capability=CAPABILITY_WASM,
                duration_seconds=time.perf_counter() - started,
            )
        resolved = asked or self._specs.get(name)
        if resolved is None or resolved.kind != CAPABILITY_WASM:
            return ExecutionResult.refused(
                name, self.backend_name, f"tool_not_registered_for_wasi:{name}",
                capability=CAPABILITY_WASM,
                duration_seconds=time.perf_counter() - started,
            )
        path = resolved.module_path or ""
        if not os.path.isfile(path):
            return ExecutionResult.refused(
                name, self.backend_name, f"wasm_module_not_found:{path}",
                capability=CAPABILITY_WASM,
                duration_seconds=time.perf_counter() - started,
            )
        timeout = float(resolved.timeout_seconds or self._default_timeout)
        return self._run(name, arguments, path, timeout, started)

    def _run(
        self,
        name: str,
        arguments: dict[str, Any],
        path: str,
        timeout: float,
        started: float,
    ) -> ExecutionResult:
        wasmtime = self._wasmtime
        try:
            with tempfile.TemporaryDirectory(prefix="lokahi-wasi-") as tmp:
                stdin_path = os.path.join(tmp, "stdin.json")
                stdout_path = os.path.join(tmp, "stdout.txt")
                stderr_path = os.path.join(tmp, "stderr.txt")
                with open(stdin_path, "wb") as handle:
                    handle.write(json.dumps(arguments, sort_keys=True).encode("utf-8"))

                config = wasmtime.Config()
                watcher: Optional[threading.Thread] = None
                stop = threading.Event()
                engine = None
                try:
                    try:
                        config.epoch_interruption = True
                    except Exception:  # noqa: BLE001 - older wasmtime: no deadline support
                        pass
                    engine = wasmtime.Engine(config)
                    store = wasmtime.Store(engine)
                    try:
                        store.set_limits(memory_size=self._memory_limit)
                    except Exception:  # noqa: BLE001 - best-effort on odd builds
                        pass
                    # Arm the epoch deadline *before* instantiation: on an
                    # epoch-interruption engine an unarmed store traps with
                    # "interrupt" as soon as instantiation checks it.
                    epoch_armed = False
                    try:
                        store.set_epoch_deadline(1)
                        epoch_armed = True
                    except Exception:  # noqa: BLE001 - deadline is best-effort
                        pass
                    wasi = wasmtime.WasiConfig()
                    wasi.argv = "lokahi-tool"
                    wasi.stdin_file = stdin_path
                    wasi.stdout_file = stdout_path
                    wasi.stderr_file = stderr_path
                    store.set_wasi(wasi)
                    linker = wasmtime.Linker(engine)
                    linker.define_wasi()
                    module = wasmtime.Module.from_file(engine, path)
                    instance = linker.instantiate(store, module)
                    exports = instance.exports(store)
                    start = exports.get("_start") if exports else None
                    if start is None:
                        return ExecutionResult.refused(
                            name, self.backend_name, f"wasm_module_not_a_wasi_command:{path}",
                            capability=CAPABILITY_WASM, sandboxed=True,
                            duration_seconds=time.perf_counter() - started,
                        )
                    if epoch_armed and timeout and timeout > 0:
                        # The deadline is counted in epoch ticks, not time:
                        # one tick, delivered by the watcher once the budget
                        # has elapsed, traps a module still running after it.
                        def _tick() -> None:
                            if stop.wait(timeout):
                                return
                            try:
                                engine.increment_epoch()
                            except Exception:  # noqa: BLE001 - engine gone: nothing to interrupt
                                return
                        watcher = threading.Thread(target=_tick, daemon=True, name="lokahi-wasi-tick")
                        watcher.start()
                    try:
                        start(store)
                        exit_code: Optional[int] = 0
                    except Exception as exc:  # noqa: BLE001 - a trap is a result, not a crash
                        code = getattr(exc, "code", None)
                        # wasmtime's proc_exit surfaces as I31Exit carrying .code
                        if code is None and type(exc).__name__ == "I31Exit":
                            code = getattr(exc, "status", None)
                        if isinstance(code, int):
                            exit_code = code
                        else:
                            raise
                    finally:
                        stop.set()
                        if watcher is not None:
                            watcher.join(timeout=1.0)
                finally:
                    for closer in (engine,):
                        close = getattr(closer, "close", None)
                        if callable(close):
                            try:
                                close()
                            except Exception:  # noqa: BLE001 - closing is cleanup only
                                pass
                stdout = _truncate(_read_file(stdout_path))
                stderr = _truncate(_read_file(stderr_path))
            duration = time.perf_counter() - started
            if exit_code == 0:
                return ExecutionResult(
                    ok=True, tool=name, backend=self.backend_name,
                    capability=CAPABILITY_WASM, sandboxed=True, exit_code=0,
                    stdout=stdout, stderr=stderr, duration_seconds=duration,
                )
            return ExecutionResult(
                ok=False, tool=name, backend=self.backend_name,
                capability=CAPABILITY_WASM, sandboxed=True, exit_code=exit_code,
                stdout=stdout, stderr=stderr,
                reason=f"exit_code:{exit_code}", duration_seconds=duration,
            )
        except Exception as exc:  # noqa: BLE001 - traps/timeouts are refused results
            message = f"{type(exc).__name__}: {exc}"
            reason = f"wasm_timeout:{name}" if "epoch" in message.lower() or "deadline" in message.lower() \
                else f"wasm_execution_failed:{message}"
            return ExecutionResult.refused(
                name, self.backend_name, reason,
                capability=CAPABILITY_WASM, sandboxed=True,
                duration_seconds=time.perf_counter() - started,
            )


def _read_file(path: str) -> str:
    try:
        with open(path, "rb") as handle:
            return handle.read(MAX_OUTPUT_CHARS * 4).decode("utf-8", errors="replace")
    except OSError:
        return ""


#: The WASI backend under its capability name.
WasiToolExecutor = WasmtimeWasiExecutor


# ---------------------------------------------------------------------------
# Subprocess backend: arbitrary commands behind the per-OS sandbox
# ---------------------------------------------------------------------------

class SubprocessToolExecutor(ToolExecutor):
    """Run argv-vector commands, sandboxed where the platform offers one.

    Linux: ``bubblewrap`` if present, else ``nsjail``. Everywhere else (and
    Linux without either) there is no sandbox to put the command in, so a
    tool that requires isolation is refused and a tool explicitly marked
    trusted runs unsandboxed under a label that says so. No shell is ever
    involved: the registered argv is executed directly.
    """

    backend_name = "subprocess"

    def __init__(
        self,
        commands: Optional[Mapping[str, Any]] = None,
        *,
        specs: Any = None,
        system: Optional[str] = None,
        which: Any = None,
        seccomp: bool = True,
    ) -> None:
        self._specs = _specs_from(specs, commands=commands)
        self._system = (system or sys.platform).lower()
        self._which = which or shutil.which
        self._seccomp = bool(seccomp)

    # -- registry ------------------------------------------------------
    def register(self, name: str, argv: Any, **kwargs: Any) -> "SubprocessToolExecutor":
        self._specs[str(name)] = ToolSpec.command(str(name), tuple(argv), **kwargs)
        return self

    @property
    def platform(self) -> str:
        return self._system

    def _find(self, program: str) -> Optional[str]:
        try:
            found = self._which(program)
        except Exception:  # noqa: BLE001 - a broken PATH probe means "not found"
            return None
        return str(found) if found else None

    def sandbox_wrapper(self, argv: list[str], timeout: float) -> Optional[tuple[list[str], str]]:
        """Wrap ``argv`` in the platform sandbox, or None when there is none.

        Returns ``(wrapped_argv, backend_label)``. Linux gets bubblewrap
        (read-only root, fresh proc/dev, all namespaces unshared, dies with
        the parent) or nsjail's offline mode. Other platforms return None:
        claiming AppContainer (Windows) or seatbelt (macOS) confinement
        without implementing it would be a lie the result label would repeat.
        """
        if not self._system.startswith("linux"):
            return None
        bwrap = self._find("bwrap")
        if bwrap:
            wrapped = [
                bwrap,
                "--ro-bind", "/", "/",
                "--proc", "/proc",
                "--dev", "/dev",
                "--unshare-all",
                "--die-with-parent",
                "--",
                *argv,
            ]
            return wrapped, "bubblewrap"
        nsjail = self._find("nsjail")
        if nsjail:
            wrapped = [
                nsjail,
                "--mode", "o",
                "--quiet",
                "--time_limit", str(max(1, int(timeout))),
                "--",
                *argv,
            ]
            return wrapped, "nsjail"
        return None

    def has_sandbox(self) -> bool:
        return self.sandbox_wrapper(["true"], 1.0) is not None

    def available(self) -> bool:
        # The backend can always run *trusted* tools; isolation-requiring
        # tools are refused per-call when no sandbox exists.
        return True

    def capabilities(self) -> frozenset[str]:
        return frozenset({CAPABILITY_COMMAND})

    def describe(self) -> dict[str, Any]:
        out = super().describe()
        out["tools"] = sorted(self._specs)
        out["platform"] = self._system
        out["sandbox_available"] = self.has_sandbox()
        wrapped = self.sandbox_wrapper(["true"], 1.0)
        out["sandbox_backend"] = wrapped[1] if wrapped else None
        out["seccomp_available"] = bool(
            lokahi_seccomp is not None and lokahi_seccomp.available()
        )
        return out

    # -- execution -----------------------------------------------------
    def execute(
        self,
        tool: Any,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability: Optional[str] = None,
        spec: Optional[ToolSpec] = None,
    ) -> ExecutionResult:
        started = time.perf_counter()
        name, arguments, hint, asked, error = _coerce_call(tool, args, capability, spec)
        if error:
            return ExecutionResult.refused(
                name, self.backend_name, error, capability=hint or "",
                duration_seconds=time.perf_counter() - started,
            )
        resolved = asked or self._specs.get(name)
        if resolved is None or resolved.kind != CAPABILITY_COMMAND:
            return ExecutionResult.refused(
                name, self.backend_name, f"tool_not_registered_for_subprocess:{name}",
                capability=CAPABILITY_COMMAND,
                duration_seconds=time.perf_counter() - started,
            )
        expanded, template_error = _expand_argv(resolved.argv, arguments)
        if template_error:
            return ExecutionResult.refused(
                name, self.backend_name, template_error,
                capability=CAPABILITY_COMMAND,
                duration_seconds=time.perf_counter() - started,
            )
        wrapped = self.sandbox_wrapper(expanded, float(resolved.timeout_seconds))
        if wrapped is not None:
            argv, backend = wrapped
            sandboxed = True
        elif resolved.allow_unsandboxed:
            argv, backend = expanded, "subprocess-unsandboxed"
            sandboxed = False
        else:
            # Fail closed: an arbitrary command with nowhere safe to run in
            # does not run at all. The reason names the platform so an
            # operator can see *why* (no bwrap/nsjail, or not Linux).
            return ExecutionResult.refused(
                name, self.backend_name,
                f"sandbox_unavailable:{self._system}:{name}",
                capability=CAPABILITY_COMMAND,
                duration_seconds=time.perf_counter() - started,
            )
        return self._run(name, arguments, resolved, argv, backend, sandboxed, started)

    def _run(
        self,
        name: str,
        arguments: dict[str, Any],
        spec: ToolSpec,
        argv: list[str],
        backend: str,
        sandboxed: bool,
        started: float,
    ) -> ExecutionResult:
        # Sandboxed runs get a cleared environment: only the spec's own
        # ``env`` entries are visible to the command, never the parent's
        # ``os.environ`` (which may carry credentials). Unsandboxed runs
        # are explicitly trusted configurations and keep the inherited
        # environment, with spec entries overriding.
        env = dict(spec.env) if sandboxed else {**os.environ, **dict(spec.env)}
        stdin_text = json.dumps(arguments, sort_keys=True)
        preexec_fn = None
        if (not sandboxed and self._seccomp and lokahi_seccomp is not None
                and lokahi_seccomp.available()):
            preexec_fn = lokahi_seccomp.preexec_deny_fn()
        try:
            completed = subprocess.run(
                argv,
                input=stdin_text,
                text=True,
                capture_output=True,
                timeout=float(spec.timeout_seconds),
                cwd=spec.cwd,
                env=env,
                shell=False,
                preexec_fn=preexec_fn,
            )
        except subprocess.TimeoutExpired as exc:
            return ExecutionResult(
                ok=False, tool=name, backend=backend, capability=CAPABILITY_COMMAND,
                sandboxed=sandboxed, exit_code=None,
                stdout=_truncate(exc.stdout or ""), stderr=_truncate(exc.stderr or ""),
                reason=f"timeout:{name}",
                duration_seconds=time.perf_counter() - started,
            )
        except subprocess.SubprocessError as exc:
            reason = "seccomp_install_failed" if preexec_fn is not None else "subprocess_error"
            return ExecutionResult.refused(
                name, backend, f"{reason}:{name}:{type(exc).__name__}",
                capability=CAPABILITY_COMMAND, sandboxed=sandboxed,
                duration_seconds=time.perf_counter() - started,
            )
        except OSError as exc:
            return ExecutionResult.refused(
                name, backend, f"command_not_runnable:{name}:{type(exc).__name__}:{exc}",
                capability=CAPABILITY_COMMAND, sandboxed=sandboxed,
                duration_seconds=time.perf_counter() - started,
            )
        duration = time.perf_counter() - started
        ok = completed.returncode == 0
        return ExecutionResult(
            ok=ok, tool=name, backend=backend, capability=CAPABILITY_COMMAND,
            sandboxed=sandboxed, exit_code=completed.returncode,
            stdout=_truncate(completed.stdout), stderr=_truncate(completed.stderr),
            reason="" if ok else f"exit_code:{completed.returncode}",
            duration_seconds=duration,
        )


def _expand_argv(argv: tuple[str, ...], arguments: Mapping[str, Any]) -> tuple[list[str], Optional[str]]:
    """Fill ``{args_json}`` / ``{key}`` placeholders; a missing key refuses."""
    args_json = json.dumps(arguments, sort_keys=True)
    expanded: list[str] = []
    for part in argv:
        out = part.replace("{args_json}", args_json)
        consumed: set[str] = set()
        idx = 0
        while True:
            start = out.find("{", idx)
            if start == -1:
                break
            end = out.find("}", start)
            if end == -1:
                break
            key = out[start + 1:end]
            if key and " " not in key and "{" not in key:
                if key not in arguments:
                    return [], f"command_template_missing_argument:{key}"
                value = arguments[key]
                replacement = value if isinstance(value, str) else json.dumps(value, sort_keys=True) \
                    if isinstance(value, (dict, list)) else str(value)
                out = out[:start] + replacement + out[end + 1:]
                consumed.add(key)
                idx = start + len(replacement)
            else:
                idx = end + 1
        expanded.append(out)
    return expanded, None


# ---------------------------------------------------------------------------
# Routing executor — selection by capability, never by downgrade
# ---------------------------------------------------------------------------

class RoutingToolExecutor(ToolExecutor):
    """Select a backend by the tool's registered capability.

    A tool registered as ``wasm`` only ever runs under WASI (or is refused
    when Wasmtime is unavailable); a tool registered as ``command`` only
    ever runs through the subprocess backend (or is refused when no
    sandbox exists for it). There is no path in this class from "the
    sandbox I wanted is unavailable" to "run it unsandboxed anyway" unless
    the registration itself — trusted host configuration, not caller
    input — said unsandboxed was acceptable before the call existed.
    """

    backend_name = "routing"

    def __init__(
        self,
        specs: Any = None,
        *,
        wasi_backend: Optional[ToolExecutor] = None,
        subprocess_backend: Optional[ToolExecutor] = None,
        wasmtime_module: Any = _UNSET,
        which: Any = None,
        system: Optional[str] = None,
    ) -> None:
        self._specs: dict[str, ToolSpec] = _specs_from(specs)
        self._wasi = wasi_backend or WasmtimeWasiExecutor(
            wasmtime_module=wasmtime_module,
        )
        self._subprocess = subprocess_backend or SubprocessToolExecutor(
            system=system, which=which,
        )
        for resolved in self._specs.values():
            self._mirror(resolved)

    def _mirror(self, resolved: ToolSpec) -> None:
        """Keep our backends' own registries in step with the router's."""
        backend = self._wasi if resolved.kind == CAPABILITY_WASM else self._subprocess
        registry = getattr(backend, "_specs", None)
        if isinstance(registry, dict):
            registry[resolved.name] = resolved

    # -- registry ------------------------------------------------------
    def register(self, spec: Any = None, **kwargs: Any) -> "RoutingToolExecutor":
        if isinstance(spec, ToolSpec):
            if kwargs:
                raise TypeError("register() takes a ToolSpec or name=..., not both styled")
            resolved = spec
        elif isinstance(spec, str):
            name = spec
            kind = normalize_capability(kwargs.pop("kind", CAPABILITY_COMMAND)) or CAPABILITY_COMMAND
            if kind == CAPABILITY_WASM:
                module_path = kwargs.pop("module_path", None) or kwargs.pop("wasm_path", None)
                if module_path is None:
                    raise ValueError(f"wasm tool {name!r} needs module_path=")
                resolved = ToolSpec.wasm(name, str(module_path), **kwargs)
            else:
                argv = kwargs.pop("argv", None) or kwargs.pop("command", None)
                if argv is None:
                    raise ValueError(f"command tool {name!r} needs argv=")
                resolved = ToolSpec.command(name, tuple(argv), **kwargs)
        elif spec is None and "name" in kwargs:
            resolved = ToolSpec(**kwargs)
        else:
            raise TypeError("register() needs a ToolSpec, a tool name, or name=... keywords")
        self._specs[resolved.name] = resolved
        self._mirror(resolved)
        return self

    def register_wasm(self, name: str, module_path: str, **kwargs: Any) -> "RoutingToolExecutor":
        return self.register(ToolSpec.wasm(str(name), str(module_path), **kwargs))

    def register_command(self, name: str, argv: Any, **kwargs: Any) -> "RoutingToolExecutor":
        return self.register(ToolSpec.command(str(name), tuple(argv), **kwargs))

    def specification(self, name: str) -> Optional[ToolSpec]:
        return self._specs.get(name)

    def tool_names(self) -> list[str]:
        return sorted(self._specs)

    @property
    def wasi_backend(self) -> ToolExecutor:
        return self._wasi

    @property
    def subprocess_backend(self) -> ToolExecutor:
        return self._subprocess

    def available(self) -> bool:
        return bool(self.capabilities())

    def capabilities(self) -> frozenset[str]:
        caps: set[str] = set()
        caps.update(self._wasi.capabilities())
        caps.update(self._subprocess.capabilities())
        return frozenset(caps)

    def describe(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "available": self.available(),
            "capabilities": sorted(self.capabilities()),
            "tools": [
                {
                    "name": name,
                    "kind": self._specs[name].kind,
                    "requires_isolation": self._specs[name].requires_isolation,
                    "allow_unsandboxed": self._specs[name].allow_unsandboxed,
                }
                for name in sorted(self._specs)
            ],
            "backends": {
                "wasm": self._wasi.describe(),
                "command": self._subprocess.describe(),
            },
        }

    def backend_for(self, capability: Any) -> ToolExecutor:
        """The backend a capability routes to (unavailable when none can)."""
        canonical = normalize_capability(capability)
        if canonical == CAPABILITY_WASM:
            return self._wasi if self._wasi.available() else UnavailableWasiExecutor()
        if canonical == CAPABILITY_COMMAND:
            return self._subprocess
        return UnavailableToolExecutor(f"unknown_capability:{capability}")

    # -- execution -----------------------------------------------------
    def execute(
        self,
        tool: Any,
        args: Optional[Mapping[str, Any]] = None,
        *,
        capability: Optional[str] = None,
        spec: Optional[ToolSpec] = None,
    ) -> ExecutionResult:
        started = time.perf_counter()
        name, arguments, hint, asked, error = _coerce_call(tool, args, capability, spec)
        if error:
            return ExecutionResult.refused(
                name, self.backend_name, error, capability=hint or "",
                duration_seconds=time.perf_counter() - started,
            )
        resolved = asked or self._specs.get(name)
        if resolved is None:
            # No registration, no guess: an unregistered tool has no
            # capability to select by, and inventing one (a command? a
            # module?) is how unsandboxed execution sneaks in.
            return ExecutionResult.refused(
                name, self.backend_name, f"tool_not_registered:{name}",
                capability=hint or "",
                duration_seconds=time.perf_counter() - started,
            )
        effective = hint or resolved.kind
        if effective != resolved.kind:
            return ExecutionResult.refused(
                name, self.backend_name,
                f"capability_mismatch:{name}:{effective}!={resolved.kind}",
                capability=effective,
                duration_seconds=time.perf_counter() - started,
            )
        backend = self._wasi if resolved.kind == CAPABILITY_WASM else self._subprocess
        if resolved.kind == CAPABILITY_WASM and not backend.available():
            backend = UnavailableWasiExecutor()
        return backend.execute(name, arguments, spec=resolved)


# ---------------------------------------------------------------------------
# Selection / construction
# ---------------------------------------------------------------------------

def executor_for_capability(
    capability: Any,
    specs: Any = None,
    *,
    wasmtime_module: Any = _UNSET,
    which: Any = None,
    system: Optional[str] = None,
) -> ToolExecutor:
    """The executor for one capability on this host.

    ``wasm`` yields the Wasmtime backend when ``wasmtime`` is importable
    and the clean refusing :class:`UnavailableWasiExecutor` when it is
    not. ``command`` yields the subprocess backend (which itself refuses
    isolation-requiring tools when no platform sandbox exists). Anything
    else yields an :class:`UnavailableToolExecutor` naming the capability.
    """
    canonical = normalize_capability(capability)
    if canonical == CAPABILITY_WASM:
        backend = WasmtimeWasiExecutor(specs=specs, wasmtime_module=wasmtime_module)
        return backend if backend.available() else UnavailableWasiExecutor()
    if canonical == CAPABILITY_COMMAND:
        return SubprocessToolExecutor(specs=specs, system=system, which=which)
    return UnavailableToolExecutor(f"unknown_capability:{capability}")


#: Selection by capability, under the other natural name.
select_executor = executor_for_capability


def build_tool_executor(
    specs: Any = None,
    *,
    wasmtime_module: Any = _UNSET,
    which: Any = None,
    system: Optional[str] = None,
) -> RoutingToolExecutor:
    """A routing executor over the given registrations (the default wiring)."""
    return RoutingToolExecutor(
        specs, wasmtime_module=wasmtime_module, which=which, system=system,
    )


#: The default wiring, under its other natural name.
default_tool_executor = build_tool_executor


def load_registrations(document: Any) -> dict[str, ToolSpec]:
    """Parse a tool-executor config document into registrations.

    Accepts ``{"tools": {name: spec, ...}}`` or a flat ``{name: spec}``
    mapping. A spec names ``kind`` (``wasm``/``wasi``/``command``/
    ``subprocess``), ``module_path`` (or ``wasm_path``) for wasm tools or
    ``argv`` (or ``command``) for command tools, plus optional
    ``requires_isolation``, ``allow_unsandboxed``, ``timeout_seconds``
    (or ``timeout``), ``cwd`` and ``env``. Malformed documents raise
    ``ValueError``: a config that cannot be read must not half-register.
    """
    if not isinstance(document, Mapping):
        raise ValueError("tool executor config must be a JSON object")
    tools = document.get("tools", document)
    if not isinstance(tools, Mapping):
        raise ValueError("tool executor config 'tools' must be an object")
    registry: dict[str, ToolSpec] = {}
    for name, raw in tools.items():
        if not isinstance(raw, Mapping):
            raise ValueError(f"tool {name!r}: spec must be an object")
        spec_dict = dict(raw)
        kind = normalize_capability(spec_dict.pop("kind", CAPABILITY_COMMAND))
        if kind is None:
            raise ValueError(f"tool {name!r}: unknown kind {raw.get('kind')!r}")
        module_path = spec_dict.pop("module_path", None) or spec_dict.pop("wasm_path", None)
        argv = spec_dict.pop("argv", None) or spec_dict.pop("command", None)
        timeout = spec_dict.pop("timeout_seconds", None)
        if timeout is None:
            timeout = spec_dict.pop("timeout", DEFAULT_TIMEOUT_SECONDS)
        env = spec_dict.pop("env", None) or {}
        if not isinstance(env, Mapping):
            raise ValueError(f"tool {name!r}: env must be an object")
        allowed = {"requires_isolation", "allow_unsandboxed", "cwd"}
        unknown = set(spec_dict) - allowed
        if unknown:
            raise ValueError(f"tool {name!r}: unknown spec fields {sorted(unknown)}")
        kwargs: dict[str, Any] = {
            "requires_isolation": bool(spec_dict.get("requires_isolation", True)),
            "allow_unsandboxed": bool(spec_dict.get("allow_unsandboxed", False)),
            "timeout_seconds": float(timeout),
            "cwd": spec_dict.get("cwd"),
            "env": tuple((str(k), str(v)) for k, v in env.items()),
        }
        if kind == CAPABILITY_WASM:
            if not module_path:
                raise ValueError(f"tool {name!r}: wasm tool needs module_path")
            registry[str(name)] = ToolSpec.wasm(str(name), str(module_path), **kwargs)
        else:
            if not argv or not isinstance(argv, (list, tuple)):
                raise ValueError(f"tool {name!r}: command tool needs a non-empty argv list")
            registry[str(name)] = ToolSpec.command(str(name), tuple(str(a) for a in argv), **kwargs)
    return registry
