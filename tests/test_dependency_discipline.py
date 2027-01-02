"""Dependency discipline (T-180): four hard dependencies, everything else optional.

Policy (see docs/CONCEPTS.md §11 and the comment above ``dependencies`` in
``pyproject.toml``):

* The core installs with the standard library only: ``dependencies`` is empty.
* The only approved heavy dependencies are OpenTelemetry, SPIRE, Wasmtime and
  MuJoCo (foundation-backed, CPU-only, no root, no GPU). Wasmtime and MuJoCo
  are Python packages and live behind named extras (``wasm``/``wasmtime`` and
  ``mujoco``). OpenTelemetry is a wire format (OTLP/HTTP JSON + GenAI semantic
  conventions, emitted with the stdlib) and SPIRE is an external
  workload-identity system (SPIFFE x509 SVIDs): neither is imported here, so
  neither may grow an import without changing this classification on purpose.
* Every other third-party import maps to exactly one optional extra, is
  imported only behind a guard (top-level ``try``/``except ImportError``, the
  existing pattern in ``lokahi_consent``/``wasm_bridge``/…) or lazily inside a
  function (``coal``, ``pinocchio``, ``ruckig``, ``mujoco``, the SLM backends),
  and a missing extra degrades to a refusal that names the extra.

This test scans every ``.py`` under ``tools/`` (the shipped package root; this
repo has no ``src/``) with the AST and fails if:

* a third-party package is imported that is in neither classification, or
* an approved-but-optional package is imported unconditionally at module top
  level (not in a ``try`` guard and not ``TYPE_CHECKING``), apart from the one
  documented whole-module surface, or
* ``pyproject.toml`` stops declaring the mapping below (an import whose extra
  disappeared, an extra carrying a distribution nothing imports, or a core
  ``dependencies`` entry sneaking back in).
"""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"

try:  # Python >= 3.11
    import tomllib
except ModuleNotFoundError:  # Python 3.10, via the dev extra's tomli
    import tomli as tomllib

# The hard four, package half: import root -> (extra name, distribution name).
HARD_PACKAGE_IMPORTS = {
    "wasmtime": ("wasm", "wasmtime"),
    "mujoco": ("mujoco", "mujoco"),
}

# The hard four, format/external half: never imported (see module docstring).
HARD_FORMAT_ONLY = {
    "opentelemetry": "OpenTelemetry (OTLP/HTTP + GenAI semconv formats)",
    "spire": "SPIRE (external SPIFFE/SPIRE identity server)",
    "spiffe": "SPIFFE (the identity format SPIRE issues)",
}

# Every other approved third-party import in tools/: root -> (extra, dist).
OPTIONAL_IMPORTS = {
    "cryptography": ("signatures", "cryptography"),
    "defusedxml": ("xml", "defusedxml"),
    "fastmcp": ("mcp", "fastmcp"),
    "coal": ("vla-geometry", "coal"),
    "pinocchio": ("vla-kinematics", "pin"),
    "ruckig": ("vla-replan", "ruckig"),
    "onnxruntime": ("slm", "onnxruntime"),
    "llama_cpp": ("slm", "llama-cpp-python"),
    "mlx": ("slm", "mlx-lm"),
    "mlx_lm": ("slm", "mlx-lm"),
    "numpy": ("decisions", "numpy"),
    "sklearn": ("decisions", "scikit-learn"),
    "jsonschema": ("decisions", "jsonschema"),
    "blake3": ("witness", "blake3"),
    "pqcrypto": ("pq", "pqcrypto"),
    "dilithium_py": ("pq", "dilithium-py"),
}

APPROVED_IMPORTS = {**HARD_PACKAGE_IMPORTS, **OPTIONAL_IMPORTS}

# The one module allowed an unguarded top-level optional import: lokahi_mcp IS
# the FastMCP surface. Its only importer (mcp_stdio_proxy --mcp-surface
# fastmcp) wraps the import in try/except ImportError and refuses naming
# lokahi[mcp], so the guard lives at the import site, not in the module.
TOP_LEVEL_SURFACE_ALLOWLIST = {
    "lokahi_mcp.py": "whole-module FastMCP surface; guarded by its importer's "
    "try/except naming lokahi[mcp] in mcp_stdio_proxy.py",
}

# Extras whose distributions are legitimately not imported from tools/:
# safety-gymnasium is a benchmark-only lazy import in benchmarks/.
EXTRAS_WITHOUT_TOOLS_IMPORT = {"safety-gymnasium", "dev"}


def _first_party_roots() -> set[str]:
    roots = {"lokahi", "tools"}
    for path in TOOLS.iterdir():
        roots.add(path.stem if path.suffix == ".py" else path.name)
    return roots


def _import_roots(node: ast.AST) -> list[str]:
    if isinstance(node, ast.Import):
        return [alias.name.split(".")[0] for alias in node.names]
    if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
        return [node.module.split(".")[0]]
    return []


def _top_level_imports(body, guarded=False):
    """Yield (root, guarded, node) for imports executed at module import time."""
    for node in body:
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for root in _import_roots(node):
                yield root, guarded, node
        elif isinstance(node, ast.Try):
            yield from _top_level_imports(node.body, guarded=True)
            yield from _top_level_imports(node.orelse, guarded)
            for handler in node.handlers:
                yield from _top_level_imports(handler.body, guarded=True)
            yield from _top_level_imports(node.finalbody, guarded)
        elif isinstance(node, ast.If):
            is_type_checking = (
                isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING"
            )
            yield from _top_level_imports(node.body, guarded or is_type_checking)
            yield from _top_level_imports(node.orelse, guarded)
        elif isinstance(node, ast.ClassDef):
            yield from _top_level_imports(node.body, guarded)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            yield from _top_level_imports(node.body, guarded)
        # FunctionDef bodies do not run at import time: lazy imports are the
        # other approved pattern and are checked by the whole-file scan below.


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def _dist_name(requirement: str) -> str:
    name = re.split(r"[<>=!~;\[ ]", requirement, maxsplit=1)[0]
    return name.strip().lower().replace("_", "-")


def _extras() -> dict[str, list[str]]:
    raw = _pyproject()["project"].get("optional-dependencies", {})
    return {name: [_dist_name(req) for req in reqs] for name, reqs in raw.items()}


def test_no_unapproved_or_unguarded_third_party_imports_in_tools():
    stdlib = sys.stdlib_module_names | {"__future__"}
    first_party = _first_party_roots()
    offences: list[str] = []
    for path in sorted(TOOLS.rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rel = path.name
        # Whole-file scan: no import anywhere may be unclassified, and the
        # format-only hard deps must never become imports by accident.
        for node in ast.walk(tree):
            for root in _import_roots(node):
                if root in HARD_FORMAT_ONLY:
                    offences.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: {root!r} is "
                        f"{HARD_FORMAT_ONLY[root]} -- format/external only, no import"
                    )
                elif (
                    root not in stdlib
                    and root not in first_party
                    and root not in APPROVED_IMPORTS
                ):
                    offences.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: unapproved "
                        f"third-party import {root!r}; add it to the T-180 "
                        "classification in this test, pyproject extras and "
                        "docs/CONCEPTS.md §11, behind a guard or lazily"
                    )
        # Top-level scan: an optional package imported at module level must be
        # guarded (or be the one allowlisted whole-module surface).
        for root, guarded, node in _top_level_imports(tree.body):
            if root in APPROVED_IMPORTS and not guarded and rel not in TOP_LEVEL_SURFACE_ALLOWLIST:
                extra = APPROVED_IMPORTS[root][0]
                offences.append(
                    f"{path.relative_to(ROOT)}:{node.lineno}: {root!r} imported "
                    f"unconditionally at top level; guard it (try/except "
                    f"ImportError) or import it lazily -- it belongs to the "
                    f"lokahi[{extra}] extra"
                )
    assert not offences, "dependency discipline violations:\n" + "\n".join(offences)


def test_core_dependencies_stay_empty_and_hard_four_are_extras_or_formats():
    project = _pyproject()["project"]
    extras = _extras()
    assert project.get("dependencies", []) == [], (
        "core dependencies must stay empty (stdlib-only, zero-install); "
        "Wasmtime/MuJoCo are extras and OpenTelemetry/SPIRE are formats"
    )
    # The package half of the hard four is declared, under its own extra name.
    assert "wasmtime" in extras["wasm"] and "wasmtime" in extras["wasmtime"]
    assert "mujoco" in extras["mujoco"]
    # The format half is documented as such, not smuggled in as a package.
    concepts = (ROOT / "docs" / "CONCEPTS.md").read_text(encoding="utf-8")
    for name in ("OpenTelemetry", "SPIRE", "Wasmtime", "MuJoCo"):
        assert name in concepts, f"docs/CONCEPTS.md §11 must name {name}"


def test_every_approved_import_is_declared_in_its_extra():
    extras = _extras()
    missing = []
    for root, (extra, dist) in sorted(APPROVED_IMPORTS.items()):
        if dist not in extras.get(extra, []):
            missing.append(f"{root!r} needs lokahi[{extra}] to declare {dist!r}")
    assert not missing, "pyproject extras behind the classified imports:\n" + "\n".join(missing)


def test_every_runtime_extra_distribution_is_a_classified_import():
    extras = _extras()
    classified_dists = {dist for _, dist in APPROVED_IMPORTS.values()}
    unclassified = []
    for extra, dists in sorted(extras.items()):
        if extra in EXTRAS_WITHOUT_TOOLS_IMPORT:
            continue
        for dist in dists:
            if dist not in classified_dists:
                unclassified.append(
                    f"lokahi[{extra}] declares {dist!r}, which no classified import in tools/ uses"
                )
    assert not unclassified, "\n".join(unclassified)
    # Test tooling stays test-only, in the dev extra.
    assert {"pytest", "hypothesis"} <= set(extras["dev"])
