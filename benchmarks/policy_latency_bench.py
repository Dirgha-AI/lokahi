# -*- coding: utf-8 -*-
"""In-process policy decision latency benchmark for Lokahi (L7).

Deterministic workload made of two parts:

* golden policy cases read from the versioned compatibility corpus in
  ``conformance/v1/cases/`` (evaluate / outcome / evaluate_rules kinds),
  with every manifest, action, consent binding and rule set built once
  before timing starts;
* deterministic randomized rule sets generated from a fixed seed, exercising
  the ordered rule engine (allow / deny / require_approval / not_applicable
  plus attribute conditions).

The timed loop calls the pure in-process decision engine directly (no
gateway, no network, no filesystem I/O). It warms up, runs N iterations
across the workload round-robin, and reports min / mean / p50 / p95 / p99 /
p99.9 / max latency in milliseconds plus the p99 < 5 ms in-process gate.

An optional external engine adapter hook is supported through the
``external_adapter`` argument to :func:`run_benchmark`: an object with an
``evaluate(request: dict)`` method (and optional ``label``) is measured over
the same serialized requests. Nothing external is bundled; when no adapter
is supplied the report records the neutral row as ``not_run``.

Standard library only. No runtime dependency is added to the core.

Usage:
    python benchmarks/policy_latency_bench.py                    # human table
    python benchmarks/policy_latency_bench.py --json             # JSON report
    python benchmarks/policy_latency_bench.py --iterations 20000
    python benchmarks/policy_latency_bench.py \
        --out-json benchmarks/results/policy_latency.json \
        --out-md benchmarks/results/policy_latency.md
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import platform
import random
import statistics
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from functools import partial
from typing import Any, Callable, Iterable, Sequence

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

import lokahi  # noqa: E402
from lokahi import (  # noqa: E402
    Action,
    Consent,
    Manifest,
    Signer,
    bind_consents,
    evaluate,
    evaluate_rules,
    outcome_for_verdict,
)

BENCH_FORMAT = "lokahi-policy-latency/1"
BENCH_VERSION = "1.0.0"
P99_GATE_MS = 5.0
DEFAULT_ITERATIONS = 10_000
DEFAULT_WARMUP = 500
DEFAULT_RANDOM_RULE_SETS = 32
RANDOM_SEED = 20_261_219

EXTERNAL_ADAPTER_LABEL = "external engine adapter (not bundled, not run here)"
METHOD = (
    "In-process timing of direct decision-engine calls over a deterministic "
    "workload: golden policy cases from conformance/v1/cases plus seeded "
    "randomized rule sets. Manifests, actions, consent bindings and rule sets "
    "are built before timing; no gateway, network or disk I/O is inside the "
    "timed loop. The p99 gate uses process CPU time per call (stable on a "
    "shared host); wall-clock samples are reported alongside and include "
    "scheduler preemption."
)
REPRODUCE = "python benchmarks/policy_latency_bench.py --json"

MANIFEST_KEY = b"policy-latency-bench-manifest-key-01"
OTHER_KEY = b"policy-latency-bench-other-key-0002"
NOW = 1_800_000_000.0

_ACTION_KEYS = (
    "requester", "tool", "features", "jurisdiction", "requester_operator",
    "purpose", "reversible", "population_affecting", "stores_in",
    "declared_by", "exceptions_used", "physical_params",
)


@dataclass(frozen=True)
class WorkloadItem:
    """One deterministic timed unit plus its JSON-safe request description."""

    case_id: str
    kind: str
    request: dict[str, Any]
    call: Callable[[], Any]


def _base_manifest_kwargs() -> dict[str, Any]:
    return {
        "node": "conformance-v1-node",
        "informational": ["meter_id", "usage_liters"],
        "forbidden_targets": ["protest_history", "secret_field"],
        "jurisdiction": "IN-DL",
        "residency": ["IN", "IN-DL"],
        "exceptions": {"safety_critical": 2, "window_hours": 24},
        "expires": "2030-01-01T00:00:00Z",
        "steward": "did:web:conformance-v1.example/steward",
        "approval_window_seconds": 900,
        "physical_envelope": {
            "max_contact_force_n": 6.1,
            "max_cartesian_velocity_ms": 0.5,
            "workspace_bounds_m": [0.0, 2.0, -1.0, 1.0, 0.2, 2.4],
        },
        "tools": {
            "read_meter": {
                "class": "read",
                "args": {"meter_id": "meter_id", "usage_liters": "usage_liters"},
            },
            "cutoff_water_valve": {
                "class": "irreversible",
                "args": {"meter_id": "meter_id"},
            },
            "send_to_cloud": {
                "class": "write",
                "stores_in": ["US"],
                "args": {"meter_id": "meter_id"},
            },
            "move_robot": {
                "class": "write",
                "physical": True,
                "args": {
                    "contact_force_n": None,
                    "cartesian_velocity_ms": None,
                    "waypoint_m": None,
                },
            },
        },
    }


def _manifest_for_variant(variant: str) -> tuple[Manifest, Signer | None]:
    kwargs = _base_manifest_kwargs()
    if variant == "expired":
        kwargs["expires"] = "2020-01-01T00:00:00Z"
    if variant == "no_tools":
        kwargs["tools"] = None
    if variant == "no_envelope":
        kwargs["physical_envelope"] = None
    manifest = Manifest(**kwargs)
    if variant == "no_signer":
        return manifest.sign(Signer(MANIFEST_KEY)), None
    if variant == "unsigned":
        return manifest, Signer(MANIFEST_KEY)
    if variant == "wrong_key":
        return manifest.sign(Signer(OTHER_KEY)), Signer(MANIFEST_KEY)
    if variant in ("signed", "expired", "no_tools", "no_envelope"):
        return manifest.sign(Signer(MANIFEST_KEY)), Signer(MANIFEST_KEY)
    raise ValueError(f"unknown manifest_variant {variant!r}")


def _action_from_input(data: dict[str, Any]) -> Action:
    return Action(
        requester=data.get("requester", "agent:conformance"),
        tool=data.get("tool", "read_meter"),
        features=data.get("features", ["meter_id"]),
        jurisdiction=data.get("jurisdiction", "IN-DL"),
        requester_operator=data.get("requester_operator", "org:conformance"),
        purpose=data.get("purpose", "conformance"),
        reversible=data.get("reversible", True),
        population_affecting=data.get("population_affecting", False),
        stores_in=data.get("stores_in", ["IN-DL"]),
        declared_by=data.get("declared_by"),
        exceptions_used=data.get("exceptions_used", 0),
        physical_params=data.get("physical_params"),
    )


def load_golden_cases(cases_dir: str | os.PathLike[str] | None = None) -> list[dict[str, Any]]:
    """Load the golden policy cases used by the timed workload.

    The compatibility corpus under ``conformance/v1/cases/`` is versioned and
    deterministic. Only the pure decision-engine kinds are selected; gateway,
    receipt, ledger and envelope cases are outside this in-process engine
    latency measurement.
    """
    directory = cases_dir or os.path.join(ROOT, "conformance", "v1", "cases")
    cases: list[dict[str, Any]] = []
    for path in sorted(glob.glob(os.path.join(directory, "*.json"))):
        with open(path, encoding="utf-8") as handle:
            case = json.load(handle)
        if isinstance(case, dict) and case.get("kind") in (
            "evaluate", "outcome", "evaluate_rules",
        ):
            cases.append(case)
    if not cases:
        raise FileNotFoundError(f"no golden policy cases found under {directory}")
    return cases


def _golden_items(cases: Iterable[dict[str, Any]]) -> list[WorkloadItem]:
    items: list[WorkloadItem] = []
    manifests: dict[str, tuple[Manifest, Signer | None]] = {}
    for case in cases:
        case_id = str(case["id"])
        kind = str(case["kind"])
        case_input = dict(case.get("input") or {})
        if kind == "evaluate":
            variant = str(case_input.get("manifest_variant", "signed"))
            if variant not in manifests:
                manifests[variant] = _manifest_for_variant(variant)
            manifest, signer = manifests[variant]
            action = _action_from_input(case_input)
            require_bound = bool(case_input.get("require_bound_consent", True))
            consents = [
                Consent(
                    operator=c["operator"],
                    node=c["node"],
                    agents=c.get("agents", 1),
                    decision=c.get("decision", "yes"),
                    bound_action_digest=c.get("bound_action_digest", ""),
                )
                for c in case_input.get("consents", [])
            ]
            if require_bound:
                consents = bind_consents(consents, manifest, action)
            call = partial(
                evaluate,
                manifest,
                action,
                consents,
                signer=signer,
                now=NOW,
                timed_out=bool(case_input.get("timed_out", False)),
                require_bound_consent=require_bound,
            )
        elif kind == "outcome":
            verdict = case_input.get("verdict")
            reasons = case_input.get("reasons", [])
            call = partial(outcome_for_verdict, verdict, reasons)
        elif kind == "evaluate_rules":
            rules = case_input.get("rules")
            attributes = case_input.get("attributes", {})
            call = partial(evaluate_rules, rules, attributes)
        else:  # pragma: no cover - filtered by load_golden_cases
            continue
        request = {"id": case_id, "kind": kind, "input": case_input}
        items.append(WorkloadItem(case_id=case_id, kind=kind, request=request, call=call))
    return items


_RANDOM_ATTRS: dict[str, list[Any]] = {
    "tool": ["read_meter", "write_log", "cutoff_valve", "send_mail", "deploy"],
    "zone": ["north", "south", "east", "west"],
    "risk": [1, 2, 3],
}
_RANDOM_EFFECTS = ("allow", "deny", "require_approval", "not_applicable")


def build_randomized_rule_sets(
    count: int = DEFAULT_RANDOM_RULE_SETS,
    seed: int = RANDOM_SEED,
) -> list[WorkloadItem]:
    """Build deterministic randomized ordered-rule workloads.

    Seeded with a fixed constant, so the same corpus digest and call sequence
    reproduce on every run. Conditions use JSON-serialisable equality checks
    only, and attributes always carry every key, so evaluation exercises the
    normal first-match / condition paths rather than missing-attribute errors.
    """
    if count < 0:
        raise ValueError("count must be non-negative")
    rng = random.Random(seed)
    keys = list(_RANDOM_ATTRS)
    items: list[WorkloadItem] = []
    for index in range(count):
        attributes = {
            key: rng.choice(_RANDOM_ATTRS[key]) for key in keys
        }
        rule_count = rng.randint(3, 12)
        rules: list[dict[str, Any]] = []
        for rule_index in range(rule_count):
            rule: dict[str, Any] = {
                "id": f"rand-{index:02d}-r{rule_index:02d}",
                "effect": rng.choice(_RANDOM_EFFECTS),
            }
            if rng.random() < 0.85:
                chosen = rng.sample(keys, k=rng.randint(1, 2))
                conditions: dict[str, Any] = {}
                for key in chosen:
                    choices = _RANDOM_ATTRS[key]
                    if rng.random() < 0.5:
                        conditions[key] = attributes[key]
                    else:
                        others = [value for value in choices if value != attributes[key]]
                        conditions[key] = rng.choice(others) if others else attributes[key]
                rule["conditions"] = conditions
            rules.append(rule)
        case_id = f"random-rules-{index:02d}"
        request = {
            "id": case_id,
            "kind": "evaluate_rules",
            "input": {"rules": rules, "attributes": attributes},
        }
        call = partial(evaluate_rules, rules, attributes)
        items.append(WorkloadItem(case_id=case_id, kind="evaluate_rules", request=request, call=call))
    return items


def build_workload(
    cases_dir: str | os.PathLike[str] | None = None,
    random_rule_sets: int = DEFAULT_RANDOM_RULE_SETS,
    seed: int = RANDOM_SEED,
) -> list[WorkloadItem]:
    """Return the deterministic standard corpus (golden + randomized)."""
    golden = _golden_items(load_golden_cases(cases_dir))
    randomized = build_randomized_rule_sets(count=random_rule_sets, seed=seed)
    return golden + randomized


def corpus_digest(items: Sequence[WorkloadItem]) -> str:
    """Stable SHA-256 over the workload's case ids, kinds and JSON requests."""
    payload = [
        {"id": item.case_id, "kind": item.kind, "request": item.request}
        for item in items
    ]
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def percentile(sorted_values: Sequence[float], pct: float) -> float:
    """Linear-interpolated percentile (0-100) over a sorted sequence."""
    if not sorted_values:
        return 0.0
    if pct <= 0:
        return float(sorted_values[0])
    if pct >= 100:
        return float(sorted_values[-1])
    position = (len(sorted_values) - 1) * (pct / 100.0)
    lower = int(position)
    fraction = position - lower
    if lower + 1 < len(sorted_values):
        return sorted_values[lower] + fraction * (
            sorted_values[lower + 1] - sorted_values[lower]
        )
    return float(sorted_values[lower])


def _latency_stats(samples_ms: list[float]) -> dict[str, Any]:
    samples_ms.sort()
    return {
        "count": len(samples_ms),
        "min_ms": round(samples_ms[0], 6),
        "mean_ms": round(statistics.fmean(samples_ms), 6),
        "p50_ms": round(percentile(samples_ms, 50), 6),
        "p95_ms": round(percentile(samples_ms, 95), 6),
        "p99_ms": round(percentile(samples_ms, 99), 6),
        "p999_ms": round(percentile(samples_ms, 99.9), 6),
        "max_ms": round(samples_ms[-1], 6),
    }


def measure_callables(
    calls: Sequence[Callable[[], Any]],
    iterations: int,
    warmup: int,
) -> dict[str, dict[str, Any]]:
    """Warm up then time ``iterations`` round-robin calls in milliseconds.

    Both process CPU time and wall-clock time are sampled per call. The CPU
    clock measures the engine's own work and is stable on a shared host where
    scheduler preemption inflates wall-clock tails; wall-clock is kept for
    transparency.
    """
    if not calls:
        raise ValueError("workload must contain at least one callable")
    if iterations <= 0:
        raise ValueError("iterations must be positive")
    if warmup < 0:
        raise ValueError("warmup must be non-negative")
    count = len(calls)
    for index in range(warmup):
        calls[index % count]()
    cpu_ms: list[float] = [0.0] * iterations
    wall_ms: list[float] = [0.0] * iterations
    for index in range(iterations):
        call = calls[index % count]
        cpu_started = time.process_time_ns()
        wall_started = time.perf_counter_ns()
        call()
        cpu_ms[index] = (time.process_time_ns() - cpu_started) / 1_000_000.0
        wall_ms[index] = (time.perf_counter_ns() - wall_started) / 1_000_000.0
    return {
        "cpu_time_ms": _latency_stats(cpu_ms),
        "wall_clock_ms": _latency_stats(wall_ms),
    }


def _git_commit() -> str:
    try:
        completed = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=ROOT, capture_output=True, text=True, timeout=10, check=False,
        )
        commit = completed.stdout.strip()
        return commit if completed.returncode == 0 and commit else "unknown"
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def _external_report(
    adapter: Any,
    items: Sequence[WorkloadItem],
    iterations: int,
    warmup: int,
) -> dict[str, Any]:
    if adapter is None:
        return {
            "label": EXTERNAL_ADAPTER_LABEL,
            "status": "not_run",
            "reason": "no external engine adapter configured; nothing bundled",
            "stats": None,
        }
    evaluate_method = getattr(adapter, "evaluate", None)
    if not callable(evaluate_method):
        raise TypeError("external adapter must provide a callable evaluate(request) method")
    label = str(getattr(adapter, "label", EXTERNAL_ADAPTER_LABEL))
    calls = [partial(evaluate_method, item.request) for item in items]
    measured = measure_callables(calls, iterations, warmup)
    return {
        "label": label,
        "status": "measured",
        "reason": "",
        # External engines cross a process/library boundary, so their
        # comparison row uses wall-clock time rather than process CPU time.
        "stats": measured["wall_clock_ms"],
        "cpu_time_ms": measured["cpu_time_ms"],
    }


def run_benchmark(
    iterations: int = DEFAULT_ITERATIONS,
    warmup: int = DEFAULT_WARMUP,
    cases_dir: str | os.PathLike[str] | None = None,
    random_rule_sets: int = DEFAULT_RANDOM_RULE_SETS,
    seed: int = RANDOM_SEED,
    external_adapter: Any = None,
) -> dict[str, Any]:
    """Run the in-process benchmark and return the report dictionary."""
    items = build_workload(cases_dir=cases_dir, random_rule_sets=random_rule_sets, seed=seed)
    golden_count = sum(1 for item in items if not item.case_id.startswith("random-rules-"))
    randomized_count = len(items) - golden_count
    measured = measure_callables([item.call for item in items], iterations, warmup)
    stats = measured["cpu_time_ms"]
    wall_stats = measured["wall_clock_ms"]
    external = _external_report(external_adapter, items, iterations, warmup)
    now = datetime.now(timezone.utc)
    gate_passed = stats["p99_ms"] < P99_GATE_MS
    return {
        "format": BENCH_FORMAT,
        "bench_version": BENCH_VERSION,
        "date": now.date().isoformat(),
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commit": _git_commit(),
        "python_version": platform.python_version(),
        "platform": f"{platform.system()} {platform.machine()}",
        "method": METHOD,
        "workload": {
            "golden_cases": golden_count,
            "randomized_rule_sets": randomized_count,
            "total_items": len(items),
            "random_seed": seed,
            "iterations": iterations,
            "warmup": warmup,
            "corpus_sha256": corpus_digest(items),
        },
        "latency_ms": stats,
        "wall_clock_ms": wall_stats,
        "gate": {
            "metric": "p99_ms",
            "clock": "process_cpu_time",
            "threshold_ms": P99_GATE_MS,
            "measured_ms": stats["p99_ms"],
            "wall_p99_ms": wall_stats["p99_ms"],
            "passed": gate_passed,
        },
        "external_adapter": external,
        "reproduce": REPRODUCE,
    }


def _fmt_ms(value: Any) -> str:
    if isinstance(value, (int, float)):
        return f"{value:.6f}"
    return str(value)


def render_markdown(results: dict[str, Any]) -> str:
    workload = results["workload"]
    latency = results["latency_ms"]
    wall = results.get("wall_clock_ms", latency)
    external = results["external_adapter"]
    gate = results["gate"]
    lines = [
        f"# Lokahi Policy Engine Latency — {results['format']} (bench {results['bench_version']})",
        "",
        f"- **Date:** {results['date']} (generated {results['generated_at']})",
        f"- **Commit:** `{results['commit']}`",
        f"- **Python:** {results['python_version']} ({results['platform']})",
        (
            f"- **Workload:** {workload['golden_cases']} golden policy cases + "
            f"{workload['randomized_rule_sets']} deterministic randomized rule sets "
            f"({workload['total_items']} items); {workload['iterations']} iterations, "
            f"{workload['warmup']} warmup"
        ),
        f"- **Corpus SHA-256:** `{workload['corpus_sha256']}`",
        f"- **Method:** {results['method']}",
        f"- **Reproduce:** `{results['reproduce']}`",
        "",
        "| Engine | Mode | Clock | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Status |",
        "|---|---|---|---|---|---|---|---|",
        (
            f"| Lokahi (this repo) | in-process | CPU time | {_fmt_ms(latency['p50_ms'])} | "
            f"{_fmt_ms(latency['p95_ms'])} | {_fmt_ms(latency['p99_ms'])} | "
            f"{_fmt_ms(latency['max_ms'])} | {'PASS' if gate['passed'] else 'FAIL'} |"
        ),
        (
            f"| Lokahi (this repo) | in-process | wall clock | {_fmt_ms(wall['p50_ms'])} | "
            f"{_fmt_ms(wall['p95_ms'])} | {_fmt_ms(wall['p99_ms'])} | "
            f"{_fmt_ms(wall['max_ms'])} | informational |"
        ),
    ]
    if external["status"] == "measured" and external.get("stats"):
        ext_stats = external["stats"]
        lines.append(
            f"| {external['label']} | external adapter | wall clock | {_fmt_ms(ext_stats['p50_ms'])} | "
            f"{_fmt_ms(ext_stats['p95_ms'])} | {_fmt_ms(ext_stats['p99_ms'])} | "
            f"{_fmt_ms(ext_stats['max_ms'])} | measured |"
        )
    else:
        lines.append(
            f"| {external['label']} | external adapter | wall clock | not_run | not_run | "
            f"not_run | not_run | not_run |"
        )
    lines.extend([
        "",
        (
            f"**Gate: CPU p99 = {latency['p99_ms']:.6f} ms vs {gate['threshold_ms']:.3f} ms "
            f"in-process — {'PASS' if gate['passed'] else 'FAIL'}** "
            f"(wall-clock p99 on this host: {wall['p99_ms']:.6f} ms, informational)."
        ),
    ])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lokahi in-process policy latency benchmark (L7)")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                        help="timed iterations (default: %d)" % DEFAULT_ITERATIONS)
    parser.add_argument("--warmup", type=int, default=DEFAULT_WARMUP,
                        help="warmup calls (default: %d)" % DEFAULT_WARMUP)
    parser.add_argument("--random-rule-sets", type=int, default=DEFAULT_RANDOM_RULE_SETS,
                        help="number of seeded randomized rule sets (default: %d)" % DEFAULT_RANDOM_RULE_SETS)
    parser.add_argument("--cases-dir", help="directory of golden policy case JSON files")
    parser.add_argument("--json", action="store_true", help="emit the report as JSON")
    parser.add_argument("--out-json", help="also write the JSON report to this path")
    parser.add_argument("--out-md", help="also write the human table to this path")
    args = parser.parse_args(argv)

    results = run_benchmark(
        iterations=args.iterations,
        warmup=args.warmup,
        cases_dir=args.cases_dir,
        random_rule_sets=args.random_rule_sets,
    )
    if args.out_json:
        with open(args.out_json, "w", encoding="utf-8") as handle:
            json.dump(results, handle, indent=2, sort_keys=True)
            handle.write("\n")
    if args.out_md:
        with open(args.out_md, "w", encoding="utf-8") as handle:
            handle.write(render_markdown(results))

    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(render_markdown(results), end="")
    return 0 if results["gate"]["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
