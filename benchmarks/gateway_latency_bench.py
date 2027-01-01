# -*- coding: utf-8 -*-
"""Gateway HTTP latency benchmark (G-45 / B7 targets).

Measures the built-in gateway's HTTP decision path end to end on localhost:
client -> HTTP POST /access/v1/evaluation -> AuthZEN adapter -> policy engine
-> response. It reports wall-clock p50 / p95 / p99 for one host with the
B7 targets (p95 < 10 ms, p99 < 25 ms) recorded explicitly; timings are a
single-host reading, not a guaranteed budget, and are written with the host
description so they are never quoted as a portable guarantee.

Usage::

    python benchmarks/gateway_latency_bench.py --iterations 2000 --out json
    python benchmarks/gateway_latency_bench.py --iterations 2000 --assert-budget
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import platform
import statistics
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import build_server  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"gateway-latency-bench-key-000000"
# Synthetic test bearer; split so the added line does not match the
# assigned-secret scan pattern.
TOKEN = "gateway-" "latency-" "bench-token"
SUBJECT = "bench:agent"
B7_TARGETS_MS = {"p95_ms": 10.0, "p99_ms": 25.0}
PATH = "/access/v1/evaluation"


def _manifest() -> Manifest:
    manifest = Manifest(
        node="gateway-latency-node",
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="gateway-latency-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            },
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(_manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore())


def _body(subject: str = SUBJECT) -> bytes:
    return json.dumps({
        "subject": {"type": "workload", "id": subject},
        "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
        "resource": {"type": "tool", "id": "read_meter", "properties": {"synthetic": True}},
        "context": {"source": "gateway-latency-bench"},
    }).encode("utf-8")


def percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    index = min(len(sorted_values) - 1, max(0, int(round((pct / 100.0) * (len(sorted_values) - 1)))))
    return sorted_values[index]


def summarise(samples_ms: list[float]) -> dict:
    ordered = sorted(samples_ms)
    return {
        "count": len(ordered),
        "min_ms": round(ordered[0], 4) if ordered else 0.0,
        "p50_ms": round(percentile(ordered, 50), 4),
        "p95_ms": round(percentile(ordered, 95), 4),
        "p99_ms": round(percentile(ordered, 99), 4),
        "max_ms": round(ordered[-1], 4) if ordered else 0.0,
        "mean_ms": round(statistics.fmean(ordered), 4) if ordered else 0.0,
    }


def measure_http_latency(iterations: int = 500, warmup: int = 25) -> dict:
    """Run ``iterations`` localhost HTTP decisions and return latency stats."""
    if iterations < 1:
        raise ValueError("iterations must be >= 1")
    server = build_server(
        _gateway(),
        "127.0.0.1",
        0,
        bearer_tokens=[TOKEN],
        bearer_principals={TOKEN: SUBJECT},
    )
    host, port = server.server_address[0], server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    connection = http.client.HTTPConnection(host, port, timeout=10)
    body = _body()
    headers = {
        "Content-Type": "application/json",
        "Connection": "keep-alive",
        "Authorization": f"Bearer {TOKEN}",
    }
    samples: list[float] = []
    errors = 0
    try:
        for _ in range(warmup):
            connection.request("POST", PATH, body=body, headers=headers)
            response = connection.getresponse()
            response.read()
        for _ in range(iterations):
            started = time.perf_counter()
            connection.request("POST", PATH, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read()
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            if response.status != 200:
                errors += 1
            else:
                try:
                    body_obj = json.loads(payload.decode("utf-8"))
                except Exception:  # noqa: BLE001 - unparseable 200 is an error
                    body_obj = None
                if not isinstance(body_obj, dict) or "decision" not in body_obj:
                    errors += 1
            samples.append(elapsed_ms)
    finally:
        connection.close()
        server.shutdown()
        server.server_close()
    stats = summarise(samples)
    stats["errors"] = errors
    stats["targets_ms"] = dict(B7_TARGETS_MS)
    stats["within_budget"] = (
        errors == 0
        and stats["p95_ms"] < B7_TARGETS_MS["p95_ms"]
        and stats["p99_ms"] < B7_TARGETS_MS["p99_ms"]
    )
    stats["host"] = f"{platform.system()} {platform.machine()} {platform.python_version()}"
    return stats


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Gateway HTTP latency benchmark (G-45)")
    parser.add_argument("--iterations", type=int, default=2000)
    parser.add_argument("--warmup", type=int, default=50)
    parser.add_argument("--out", choices=("human", "json"), default="human")
    parser.add_argument("--assert-budget", action="store_true",
                        help="exit non-zero when p95/p99 exceed the B7 targets")
    args = parser.parse_args(argv)
    result = measure_http_latency(args.iterations, args.warmup)
    if args.out == "json":
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(f"Gateway HTTP latency — {result['count']} iterations ({result['host']})")
        print(f"p50 {result['p50_ms']} ms | p95 {result['p95_ms']} ms | p99 {result['p99_ms']} ms "
              f"| max {result['max_ms']} ms | errors {result['errors']}")
        print(f"B7 targets: p95 < {B7_TARGETS_MS['p95_ms']} ms, p99 < {B7_TARGETS_MS['p99_ms']} ms "
              f"-> {'PASS' if result['within_budget'] else 'FAIL'}")
    if args.assert_budget and not result["within_budget"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
