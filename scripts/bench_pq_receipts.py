#!/usr/bin/env python3
"""Real microsecond benchmark: Ed25519 vs hybrid Ed25519 + ML-DSA receipts.

Measures, on the machine that runs it, the wall-clock cost of one full
``sign_pq_receipt`` and one full ``verify_pq_receipt`` (envelope validation,
BLAKE3 digest, Ed25519 and, for hybrid algs, the real FIPS 204 ML-DSA backend)
plus the JSON receipt size overhead. No mocks: every timed call signs and
verifies a real receipt, and a failed verification aborts the run.

    python scripts/bench_pq_receipts.py --iters 500 --json-out pq-bench.json
"""

from __future__ import annotations

import argparse
import json
import math
import platform
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

from witness.ledger import pq_receipts as pq  # noqa: E402
from witness.ledger.receipts import ReceiptError  # noqa: E402

# Test-only fixed Ed25519 seed (RFC 8032 vector 1); ML-DSA keys are fresh.
SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"


def _percentiles(samples_ns: list[int]) -> dict:
    ordered = sorted(samples_ns)

    def pct(p: float) -> float:
        index = max(0, min(len(ordered) - 1, math.ceil(p / 100.0 * len(ordered)) - 1))
        return round(ordered[index] / 1000.0, 2)

    return {
        "p50_us": pct(50),
        "p95_us": pct(95),
        "p99_us": pct(99),
        "mean_us": round(sum(ordered) / len(ordered) / 1000.0, 2),
        "min_us": round(ordered[0] / 1000.0, 2),
        "max_us": round(ordered[-1] / 1000.0, 2),
    }


def bench_alg(alg: str, iters: int, warmup: int) -> dict:
    keygen_ns = []
    keypair = None
    for _ in range(max(1, warmup // 4)):
        started = time.perf_counter_ns()
        keypair = pq.generate_keypair(alg, ed25519_private_hex=SEED)
        keygen_ns.append(time.perf_counter_ns() - started)
    assert keypair is not None
    unsigned = {
        "schema": "hetu-receipt/1",
        "receipt_id": "urn:uuid:3c9e4b4a-6f43-4f36-9a4f-2b2b2c0a7d11",
        "issuer": keypair.ed25519_public,
        "issued_at": 1700000000,
        "body": {"tool": "deploy_prod", "principal": "agent:ops-7", "decision": "allow", "sequence": 41},
    }
    require_pq = alg != pq.CLASSICAL_ALG
    signed = pq.sign_pq_receipt(unsigned, keypair)
    for _ in range(warmup):
        signed = pq.sign_pq_receipt(unsigned, keypair)
        result = pq.verify_pq_receipt(signed, require_pq=require_pq, min_alg=alg)
        if not result.ok:
            raise SystemExit("bench: verification failed during warmup: %s" % result.as_dict())
    sign_ns: list[int] = []
    verify_ns: list[int] = []
    for _ in range(iters):
        started = time.perf_counter_ns()
        signed = pq.sign_pq_receipt(unsigned, keypair)
        sign_ns.append(time.perf_counter_ns() - started)
        started = time.perf_counter_ns()
        result = pq.verify_pq_receipt(
            signed,
            ed25519_public_key_hex=keypair.ed25519_public,
            pq_public_key_hex=keypair.pq_public,
            require_pq=require_pq,
            min_alg=alg,
        )
        verify_ns.append(time.perf_counter_ns() - started)
        if not result.ok:
            raise SystemExit("bench: verification failed: %s" % result.as_dict())
    receipt_json = json.dumps(signed, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signature = signed["signature"]
    return {
        "alg": alg,
        "backend": pq.pq_backend(alg)[0] if alg != pq.CLASSICAL_ALG else "cryptography",
        "iters": iters,
        "sign": _percentiles(sign_ns),
        "verify": _percentiles(verify_ns),
        "keygen": _percentiles(keygen_ns),
        "bytes": {
            "receipt_json": len(receipt_json),
            "signature_json": len(json.dumps(signature, separators=(",", ":"), sort_keys=True)),
            "pq_sig_bytes": len(signature.get("pq_sig", "")) // 2,
            "pq_pubkey_bytes": len(signature.get("pq_pubkey", "")) // 2,
        },
    }


def _markdown(rows: list[dict], meta: dict) -> str:
    lines = [
        "# Hybrid Ed25519 + ML-DSA receipt benchmark",
        "",
        "Host: `%s` (%d CPUs, Python %s); backend: `%s`; iters: %d"
        % (meta["host"], meta["cpus"], meta["python"], meta["backend"], meta["iters"]),
        "",
        "| Algorithm | Sign p50 (us) | Sign p95 (us) | Sign p99 (us) | Verify p50 (us) | Verify p95 (us) | Verify p99 (us) | Receipt (bytes) | Signature (bytes) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            "| `%s` | %.2f | %.2f | %.2f | %.2f | %.2f | %.2f | %d | %d |"
            % (
                row["alg"],
                row["sign"]["p50_us"],
                row["sign"]["p95_us"],
                row["sign"]["p99_us"],
                row["verify"]["p50_us"],
                row["verify"]["p95_us"],
                row["verify"]["p99_us"],
                row["bytes"]["receipt_json"],
                row["bytes"]["signature_json"],
            )
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Ed25519 vs hybrid ML-DSA receipts")
    parser.add_argument("--iters", type=int, default=200)
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--algs", default=",".join(pq.ALGORITHMS))
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)
    if args.iters < 1 or args.warmup < 0:
        parser.error("--iters must be >= 1 and --warmup >= 0")
    algs = [alg.strip() for alg in args.algs.split(",") if alg.strip()]
    rows, backend = [], "cryptography"
    try:
        for alg in algs:
            row = bench_alg(alg, args.iters, args.warmup)
            rows.append(row)
            if row["backend"] != "cryptography":
                backend = row["backend"]
    except ReceiptError as exc:
        print("bench: %s" % exc, file=sys.stderr)
        return 2
    meta = {
        "host": platform.machine() + "/" + platform.system(),
        "cpus": __import__("os").cpu_count(),
        "python": platform.python_version(),
        "backend": backend,
        "iters": args.iters,
    }
    payload = {"meta": meta, "results": rows}
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(_markdown(rows, meta))
    return 0


if __name__ == "__main__":
    sys.exit(main())
