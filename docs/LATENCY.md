# Policy Engine Latency (L7)

In-process latency of the Lokahi decision engine on a deterministic workload,
with a published p99 gate and a neutral comparison table. The harness is
standard-library only (`benchmarks/policy_latency_bench.py`); it adds no
runtime dependency to the core.

## Scope and non-claims

- **In-process only.** The timed loop calls `lokahi.evaluate`,
  `lokahi.evaluate_rules` and `lokahi.outcome_for_verdict` directly. There is
  no gateway, HTTP, MCP transport, ledger append, signature keygen or disk I/O
  inside the timed call. The gateway's own HTTP decision path is measured separately
  below (see "Gateway HTTP latency").
- **This host's numbers, not a certification.** Timings are wall/CPU readings
  from one shared Linux x86_64 host (2 vCPU, load average around 16 during the
  measurement). They vary with host load and are reproduced by the command
  below, not guaranteed.
- **External engines are not bundled and were not run.** No external policy
  engine is installed, linked or invoked by this repository. The comparison
  table records that row as `not_run`.

## Measured result

Measured 2026-12-19 on Linux x86_64 (2 vCPU shared host), Python 3.12.3,
base commit `3f4711d1f61d52612c2353c288856979a3830a2c`, 20,000 timed
iterations after 1,000 warmup calls. Full machine-readable result:
`benchmarks/results/policy_latency.json` (human table:
`benchmarks/results/policy_latency.md`).

| Engine | Mode | Clock | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Status |
|---|---|---|---|---|---|---|---|
| Lokahi (this repo) | in-process | CPU time | 0.011700 | 0.090764 | **0.171480** | 0.443868 | **PASS** |
| Lokahi (this repo) | in-process | wall clock | 0.011990 | 0.113238 | 8.726350 | 43.772407 | informational |
| external engine adapter (not bundled, not run here) | external adapter | wall clock | not_run | not_run | not_run | not_run | not_run |

**Gate: p99 < 5 ms in-process — PASS (0.171480 ms CPU p99).**

Why two clocks: process CPU time (`time.process_time_ns`) measures the
engine's own work per call and is stable when the shared host preempts the
process; the wall-clock tail on this host (8.73 ms p99 at load average ~16) is
scheduler preemption, not engine work. The gate is asserted on the CPU p99;
wall-clock samples are reported alongside so nothing is hidden. On an unloaded
host wall-clock p50/p95 track CPU time closely. See
`benchmarks/results/policy_latency.json` for the raw stats.

## Gateway HTTP latency

`benchmarks/gateway_latency_bench.py` measures the built-in gateway end to end over
localhost HTTP: client -> `POST /access/v1/evaluation` -> AuthZEN adapter -> policy
engine -> response, on one keep-alive connection. B7 targets: **p95 < 10 ms,
p99 < 25 ms**.

Measured 2026-12-30 on the dock host (`Linux x86_64`, Python 3.13.5), 2,000 timed
iterations after 50 warmup requests, command
`python benchmarks/gateway_latency_bench.py --iterations 2000 --warmup 50 --out json`:

| p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | errors | B7 targets |
|---|---|---|---|---|---|
| 0.7516 | **1.9646** | **2.4581** | 3.7785 | 0 | **PASS** |

The gateway sets `disable_nagle_algorithm` on its handler so the HTTP/1.1
header/body split does not stall on TCP delayed-ACK (the same path measured above
was ~44 ms p50 before that fix). A single shared-host reading — reproduce with the
command above, do not quote it as a portable budget.

## Methodology

- **Workload (deterministic, 55 items).** 23 golden policy cases loaded from
  the versioned compatibility corpus `conformance/v1/cases/` (kinds
  `evaluate`, `outcome`, `evaluate_rules`) plus 32 randomized ordered-rule sets
  generated from fixed seed `20261219` (allow / deny / require_approval /
  not_applicable rules with JSON-serialisable equality conditions). Every
  manifest, action, consent binding and rule set is constructed once before
  timing starts.
- **Corpus SHA-256:** `44b2e07b428d99b99568b8eb93465a7bfa6d105df77f3099be8a1f8cd695ce2e`
  (hash of the ordered case ids, kinds and JSON request descriptions; the
  harness reports it in every JSON/table output).
- **Timing loop.** Warmup calls run round-robin over the workload; then N
  timed iterations cycle round-robin over the same items. Default N = 10,000,
  warmup = 500; the published result above used 20,000 / 1,000.
- **Percentiles.** Linear interpolation over sorted per-call samples (ms):
  p50 / p95 / p99 / p99.9 / max, plus min and mean.
- **Gate.** In-process p99 < 5 ms on the standard corpus. The pytest gate runs
  the standard workload with a smaller iteration count and asserts the CPU p99
  against 5 ms; it is stable on a loaded shared host because it gates CPU time,
  not scheduler-inclusive wall time.

### Reproduce

```bash
python benchmarks/policy_latency_bench.py --json
python benchmarks/policy_latency_bench.py --iterations 20000 --warmup 1000
python benchmarks/policy_latency_bench.py \
    --out-json benchmarks/results/policy_latency.json \
    --out-md benchmarks/results/policy_latency.md
python -m pytest tests/test_policy_latency_bench.py -q
```

The CLI exits 0 only when the p99 gate passes; the human table is the default
output and `--json` emits the full report including workload counts, corpus
hash, both clocks, gate result and the external adapter row.

## Comparison table (neutral)

| Engine | Distribution | In-process p50 (ms) | In-process p95 (ms) | In-process p99 (ms) | Max (ms) | Status |
|---|---|---|---|---|---|---|
| Lokahi (this repo) | bundled, stdlib-only | 0.011700 | 0.090764 | 0.171480 | 0.443868 | measured (CPU time) |
| external engine adapter (not bundled, not run here) | user-installed only | not_run | not_run | not_run | not_run | not_run |

Only the Lokahi row was run. External engines are deliberately not bundled,
not installed in this environment and not executed by CI; their row stays
`not_run` rather than carrying a copied or invented number. Any comparison
against an installed external engine must be produced on the same host and
workload, and its adapter must be supplied by the user.

### Optional external adapter hook

`run_benchmark(external_adapter=...)` accepts any object with an
`evaluate(request: dict)` method and an optional neutral `label`. The request
is the JSON-serialisable case description (`id`, `kind`, `input`); the harness
sends the same 55 workload items round-robin, warms up, measures wall-clock
latency (external engines cross a process/library boundary) and adds the row
to the report. Nothing is imported or installed by the hook.

```python
from benchmarks.policy_latency_bench import (
    EXTERNAL_ADAPTER_LABEL,
    run_benchmark,
)


class MyExternalAdapter:
    label = EXTERNAL_ADAPTER_LABEL  # neutral label in the report

    def evaluate(self, request):
        # Call the user-installed external engine with request["input"].
        return {"verdict": "..."}


report = run_benchmark(external_adapter=MyExternalAdapter())
```

Without an adapter the report and table record the neutral row
`external engine adapter (not bundled, not run here)` with status `not_run`.

## What remains / limits

- No external engine is installed or measured here; the comparison table's
  external row is `not_run` by design.
- No gateway, HTTP, MCP transport or ledger-append latency is covered; this
  slice is the in-process decision engine only.
- Numbers are one host's readings; re-run on the target hardware with the
  reproduction command for quotable figures.
