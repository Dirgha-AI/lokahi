# Lokahi Policy Engine Latency — lokahi-policy-latency/1 (bench 1.0.0)

- **Date:** 2026-12-19 (generated 2026-12-19T20:34:29Z)
- **Commit:** `3f4711d1f61d52612c2353c288856979a3830a2c`
- **Python:** 3.12.3 (Linux x86_64)
- **Workload:** 23 golden policy cases + 32 deterministic randomized rule sets (55 items); 20000 iterations, 1000 warmup
- **Corpus SHA-256:** `44b2e07b428d99b99568b8eb93465a7bfa6d105df77f3099be8a1f8cd695ce2e`
- **Method:** In-process timing of direct decision-engine calls over a deterministic workload: golden policy cases from conformance/v1/cases plus seeded randomized rule sets. Manifests, actions, consent bindings and rule sets are built before timing; no gateway, network or disk I/O is inside the timed loop. The p99 gate uses process CPU time per call (stable on a shared host); wall-clock samples are reported alongside and include scheduler preemption.
- **Reproduce:** `python benchmarks/policy_latency_bench.py --json`

| Engine | Mode | Clock | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) | Status |
|---|---|---|---|---|---|---|---|
| Lokahi (this repo) | in-process | CPU time | 0.011700 | 0.090764 | 0.171480 | 0.443868 | PASS |
| Lokahi (this repo) | in-process | wall clock | 0.011990 | 0.113238 | 8.726350 | 43.772407 | informational |
| external engine adapter (not bundled, not run here) | external adapter | wall clock | not_run | not_run | not_run | not_run | not_run |

**Gate: CPU p99 = 0.171480 ms vs 5.000 ms in-process — PASS** (wall-clock p99 on this host: 8.726350 ms, informational).
