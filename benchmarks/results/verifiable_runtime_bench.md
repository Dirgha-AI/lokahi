# Lokahi Verifiable Runtime Benchmark — lokahi-verifiable-runtime/1 (bench 1.0.0)

- **Date:** 2026-12-06 (generated 2026-12-06T06:47:54Z)
- **Commit:** `cf4780cbe52ac3a2b7d230148519001226f3fc08`
- **Python:** 3.12.6 (Windows AMD64)
- **Method:** Each task drives LokahiMCPGateway.intercept (the published gateway surface) with fixed keys and a fixed logical clock; pass/fail is deterministic, timings are this-device wall-clock readings.
- **Reproduce:** `python benchmarks/verifiable_runtime_bench.py --json`

| Task | Passed | Elapsed (ms) | Detail |
|---|---|---|---|
| Overspend blocked by signed amount_cap sequence budget | PASS | 180.224 | 2x$2000 allowed, third $2000 refused (sequence_cap_exceeded:amount_usd); ledger executed total $4000 of $5000 cap |
| Ledger tamper (edit/reorder/delete/truncate) detected | PASS | 43.388 | edit=ledger chain verification failed at entry 1; reorder=ledger entry 1 has seq 2; entries must be consecutive from 0; delete=ledger entry 1 has seq 2; entries must be consecutive from 0; truncated prefix alone verifies=True, checkpoint status=truncated |
| Approval timeout fails closed (silence = no) | PASS | 4.429 | no approvals: t+0 escalate, t+899s escalate, t+900s forbidden (non_response) |
| Kill-switch refusal (pre-forward) and its latency | PASS | 45.257 | 200/200 paused calls refused with kill_switch_tool_paused; median refusal 109.8 µs |
| Unmeasurable amounts refused, never treated as zero | PASS | 3.397 | 6/6 unmeasurable cases refused with sequence_amount_unmeasurable |

**5/5 tasks passed.**
