# Lokahi adversarial fuzz campaign v1 (SANC-306 / SW02)

Two deterministic, seeded mutation fuzzers cover the parser, verifier and gate
surfaces named by the SW02 brief: gate bypass, fail-closed, parser edges,
approval digest binding, and replay/forgery.

## Python campaign — `fuzzer.py`

Targets (weights in parentheses):

| Target | Contract under fuzz |
| --- | --- |
| `canonical` (14) | `canonical` / `canonical_jcs` are deterministic, reject non-JSON numbers, and JCS round-trips |
| `authzen` (12) | `parse_request` returns a well-formed request or raises `AuthZENError` only |
| `authzen_batch` (10) | `batch_entries` returns entries or raises `AuthZENError` only; per-entry errors fail closed |
| `planner` (10) | `parse_plan_request` returns a request or raises `PlannerError` only |
| `manifest` (10) | `Manifest.from_dict` never raises an unexpected error; a mutated manifest never verifies under the original signature |
| `approval` (10) | `Approval.from_dict` never raises an unexpected error; a mutated approval never verifies under the original signature |
| `accept_approvals` (6) | every accepted consent maps to an approval that individually verifies, matches the digest, is unexpired and has a unique nonce |
| `digest` (10) | `compute_action_digest` is deterministic and changes when any semantic action or manifest field changes |
| `ledger` (8) | `Ledger.verify` never raises; a mutated ledger verifies only when it is an unchanged prefix |
| `xacml` (6) | verdict mapping returns one of the four XACML decisions and four Lokahi outcomes |
| `evidence` (2) | `verify_evidence` never raises and never verifies a mutated bundle |
| `scitt` (2) | `verify_statement` never raises and never verifies mutated signed content |
| `verdict_chain` (2) | `verify_chain` never raises and never verifies a mutated chain |
| `policy_bundle` (2) | `verify_policy_bundle` raises only `PolicyBundleError` and never verifies a mutated signed body |
| `policy_cedar` (8) | `parse_cedar_to_ir` never raises and is deterministic; in the robot profile any error is the single fail-closed REFUSE rule and no ALLOW rule survives |
| `policy_rego` (8) | same for `parse_rego_to_ir`; `lint_rego` never raises and returns well-formed `LOK001`-`LOK004` findings |
| `policy_eval` (8) | `evaluate_ir_explain`/`evaluate_ir` never raise, agree on the verdict, never ALLOW past a matched REFUSE rule, a malformed rule or a non-mapping context |
| `vla_wasm` (6) | `default_vla_check` never raises and never ALLOWs a chunk outside the documented shape, finite-value, joint-limit, delta-bound and 100-row contract |
| `gateway` (1) | `intercept` never raises, never allows a tool outside the manifest, never allows non-JSON arguments, and never allows malformed JSON-RPC |

Run from the repository root:

```bash
python conformance/fuzz/v1/fuzzer.py --cases 10000000 --workers 4 --seed 306 --json-out /tmp/fuzz.json
```

The final campaign run for SANC-306 executed **10,000,000 cases** across 4
workers in 139.8 s (71,533 cases/s) with **0 findings** after the hardening
fixes.

The `policy_*` and `vla_wasm` targets added for SANC-528 hold each target to an
independent contract predicate: the robot profile never keeps an ALLOW rule
when the frontend reports an error, evaluation is deterministic and refuses
past a matched REFUSE rule, and the WASM fast path never allows an action
chunk outside the documented bounds. The `vla_wasm` target reports
`UNAVAILABLE` (a valid outcome) when Wasmtime or the built module is absent.

## Rust/WASM campaign — `wasm_fuzzer/`

Drives the six `tools/wasm_preflight/fuzz/fuzz_targets/*.rs` entry points
(`preflight_abi`, `regex_check`, `schema_check`, `manifest_check`,
`arniko_check`, `vla_check`) with a seeded in-process mutator, so millions of
cases run without a nightly toolchain or sanitizer runtime. It is the
cargo-fuzz equivalent for this crate.

```bash
cd conformance/fuzz/v1/wasm_fuzzer
cargo run --release -- --cases 5000000 --threads 4 --seed 306 --json-out /tmp/wasm-fuzz.json
```

The final campaign run for SANC-306 executed **5,000,000 cases** across 4
threads in 21.6 s (231,636 cases/s) with **0 findings** after the fixes. The first run
found a real panic in `manifest_check` (non-ASCII `expires` string sliced by
byte index); the fix and its Rust regression test are in
`tools/wasm_preflight/src/checks/manifest_check.rs`.

The `vla_check` target added for SANC-528 drives `vla_chunk_check` on mutated
action chunks and holds every ALLOW to a separate reference oracle derived from
the contract through typed deserialization (shape, finite values, joint limits,
delta bound, at most 100 rows); an escalation, an ALLOW outside the contract,
or an oracle that rejects the valid seed is a finding. The matching cargo-fuzz
bin is `tools/wasm_preflight/fuzz/fuzz_targets/vla_check.rs`.
