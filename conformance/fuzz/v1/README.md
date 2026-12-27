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
| `gateway` (1) | `intercept` never raises, never allows a tool outside the manifest, never allows non-JSON arguments, and never allows malformed JSON-RPC |

Run from the repository root:

```bash
python conformance/fuzz/v1/fuzzer.py --cases 10000000 --workers 4 --seed 306 --json-out /tmp/fuzz.json
```

The final campaign run for SANC-306 executed **10,000,000 cases** across 4
workers in 139.8 s (71,533 cases/s) with **0 findings** after the hardening
fixes.

## Rust/WASM campaign — `wasm_fuzzer/`

Drives the five `tools/wasm_preflight/fuzz/fuzz_targets/*.rs` entry points
(`preflight_abi`, `regex_check`, `schema_check`, `manifest_check`,
`arniko_check`) with a seeded in-process mutator, so millions of cases run
without a nightly toolchain or sanitizer runtime. It is the cargo-fuzz
equivalent for this crate.

```bash
cd conformance/fuzz/v1/wasm_fuzzer
cargo run --release -- --cases 5000000 --threads 4 --seed 306 --json-out /tmp/wasm-fuzz.json
```

The final campaign run for SANC-306 executed **5,000,000 cases** across 4
threads in 21.6 s (231,636 cases/s) with **0 findings** after the fixes. The first run
found a real panic in `manifest_check` (non-ASCII `expires` string sliced by
byte index); the fix and its Rust regression test are in
`tools/wasm_preflight/src/checks/manifest_check.rs`.
