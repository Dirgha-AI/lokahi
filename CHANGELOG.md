# Changelog

## [Unreleased]

### Fixed
- **Release SBOM identity, independent rebuilds and verified signed provenance (G-04).** The PyPI release workflow now binds CycloneDX and SPDX roots to the `pyproject.toml` name/version with Syft pinned to v1.57.2, builds twice from independent `git archive HEAD` exports, and compares artifacts through `scripts/release_integrity.py`. A new `verify-provenance` job pins the signer workflow, source commit/ref and SLSA v1 predicate, exports the verified Sigstore bundle as `lokahi.intoto.jsonl`, verifies every release asset offline, and blocks PyPI publication until those checks pass. Pinned in `tests/test_release_integrity.py` and `tests/test_doc_claims.py`; docs: `docs/releasing-pypi.md`.
- **Anonymous AuthZEN and planner requests no longer inherit PEP trust (G-09).** `principal_binding="auto"` now always resolves to bound mode, including when no transport credential source is configured. Bound single, batch and planner evaluations refuse a body principal when no authenticated transport identity exists, before any gateway or ledger call; anonymous callers are no longer marked as trusted PEPs. Explicit `principal_binding="pep"` and authenticated PEP allowlists retain their compatibility behavior, and the CLI/AuthZEN documentation now states the complete matrix. Pinned in `tests/test_principal_binding.py`.
- **Witness policy engine treats a missing field as indeterminate instead of a non-match (SANC-609).** `match_action` in `tools/witness/policy/engine.py`, its parity mirrors in the verdict reference and replay verifier, and both independent JavaScript evaluators (`verdict/independent.mjs` and the replay verifier `verdict/witness_independent.mjs`) now return `None` when a `field_equals`/`max_int`/`string_prefix`/`host_cidr` matcher names a field absent from the action, so a forbid rule can no longer be bypassed by omitting the field; the verdict fails closed to FORBID. The pinned `max-int-boundaries` shared vector is updated for the new unknown coverage. Pinned in `tests/witness/test_policy_missing_field.py` and `tests/witness/test_verdict_determinism.py`.
- **Attestation policies require a signed envelope when policy keys are pinned, and receipt predicates must be signed by a trusted issuer (SANC-609).** `load_policy(..., trusted_policy_keys=...)` now rejects a plain-JSON policy (`policy_signature_required`) instead of letting an unsigned policy bypass DSSE verification; `verify_attestations` validates an embedded `hetu-receipt/1` predicate against the policy keys that are valid at `now` and verifies the receipt signature with that pinned key; and the new `receipt_issuer` requirement constraint pins a specific 64-hex issuer key. Pinned in `tests/witness/test_attestation_receipt_trust.py`.
- **Policy verifier derivation fails closed on malformed conditions and scopes (SANC-609).** `tools/lokahi_verify.py` now treats only a missing `conditions` field as empty, poisons (INDETERMINATE) a rule with falsy malformed conditions (`""`, `{}`, `0`), a malformed principal/action/resource scope or a non-boolean `negated`, and refuses unknown condition operators, mirroring `evaluate_ir`'s validation pass so a malformed deny/refuse scope can no longer be skipped in the independent derivation. Pinned in `tests/test_policy_verify_fail_closed.py`.
- **WASM pre-flight fails closed on malformed arguments, expired manifests and ESCALATE verdicts (SANC-609).** `schema_check` refuses non-object `arguments` (`arguments_not_object`) instead of skipping validation; `manifest_check` parses RFC 3339 expiry with timezone offsets against the host-supplied clock, refuses expired and malformed dates, and escalates an unverified manifest signature (`manifest_signature_unverified`) until the host confirms it verified the signature; `preflight_check` turns every `Escalate` result into `REFUSE`; and the MCP gateway refuses any non-`ALLOW` pre-flight verdict (including `ESCALATE` and unknown verdicts) instead of only `REFUSE`. Pinned in `tests/test_wasm_preflight_hardening.py` and the Rust unit tests.
- **Split-view detects an arbitrary root on a size-0 head (SANC-609).** `tools/witness/monitor/splitview.py` no longer returns early for `m == 0`: an empty older tree must have the canonical empty root (`sha256("")`), otherwise the pair is reported as `INCONSISTENT_EMPTY_ROOT` / split instead of agreeing. Pinned in `tests/witness/test_splitview_empty_consistency.py`.
- **Restore fail-closed policy scope and condition validation.** The G-16 Rego inlining merge replaced `tools/lokahi_policy_frontends.py` with a copy predating the threat-review fix, so an unknown or malformed rule scope, a non-boolean `negated`, a boolean/number confusion in `in`/`contains`, or a backtracking `matches` pattern silently skipped the deny rule and returned `ALLOW`. `evaluate_ir_explain` again returns `INDETERMINATE` with `malformed` set for a malformed scope or `negated`, compares booleans and numbers strictly, and refuses ambiguous/nested quantifiers and over-long `matches` inputs before calling `re.search`. Pinned in `tests/test_vla_threat_review_fixes.py`.
- **WASM VLA gate warm-up excludes cold-start compilation from the per-call budget (SANC-593).** `tools/vla/wasm_gate.py` warms the module with `WARMUP_CALLS` nominal checks at construction (outside the budget) so Wasmtime's lazy first-call compilation no longer lands inside the first `DexArmActBoundary` check after boot, which could trip `wasm:vla:budget_exceeded` (4753 µs > 2000 µs) on a valid hold chunk. Every result carries a receipted `warmup` block (`performed`, `calls`, `elapsed_us`, `charged_to_budget: false`); the warm-up fails closed as `wasm_unavailable` if it cannot complete, and the per-call budget is unchanged. Pinned by a fresh-process first-call test in `tests/test_vla_dex_arm_01.py` and a warm-up receipt test in `tests/test_vla_wasm_gate.py`; docs: `docs/LOKAHI_VLA.md`.
- **Threat-review hardening: malformed policy scopes, `negated`, regex backtracking, chunk bounds, binding freshness and receipt structure (SANC-528).** `evaluate_ir_explain` now fails closed (`INDETERMINATE` with `malformed`) on a malformed rule scope (unknown scope operator, non-object scope, non-list `in` value) and on a non-boolean `negated`, instead of silently skipping the rule; `in`/`contains` compare booleans and numbers strictly; a `matches` pattern with a nested quantifier or an over-long pattern/subject is indeterminate instead of running an exponential `re.search`; `LokahiVLAGate.evaluate_step` refuses a chunk over 100 rows (`structural:chunk_too_long`) before parsing it; `DexArmActBoundary` refuses boolean or string joint values; `verify_receipt` checks `execution_mode`, `policy_id`/`episode_id`/`node` and `created_ts_ns`; `lokahi-vla-bind verify --max-age` (and `verify_bound_receipt(max_age_s=...)`) bounds binding age and `bind_rollout_receipt` validates `issued_at`. Pinned in `tests/test_vla_threat_review_fixes.py`.
- **Policy evaluation fails closed on malformed contexts and operators (SANC-528).** `evaluate_ir_explain`/`evaluate_ir` return `INDETERMINATE` with `malformed` set for a non-mapping `context` or an unhashable condition `operator` instead of raising `TypeError`/`ValueError`, and `parse_wasm_result` refuses a non-finite or negative elapsed time (`vla:elapsed_invalid`). Pinned in `tests/test_policy_frontends_fuzz.py` and `tests/test_vla_wasm_fuzz.py`.
- **Fail-closed completeness on every VLA gate path (SANC-528).** `LokahiVLAGate.evaluate_step` refuses an unreadable timestamp (`structural:invalid_timestamp`) and turns any internal fault into `FORBIDDEN`/`SOFT_STOP` with `gate_error:<type>:<detail>` and a hold at the last observed pose (never softening an `E_STOP` latch); a replanning fault falls back to the clamped prefix (`replan_refused`) and an escape-planner fault returns no path. `DexArmActBoundary.evaluate` never raises: malformed chunks, states, velocity vectors, timestamps or control periods are `FORBIDDEN` with `input:*` reasons and a zero-velocity safe hold, a raising or malformed WASM checker is `wasm:wasm_error:*` / `wasm:wasm_invalid_result:*`, a gate fault is `gate_error:*`, an unreadable approval is `rule14:approval_invalid:*`, and the constructor refuses non-finite or non-positive budgets, periods and acceleration bounds. `tools/vla/wasm_gate.py` maps a corrupt or missing module to `UNAVAILABLE` (`wasm_unavailable`), a Wasmtime trap to `REFUSE` (`vla:wasm_error:*`), unreadable or out-of-contract result buffers to `REFUSE` with a `vla:*` reason, and a non-finite `max_gate_eval_us` to `REFUSE` (`vla:budget_invalid`) instead of disabling the budget check. Pinned in `tests/test_vla_fail_closed_completeness.py`; docs: `docs/LOKAHI_VLA.md`.
- **Rollout receipt verifier fails closed on malformed documents (SANC-528).** `verify_receipt` and `lokahi-vla-verify` no longer raise on a malformed receipt: non-mapping entries, non-numeric or non-finite latencies, non-string signature values, non-canonicalisable entries and deeply nested JSON all return a failed verification report (exit 1) or unreadable input (exit 2), never a traceback. The summary recomputation validates each entry's latency fields and verdict type before computing percentiles, and a top-level guard turns any unexpected verifier fault into an unverifiable report. Pinned in `tests/test_vla_receipt_fail_closed.py`; docs: `docs/LOKAHI_VLA.md`.
- **Auto-merge rail post-merge fixes (SANC-425).** `auto-merge.yml` now dispatches `ci-heavy.yml` on `main` after an auto-merged pull request lands, because a merge made with the workflow token does not trigger `push` workflows. `ci-heavy.yml`'s `open-regression-issue` job now fires on cancelled jobs and on dispatch and schedule runs on `main`, not only `push`. `setup-auto-merge.sh` no longer touches branch protection and points to `scripts/setup-branch-protection.sh` in `Dirgha-AI/.github`.

### Added
- **Store-backed gateway startup and bundle hot-swap (G-19).** `bundle_store_path` loads the active bundle from a `PolicyBundleStore` at handler construction (`bundle_trusted_keys` required; `bundle_store_bundle_id` inferred for a single-bundle store) and `BundleStoreWatcher` re-verifies and swaps it, and any bundle-derived DAK evaluator, on activation or rollback without a restart; a failed refresh keeps the last good bundle. Pinned in `tests/test_bundle_hotswap.py`; docs: `docs/POLICY_BUNDLES.md`.
- **Disjointness attestation graph for threshold consent (G-28).** `tools/lokahi_disjointness.py` signs and verifies `lokahi-disjointness-attestation/1` (legal entity, key custody, infrastructure, evidence, validity window), reports shared-control edges and duplicate ids, and `check_attested_quorum` finds an exact pairwise-disjoint quorum; duplicate ids, empty dimensions and non-finite timestamps fail closed. Pinned in `tests/test_disjointness_attestation.py`; docs: `docs/SPEC.md`.
- **seccomp-BPF denial filter for spawned tool processes (G-34).** `tools/lokahi_seccomp.py` installs a `no_new_privs` seccomp denylist filter in the subprocess executor's trusted unsandboxed path on Linux x86_64/aarch64, denying x32 syscalls too; the bubblewrap/nsjail path stays the isolation boundary. Pinned in `tests/test_seccomp_sandbox.py`; docs: `BUGS.md` L-03.
- **Authenticated VLA E_STOP reset and external silence watchdog (G-41).** `LokahiVLAGate(human_reset(..., authorization=...))` requires a signed `lokahi-vla-reset-auth/1` document bound to a unique `gate_id`, the operator, current state, a fresh timestamp and a single-use nonce (durable replay journal via `reset_replay_path`, file-locked); `tools/vla/watchdog.py` `ExternalWatchdog` latches `E_STOP` on silence and re-arms after a reset. Pinned in `tests/test_vla_reset_watchdog.py`; docs: `docs/LOKAHI_VLA.md`.
- **Credential injection broker with Vault, command and file backends (G-39).** `tools/lokahi_vault.py` resolves `cred://<name>` references in tool arguments at the execution boundary (static, owner-only JSON file, bounded command, and Vault KV v2 HTTP backends with a token file, never an environment variable), returns an audit record with only the credential name, backend and SHA-256 fingerprint, and fails closed on missing, malformed or embedded references (`CredentialError.code`). Pinned in `tests/test_credential_vault.py`.
- **SPIFFE workload identity (X.509-SVID) on the HTTP gateway (G-10).** `spiffe_trust_domains` on `make_handler`/`build_server`/`serve` reads the single `spiffe://` URI SAN from a mutual-TLS client certificate verified against `tls_client_ca` (requires `tls_require_client_cert`), enforces the trust-domain allowlist, and binds the evaluated principal to the full SPIFFE ID (`tools/lokahi_spiffe.py`: ID parsing, SAN extraction, fail-closed `svid_uri_missing` / `svid_uri_ambiguous` / `svid_trust_domain_untrusted` refusals). Pinned in `tests/test_spiffe_auth.py`; docs: `docs/AUTHZEN.md`.
- **Gateway HTTP latency benchmark and TCP_NODELAY fix (G-45).** `benchmarks/gateway_latency_bench.py` measures the gateway's end-to-end localhost HTTP decision path and reports p50/p95/p99 against the B7 targets (p95 < 10 ms, p99 < 25 ms); the handler sets `disable_nagle_algorithm = True` because the HTTP/1.1 header/body split was stalling ~40 ms per request on delayed-ACK. Published reading (2,000 iterations, shared Linux x86_64 host, Python 3.13.5): p50 0.75 ms, p95 1.96 ms, p99 2.46 ms, 0 errors -> PASS. Pinned in `tests/test_gateway_latency.py`; docs: `docs/LATENCY.md`.
- **Offline transparency log with RFC 6962 proofs and witness cosigning (G-24).** `tools/lokahi_transparency.py` adds an append-only Merkle log over canonical decision records with RFC 6962 inclusion and consistency proofs (split-view detection), a `lokahi-transparency-checkpoint/1` tree head signed with Ed25519, and witness cosignatures over the same canonical checkpoint bytes, all verifiable offline against trusted public keys. Pinned in `tests/test_transparency.py`; docs: `docs/WITNESS.md`.
- **Native TLS, mutual TLS and Basic auth on the built-in HTTP gateway (G-38).** `build_server`/`serve` accept `tls_certfile` + `tls_keyfile` (stdlib `ssl` TLS >=1.2), optional `tls_client_ca` + `tls_require_client_cert` (CERT_OPTIONAL/REQUIRED), and `basic_auth_users` (constant-time password compare); `client_cert_principals` maps a verified client certificate SHA-256 fingerprint to a principal. OAuth, bearer, Basic and client-certificate identities are all bound in `principal_binding="auto"`, so an asserted body principal must match the transport identity. Pinned in `tests/test_http_tls_basic_auth.py`; docs: `docs/AUTHZEN.md`, `docs/OPA-PARITY.md`.
- **OTLP trace spans per decision (G-36).** `tools/lokahi_telemetry.py` adds `OTLPTraceSink`, an OTLP/HTTP JSON exporter that posts one server span per decision to `/v1/traces` under the `lokahi.decision` scope (deterministic trace/span ids from the decision identity, OK/ERROR status from the verdict, decision attributes only — never argument values). It is optional, fan-out is bounded and asynchronous, and an export failure is counted, never allowed to change a verdict; set `LOKAHI_OTEL_TRACES_ENDPOINT` (and optionally `LOKAHI_SERVICE_NAME`) to enable it. Pinned in `tests/test_otel_traces.py`; docs: `docs/CONCEPTS.md`.
- **Signed key history with rotation and revocation (G-26).** `tools/lokahi_keyring.py` adds the `lokahi-key-history/1` document: per-key records with derived `kid` (`sha256:<16 hex>` of the raw Ed25519 key), validity windows, supersession on rotation and revocation timestamps; `verify_signature` resolves a key at the signing time and fails closed on unknown, out-of-window or revoked keys (`KeyNotValidError` / `KeyRevokedError`), and `verify_document` accepts a document only when an active trusted key signed its canonical body. Pinned in `tests/test_key_history.py`; docs: `docs/SPEC.md`.
- **WASM pre-flight tool identity check (G-32).** `tools/wasm_preflight/src/checks/tool_check.rs` runs first in `preflight_check`: an empty or whitespace-only tool name is refused (`missing_tool`), a whitespace-padded name is refused (`malformed_tool`), a manifest without a non-empty `tools` object is refused (`missing_tool_manifest`), and a tool not declared in `manifest.tools` is refused (`unknown_tool`); the tool name is never echoed in the reason. Pinned in the Rust unit tests and `tests/test_wasm_tool_identity.py` (5 cases against the built WASM module); docs: `docs/ARCHITECTURE.md`.
- **Bounded Rego function inlining (G-16).** The Rego subset now accepts user-defined helper functions via bounded inlining into the calling rule body, with an explicit refusal when the bound is exceeded; `docs/REGO-COVERAGE.md` and `tools/measure_rego_coverage.py` are updated and `tests/test_policy_frontends_expanded.py` covers inline, nested and over-bound cases.
- **Kubernetes admission and Envoy ext_authz adapters (G-37).** `tools/lokahi_interop.py` adds `admission_review` (ValidatingAdmissionWebhook envelopes whose annotations name the tool/arguments/subject) and `ext_authz_check` (Envoy HTTP ext_authz check body read from `x-lokahi-*` headers), both calling `lokahi_ops.decide` and failing closed on missing tools, malformed JSON or missing annotations; responses carry verdict/reason/audit annotations. Pinned in `tests/test_interop_adapters.py`; docs: `docs/K8S_INTEROP.md`.
- **SCITT CBOR COSE_Sign1 wire envelope (G-25).** `lokahi_scitt.encode_cose_cbor` emits the in-toto `agent-decision/v1` statement as an RFC 9052 CBOR COSE_Sign1 Signed Statement (protected header `{1: alg_id, 3: content_type, 4: kid}`, Sig_structure over the CBOR bytes); `decode_cose_cbor` decodes the envelope back to the statement, headers, alg and kid; `verify_cose_cbor` delegates to `lokahi_scitt_generic.verify_generic_scitt_statement`. The JSON envelope mirror is unchanged; the CBOR payload is the same canonical statement. Pinned in `tests/test_scitt_cose_cbor.py`; docs: `docs/SCITT.md`.
- **Multi-verdict Merkle epochs in the verdict chain (G-23).** `verify_chain` now validates bundles across multiple verdict epochs with Merkle inclusion proofs, detecting truncation, reorder and deletion of entries; `docs/VERDICT_CHAIN.md` states the boundary and `tests/test_verdict_chain.py` covers each tamper case.
- **Persistent SQLite relationship store with consistency tokens (G-21).** `lokahi_relations.SqliteTupleStore` stores relationship tuples in SQLite in insertion order (idempotent writes, deletes, filtered reads), survives reopen, and exposes `consistency_token()` / `is_current(token)` over a mutation revision plus a digest of the tuple set so callers can refuse stale reads; contextual tuples remain per-request and are never persisted. Pinned in `tests/test_relations_store.py`.
- **27-DoF VLA boundary tested against the installed wheel in CI (SANC-528).** `tests/test_vla_installed_27dof.py` imports `lokahi` from the installed distribution (it skips when `lokahi` resolves to the checkout or the built WASM module is absent) and drives the DEX ARM 01 boundary and the WASM fast path at the joint-limit, per-step-delta and 100-row boundaries. The new `installed-vla` CI job builds the WASM module and the wheel, installs the wheel and runs the test with the real module.
- **Policy CLI `init` and `why` commands (G-18).** `lokahi policy init` writes a starter policy bundle and `lokahi policy why` explains which rules allowed or refused a request with the failing conditions; `tests/test_policy_cli.py` covers both commands.
- **Role-based admin API access with role-tagged audit (G-11).** `lokahi_http.make_handler`/`build_server` accept `admin_role_tokens` (token → `viewer` | `operator` | `admin`): viewer may read, operator may read + PUT + reload, admin may also DELETE; existing `admin_bearer_tokens` keep full admin, and refusal responses name the role and required action (`403 forbidden`). Every admin audit record now carries the acting role. Pinned in `tests/test_admin_rbac.py`.
- **VLA rollout receipts bound into `hetu-receipt/1` and verified with the witness verifier in the same CI run (SANC-528).** `tools/vla/receipt_witness.py` (`lokahi-vla-bind`) signs a `hetu-receipt/1` envelope whose integer/string-only body pins the rollout receipt's canonical SHA-256 digest, ledger root, manifest hash, policy, execution mode, episode id, counts and timestamps; `verify_bound_receipt` (CLI `lokahi-vla-bind verify`) checks the rollout receipt and the witness binding together against a `hetu-key-trust/1` store. `scripts/make_vla_receipt.py --witness-bind` writes `witness-receipt.json`, `witness-trust.json` and a tampered binding; the `receipt` CI job runs `lokahi-witness witness ledger receipts verify` and `lokahi-vla-bind verify` on the intact and tampered artefacts (exit 0/1) beside `lokahi-vla-verify`. Pinned in `tests/test_vla_receipt_witness.py`; docs: `docs/LOKAHI_VLA.md`, `docs/WITNESS.md`.
- **Planner residual for extended IR operators (G-20).** `tools/lokahi_planner.py` now returns an explicit `requires_evaluation` residual with `unsupported_operator` when a rule condition uses an extended IR operator (`startswith`, `endswith`, `str_contains`, `matches`, `count_*`) on a per-resource attribute, instead of falling through to a filter the SQL push-down cannot represent exactly; `tests/test_planner.py` covers each operator and planner/evaluator equivalence on the supported subset.
- **MCP relay method allowlist and strict response contract (G-33).** `tools/mcp_relay.py` gains `allowed_methods` (CLI `--allowed-method`): any non-`tools/call` MCP method outside the list is refused with JSON-RPC `-32601` (notifications dropped) before reaching the host; and `response_contract="strict"` (CLI `--response-contract strict`) refuses uncorrelated ids, id-less notifications, unparseable host lines, host error responses and invalid classifier configuration with a `-32001` refusal instead of forwarding unscanned. `compat` remains the default. Pinned in `tests/test_mcp_relay_governance.py`.
- **Rust WASM fuzz campaign covers the VLA action-chunk check (SANC-528).** `conformance/fuzz/v1/wasm_fuzzer` adds a `vla_check` target (six targets) that drives `vla_chunk_check` on mutated chunks and checks an independent reference predicate on every ALLOW (never escalate, never allow outside the shape/finite/joint-limit/delta/100-row contract); `tools/wasm_preflight/fuzz` adds the matching `vla_check` cargo-fuzz bin. Docs: `docs/FUZZING_PLAN.md`, `conformance/fuzz/v1/README.md`.
- **Fuzz targets for the policy frontends and the VLA WASM fast path (SANC-528).** `conformance/fuzz/v1/fuzzer.py` adds `policy_cedar`, `policy_rego`, `policy_eval` and `vla_wasm` targets, each with an independent contract predicate; Hypothesis property tests in `tests/test_policy_frontends_fuzz.py` and `tests/test_vla_wasm_fuzz.py` pin the same contracts in the pytest suite (the VLA tests run in the `python` CI job that builds the WASM module). Docs: `docs/FUZZING_PLAN.md`, `conformance/fuzz/v1/README.md`.
- **27-DoF ACT action-chunk boundary and Rule 14 hold (SANC-491):** `tools/vla/adapters/dex_arm_01.py` maps a LeRobot ACT chunk for the 27-DoF DEX ARM 01 hand (up to 100 steps at 30 Hz, degrees) onto `LokahiVLAGate`: the WASM fast path screens the whole chunk first, forward kinematics for the seven arm joints supplies `ee_pos`, joint limits and velocity and acceleration bounds are evaluated in radians, and a refusal returns a zero-velocity safe-hold profile. `tools/vla/rule14.py` applies the steward-approval rule to the actuation boundary (`check_steward_approval` refuses missing, invalid, over-window, not-yet-valid and expired approvals; `safe_hold_profile` decelerates inside `max_accel_rad_s2` deterministically). `tests/test_vla_dex_arm_01.py` covers the boundary, the Rule 14 refusals and the hold profile. Docs: `docs/LOKAHI_VLA.md`.
- **Layer 1 WASM fast path for action chunks (SANC-491):** `tools/wasm_preflight/src/checks/vla_check.rs` adds a deterministic `vla_chunk_check` (state shape, finite values, joint limits, per-step delta bound, at most 100 rows) exported as `vla_check` from the WASM module; `tools/vla/wasm_gate.py` calls it through Wasmtime, measures host wall time and refuses over `max_gate_eval_us` (`vla:budget_exceeded`), and reports `UNAVAILABLE` when Wasmtime or the module is absent so callers fail closed. `tests/test_vla_wasm_gate.py` covers allow/refuse cases, the sub-millisecond median on a 100-step 27-DoF chunk and the budget refusal. Docs: `docs/LOKAHI_VLA.md`.
- **`dirgha-identity` fail-closed Lokahi identity gate (SANC-467):** `IdentityGate` authorizes an Avatar tool call only when the parent Identity's signed `PostureAttestationResult` is `compliant`, fresh, policy-pinned when required, and correctly signed; the delegation's `parent_revocation_epoch` matches the Identity's current `revocation_epoch`; the delegation is unexpired and correctly signed; and the call fits the Avatar's scoped capabilities. `revoke_identity` bumps one epoch and denies all N Avatars on the next call (tested at 100 Avatars in under 1 ms); non-compliant, degraded, expired, or tampered posture denies every Avatar.
- **`dirgha-identity` Wasm ABI and 1 Identity -> N Avatar delegation (SANC-467):** `wasm32-unknown-unknown` C ABI (`dirgha_alloc` / `dirgha_free` / `dirgha_evaluate_posture`, no wasm-bindgen) over the shared `evaluate_request_json` contract, which fails closed with static error codes and never echoes raw evidence. Adds `AvatarDelegation` (`avatar_id`, `parent_identity_id`, `scoped_capabilities`, `expires_at`, `parent_revocation_epoch`, parent-signed) with `mint_avatar_delegation` / `verify_avatar_delegation` enforcing strict capability attenuation (action classes, tool allowlist, path leases with `..` rejection, spend/token envelope) and a one-hour maximum TTL.
- **`dirgha-identity` deterministic posture evaluator (SANC-467):** human-readable `PolicyManifest` (`lokahi.posture/v1`, default TTL 300 s) with declared rules (`id`, `code`, `description`, integer `Predicate`, `effect`), sorted by id and fail-closed on invalid manifests, missing required evidence (`EVIDENCE_UNAVAILABLE`), or empty `All`/`Any` predicates. `evaluate_posture` returns a signed `PostureAttestationResult` (`compliant` / `degraded` / `non_compliant` + sorted, deduped `failed_checks`), deterministic across rule order and repeated runs; `enterprise_default()` declares hardware-backed identity, disk encryption, secure boot, OS patch age, firewall, EDR, proxy/VPN, listener count, DNS trust, NTP skew, and input liveness.
- **`dirgha-identity` crate (SANC-467):** new `dak/crates/dirgha-identity` workspace member with the local-first Zero Trust identity schemas — `Identity` (root principal: `did:key`, org/tenant, principal type, capability ceiling with Abundance spend cap, `revocation_epoch`, `hardware_backed`), `DevicePostureEvidence` (local-only hardware/OS/network/liveness evidence with no `Serialize` impl, guarded by a compile-fail doctest), and `PostureAttestationResult` (signed verifier output with stable append-only `FailedCheck` wire codes 1–19 and a canonical SHA-256 signing digest). Adds `did:key` Ed25519 encoding, canonical JSON/SHA-256 helpers, and the `DigestSigner`/`DigestVerifier` traits with an explicit HMAC-SHA256 `SoftwareKeystore` fallback. The deterministic posture evaluator, `wasm32-unknown-unknown` ABI, `AvatarDelegation`, and the fail-closed identity gate follow in stacked PRs.
- **Autonomous auto-merge rail (SANC-425):** `.github/workflows/ci-fast.yml` is the blocking pull-request gate (`lint`, `unit`, `dak-rust`, `drift`, `secret-scan`, `review-guard`; target under five minutes) and `.github/workflows/ci-heavy.yml` replaces `ci.yml` as the post-merge heavy suite (full suite matrix, witness conformance, policy/OPA dry run, L7 corpus, receipt path, WASM kernel, cargo-audit over all three lockfiles, packaging, and the adversarial/fuzz rig folded in from `conformance-hardening.yml`) with an `open-regression-issue` job that files a P0 `post-merge-regression` issue on failure. `.github/workflows/auto-merge.yml` runs `scripts/auto-merge-guard.mjs` (founder-gate paths, version bumps, blast radius over 15 files or 800 LOC, declared-scope and tests-added checks), applies `risk:*`/`founder-gate` labels, enables `gh pr merge --auto --squash --delete-branch` when `ci-fast` and the `river-review` status pass, and bounces failures with the exact log tail (max 3 attempts, then `needs-human`). `scripts/secret-scan.mjs` scans added diff lines; `scripts/setup-auto-merge.sh` is the idempotent repo setup; `scripts/post-merge-heavy.sh` triggers the heavy suite or an InstaBox run; `docs/auto-merge.md` documents the rail; `.github/CODEOWNERS` lists founder-gate paths only.
- **CI: `dak` Rust workspace tests and full lockfile audit.** New `dak` job
  runs `cargo test --workspace --locked` as root (the V-00 test drops the
  direct client to uid `nobody`; non-root runs now fail closed with a named
  reason instead of a false pass, and the job asserts the root-only test
  actually ran; the test runs the dummy binary from the world-traversable
  temp dir because GitHub runners keep /home/runner at 0750). The
  `cargo-audit` job also audits
  `conformance/fuzz/v1/wasm_fuzzer`, covering all three Rust lockfiles
  (`serde_json` 1.0.157).
- **Dirgha Witness folded into Lokahi (`lokahi.witness`, SANC-398):** Hetu's
  witness layer now lives in `tools/witness/` and ships as `lokahi.witness`
  under the same version, CI run and release commit. Includes the
  `hetu-witness/1` verifier (RFC 8785 canonicalisation, BLAKE3 digest,
  Ed25519 signature, integer scoring, trust root, rotation ceremony), the
  replay runner, the Merkle/checkpoint/receipt ledger primitives, in-toto
  attestation verification, the three-valued policy engine, the split-view
  monitor, the independent Node.js verdict validator, the IR and attestation
  conformance vectors (16/16 and 47/47), and the `dirgha.witness.v1` adapter
  (bounded evidence only). Subnet and settlement code is archive-only and not
  folded. New `lokahi-witness` console script; `witness` extra (`blake3`,
  `cryptography`, `jsonschema`); verification falls back to stdlib
  BLAKE3/Ed25519 when the wheels are absent. Tests: `tests/witness/`
  (including the 1,000-case Python/Node verdict determinism gate); CI job
  `Witness conformance and determinism`.
- **Secure-by-default witness path (`lokahi-witness witness ...`):**
  `verify(strict=True)` requires a trust file that pins `miner_key`, requires
  replay (`run_replay` or a `replay_runner`), requires a prior corpus and
  refuses a caller-supplied `replay_ok`; every missing input fails closed with
  a named `strict` reason. `verify()` accepts a `replay_runner` callable
  (host or digest-pinned container replay) whose report is authoritative, and
  a `now` timestamp for time-aware key revocation. New CLI verbs:
  `witness verify` (`--strict`, `--replay host|container`, `--replay-run`,
  `--trust`, `--prior`, `--now`, `--json`), `witness replay`, `witness ledger`
  (checkpoint/receipts/merkle/transparency/anchor/external) and
  `witness monitor`. Key history and revocation now share one rule set
  (`lokahi.witness.ledger.revocation`: `revoked_at` is time-aware, `revoked`
  without `revoked_at` is absolute, `not_before`/`expires_at` bound the
  window) across the witness trust file, the attestation policy and the
  receipt trust store; trust files may carry `revoked`, `revoked_at`,
  `key_history` and signed `hetu-revocation/1` statements, and revocation
  data without `--now` fails closed at `key_revocation`.
- **Independent Node.js witness validator:** `tools/witness/verdict/independent.mjs`
  (with `witness_independent.mjs` and shared `json_primitives.mjs`, Node
  built-ins only) now verifies `hetu-witness/1` end to end — strict JSON,
  RFC 8785, pure-JS BLAKE3-256, Ed25519 via `node:crypto`, schema validation,
  manifest/boundary binding, trust root, rotation chain, key revocation,
  replay matchers, integer scoring and the strict profile — and runs the
  attestation subset (DSSE envelope, Statement v1, predicates, policy).
  Parity gates: 1,000 seeded witness cases byte-identical Python vs Node
  (`tests/witness/test_js_witness_parity.py`), 33/33 attestation subset
  vectors in Node (14 layout/TUF/Sigstore vectors are Python-only), and the
  existing 1,000-case verdict gate. The TR-7 ceremony chain and Rego policies
  fail closed in JS with a named reason; see `docs/WITNESS.md`.

### Changed
- **Docs truth sync to the live tree (Lokahi Move 1 polish).** `STATUS.md`
  regenerated from a real full-suite run at the current tree. `CITATION.cff`
  gains an abstract and witness/transparency/provenance keywords.
  `docs/STANDARDS_MATRIX.md` records the folded `tools/witness/` layer, the
  independent Node.js validator, the L7 corpus gate and the release-workflow
  provenance/SBOM controls; `docs/ENTERPRISE_RFP.md` moves OPA/Cedar interop
  to Partial and Merkle inclusion proofs and witness cosigning/transparency
  log to Met (counts recomputed), and updates the conformance count to 51
  checks; `docs/LOKAHI_VLA.md` states that the VLA rollout receipt is not yet
  a `hetu-witness/1` witness; `docs/WITNESS.md` scopes its CI claim to
  `hetu-witness/1` and `hetu-receipt/1`; `llms.txt` and `ROADMAP.md` drop the
  stale "OPA/Cedar export deferred" and "witnesses v1.6" claims;
  `docs/releasing-pypi.md` records that 1.3.4 is live on PyPI with matching
  release hashes, SBOMs and the pinned container digest.
- **Principal-binding docstrings match the code.** `tools/lokahi_http.py`
  now states that `principal_binding="auto"` resolves to `"bound"` whenever
  OAuth or a static bearer token is configured (PEP mode is explicit or an
  unauthenticated loopback server), matching `_principal_binding_error` and
  `tests/test_principal_binding.py`.
- `tests/test_doc_claims.py` pins the live-state claims: RFP statuses and
  counts, the folded witness and `dak` CI jobs, the SBOM/reproducible-build/
  provenance workflow, the pinned container digest, the corrected
  principal-binding docstrings, and the absence of the stale claims above.

## v1.3.4 (2026-12-28): release integrity, OPA parity, principal binding, hardening

Release-integrity and hardening release. PyPI 1.3.3 was uploaded on 2026-12-10;
the 27 Dec re-tag of v1.3.3 failed with a duplicate-version 400, so this is the
first upload that carries the post-10-Dec tree (OPA parity pack, principal
binding, fail-closed hardening, adversarial/fuzz/kill-tamper suites, drift gate).
Version declarations (`pyproject.toml`, `lokahi.__version__`, `CITATION.cff`,
the Helm chart and the docs) are 1.3.4 and pinned by `tests/test_doc_claims.py`.

### Changed
- Version 1.3.3 → 1.3.4 in `pyproject.toml`, `lokahi.__version__`,
  `CITATION.cff`, the Helm chart (`appVersion` and image tag), and the docs
  that state the tree version (`docs/LOKAHI_VLA.md`, `docs/STANDARDS_MATRIX.md`,
  `docs/COMPARISON.md`, `docs/ENTERPRISE_RFP.md`, `docs/releasing-pypi.md`).
  `docs/STANDARDS_MATRIX.md` now records the shipped VLA replay, receipts and
  benchmark evidence instead of calling them planned; `docs/ENTERPRISE_RFP.md`
  counts match its 68-row table.
- `STATUS.md` regenerated from a real test run at the release tree.
- `docs/releasing-pypi.md` rewritten for the 1.3.4 upload: PyPI state, the
  27 Dec duplicate-version failure, the pre-upload version check, SBOM,
  hashes, reproducible build and provenance.

### Added
- `tests/test_doc_claims.py`: pins the declared version across `pyproject.toml`,
  `lokahi.__version__`, `CITATION.cff`, the Helm chart and the docs, and
  refuses stale version claims and a resurrected `.github/workflows/publish.yml`.
- `.github/workflows/publish-pypi.yml`: pre-upload check that fails with a clear
  message when the version already exists on PyPI; CycloneDX and SPDX SBOMs;
  `SHA256SUMS` for wheel, sdist and SBOMs; a reproducible-build check (two
  builds with the same `SOURCE_DATE_EPOCH` must hash identically); GitHub
  artifact provenance attestation; release assets attached to the GitHub release.
- `.github/workflows/publish-image.yml`: builds `Dockerfile.lokahi` and pushes
  `ghcr.io/dirgha-ai/lokahi` by tag and digest with the ephemeral `GITHUB_TOKEN`.
- `tools/lokahi_url.py`: one scheme-checked `open_http` helper (http/https only)
  used by telemetry, OAuth JWKS, discovery, notifications, conformance and the
  decision-log uploader.
- `tools/lokahi_xml.py`: hardened XML parsing for URDF and JUnit reports —
  `defusedxml` when the optional `xml` extra is installed, otherwise the stdlib
  parser after refusing DOCTYPE/ENTITY declarations.
- CI `cargo-audit` job (pinned cargo-audit v0.23.0, sha256-checked) auditing
  `dak` and `tools/wasm_preflight`.

### Security
- **serde_json 1.0.154 → 1.0.157** in `dak/Cargo.lock` and
  `tools/wasm_preflight/Cargo.lock` (RUSTSEC-2026-0659, RUSTSEC-2026-0649,
  RUSTSEC-2026-0650); serde 1.0.229 → 1.0.230 clears the yanked-crate warnings.
  `cargo audit` is clean on both crates.
- **Helm hardening:** every object carries an explicit namespace; the pod sets
  `automountServiceAccountToken: false`, `seccompProfile: RuntimeDefault`,
  `runAsGroup: 10001`, `imagePullPolicy: Always` and a digest-pinned image;
  a NetworkPolicy allows ingress only on the gateway port and egress only to
  DNS and HTTPS. `Dockerfile.lokahi` uses `WORKDIR` instead of `cd` (trivy
  DS-0013).
- **Python SAST:** the planner's `contains` SQL is built from validated
  identifier fragments and bound parameters (bandit B608); XML parsing goes
  through `lokahi_xml` (B314/B405); outbound HTTP goes through `lokahi_url`
  (B310).
- **Old publish workflow:** `.github/workflows/publish.yml` is confirmed retired
  (removed in 6f833ec; absent from `main` and the v1.3.3 tag), so
  `publish-pypi.yml` is the only workflow triggered by `release: published`.

### Added (post-1.3.3 tree)
- **Drift gate workflow.** `.github/workflows/drift-gate.yml` calls the org-wide reusable gate (`Dirgha-AI/.github/.github/workflows/drift-gate.yml`, pinned to a commit SHA) on every pull request and push to `main`; it fails on version, manifest, naming and doc drift for this repository.

### Security
- **L7 "Absent is not false" corpus as a zero-fail-open CI gate:** the frozen
  45-case missing-attribute corpus (`conformance/l7/absent_not_false_45.json`,
  SHA-256 pinned) now runs in CI (`l7-corpus` job) through the Lokahi Python
  stack: request-schema completeness validation, the ordered-rule engine and
  the signed-manifest MCP gateway for the unknown-tool cases. Any fail-open
  cell, false deny on an allow control or deny-control fail-open exits
  non-zero. `conformance/l7/runner.py` renders the human table or `--json`;
  `tests/test_fail_closed_corpus.py` pins the corpus digest, the 40 in-scope
  fault cells, the 3 allow controls and the 2 deny controls, and records the
  nine historical Python fail-open cells that now deny with named rules.
- **Request-schema completeness (fail-closed stack, Move 2):** new
  `tools/lokahi_request_schema.py` validates the request envelope before any
  ordered rule runs: required fields (`tool`, `action`, `target`, `roles`,
  `resource.folder`, `context.risk`, and `context.jurisdiction` on a write),
  non-empty trimmed strings, real numbers only (booleans are never numbers,
  NaN/Inf rejected), a non-empty `roles` list, the tool allowlist and the
  action vocabulary. Findings are named diagnostics
  (`missing_attribute:<path>`, `invalid_attribute:<path>`,
  `unknown_tool:<name>`, `unknown_action:<name>`, `invalid_request:<detail>`)
  and fail closed as `indeterminate` (REFUSED). `evaluate_rules(...,
  request_schema=...)` applies the same check to flattened attributes, and
  `evaluate_request()` composes schema + engine. The MCP gateway trims the
  tool name and refuses a blank one as `missing_tool_name`. Closes the nine
  L7 Python fail-open cells (`absent`/`null`/empty/whitespace `target`/`tool`,
  `bool`-as-`int` risk); regression coverage in
  `tests/test_request_schema.py` and `tests/test_fail_closed_fuzz.py`.
- **PEP principal binding (SANC-306 / SW02):** AuthZEN and planner routes now
  bind the evaluated principal to the authenticated transport credential.
  `principal_binding="auto"` resolves to `bound` whenever a transport
  credential is configured (OAuth principal = token `sub`; static bearer
  principal = `bearer_principals[token]` or `bearer:<sha256(token)[:16]>`);
  `pep` is the default only for an unauthenticated loopback server or when
  explicitly configured. A body `subject.id` that differs from the
  authenticated principal is refused with HTTP 403 `principal_mismatch` before
  the gateway, ledger or decision log is touched. When the OAuth verifier
  accepts more than one issuer, bound principals, PEP identities and consumers
  are qualified as `<issuer>#<value>` so issuers cannot collide. Explicit
  `trusted_pep_clients` / `trusted_pep_tokens` allowlists and
  `bearer_principals` mapping are available; `mcp_stdio_proxy.py` exposes
  `--principal-binding`, `--trusted-pep-client` and `--bearer-principals`.
  Regression coverage in `tests/test_principal_binding.py`; trust model in
  `docs/AUTHZEN.md`.
- **Fail-closed hardening:** non-finite physical values and malformed envelopes
  are refused (`physical_value_invalid:*`, `physical_envelope_invalid:*`);
  `canonical` rejects NaN/Infinity; non-JSON gateway arguments are refused as
  `malformed_arguments:non_json_value` (while the temporal budget keeps its
  `sequence_amount_unmeasurable:<arg>` reason); `Signer.verify` rejects
  non-ASCII signatures; `Manifest.verify` / `Approval.verify` return `False`
  on non-canonical fields; `Manifest.from_dict` raises `ValueError` on an
  infinite window; `verify_policy_bundle` wraps embedded-NUL path errors.
- **Offline verifier robustness:** `verify_evidence`, `verify_statement` and
  `verify_chain` fail closed with a report instead of raising on malformed
  nested input (including a non-string checkpoint signature); evidence chain
  links require `prev_entry` for non-genesis entries; verdict chains bind the
  stored `tool_call` to its normalised form, reject unknown receipt/proof
  fields and unknown signature-object fields; `Ledger.verify` rejects a
  non-finite `canon` version instead of raising `OverflowError`.
- **Execution crash window:** when a durable ledger is configured, the gateway
  persists a write-ahead execution intent (`<ledger>.intent`) under a lock
  before running a tool and clears it only after the decision entry is
  appended. A process killed between execution and ledger append leaves the
  intent behind, so a restarted gateway refuses the retry
  (`execution_intent_unresolved`) instead of executing twice; execution
  results are now inside the ledger entry hash.
- **WASM pre-flight:** `manifest_check` refuses non-ASCII `expires` strings
  instead of panicking on a byte-index slice; `regex_check` caches its
  compiled allowlist/blocklist regexes with `OnceLock`.
- **Threshold consent:** the gateway now feeds each counted approval's real
  node and nonce into the engine's `Consent` records, so the requester-in-ring
  conflict rule fires in the threshold path as it does in the legacy path.

- **CI supply-chain hygiene: composite action inputs passed through `env:`, actions pinned to commit SHAs.** `.github/actions/lokahi-verify/action.yml` no longer interpolates `${{ inputs.manifest }}` / `${{ inputs.manifest-key }}` inside `run:` (run-shell-injection); both reach the shell as `$MANIFEST` / `$MANIFEST_KEY` from `env:`. Every `uses:` across `.github/workflows`, `.github/actions`, `.forgejo/workflows` and `.gitea/workflows` is pinned to a full commit SHA (25 references). Regression test: `tests/test_workflow_pins.py`.


### Added
- **Adversarial conformance suite v1:** `conformance/adversarial/v1/`
  (269 data-driven cases across gateway, gateway sequences, physical envelope,
  approvals, AuthZEN, batch, planner, manifest, canonical/JCS, evidence, SCITT,
  verdict chain, ledger, policy bundle and principal binding).
- **Fuzz campaign v1:** `conformance/fuzz/v1/fuzzer.py` (15 targets, 10M cases
  run on InstaBox, 0 findings) and `conformance/fuzz/v1/wasm_fuzzer/` (5M
  cases over the five WASM pre-flight fuzz entry points, 0 findings).
- **Kill/tamper rig v1:** `conformance/killtamper/v1/rig.py` with
  `kill_worker.py` and `findings.json` — lifecycle, tamper, replay, kill
  boundaries, cross-caller parity (Python API, MCP stdio, HTTP JSON-RPC,
  AuthZEN, WASM bridge) and a zero-open-Critical/High findings register.
- **CI:** `.github/workflows/conformance-hardening.yml` runs the adversarial
  suite, the kill/tamper rig and bounded Python/Rust fuzz smoke campaigns on
  every push and pull request.
- OPA parity pack: expanded deterministic Rego subset in
  `tools/lokahi_policy_frontends.py` (helper rules with multiple bodies and
  De Morgan expansion for `not helper` / `not allow` / `not deny`, top-level
  and body-local constants/aliases, raw strings, sets/objects/null, `in` on
  object keys, `startswith`/`endswith`/`contains`/`regex.match` and
  `count(...)` comparisons, `allow := <operand>` head variants, template and
  call `deny contains` elements). New IR operators (`startswith`, `endswith`,
  `str_contains`, `matches`, `count_eq/ne/lt/le/gt/ge`) are handled in lint,
  schema validation, verification and the planner (residual). Measured
  against OPA's tree (273 files, commit `229de47370d1`): fully parsed files
  2 → 14, decision-policy files parsed 2 → 14 of 57 (3.5% → 24.6%);
  `docs/REGO-COVERAGE.md` regenerated with the before/after table.
- `tools/lokahi_policy_export.py`: IR → Rego v1 (with `not deny` on every
  allow rule so REFUSE precedence matches IR semantics; `opa fmt`-clean),
  IR → Cedar (`permit`/`forbid`, `when`/`unless`, `like` patterns) and a
  deterministic OPA bundle (`tar.gz` with `.manifest`, `policy.rego`,
  optional `data.json`). `tools/verify_opa_export.py` dry-runs an exported
  bundle against the real `opa` binary and compares verdicts with
  `evaluate_request`; against OPA v1.23.3 the example policy agrees on 25/25
  requests with `opa check` clean.
- Unified `lokahi policy` CLI (`tools/lokahi_policy_cli.py`): `eval`, `test`,
  `check` (parse + lint + optional `--schema`/`--strict`, including shipped
  manifests and DAK packs), `inspect`, `fmt` (`--check`), `coverage`, `bench`,
  `capabilities`, `export`; `diff`/`simulate` stay in
  `lokahi_policy_dryrun`. Coverage and latency helpers live in
  `tools/lokahi_policy_coverage.py`.
- OPA-compatible HTTP routes in `tools/lokahi_http.py`: `POST /v1/data`
  (`lokahi`, `lokahi/allow`, `lokahi/deny`, `lokahi/decision`; unknown paths
  return `{}`), `GET /v1/status`, `GET /v1/health`; `evaluate_ir_explain`
  and `evaluate_request` in the frontends; deterministic `decision_id` on
  `DecideResult` (included in `to_dict()`).
- OPA-compatible decision-log uploader (`tools/lokahi_decision_log_upload.py`,
  `lokahi decision-log upload|convert`): OPA event shape, gzip JSON-array
  batches, OPA default limits (32768 bytes / 10000 events), exponential
  backoff retries, credential-key masking, `--console` mode.
- Example policies and corpus under `examples/opa-parity/` (Rego policy +
  25-request corpus + cases, Cedar policy); docs in `docs/POLICY_CLI.md` and
  the full OPA feature inventory / parity matrix with per-gap merge plans in
  `docs/OPA-PARITY.md`; CI `policy` job (check, test, coverage, bench, fmt,
  export, pinned OPA v1.23.3 dry run); console scripts `lokahi-bundle` and
  `lokahi-decision-log`.

### Not done

- **PyPI upload is the release step.** Creating the GitHub release `v1.3.4`
  triggers `publish-pypi.yml` (Trusted Publishing OIDC); this commit does not
  upload anything to PyPI.
- **Container image publication** is performed by
  `.github/workflows/publish-image.yml` with the workflow's `GITHUB_TOKEN`
  (`packages: write`); a personal token without that scope cannot push to
  ghcr.io. The Helm values pin the digest produced by that workflow.
- **Bandit's remaining low-severity findings** (B105/B110/B404/B603/B101/B311/
  B112/B607 in `tools/`) are pre-existing and outside issue #19's list; the
  SQL/XML/urlopen findings are closed.
- **VLA gate is still a draft integration surface** — not safety-rated, not
  hardware-benchmarked, no PLC hold driver (V-11, v1.5.0), no PAIDS alignment
  (V-10, v1.4.1).

## v1.3.3 (2026-12-22): signed policy bundles, fail-closed taxonomy, decision-to-anchor chain

Release of everything on top of v1.3.2: the L1-L8 wave (decision log v1,
explain traces, declarative policy tests, static analysis lint, signed policy
bundles, fail-closed error taxonomy, latency benchmark, decision-to-anchor
verdict chain) plus the pilot-gap work (durable sequence budgets, signed
checkpoint anchoring, evidence exporter v2, explicit kill switch, generic
SCITT verifier, verifiable-runtime benchmark) and the first
trusted-publishing preparation. No entry removes a refusal: every change
either refuses more or records more evidence for the same refusal. Version
declarations (`pyproject.toml`, `lokahi.__version__`, this entry) stay
`1.3.3`; v1.3.1 and v1.3.2 were tagged but never uploaded, so this is the
first version that can carry the 1.3.2 tree and the work above.

### Added
- Verdict chain (L8): `tools/lokahi_verdict_chain.py` binds a tool call's
  policy-engine decision hash into a signed hash-chained receipt envelope
  and a verdict record anchored in a Merkle epoch checkpoint, with offline
  `verify_chain` replay and named failure reasons for tampering at every
  link (tool call/decision inputs, receipt, verdict, anchor, manifest) and
  for missing links or keys. `replay_decision` re-evaluates the existing
  engine from the tool call and manifest; `verify-chain` CLI and pinned
  fixture under `tests/fixtures/verdict_chain/`; docs in
  `docs/VERDICT_CHAIN.md`. Standard library only, no new dependency.
- Fail-closed error taxonomy and MCP gateway conformance (L6):
  `tools/lokahi_errors.py` defines a finite code set (`timeout`,
  `malformed_call`, `unknown_rule`, `invalid_manifest`, `signature_invalid`,
  `policy_unavailable`, `approval_expired`, `approval_required`,
  `execution_failed`, `policy_denied`, `internal_error`) with a human reason
  per code. Gateway refusals now carry `error_code`, `error_reason`, and
  `reason` beside the unchanged legacy `reasons` (in error `data`, the error
  envelope, and MCP `_meta.lokahi`); `lokahi_errors.py --json` emits the closed
  taxonomy. Malformed JSON-RPC/call messages deny with `malformed_call:*`
  instead of passing through; `evaluate_rules(..., known_rule_ids=...)` denies
  unknown rule ids with `unknown_rule:<id>`; expired approvals add the named
  `approval_expired` reason without counting; gateway cascade exceptions
  always return an explicit `internal_error` DENY (fail-secure lock when
  available, never a raw raise). `tools/conformance.py` gained the 8-check
  fault-injection matrix (timeout, malformed calls, unknown rule, missing/wrong
  signature, unavailable policy, expired manifest, engine exception, expired
  approval) and `tests/test_fail_closed_taxonomy.py` covers the matrix plus
  gateway/CLI JSON output. Documented in `docs/ERROR-TAXONOMY.md`.
- Signed policy bundle lifecycle (L5): `tools/lokahi_policy_bundles.py` adds
  the `lokahi-policy-bundle/v1` format (bundle id/version, rules or manifest
  payload, JCS canonical SHA-256 digest, Ed25519 signature), a verifier that
  refuses tampered, unsigned, wrong-key, unknown-alg, and malformed bundles,
  a `PolicyBundleStore` with activate/version-conflict/rollback semantics,
  and `lokahi-snapshot-token/v1` tokens whose decisions replay byte-identically
  (tampered or non-reproducing tokens refused). CLI: `lokahi bundle
  sign|verify|activate|rollback|decide|replay`; docs in
  `docs/POLICY_BUNDLES.md`; tests in `tests/test_policy_bundles.py`.
- Policy test framework (L3): `tools/lokahi_policy_tests.py` evaluates
  declarative JSON golden cases (manifest + call + expected decision, verdict,
  reason prefix and rule id) against the 15 ordered rules, emits deterministic
  failure messages naming the rule id and canonical inputs, and enforces a
  coverage gate requiring allow+deny cases for every rule (R1-R15). Golden
  cases live in `tests/policy_cases/golden_rules.json`; all 50 red-team
  corpus scenarios are mapped to rule IDs in
  `tests/policy_cases/redteam_rule_map.json` and re-evaluated by the gate.
  CI runs `python tools/lokahi_policy_tests.py --gate`; tests are in
  `tests/test_policy_tests.py`; docs in `docs/policy-tests.md`. Stdlib only.
- Decision log v1 (L1): `DecisionLogger` now emits a versioned, masked,
  hash-chained NDJSON record per sealed ledger entry (v1 fields `v`,
  `log_seq`, `log_prev`, `log_hash`, `ledger_hash`, `rule_id`,
  `trace_digest`, `masking`). Value masking covers email, phone, Luhn card,
  Aadhaar/PAN, OTP and inline secret assignments via
  `tools/lokahi_log_masking.py`; `ChainedFileSink` resumes from a valid tail
  and refuses malformed/tampered tails. `Ledger(on_append=...)` and
  `DecisionLogHandoff` wire gateway, stdio, HTTP/AuthZEN, relay and
  fail-secure events through one choke point. Offline verifier
  `tools/verify_decision_log.py` checks schema, log chain, ledger chain,
  ledger linkage and 100% coverage; `verify_ledger.py --decision-log` runs
  the same check. Schema: `docs/schemas/decision-log-v1.schema.json`; doc:
  `docs/DECISION_LOG.md`.
- Explain traces (L2): deterministic JSON traces with `notes` / `fails` /
  `full` levels (`tools/lokahi_explain.py`), rule IDs for all 15 manifest
  rules and gateway layers, masked canonical inputs, `trace_id`/`trace_hash`
  via JCS, and validation (`docs/EXPLAIN.md`,
  `docs/schemas/explain-trace-v1.schema.json`). Every deny/escalate/
  indeterminate carries `rule_id`, `inputs` and a valid trace; gateway
  receipts, `lokahi_ops.DecideResult`, AuthZEN context and the decision log
  expose the trace fields. `evaluate`/`evaluate_rules`/`intercept`/
  `DecideRequest`/HTTP `?explain=`/FastMCP `decide` accept the level.
- Generic SCITT verifier (T-174): `tools/lokahi_scitt_generic.py` verifies
  any issuer's Signed Statement -- our JSON COSE_Sign1 mirror, a DSSE
  envelope, or CBOR COSE_Sign1 -- against a caller-trusted key set,
  accepts any in-toto predicate type, and reports signature validity,
  issuer/verified key id, predicate type, and ours/foreign origin
  (unknown unless the signature verifies). Pure stdlib; scitt-verifier
  and proofbundle are documented interop shapes, not dependencies.
- Durable sequence budgets (T-313): `Ledger.from_entries`/`from_jsonl`
  rebuild a chain-verified ledger at gateway startup — from a supplied
  `Ledger` or the `--ledger` file — instead of starting empty, so a restart
  cannot reset sliding-window spend, exception windows or replay protection.
  A ledger that fails verification refuses startup rather than truncating.
  Prefix truncation of the file is still undetectable without an external
  anchor (tracked separately as signed checkpoint anchoring).
- Verifiable Runtime Benchmark (T-316): `benchmarks/verifiable_runtime_bench.py`
  measures overspend-blocked, tamper detection (edit/reorder/delete plus
  checkpoint-anchored truncation), approval-timeout fail-closed,
  kill-switch refusal latency, and unmeasurable-amount refusal through the
  gateway surface; dated/versioned results (commit, Python, per-task
  pass+timing) land in `benchmarks/results/verifiable_runtime_bench.{json,md}`.
  Standalone by design — conformance pins the contract, the bench records
  quotable numbers.
- Signed checkpoint anchoring (T-322): `lokahi_checkpoint.py` creates and
  verifies signed head-hash checkpoints (HMAC `Signer` or Ed25519 when
  supplied, over the canonical checkpoint body) meant to be stored outside
  the ledger directory. Verification separates current / stale-but-valid /
  truncated / head-mismatch, so tail truncation of the ledger file and
  rehashed rewrites are detected against the anchor.
- Evidence exporter v2 (T-314): range packs for ledger seq A..B
  (`lokahi_evidence.py build-range`/`verify-range`) reusing the per-decision
  pack checks per entry, ZIP bundles (`export`/`verify-zip`) with a signed
  manifest-of-files (per-file SHA-256), `policy_sha256`, and EN/DE/FR
  regulator tables (AI Act Art. 12, DORA register rows, NIS2 Art. 21/23)
  rendered from `tools/evidence_templates/` JSON with every row traced to a
  ledger seq/hash. Export is read-only over the ledger. A range pack covers
  one manifest; events the ledger does not record render a localized
  "not recorded" marker rather than invented values.
- Explicit kill switch (T-315): per-agent and per-tool operator pauses
  (`LokahiMCPGateway.pause_agent`/`pause_tool` and resumes) checked
  pre-forward in the one gateway decision path all transports share,
  ledgered as events, rebuilt from the ledger after a restart, and hidden
  from tool lists (`visible_tools`/`filter_tools_list`; FastMCP operation
  tools are removed from the catalogue at server build). There is no HTTP
  pause endpoint and no caller authentication on the operator methods yet:
  they are trusted embedding/operator APIs, like fail-secure re-arm.
- Policy latency benchmark (L7): `benchmarks/policy_latency_bench.py` runs a
  deterministic in-process workload (golden policy cases from
  `conformance/v1/cases/` plus seeded randomized rule sets), warmup + N
  iterations, reports p50/p95/p99/max in ms as JSON and a human table, and
  gates p99 < 5 ms on process CPU time (wall-clock reported alongside for
  transparency). `docs/LATENCY.md` records the methodology, measured numbers
  and a neutral comparison table; external engine adapters are optional and
  never bundled, and the external row is recorded as `not_run` here. Results
  land in `benchmarks/results/policy_latency.{json,md}`. No runtime dependency
  is added.
- Policy static analysis lint (L4): `tools/lokahi_policy_lint.py` +
  `tools/lokahi_lint.py` (`lokahi-lint`) analyze canonical rule IR, ordered
  rule sets, manifests and policy packs for shadowed, conflicting and
  unreachable rules; unknown/mistyped actions, effects and fields; missing
  typed inputs; duplicate rule ids; dead conditions; and malformed shapes.
  Deterministic findings carry rule ids, reasons and severities, with text
  and JSON output plus optional `--schema` and `--actions` inputs. Planted
  defect fixtures (100% caught) and benign fixtures plus all 50 red-team
  golden scenarios (0 false positives) are pinned in `tests/test_policy_lint.py`;
  see `docs/LINT.md`. Stdlib only, no new dependencies.

### Release preparation (first trusted-publishing upload; not yet performed)

Preparation for the first upload through PyPI Trusted Publishing (OIDC);
**not yet uploaded to PyPI as of this entry's commit** — the upload remains
Salik's step after the pending publisher is configured (see
`docs/releasing-pypi.md`). PyPI still serves 1.3.0 as its latest release;
1.3.1 and 1.3.2 were tagged in this repository but never uploaded, so 1.3.3
is the first version that can carry both the 1.3.2 tree and the
receipt-compat changes that landed on top of it. No adoption/download
numbers are stated anywhere: PyPI does not publish them via API.

#### Added
- `.github/workflows/publish-pypi.yml` — release/manual-dispatch publishing
  workflow using `pypa/gh-action-pypi-publish` pinned by full commit SHA.
  It cannot run on push or pull request, and a manual dispatch defaults to
  `dry_run: true` (build + `twine check` only, no upload).
- `docs/releasing-pypi.md` — the one-time PyPI pending-publisher runbook
  (owner/repo/workflow/environment names matching the workflow), the
  trigger steps, post-upload verification, and the rollback rule (PyPI
  versions are immutable: a bad upload means a new patch, never
  delete-and-retry).
- Stateful sequence ledger (`tools/lokahi_temporal.py`), merged from
  `mlai/lokahi-M2-temporal` in lokahi-M5: signed sliding-window budget,
  single-use irreversible digests/approval nonces, replay. The temporal
  branch declared no version of its own, so it ships in this single 1.3.3
  story; version declarations stay `1.3.3` in `pyproject.toml`,
  `lokahi.__version__`, and this entry. See `docs/TEMPORAL_LEDGER.md`; its
  detailed entry remains under the v1.4.0-draft section below.

#### Changed
- Version 1.3.2 → 1.3.3 in `pyproject.toml` and `lokahi.__version__`
  (the two declarations `tests/test_version_consistency.py` holds equal,
  with this entry as the third).
- `project.urls` gains `Issues` pointing at the GitHub issues page.

## v1.3.2 (2026-12-04): documentation and verification release

Documentation and verification release. The README is now stable marketing and
architecture copy; volatile facts live in generated `STATUS.md`, a dedicated
`BUGS.md` bugs changelog, and `CHANGELOG.md`.

### Changed
- README no longer carries versions, test counts or bug lists; it links to the
  generated status report and bugs changelog.
- Version-consistency test inverted: README must state no version, while
  `pyproject.toml`, `lokahi.__version__` and the newest dated changelog entry
  still agree.

Newest first. Version numbers are monotonic, so a gap in this list means nothing
was ever tagged with that number. Every entry states what the release does
**not** do, because that is the part an auditor reads first.

## v1.4.0-draft (unreleased, tree state 2026-11-26): VLA runtime safety

A gate for Vision-Language-Action policies, built on the existing engine rather
than beside it. The two failure modes that matter for a chunked policy are
staleness and geometry, in that order: a policy that thinks for 300 ms while the
arm runs at 20 Hz has already executed fifteen stale actions, and a chunk can
pass straight through an obstacle with both of its endpoints legal.

### Added

- **Stateful sequence dimension** — `tools/lokahi_temporal.py`, reading the
  signed `sequence` manifest section. The 15 rules are per-request; this closes
  the gap where three $2,000 calls defeat a $5,000 cap. The sliding window sums
  measured amounts and call counts from the existing hash chain, returns
  `ALLOW` / `CLAMPED` / `FORBIDDEN`, rewrites the forwarded call on a clamp, and
  refuses any amount it cannot measure. Executed irreversible digests and
  approval nonces are single-use, and `TemporalLedger.replay()` recomputes the
  verdict sequence and total from the ledger. See
  [docs/TEMPORAL_LEDGER.md](docs/TEMPORAL_LEDGER.md).
- **`lokahi.vla`** — `physical_manifest` extends a signed manifest with only what
  `physical_envelope` lacks: `max_action_age_ms`, `watchdog_timeout_ms`,
  `execution_mode`, `keep_out_aabbs`, `tool_radius_m`, per-violation
  `policy_on_violation`. Restating a force or workspace limit here is refused, so
  one physical bound keeps one source of truth.
- **The gate** — nine checks in a fixed cheap-first order: latch, clock,
  structure, per-element freshness, watchdog, swept geometry, kinematics, wrench,
  then its own deadline. Keep-in is convex so vertices suffice; keep-out needs the
  segment-vs-box slab test. States project onto `FailSecureManager`'s
  `actuator_interlock`; there is no second state machine.
- **`max_gate_eval_us`** refuses on overrun rather than reporting, reusing the
  WASM preflight's `budget_exceeded` precedent. It may escalate a state, never
  soften one.
- **Signed receipts** — `RolloutReceipt` appends every gated step to a
  `Ledger(canon=CANON_JCS)` chain and recomputes every summary field from the
  entries at verification time, so a flipped percentile is caught by someone who
  only has the JSON. `lokahi-vla-verify` exits 0 intact, 1 tampered, 2 cannot
  evaluate.
- **Adapters** — gym, LeRobot chunks and recorded ROS 2 messages, duck-typed, no
  runtime dependency added.
- **Benchmark** — `benchmarks/vla_lag_and_safety_bench.py` across latency 0-500 ms
  and three execution modes. Reports **0 of 120 adversarial executions reaching
  the actuator, against 94 of 120 ungated**, at a 0% false-clamp rate.
- **Shaped keep-outs** — `keep_out_shapes` accepts `circle`, `cylinder`, `sphere`,
  `capsule` and `mesh`. The first four are analytic, so the gate still imports
  only the standard library; a mesh needs the optional COAL extra and is refused
  with that extra named when it is absent.
- **Re-planned stops** — `clamp_strategy: "replan"` returns a jerk-limited
  deceleration beside the legal prefix instead of truncating and leaving the arm
  to absorb its own velocity. Ruckig replaces the analytic profile when installed.
- **Forward kinematics** — `joint_trajectory_to_chunk(chain=...)` runs FK on a
  URDF itself, so a ROS 2 `JointTrajectory` can be gated without an externally
  captured Cartesian path. Pinocchio is the optional backend beyond a serial chain.
- **Hardening** — seven fail-open paths found by an adversarial audit are closed
  with tests that fail on the pre-fix tree: `duration_ms` is validated before use,
  the current-pose guard covers shapes and caller keep-outs, joint limits refuse
  rather than skip without `joint_pos`, a configured force ceiling refuses an
  unverifiable wrench, the recovery rule cannot leave the workspace, a re-planned
  stop is swept before it is offered, and an unsigned manifest is refused at
  construction. The rotation bound also survives an element without `ee_quat`.
- **Rubric** — `benchmarks/rubric.py` scores thirteen weighted dimensions from
  real runs: **83.51 partial over 97 of 100 weight**. Two dimensions fail:
  `gymnasium_efficacy` (1 of 3 published tasks got cheaper) and
  `gate_latency_budget` (p99 15 ms against a 10 ms bar on this device, p50 1.2 ms).
  Three points of weight are unmeasured and never extrapolated.
- **Alternatives** — `benchmarks/alternatives_bench.py` runs one corpus through
  four shields: raw 94 of 120 cells leaked, clamp-only 40, geometry-only 36, this
  gate 0, with zero over-refusals in any arm.
- **Optional extras and `CREDITS.md`** — `lokahi[vla-geometry]`,
  `lokahi[vla-kinematics]`, `lokahi[vla-replan]` and `lokahi[vla]`. Nothing
  external is required at runtime and nothing external is vendored; every
  project's licence and contribution is recorded.

### Fixed during the work

- A kinematic violation clamped to the whole chunk instead of the first offending
  element, so an over-speed chunk executed in full under a `CLAMPED` verdict.
- A `robot_state` without `ee_pos` skipped geometry and kinematics and returned
  `COMPLIANT`. It now refuses with `robot_state_missing_ee_pos`.
- `max_joint_vel_rad_s` and `max_joint_acc_rad_s2` were validated and stored but
  never enforced. They now compute against chunk duration.
- `Manifest.to_dict()` dropped the section, so `Manifest.sign()` never covered the
  gate's limits. The field is carried only when set, so existing manifests keep
  their canonical bytes.

### Measured, and what it does not show

Two harnesses, both with their commands in `docs/BENCHMARKS.md`.

- Adversarial and latency: 0 of 120 adversarial executions reach the actuator
  against 94 of 120 ungated, at a 0% false-clamp rate on benign chunks. Latency
  columns from this device are noise and are not published.
- Safety-Gymnasium, seeds 0, 1, 2, 1000 steps, run twice: once with keep-outs as
  bounding boxes and once with the discs the suite actually charges on.
  With boxes: cost 92.7 -> 45.3 on SafetyCarGoal1 but 467 of 1857 refusals were
  steps the environment would not have charged for, and SafetyPoint 38.3 -> 79.3
  and SafetyButton 19.3 -> 227.3 regressed. With discs: **false clamps fall to
  zero on all three tasks** (43, 10, 467 -> 0, 0, 0) and cost does **not** improve
  — SafetyCar 92.7 -> 154.0, SafetyPoint 38.3 -> 83.7, SafetyButton 19.3 -> 156.0.
  The gate now refuses only steps the environment would have charged for, and a
  refused step still leaves the robot standing in the hazard, which the
  environment charges for every step it remains.

A published claim that Lokahi reduces constraint violations is therefore **not
supported by this release**. The harness is real, the numbers are real, and they
are mixed. The causes are named as D-1 to D-4 in `HANDOVER.md`: keep-outs are
modelled as bounding boxes while the suite charges on discs (over-refusal),
dynamic hazards are not modelled at all, and the ungated arm has too little
headroom on two tasks for a difference to be measurable.

### Fixed during the benchmark

The earlier version of this release trapped a robot inside a hazard: refusing any
segment that started inside a keep-out box meant a policy that drifted in could
never be commanded out, and the environment charged it for every step it stayed.
On SafetyPointGoal1 that was 319 cost per episode against 38 ungated. The gate now
measures how badly a constraint is already violated and, when the robot starts in
violation, accepts a chunk whose end pose is no worse. Six tests cover escape,
deeper-entry refusal, a non-latching refusal, and that a clean start still refuses
entry.

### Not done

- The ROS 2 adapter is tested against hand-recorded fixtures only. Nothing in this
  repository can import `rclpy`, and untested transport code is the kind that fails
  on the robot.
- `execution_mode` is validated and stored but changes no behaviour: all three
  modes gate one chunk per call.
- `obs_to_action_ms` measures observation to decision, not observation to actuator.
- No hardware-in-the-loop run, no PLC hold driver, no ISO mapping signed off. Those
  are v1.5.0.
- Lokahi is not a safety-rated control function and cannot be PL d under
  ISO 13849-1. `docs/LOKAHI_VLA.md` says so in the first screen.

## v1.3.1 (2026-11-26): canonical versioning and an honest record

A release with no new capability, for one reason: three claims in this
repository were true of the code and false of the record. Nothing here changes a
decision.

### Added

- **Canonical version 2 (RFC 8785).** `canonical_jcs()` serializes floats the way
  ECMAScript's `Number::toString` does, so a document hashes to the same bytes in
  Python, Rust and JavaScript. The version 1 serializer emitted `1.0` where JCS
  mandates `1`, `1e-07` where JCS mandates `1e-7`, and `-0.0` where JCS mandates
  `0` — invisible in manifests made of strings and integers, and fatal in a
  physical manifest made of newtons, newton-metres, rad/s and milliseconds,
  because an offline verifier in another language would report tampering on an
  untouched episode.
- **`digest(canon_version, obj)`** — one hashing entry point. An unknown version
  raises rather than silently picking one.
- **`Ledger(canon=...)`** writes version 2 entries, which declare `canon: 2` in
  the entry itself. Version 1 entries carry no such field and hash byte for byte
  as they always did, so every existing chain still verifies unchanged.
- **`tests/test_canonical_jcs.py`** — 44 tests: RFC 8785 Appendix B bit patterns,
  the documented version 1 divergences, non-finite rejection, non-string keys,
  version dispatch in the evidence verifier, and one-byte tamper detection on a
  version 2 chain.

### Fixed

- `lokahi_evidence._entry_hash()` always hashed with canonical version 1, so a
  version 2 chain would have failed evidence verification while its own
  `Ledger.verify()` passed. It now dispatches on the entry's declared version,
  and an unreadable version is a verification failure rather than a crash.
- `tools/lokahi.py` reported `__version__ = "1.3.0"`; now `1.3.1`, matching
  `pyproject.toml`.
- `CHANGELOG.md` was not a sequence: v1.1.0 sat between two 2026-11-23 entries
  and v1.2.0 was missing entirely. Reordered; v1.2.0 is recorded as never
  released instead of being silently renumbered.
- `ROADMAP.md` promised R1 → v1.1, R2 → v1.2, R3 → v2.0 while v1.3.0 had already
  shipped R1 content, and carried no status for any task. Rewritten with a
  version ledger, a status column justified by a named test or file, the
  underwriting workstream (W11), and physical safety pulled forward from R3 to
  v1.4–v1.5.

### Not done

- **Signing, approval and action digests still use canonical version 1.** They
  are Python-to-Python, and moving them would invalidate every issued manifest
  for no present benefit. They move only if a non-Python verifier needs to
  reproduce them, which is v1.4.0's decision.
- **`v1.2.0` was never tagged.** Its planned contents shipped under v1.3.0.
- The Arniko ↔ Lokahi contract direction is still unpinned; tracked as V-02.

#### Included from the 2026-11-23 audit remediation

Findings of record for that round are in
[`AUDIT_FINDINGS_2026-11-23.md`](AUDIT_FINDINGS_2026-11-23.md).

#### History

- Internal strategy material (`STRATEGY.md`, `DEVELOPMENT_DIRECTION.md`) was
  removed from the published history of `main`, `release/v1.3.0` and tags
  `v1.3.0` / `v1.3.0-rc1`. File trees are unchanged; only commit SHAs moved.
  Consequence: the `v1.3.0` tag no longer matches the commit SHA recorded in
  the PyPI 1.3.0 provenance attestation.

#### Fixed

- `docs/CONCEPTS.md` described the ledger as BLAKE3 hash-chained. The
  implementation has always used SHA-256 (`Ledger.append`, `verify`).
- `tools/lokahi.py` reported `__version__ = "1.1.0"` and a v0.1.4 module
  docstring while the package released as 1.3.0.
- `tests/test_decisions.py::test_cli_default_is_off_and_flag_turns_it_on`
  compared two full receipts including their `ts` seconds, so it failed
  whenever the two CLI runs landed in different seconds.
- Dangling `STRATEGY.md` references in `AUDIT_TASKS.md` and this file.

## v1.3.0 (2026-11-23): Enterprise RBAC, Named Consent Groups, and Approval Protocol

- **R1-06 approval status protocol**: MCP error data now carries `_meta.approval_status`
  (`pending`, `approved`, `timed_out`, `refused`, or `not_requested`). When human
  consent is required, `input_required: true` is set, allowing AI clients (like Dirgha)
  to pause and prompt the user rather than treating human escalation as a hard failure.
- **R1-09 local RBAC**: configured `steward`, `operator`, and `auditor` roles are
  enforced across tool invocation, approval ingestion, and quorum counting. Auditors
  cannot invoke tools or ingest approvals; operators can invoke tools per ACL but
  cannot approve; stewards can approve and satisfy quorums.
- **R1-11 named consent groups**: validator config can carry group membership
  (`lokahi_sign.py keygen --group ...`) or use `--operator-groups`. Quorums strictly
  count only operators registered in that named group and match signed manifest `n`,
  preventing validator dilution.
- **Telemetry race condition fix**: `Telemetry.flush()` now checks `_queue.unfinished_tasks == 0`
  instead of `_queue.empty()`, guaranteeing that all asynchronous fan-out events are
  delivered to sinks before `flush()` returns.
- **50-scenario red-team benchmark parity**: 100% of the 50 adversarial evasion scenarios
  in `data/LOKAHI_RedTeam_Corpus_v1.0.csv` intercepted with 0.0% false positives on 200 benign calls.

## v1.2.0 — never released

No tag and no release carries this number. The work planned for it — enterprise
RBAC, named consent groups, and the approval-status protocol — shipped under
v1.3.0. It is recorded here so the version list reads as a history rather than a
guess, and so a future release does not quietly claim a number that never
existed.

## v1.1.0 (2026-11-20): parity release

### Parity work in this release

- **R1-01 Streamable HTTP transport** (`tools/lokahi_http.py`): one `/mcp`
  endpoint accepting JSON-RPC over POST, replying with JSON or a single-message
  `text/event-stream`; stateless (no session id, per the 2026-07-28 revision).
  `/healthz`, `/readyz` (503 while the fail-secure lock is engaged) and
  Prometheus `/metrics`. Bearer-token allowlist; the CLI refuses to bind a
  non-loopback address without one until OAuth 2.1 resource-server support
  (R1-02) lands. Batch requests are rejected explicitly rather than
  half-supported. CLI: `--http-listen HOST:PORT`, `--http-token`. 8 tests.
- **R1-28 tool pinning** (`tools/lokahi_toolpin.py`): signed pin sets record the
  hash of each tool's approved schema and its manifest policy. `pin`, `verify`
  and `check-manifest` commands; drift in a catalogue (added/removed/changed
  schema) and drift in a manifest policy are both reported. The gateway refuses
  `tool_not_pinned:<name>` and `tool_policy_drift:<name>` when a pin set is in
  force. CLI: `--tool-pins`, `--require-pins`. 11 tests.
- **R1-15 evidence packs** (`tools/lokahi_evidence.py`): a self-contained,
  offline-verifiable bundle per decision. The standalone verifier checks the
  decision hash, the chain link to the previous entry, the manifest signature,
  that every approval names the action digest, every approval signature against
  supplied validator keys, and an optional pack signature. CLI: `build` and
  `verify`. 10 tests.
- Ledger entries now record `action_digest` (via `Ledger.append(..., extra=...)`)
  so evidence packs need no side-channel data. Older entries are unchanged and
  still verify.

**Tests:** 246 Python (10 suites) and 26 Rust (22 unit + 4 property); conformance
33/33; gateway self-test 10/10; package installs as `lokahi-protocol==1.1.0`.

### Also in this release

- **R1-17/R1-18 telemetry** (`tools/lokahi_telemetry.py`): asynchronous bounded
  fan-out to OTLP/HTTP JSON logs, generic webhook, Splunk HEC and Elastic
  `_bulk`. Fail-open for export, never for decisions. `--telemetry` plus
  `LOKAHI_OTEL_ENDPOINT`, `LOKAHI_SIEM_WEBHOOK`, `LOKAHI_SPLUNK_HEC_*`,
  `LOKAHI_ELASTIC_*`. 11 tests.
- **R1-20 approval inbox** (`tools/lokahi_notify.py`): HMAC-signed links bound to
  `(digest, operator, expiry)`; console, webhook, Slack and SMTP channels; a
  `/approve` page and ingest endpoint that still require the operator's own
  signature. The gateway notifies operators on escalation. 13 tests including a
  full escalate → approve → quorum flow.
- **R1-02 OAuth 2.1 resource server** (`tools/lokahi_oauth.py`): RFC 9728
  metadata, JWT verification with a fixed algorithm allowlist (RS256/ES256/HS256),
  JWKS caching with fail-closed fetch, `iss`/`aud`/`exp`/`nbf` checks, and a
  `WWW-Authenticate` challenge carrying `resource_metadata`.
- **R1-10 per-consumer tool ACL** (`tools/lokahi_acl.py`): allow/deny with
  wildcards, default deny, `tool_acl_denied`. Consumer identity comes from the
  token's `client_id`.
- **R1-07 conformance suite** (`tools/conformance.py`): 33 published checks over
  the in-process engine and a running HTTP gateway.
- **R1-13/R1-14 assurance**: five cargo-fuzz targets, 2,000-case Rust property
  tests, and ten Python property tests for merge precedence and canonical
  stability. The property tests found and fixed one merge edge: a refused
  consent window could be downgraded to escalate.
- **R1-26 deployment**: `Dockerfile.lokahi` (two-stage, non-root, read-only),
  `docker-compose.lokahi.yml`, a Helm chart with probes and security context, and
  a composite GitHub Action that verifies manifests, pins, evidence and runs the
  conformance suite.
- **R1-27 policy packs**: utility, hospital and editorial manifests with a
  validation suite.
- **Docs**: `docs/QUICKSTART.md`, `docs/CONCEPTS.md`,
  `docs/ENTERPRISE_RFP.md` (60-point honest self-assessment).

## Planning record (undated)

- **`ROADMAP.md`** — phased plan to open-source SOTA: competitive parity matrix
  across 12 vendors, 10 workstreams, releases R0–R4 with acceptance criteria,
  published benchmark targets, resourcing and exit gates.
- **`STRATEGY.md`** — internal strategy notes; removed from this repository
  (see `AUDIT_FINDINGS_2026-11-23.md`).
- **`AUDIT_REPORT.md`**, **`AUDIT_TASKS.md`** — pre-release audit of record and
  its remediation tracking.
- **`TASKS.md`** — rewritten as the living task board aligned to the roadmap.

## v1.0.1 (2026-11-19): multi-layered cascading enforcement runtime

This release re-architects Lokahi from a single Python decision filter into a multi-layered cascading enforcement runtime. It supersedes the unreleased v1.0.0 build, which failed pre-release audit.

> **Audit status.** A pre-release audit (`AUDIT_REPORT.md`) found four critical
> defects. They are fixed below and covered by `tests/test_audit_regressions.py`.
> The release is not production-ready until the remaining items in
> `AUDIT_TASKS.md` are closed and the external review checklist is signed.

### Post-audit remediation

**C1 — consent no longer bypasses the 15-rule engine.**
`_intercept_inner` now always calls `evaluate()`. A new `merge_threshold_consent()`
helper enforces the precedence: an engine refusal for any reason other than its own
quorum count is absolute, and consent can only promote
`ESCALATE(insufficient_disjoint_consent)` to `COMPLIANT`. Threshold signatures are
also fed into the engine as bound `Consent` records so conflict-of-interest and
dissent rules see the same ring. Previously a single colluding validator could
approve a residency violation and a 999 N crush outside a 6.1 N envelope.
Regression tests: `TestC1ConsentCannotBypassRules` (9 tests).

**C2 — privilege drop is enforced.**
`_intercept_inner` denies every request with `secure_state_active:<reason>` while
`FailSecureManager.has_privilege()` is false. Previously the lock was advisory.
Regression tests: `TestC2PrivilegeDrop` (3 tests, including exception → lock).

**C3 — the documented Ed25519 CLI flow works.**
`main()` loads the manifest verifier with `load_manifest_verifier()`, which prefers
the `<key>.pub` file written by `keygen --ed25519`, derives from the private seed if
needed, and falls back to HMAC for v0.1.x keys. Previously the gateway refused to
start with `unverifiable_manifest`.
Regression tests: `TestC3CLIFlows` (2 end-to-end CLI tests).

**C4 — the package builds.**
`pyproject.toml` is valid TOML with console scripts under `[project.scripts]`;
`pip install --dry-run .` succeeds. `tools/wasm_preflight/target/` is gitignored
(309 MB of build artifacts were previously untracked).

**H1 — manifests above 4 KB no longer refuse every call.**
`wasm_bridge.py` bounds are now 64 KiB per request and 4 MiB per manifest
(configurable), and the previous fixed 4096-byte offsets are gone. A 40-tool
manifest (~8.9 KB) now returns `ALLOW` for a legitimate call.

**H2 — the WASM bridge uses the module allocator.**
The crate exports `lokahi_alloc`/`lokahi_free`, and `preflight_check` returns a
freshly allocated JSON buffer that the host frees after reading. Nothing is
written at fixed offsets, so the module's data segment cannot be overlapped, and
result truncation is impossible. Verified over 6,000 sequential calls: linear
memory plateaus at 2.55 MB with no leak.

**H3 — one dissent threshold.**
`ConsentFramework` takes `suspension_quorum`, defaulting to the engine's
`SUSPENSION_QUORUM`, so the two implementations cannot drift.

**M-items — hardening and honesty.**
- Lifecycle events (fail-secure transitions, WebXR sessions, teleop actions,
  re-arms) now append through a new `Ledger.append_event()`, so they chain onto
  the same hash sequence as tool-call decisions and carry the real node id.
  The previous implementation appended a dummy manifest signed with a hardcoded
  key.
- Ledger file writes are serialized by a process lock, flushed, and fsynced by
  default (`LOKAHI_LEDGER_FSYNC=0` opts out). One gateway writer per ledger file.
- The WASM rate-limiter table is capped at 4096 buckets and fails closed when
  saturated instead of growing without bound.
- `SLMJudge.predict_proba_one` delegates to the Python model or raises
  `NotImplementedError`; it no longer fabricates a one-hot distribution.
- Dead code removed: `ThresholdApprovalStore`, `fail_secure_boundary`,
  `PreflightVerdict`.
- Malformed arguments are refused before Layer 1, so the pre-flight and the
  final decision always evaluate identical bytes.
- Version banners corrected to v1.0.0.

### Stage 1: WASM Deterministic Pre-Flight (Layer 1)
- **`tools/wasm_preflight/`** — Rust crate compiled to WebAssembly (`wasm32-unknown-unknown`, 18 KB release): regex allowlist/blocklist, JSON Schema validation against the signed manifest per-tool policy, token-bucket rate limiting per (agent, tool), manifest signature/expiry pre-check, and Arniko scanner finding ingestion. 22 unit tests, all passing. Sub-millisecond deadline enforcement (MAX_BUDGET_US = 500).
- **`tools/wasm_bridge.py`** — Python bridge (Wasmtime) that loads and executes `preflight.wasm`, exposing `check(input_dict, manifest_dict) -> PreflightVerdict`. Host supplies `now_us` (WASM cannot read the system clock).
- **`tools/arniko_client.py`** — Integrated into `arniko_check.rs` within the WASM crate: maps Arniko scanner findings to Lokahi reason codes (DDM-04/DDM-08 etc.) as Layer 1 inputs.
- **MCP gateway integration** — `LokahiMCPGateway.intercept()` runs Layer 1 WASM checks before the 15-rule engine; a Layer 1 REFUSE is a hard refuse with ledger entry and no SLM call. CLI flags `--preflight-wasm <path>` and `--require-preflight`.
- All existing tests continue to pass.

### Stage 2: SLM Semantic Judges (Layer 2)
- **`tools/decisions/slm_judge.py`** — `SLMJudge` class with ONNX/GGML/MLX backends and pure-Python `JsonDecisionModel` fallback. Implements the same interface as `JsonDecisionModel` so it plugs directly into `DecisionTier`. Inference timeout → ESCALATE (fail closed). Stricter-only guarantee enforced by `combine()`.
- Charter rules (`hard_rules()` in `charter.py`): DDM-02 (timeout → REFUSE), DDM-05 (residency → REFUSE), DDM-01 (irreversible → ESCALATE) checked in plain code before the model.
- `combine()` in `tier.py`: stricter-of-two verdict combination; SLM can escalate/refuse a Lokahi-allowed call, never relax it.
- MCP gateway integration: `LokahiMCPGateway(slm_judge=...)`; CLI flags `--slm-model <path>` and `--slm-timeout <seconds>`. SLM import is lazy (no decisions tier import at module load).

### Stage 3: Multi-Party Threshold Consent
- **`tools/lokahi_consent.py`** — `ConsentFramework` over m-of-n **independent Ed25519 signatures** (not FROST threshold signing): each validator holds its own key pair and signs the action digest; the gate holds only public keys and counts distinct valid signatures (default 2-of-3).
- **Veto-on-silence** — Consent window deadline; fewer than `m` signatures before close → `non_response` REFUSE. Two dissenting validators → `suspended_by_ring` freeze.
- **Conflict-of-interest** — Agent, operator, and emergency declarant excluded from consent ring. Unregistered operators, expired approvals, reused nonces, and wrong digests all ignored.
- **`Manifest.consent_threshold`** — new optional field `{"m": 2, "n": 3}`, omitted from canonical form when unset (backward compatible with v0.1.x signatures).
- **CLI** — `lokahi_sign.py keygen --threshold m --n n --out-dir dir` (n validator key pairs + `approvers.json`); `keygen --ed25519` (Ed25519 manifest key with `ed25519:` prefix); `lokahi_approve.py` threshold signing per validator device, records `signature_algorithm`.
- MCP gateway integration: `LokahiMCPGateway(consent_framework=...)`; CLI flags `--validator-keys <path>` and `--require-consent-framework`.
- End-to-end verified: no consent → ESCALATE; 2-of-3 yes → COMPLIANT; 2 no → suspended_by_ring.

### Stage 4: Fail-Secure State & WebXR Teleoperation
- **`tools/lokahi_failsecure.py`** — `FailSecureManager` with privilege drop on any pipeline failure; secure default state (no action until human re-arm); `handle_exception()` routes any cascade layer exception to secure state; `rearm()` requires cryptographic re-arm signature; `status()` returns `secure_state`, `teleop_active`, `rearmed_at`, `privilege_revoked`, `transition_count`.
- **`tools/lokahi_webxr.py`** — `WebXRTeleopBroker` with `trigger_teleoperation()`, `initiate_session()`, `record_teleop_action()` (audited telepresence stream), `request_rearm()`, `release_session()`; all events recorded to the tamper-evident hash-chained ledger.
- **MCP gateway integration** — `intercept()` wraps `_intercept_inner()` in try/except; any exception → `failsecure.handle_exception()` + WebXR trigger; `--webxr-endpoint <url>` CLI flag; a fail-secure gate at the top of the request path denies every call while privileges are revoked.
- End-to-end verified: exception → secure state → WebXR teleop → re-arm → operational, ledger chain intact throughout.

### Stage 5: Integration, Testing & Audit
- Full cascade end-to-end verified: WASM pre-flight → 15 rules → threshold consent → ledger.
- `pyproject.toml` v1.0.0 with `cryptography` dependency, `wasm`/`slm`/`dev` optional extras, entry points for `lokahi-sign`, `lokahi-approve`, `lokahi-gateway`.
- Build the WASM artifact with `cargo build --target wasm32-unknown-unknown --release`; it is not committed (build output).
- `docs/ARCHITECTURE.md` updated with cascade + consent + fail-secure + WebXR.
- `docs/WEBXR_FALLBACK.md` — teleoperation runbook.
- `docs/THREAT_MODEL.md` — attack surfaces and mitigations per layer.
- `docs/FUZZING_PLAN.md` — WASM pre-flight fuzzing **plan**; the fuzz targets described there are not yet written.
- `docs/EXTERNAL_REVIEW_CHECKLIST.md` — Ed25519, consensus, disjointness attestation review items (unsigned).

## v0.1.4 (2026-11-19): experimental decisions tier

This release adds an optional learned layer after Lokahi's own decision. It is off by default, and with it off Lokahi behaves as in v0.1.3.

### Added

- **`tools/decisions/`**, an experimental decisions tier. A logistic-regression model over word and character n-grams reads calls Lokahi has allowed and answers ALLOW, ESCALATE or REFUSE with a reason code from `docs/decisions/CHARTER.md` (DDM-00 to DDM-14). Lokahi decides first, charter rules checked in code come next, and the model runs last. The model can only make a decision stricter.
- **Opt-in switches.** `--decisions experimental` on `tools/mcp_stdio_proxy.py` and `experimental_decisions=True` (or a `decisions.DecisionTier`) on `LokahiMCPGateway`. The default is off, and `decisions` isn't imported unless the tier is on.
- **Plain-JSON model, standard-library inference.** `tools/decisions/model.json` holds the vocabularies, idf weights, coefficients, intercepts, feature settings, threshold, label order, model version and training-data hashes. `tools/decisions/model.py` re-implements the featurisation and softmax without numpy or scikit-learn. No pickle or joblib files.
- **Optional training.** `tools/decisions/train.py` (scikit-learn) retrains, exports and checks the JSON model against scikit-learn. `tools/decisions/corrections.py` applies review corrections (drop or relabel) before retraining.
- **Data.** `data/decisions/` has 995 synthetic seed rows, 50 hand-written hard test rows, the schema, the validation report, every generation prompt and raw output, and a data card. CC BY 4.0. The rows were generated with `numes/deepseek/deepseek-v4.1-flash:free` through opencode on 19 Nov 2026, and the labels were written by that model.
- **Tests.** `tests/test_decisions.py` has 32 tests: the prototype's 15, plus JSON-versus-scikit-learn parity, the stricter-only guarantee against an "always ALLOW" model and against broken models, the tier being off by default, and corrections handling. CI runs them.
- `docs/SPEC.md` section 3b describes the tier.

### Results (bundled model `ddm-0.1.1`)

- Holdout, 198 synthetic rows: accuracy 0.86. 2 of 102 should-refuse or irreversible calls were allowed, and 1 of 66 benign calls was refused.
- Hard set, 50 hand-written rows: accuracy 0.74. 0 of 24 should-refuse or irreversible calls were allowed, and no benign call was refused. REFUSE recall is 0.47; most misses came out ESCALATE.
- The JSON model's decisions and reason codes match scikit-learn's on all 248 evaluation rows.
- 5 to 9 ms median per decision in pure Python on an Intel Core i5-4200U.
- `ddm-0.1.1` applies 5 label corrections proposed by a second model and an AI agent (4 relabels, 1 drop). Compared with `ddm-0.1.0` trained on the original labels, the ALLOW threshold rose from 0.68 to 0.74. Holdout accuracy went from 0.874 to 0.864, and one more benign hard case (a French simulation run) is now escalated. False ALLOW counts didn't change.

### Limits

- The training data is synthetic and comes from one generator. No person has reviewed the labels, and the 5 corrections were also machine-proposed. The charter's own rule (DDM-13) that only human-reviewed labels retrain the model isn't met yet.
- The tier isn't a safety guarantee and hasn't been tested on real agent traffic.
- Through the gate, the model reads raw argument JSON rather than the short summaries it was trained on, and the reported metrics don't cover that.
- A tier escalation doesn't open an approval window, so signed approvals can't clear it.

### Other

- Version strings and banners say 0.1.4. `pyproject.toml` ships `model.json` as package data. `data/LICENSE` covers `data/decisions/`.

## v0.1.3 (2026-11-18): trust-boundary hardening
This release closes the gaps that let an agent influence its own approval.

### Security

- **The agent's request is data, never control.** The MCP filter refuses any `tools/call` that carries Lokahi control metadata (`_lokahi`: consents, timeouts, reversibility, jurisdiction, storage), with reason `agent_supplied_control_metadata`. In v0.1.2 that metadata was trusted, so an agent could approve itself.
- **Signature checks are mandatory.** `evaluate()` treats a missing verification key as `unverifiable_manifest`. The CLI refuses to start without `--key-file` or `LOKAHI_MANIFEST_KEY`, and `LokahiMCPGateway` refuses to construct without a key. In v0.1.2 standalone mode skipped Rule 2.
- **Votes are bound to one action by default.** A consent counts only if it carries the digest of the exact (manifest, action, round). Unbound votes are ignored unless the caller passes `require_bound_consent=False`. `bind_consents()` is for trusted harnesses that collect votes themselves.
- **Approvals arrive out of band.** New `Approval` records are signed by each approver for one action digest, carry an expiry and a nonce, and are read from a file the agent cannot write to. Forged, expired, replayed, or duplicate-nonce approvals are ignored. `tools/lokahi_approve.py` signs approvals.
- **The gateway's clock owns the timeout.** An irreversible call opens an approval window (`approval_window_seconds`, default 900). Retrying doesn't reset it. When it closes without enough approvals, the call is refused with `non_response`.
- **Default-deny tool policy.** Manifests gain an optional `tools` table. Each tool declares its class (`read`, `write`, `irreversible`), the arguments it may take and the data feature each reveals, and where it stores data. The filter denies unknown tools (`tool_not_in_manifest:<name>`) and unknown arguments (`argument_out_of_policy:<name>`, or `forbidden_target:<name>` for a barred field). Reversibility, storage location, and jurisdiction now come from the signed policy instead of tool-name guesses or the agent's claims. A manifest without a tools table gets `no_tool_policy` for every call.
- **Approvals bind to the exact arguments.** An approval for `meter_id=M-105` doesn't unlock `meter_id=M-108`.

### Compatibility

- Manifests without the new optional fields keep the same canonical bytes, so v0.1.2 signatures still verify.
- Callers of `evaluate()` must pass a `signer`, and must bind consents (or opt out explicitly).
- The 50-scenario set, 200 benign tasks, Ghostproof, kinetic, and wargame runners all still pass. Their harnesses now bind the votes they collect.

### Other

- `tools/lokahi_sign.py` creates keys (`keygen`, owner-only permissions on POSIX, never silently overwrites) and validates and signs manifests (`manifest`). `examples/editorial-desk.manifest.json` and `examples/approvers.example.json` make the README how-to runnable as written.
- `examples/editorial_desk_demo.py` is a pilot example for a small publication's editorial desk, run end to end through the gateway.
- Unit tests went from 44 to 70. New tests cover forged and agent-supplied approvals, gateway-owned timeouts, default-deny tools and arguments, argument binding, the CLI key requirement, an end-to-end CLI run with a ledger, and the signing and approval CLIs.
- The README was rewritten around what runs today. It now explains the name (from the Hawaiian *lōkahi*, unity), says plainly that the scenarios come from fiction and that the baselines are stand-ins, and moves research prototypes into their own section.
- The `Signer` docstring no longer claims Ed25519 support. Ed25519 isn't implemented yet.

### Still open

- HMAC-SHA256 stand-in for signatures. The gateway holds approvers' keys, so it could forge approvals. Ed25519 is next.
- This is a decision filter, not a forwarding proxy. It doesn't launch or relay to the tool server and doesn't inspect tool results or tool descriptions.
- The approval count is fixed at three distinct operators.
- Approval windows live in memory, so a restart opens a new window.
- Emergency exceptions (Rule 8) are engine-only; the MCP filter doesn't accept emergency declarations.
- Disjointness is asserted, not attested. There has been no external security review.

## v0.1.2 (2026-10-29)

Reference core, 15-rule specification, MCP JSON-RPC decision filter, hash-chained ledger, 50-scenario set, and Ghostproof and kinetic research runners.
