# OPA feature inventory and Lokahi parity matrix

Reference: `open-policy-agent/opa` at commit `229de47370d1` (v1.23.3 tree,
2026-12-23), docs under `docs/` and the CLI/`--help` surface of the official
v1.23.3 `opa_linux_amd64_static` binary. This file enumerates OPA's feature
surface and records, for each feature, whether Lokahi has parity today, what
shipped in the OPA parity pack (`docs/POLICY_CLI.md`), or the concrete merge
plan for the remaining gap.

Status legend: **parity** (already equivalent or better), **shipped** (added
in this pack), **different** (same capability, different mechanism), **gap**
(not yet built; merge plan given).

## Policy language (Rego)

| OPA feature | Lokahi | Status | Merge plan if gap |
|---|---|---|---|
| `package` (dotted, quoted bracket segments) | same, incl. `policy["pr-check"]` | parity | — |
| `import` (`rego.v1`, `future.keywords.*`, aliases) | accepted/ignored; aliases not resolved | parity (subset) | Resolve `import data.x as y` aliases when `data.*` lands |
| `default allow = false` / `:= false` | same | parity | — |
| Other defaults (`default deny := false`, `default helper := ...`, function defaults) | refused (fail-closed default only) | gap | Generalise defaults to helper rules: store per-rule default value in IR (`default` field), evaluate when no body matches; keep `default deny := false` refused only for decision heads if fail-closed requires it |
| Complete rules `allow if { ... }`, `allow := <expr>` | `allow`/`deny` + `allow := <operand|true>`, `deny := true|false` | shipped | General complete rules for helper names (`helper := expr`) — same IR condition as `allow := operand` |
| Partial-set rules `deny contains msg`, `deny[msg]`, `p contains x` | `deny` with var/literal/template/call element; `allow contains` refused | shipped (decision heads) | Partial-set helper rules (`reasons contains msg if ...` + `count(reasons)`) need IR set-aggregate conditions; see comprehensions row |
| Functions `f(x) := ...`, `f(x) if ...` | bounded inlining of value calls and whole-condition calls | shipped (bounded) | Remaining: conditional value returns and multiple value clauses; recursion/arity/depth/alternative overflow refuse |
| Comprehensions `[x \| ...]`, `{x \| ...}`, `{k: v \| ...}` | refused | gap | Add IR aggregate operators (`any`/`all`/`count`/`set` over a collection operand with a sub-condition); evaluate in `evaluate_ir`, lint, schema, verify; planner residuals; export to Rego/Cedar where expressible |
| `every x in xs { ... }` | refused | gap | Quantifier IR condition (`forall`), same plumbing as comprehensions; planner residual |
| `some x in xs`, `some x` declarations | refused | gap | `exists` quantifier IR condition; `some x` alone needs variable binding (pair with comprehensions/functions) |
| `else` chains | refused | gap | Ordered alternatives in IR (`else` list on a rule); evaluate in order; export as Rego `else` |
| `with input as ...` / `with data... as ...` mocking | refused | gap | Test-only: `lokahi policy test` accepts per-case `with` overrides and applies them to the request document; parser accepts `with` only inside `test_*` rules |
| Comparisons `== != < <= > >=`, `in` (list/set/object keys), `contains` | same | parity | — |
| `not` (conditions, helpers, `allow`/`deny`) | same, De Morgan expansion | shipped | — |
| Arithmetic `+ - * / %`, bitwise, infix `and`/`or` | refused | gap | Arithmetic IR operators with numeric literal folding; refuse non-literal operands; export to Rego/Cedar |
| Builtins (209 in v1.23.3) | 10 mapped families: `startswith`, `endswith`, `contains`, `regex.match`, `count` comparisons, `sprintf` in deny messages | shipped (subset) | Phased builtin packs, each with IR operator + evaluator + lint/schema/verify/planner/export + tests: (1) strings (`lower`, `upper`, `trim*`, `split`, `concat`, `replace`, `substring`, `indexof`, `format_int`), (2) aggregates (`sum`, `max`, `min`, `sort`, `array.concat`, `array.slice`, `object.get`, `object.keys`), (3) encoding (`json.*`, `base64.*`, `urlquery.*`, `yaml.*`), (4) `glob.match`, `semver.*`, `net.cidr_*`, `units.parse*`, (5) `time.*` with injectable clock, (6) `io.jwt.*`/`crypto.*` behind the `signatures` extra. `http.send` stays refused (non-deterministic) |
| String templates `$"..."` | only as `deny contains` element | gap | Template interpolation in message capture (parse `{expr}` parts, keep as message template in IR `detail`); no effect on verdicts |
| Raw strings, comments, `null`, lists, sets, objects | same | shipped | — |
| Numeric index operands (`input.path[0]`, `xs[i]`) | refused | gap | Extend operand grammar with integer indexes (`input.path.0` in IR), resolve in `_resolve_operand`, export as `input.path[0]`; variable indexes stay refused |
| `data.*` references (base documents, virtual docs) | refused | gap | Load `data.json` into the evaluation context (`values["data"]`), allow `data.*` operands; virtual documents (references to other rules) need rule-graph evaluation — phase 2 |
| Rule metadata (`# METADATA` blocks) | refused/ignored | gap | Parse `# METADATA` YAML/JSON into `rule["detail"]["metadata"]`; surface in `inspect` and decision logs |
| Strict mode (`opa check --strict`) | `policy check --strict` (lint warnings fail) | shipped | — |

## CLI commands (OPA v1.23.3: 19 commands)

| OPA command | Lokahi | Status | Merge plan if gap |
|---|---|---|---|
| `opa eval` | `lokahi policy eval` (`--input`, flags, `--explain`, `--fail`, `--json`) | shipped | Add `--format=values\|bindings\|pretty\|raw`, `--partial`, `--metrics`, `--profile` as needed; `--fail-defined` maps to `--fail` |
| `opa test` | `lokahi policy test --cases` (JSON cases) | shipped (different) | Rego `test_*` rules + `with input as` mocking (see `with` row); keep JSON cases as the deterministic core |
| `opa check` | `lokahi policy check` (parse + lint + schema + `--strict`) | shipped | Add `--ignore` patterns and `--capabilities` file |
| `opa fmt` | `lokahi policy fmt` (canonical JSON; whitespace normalisation for Rego/Cedar; `--check`) | shipped (partial) | Full Rego pretty-printer: parse to IR loses comments, so build a token-level formatter (tabs, brace layout, `opa fmt`-compatible) or shell out to `opa fmt` when available; exported Rego is already `opa fmt`-clean |
| `opa inspect` | `lokahi policy inspect` (IR summary / `--json`) | shipped | Surface rule metadata and annotations once parsed |
| `opa build` | `lokahi policy export --format opa-bundle` (deterministic bundle) | shipped (partial) | `--optimize` (partial evaluation), `--target wasm`, `--entrypoints`, `--signing` (JWT) — see Targets and Bundles rows |
| `opa capabilities` | `lokahi policy capabilities` | shipped | — |
| `opa bench` | `lokahi policy bench` (IR latency percentiles) | shipped | Rego benchmark rules (`bench_*`) once `test_*` rules exist |
| `opa deps` | — | gap | Emit operand/rule dependency graph from IR (`{"operands": [...], "rules": [...]}`); small |
| `opa parse` | — | gap | `lokahi policy inspect --json` is close; add `policy parse` emitting the IR JSON (or AST) for a single file |
| `opa exec` | — | gap | Batch evaluate a corpus (`policy eval --inputs FILE`) — coverage already does this; expose as `exec` |
| `opa sign` | `lokahi bundle sign` (Ed25519 signed bundles) | different | OPA-compatible JWT `.signatures.json` signing/verification for exported bundles |
| `opa run` / `opa serve` | Lokahi HTTP gateway (`lokahi --http`), `/v1/data`, `/v1/status`, `/v1/health` | shipped (partial) | native TLS/client-cert/basic auth in `lokahi_http`, `/v1/config` discovery; OPA bundle loading |
| `opa repl` | — | gap | Optional `lokahi policy repl` over `eval`; low priority |
| `opa oracle find-definition` | — | gap | Editor tooling; low priority |
| `opa refactor move` | — | gap | Editor tooling; low priority |
| `opa version` | `lokahi --version` | parity | — |

## Management APIs, bundles and decision logs

| OPA feature | Lokahi | Status | Merge plan if gap |
|---|---|---|---|
| Bundle format (tar.gz, `.manifest` roots/revision, `policy.rego`, `data.json`) | export shipped; Lokahi's own bundle format is `lokahi-policy-bundle/v1` JSON | shipped (export) | OPA bundle **import**: read tar.gz, verify `.signatures.json`, compile `policy.rego` through the frontend, load `data.json` |
| Bundle signing (JWT `.signatures.json`, `opa sign`) | Ed25519 signed bundles (`lokahi bundle sign/verify`) | different | OPA-compatible JWT signatures on exported bundles |
| Bundle activation / rollback / persistence | `PolicyBundleStore` activate/rollback, snapshot-token replay | parity (different format) | — |
| Delta bundles | — | gap | Apply JSON-patch deltas to the active bundle revision; verify parent revision |
| Long polling / ETag / `If-None-Match` | discovery polling (`discovery_poll_interval`) | gap | Conditional GET with ETag on discovery/bundle fetch; 304 keeps the current revision |
| OCI registry distribution | — | gap | Pull bundle layers from OCI registry (stdlib HTTP + bearer token flow) |
| Compiled rule sets (experimental) | — | gap | Serialise compiled IR (`lokahi-rule-ir/1`) as the compiled artifact; OPA-compatible compiled format is Go-specific |
| Discovery API (`/v1/config`, `/.well-known/opa-configuration`) | `lokahi_discovery` client + management status | gap | Serve OPA discovery documents from `lokahi_http` |
| Status API (`/v1/status`) | `GET /v1/status` | shipped | Add bundle/plugin status detail when repository/discovery configured (already included when present) |
| Decision logs (`POST /logs`, gzip JSON array, labels, decision_id, bundles.revision, path, input, result, timestamp, metrics, erased, masked) | `lokahi decision-log upload` + `convert` | shipped | — |
| Decision-log masking via `data.system.log.mask` policy | config/key-pattern masking (`mask_keys`, credential defaults) | different | Evaluate a masking policy over each event to compute `erased`/`masked` paths |
| Decision-log console mode | `--console` | shipped | — |
| Decision-log retries/backoff/size limits | exponential backoff, 32768 bytes / 10000 events defaults | shipped | — |
| OPA Control Plane | — | gap | Register Lokahi as a bundle/status client of the control plane API; reuse `lokahi_discovery` |
| Security: TLS, bearer/client-cert/basic authn, authz, locked-down serve | bearer tokens + OAuth verifier; native TLS, mutual TLS client-cert and Basic auth in `lokahi_http` | different | Native TLS, client-cert and basic auth options in `lokahi_http` (stdout serves HTTP) |

## Targets and integrations

| OPA feature | Lokahi | Status | Merge plan if gap |
|---|---|---|---|
| WASM target (`opa build -t wasm`, ABI 1.0–1.3, JS SDK, host builtins) | own Rust WASM preflight (`tools/wasm_preflight`), not OPA ABI | different | Either emit OPA ABI-compatible WASM from IR or document the Lokahi WASM preflight as the embedded target; JS SDK wrapper for the HTTP `/v1/data` API |
| Kubernetes (Gatekeeper, kube-mgmt) | — | gap | Admission webhook (`/v1/data` decision endpoint) + Gatekeeper constraint-template interop; kube-mgmt style ConfigMap sync |
| Envoy `ext_authz` gRPC | — | gap | gRPC `ext_authz` adapter calling the decision layer; HTTP `/v1/data` already usable via ext_authz HTTP |
| CI/CD (`opa eval --fail`, setup-opa) | `policy eval --fail`, `policy check`, `.github/actions/lokahi-verify` | parity | — |
| Editor/IDE (Regal, vscode-opa, language server) | `lokahi lint`, `policy check`, `policy capabilities` | different | LSP server over `policy check`/`lint`; Regal-style rule set |
| Agent tool calling | MCP-native gateway (Lokahi's core) | parity (better) | — |
| Performance: rule indexing, partial evaluation, linear fragment, profiling | linear IR evaluation, `policy bench` | different | Rule indexing by operand/scope; partial evaluation for planner filters; profile output in `eval --explain` |

## Beyond parity (Lokahi already stronger)

- **Fail-closed indeterminate**: a missing condition operand is
  `INDETERMINATE`, never silently skipped in favour of a later ALLOW; OPA
  treats undefined as "rule does not fire".
- **REFUSE precedence enforced in export**: every exported `allow` rule
  carries `not deny`, so OPA evaluates the same deny-overrides semantics.
- **Deterministic `decision_id`** on `DecideResult` and `/v1/data`.
- **Typed schema validation, static lint, bounded verification, query
  planning, signed bundles, hash-chained ledger, receipts, MCP gateway** —
  OPA needs external tools (Regal, Cedar, Gatekeeper, Styra) for several of
  these.

## Merge plan for this pack

One branch (`feat/opa-parity-pack`), one PR, one changelog entry, one
independent review. Per-gap evidence:

| gap | files | tests | dry run |
|---|---|---|---|
| Rego subset expansion + IR operators | `tools/lokahi_policy_frontends.py`, `lokahi_policy_lint.py`, `lokahi_schema.py`, `lokahi_verify.py` | `tests/test_policy_frontends.py` (boundary updates), `tests/test_policy_frontends_expanded.py` (45 tests) | OPA corpus coverage 2 → 14 files, 2 → 14/57 decision files |
| IR export + OPA bundle | `tools/lokahi_policy_export.py`, `tools/verify_opa_export.py` | `tests/test_policy_export.py`, `tests/test_verify_opa_export.py` | real OPA v1.23.3: 25/25 agreement, `opa check` + `opa fmt --fail --diff` clean |
| Unified `lokahi policy` CLI | `tools/lokahi_policy_cli.py`, `lokahi_policy_dryrun.py`, `mcp_stdio_proxy.py`, `pyproject.toml` | `tests/test_policy_cli.py` | check/test/coverage/bench/eval/inspect/fmt/export/capabilities on shipped policies + example |
| OPA HTTP API + `decision_id` | `tools/lokahi_http.py`, `tools/lokahi_ops.py` | `tests/test_http_opa_api.py` | live server: `/v1/data/lokahi/allow`, `/decision`, `/v1/status`, `/v1/health` |
| Decision-log uploader | `tools/lokahi_decision_log_upload.py` | `tests/test_decision_log_upload.py` | real gzip POST to local receiver, 2 events, masked key, labels |
| Coverage + bench | `tools/lokahi_policy_coverage.py` | `tests/test_policy_coverage.py` | example: 6/6 rules covered, p50 21.8 µs, 41.8k ops/s |
| CI + docs + changelog | `.github/workflows/ci-heavy.yml`, `docs/POLICY_CLI.md`, `docs/OPA-PARITY.md`, `docs/REGO-COVERAGE.md`, `CHANGELOG.md` | CI `policy` job | pinned OPA v1.23.3 dry run in CI |

Remaining gaps above are ordered by value for a policy-engine user:
comprehensions/`every`/`some` and functions first (they unblock the largest
share of refused OPA decision policies), then builtin packs, `data.*` and
OPA bundle import, then integrations (Kubernetes, Envoy, WASM ABI).
