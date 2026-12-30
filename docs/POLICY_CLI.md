# Policy CLI, export and OPA-compatible surfaces

Offline policy tooling for Lokahi's canonical rule IR (`lokahi-rule-ir/1`):
one `lokahi policy` command family for evaluating, testing, checking,
inspecting, formatting, measuring and exporting policies, plus an
OPA-compatible HTTP Data API and decision-log uploader for deployments that
already speak OPA's interfaces.

Everything here is standard library only and offline: no gateway, no ledger,
no sockets (the uploader is the one command that posts to a URL you give it).

## `lokahi policy` commands

| command | what it does |
|---|---|
| `eval` | Evaluate one request against a `.rego`, `.cedar` or IR `.json` policy |
| `test` | Run a JSON case file (`[{"name", "input", "expect"}]`) against a policy |
| `check` | Parse + lint (+ optional `--schema`) `.rego`, `.cedar`, IR `.json` and manifests |
| `inspect` | Print the compiled rule IR (`--json`) or a readable rule summary |
| `fmt` | Canonical JSON formatting; whitespace normalisation for `.rego`/`.cedar` (`--check` for CI) |
| `coverage` | Per-rule hit counts over a corpus of request documents |
| `bench` | `evaluate_ir` latency percentiles and throughput over a corpus |
| `export` | Export IR to Rego, Cedar or an OPA bundle (`tar.gz`) |

`lokahi policy diff` and `lokahi policy simulate` remain the manifest
diff/simulation commands (`docs/POLICY_DRYRUN_AND_ROS2_CONTROL.md`).

Exit codes: `0` success; `1` gate failure (`eval --fail`, failing tests,
`check` errors, `fmt --check` diff, `coverage --fail-under`); `2`
unreadable/invalid input.

### Examples

```bash
# Evaluate one request (flat request document or OPA-style {"input": {...}});
# examples/opa-parity/requests.json is a 25-request corpus for coverage/bench,
# so pass a single request object (or use the flags below)
lokahi policy eval examples/opa-parity/water-board.rego \
  --input request.json --json

# Flags instead of a file; --fail turns a non-ALLOW verdict into exit 1
lokahi policy eval policy.rego --action read --context '{"role": "crew"}' --explain --fail

# Run the example case file (exit 1 if any case disagrees)
lokahi policy test examples/opa-parity/water-board.rego \
  --cases examples/opa-parity/cases.json

# Check shipped manifests and example policies (CI gate)
lokahi policy check policies/editorial/editorial-desk.manifest.json \
  policies/hospital/clinical-board.manifest.json \
  policies/utility/water-board.manifest.json \
  policies/dak-coding-agent-mcp.json examples/opa-parity/water-board.rego

# Inspect, format, measure
lokahi policy inspect examples/opa-parity/water-board.rego
lokahi policy fmt --check policies/editorial/editorial-desk.manifest.json
lokahi policy coverage examples/opa-parity/water-board.rego \
  --inputs examples/opa-parity/requests.json --fail-under 1.0
lokahi policy bench examples/opa-parity/water-board.rego \
  --inputs examples/opa-parity/requests.json --iterations 1000

# Export
lokahi policy export examples/opa-parity/water-board.rego --format rego
lokahi policy export examples/opa-parity/board-roles.cedar --format cedar
lokahi policy export examples/opa-parity/water-board.rego \
  --format opa-bundle --output water-board-bundle.tar.gz
```

Request documents are either flat (`{"principal", "action", "resource",
"context"}`) or OPA-style (`{"input": {...}}` with an optional top-level
`context`). `input.*` operands read the input document; `context.*` operands
read the `context` object.

## Rego subset expansion

`tools/lokahi_policy_frontends.py` now compiles a wider deterministic Rego
subset into the same rule IR (no new dependency, still fail-closed):

- **Helper rules**: `name if { ... }`, `name if <expr>`, `name := true if ...`,
  multiple bodies (OR), referenced from `allow`/`deny` bodies. Negated helper
  references (`not _blocked`) expand by De Morgan (`not (a or b)` = `not a`
  and `not b`); `not allow` / `not deny` work the same way. Recursive helpers,
  expansion depth > 8 and > 32 alternatives are refused.
- **Top-level constants and aliases**: `max_batch := 25`, string/raw-string,
  list, set (`{"a", "b"}`), object, `null`, `count(<literal>)` folding, and
  operand aliases (`headers := input.attributes.request.http.headers`, then
  `headers.x_request_path`). Body-local `x := <literal|operand|count(...)>`
  assignments resolve the same way.
- **Builtin conditions**: `startswith`, `endswith`, `contains` (string),
  `regex.match`, and `count(<operand>) <op> <int>` for all six comparisons.
  IR operators: `startswith`, `endswith`, `str_contains`, `matches`,
  `count_eq`, `count_ne`, `count_lt`, `count_le`, `count_gt`, `count_ge`.
- **Head variants**: `allow := <operand>`, `allow := true`, `deny := true/false`,
  `deny contains "literal"`, `deny contains $"template"`,
  `deny contains sprintf(...)`, message-only `deny contains msg if { msg := ... }`
  (unconditional deny), `allow if { true }` / `allow if { false }`.
- **Functions (bounded)**: `f(x) := <expr>` value calls used in conditions
  or expressions, and `f(x) if { ... }` whole-condition calls (including
  `not f(...)`, multiple body clauses and helper references inside the body)
  are inlined with argument substitution. Recursion, arity mismatch, depth 8
  and 32-alternative overflow refuse fail-closed.
- **Literals**: raw strings (backticks), `null`, lists, sets, objects; `in`
  works on lists, sets and object keys; `contains` works on lists and object
  keys.

Still refused (fail-closed, reported as errors; the robot profile discards
every rule and emits one fail-closed REFUSE rule):

- comprehensions (`[x | ...]`, `{x | ...}`), `every`, `some x in ...`,
  `some x` declarations, `else` chains, conditional value returns or
  multiple value clauses in functions, `with ... as` mocking,
  `data.*` references;
- partial-set helper rules (`reasons contains msg if ...`), `allow contains`,
  `allow[value]`, `allow = false`, `deny = <value>`, `default deny := false`
  (only `default allow = false` / `:= false` is accepted);
- numeric index operands (`input.path[0]`), operand-vs-operand comparisons
  (`count(x) == input.min`), non-identifier bracket segments
  (`input["x-y"]`), arithmetic and infix `and`/`or`;
- builtins without an exact IR operator (`sprintf` outside message capture,
  `time.*`, `io.jwt.*`, `units.*`, `object.get`, `array.concat`, `split`,
  `lower`, ...).

Message capture (`msg := <expr>` in a `deny contains msg` body) adds no
condition: a literal or `sprintf(...)` message is accepted, and any other
message expression is treated as always defined, so the deny rule fires
whenever its other conditions hold (deny broadens, fail-closed).

Measured against OPA's own tree (273 `*.rego` files, commit `229de47370d1`,
v1.23.3): fully parsed files 2 → 14, decision-policy files parsed 2 → 14 of
57 (3.5% → 24.6%). See `docs/REGO-COVERAGE.md` for the full before/after
table and the remaining construct ranking.

## Export: Rego, Cedar and OPA bundles

`tools/lokahi_policy_export.py` renders IR back to Rego v1, Cedar and a
deterministic OPA bundle. `examples/opa-parity/water-board.rego` exercises
the full Rego subset (including regex and count conditions, which Cedar
cannot represent); `examples/opa-parity/board-roles.cedar` is the
Cedar-exportable example.

Operand mapping (IR → Rego): `input.x` → `input.x`; `context.x` →
`input.context.x`; `principal`/`action`/`resource` →
`input.principal`/`input.action`/`input.resource`. Non-identifier path
segments become bracket references (`input.headers["x-request-id"]`).

- **Rego**: `package <pkg>`, `default allow := false`, one `allow`/`deny`
  rule per IR rule. Every `allow` rule also carries `not deny`, because IR
  semantics give REFUSE precedence over ALLOW while OPA's `allow` and `deny`
  are independent documents. Output is `opa fmt`-clean (tabs, canonical
  layout).
- **Cedar**: `permit`/`forbid` with `when`/`unless` clauses; `input.x` and
  `context.x` map to `context.x`, `input.principal` to `principal` (and
  action/resource likewise); string prefix/suffix/substring conditions use
  Cedar `like` patterns; `contains` uses `.contains()`. Regex `matches`,
  `count_*`, object literals and non-entity principal/resource scope values
  raise `PolicyExportError` (Cedar has no equivalent).
- **OPA bundle**: deterministic `tar.gz` with `.manifest`
  (`{"roots": ["<root>"], "revision": "<sha256[:16]>"}`), `policy.rego` and
  optional `data.json`; sorted members, `mtime=0`, `uid/gid=0`, gzip header
  `mtime=0`, so the same IR always produces the same bytes.

### Real OPA dry run

`tools/verify_opa_export.py` exports a policy, runs `opa check` on the
exported Rego, then evaluates a request corpus with both engines
(`opa eval -b bundle.tar.gz --stdin-input 'data.<package>.allow'` vs
`evaluate_request`) and reports agreement:

```bash
python tools/verify_opa_export.py \
  --policy examples/opa-parity/water-board.rego \
  --inputs examples/opa-parity/requests.json \
  --opa /path/to/opa --json
```

Dry run against the official OPA **v1.23.3** (`opa_linux_amd64_static`,
build commit `709b0ad609bf523d997db014361069a2e2ba56c2`) on
`examples/opa-parity/water-board.rego`: **25/25 requests agree (100%)**,
`opa check` clean, `opa fmt --fail --diff` clean, bundle 574 bytes.

Known semantic difference: OPA treats an undefined expression as "rule does
not fire", while Lokahi's IR treats a missing condition operand as
`INDETERMINATE` (fail-closed, never ALLOW). For a single-rule policy both
deny; for a multi-rule policy where one rule's operand is missing and another
rule would allow, Lokahi returns `INDETERMINATE` while OPA returns `allow`.
The dry-run corpus keeps every operand present so both engines are compared
on the same defined inputs. Set literals are represented as canonically
ordered lists in IR and export as arrays (membership via `in` is equivalent).

## OPA-compatible HTTP API

`tools/lokahi_http.py` serves these additive routes when `planner_ir` is
configured (the same IR the planner uses):

| route | method | response |
|---|---|---|
| `/v1/data/lokahi/allow` | POST `{"input": {...}}` | `{"result": true\|false, "decision_id": "dec-..."}` |
| `/v1/data/lokahi/deny` | POST | `{"result": [...], "decision_id": ...}` (matched refuse rule ids, `["default"]` for default deny, `["INDETERMINATE"]`) |
| `/v1/data/lokahi/decision` | POST | `{"result": {allowed, verdict, outcome, reasons, decision_id, matched_allow, matched_refuse, indeterminate, policy_version}, "decision_id": ...}` |
| `/v1/data/lokahi` | POST | package document `{"allow", "deny", "decision"}` |
| `/v1/data` | POST | `{"result": {"lokahi": {...}}}` |
| unknown `/v1/data/...` | POST | `{}` (OPA's undefined-document response) |
| `/v1/status` | GET | local status: `status`, `uptime_s`, `policy_version`, `policy_ir_configured`, `stats`, optional `bundles`/`decision_log` |
| `/v1/health` | GET | open health check: `{"status": "ok"\|"unavailable", "ready": bool, "uptime_s": ...}` (503 when not ready) |

`/v1/data` and `/v1/status` use the same consumer auth as the other data
routes (static bearer tokens or OAuth); `/v1/health` is unauthenticated like
`/healthz`. `/v1/data` returns 503 `{"error": "policy_not_configured"}` when
no IR is configured, 415 for non-JSON content types, 400 for malformed JSON
or a non-object `input`, and 405 for GET. `decision_id` is deterministic for
a given `(verdict, input)` pair.

`DecideResult` (the gateway operation layer) now also carries a
deterministic `decision_id` (`dec-<24 hex>` over verdict, outcome, reasons,
action digest, ledger link, approval status, rule id, error code and trace
digest), included in `to_dict()`.

## OPA-compatible decision-log uploader

`tools/lokahi_decision_log_upload.py` converts Lokahi decision-log records
(`docs/DECISION_LOG.md`) to OPA's decision-log event shape and uploads them
as gzip-compressed JSON arrays to `POST /logs`:

```bash
# Convert only (NDJSON out)
lokahi decision-log convert --file decisions.ndjson --labels env=prod

# Upload with OPA's default limits and retry/backoff
lokahi decision-log upload --file decisions.ndjson \
  --url http://127.0.0.1:8181/logs --labels env=prod

# Print events instead of posting (dry run)
lokahi decision-log upload --file decisions.ndjson --console
```

Event fields: `labels`, `decision_id`, `bundles.revision` (from
`policy_version`), `path` (default `lokahi/decision`), `input` (principal,
action, resource, details — credential-looking keys masked), `result`
(`allow`, `verdict`, `outcome`, `reasons`, `rule_id`, `on_fail`,
`receipt_id`, `receipt_state`, `ledger_seq`, `ledger_hash`,
`action_digest`), `timestamp`, and optional `metrics`, `erased`, `masked`.
Defaults follow OPA's `decision_logs` plugin: `upload_size_limit_bytes`
32768, `buffer_size_limit_events` 10000, unlimited buffer bytes, retries
with exponential backoff (`--max-retries`, `--backoff-base`,
`--backoff-max`). A failed batch stays buffered and the CLI exits 1; invalid
input exits 2.

## CI

`.github/workflows/ci-heavy.yml` runs a `policy` job: `policy check` on the shipped
manifests and the example policy, `policy test` on the example cases,
`policy coverage --fail-under 1.0`, `policy bench`, `policy fmt --check`,
`policy export` for all three formats, and `verify_opa_export.py` against a
pinned OPA v1.23.3 binary (sha256-checked).
