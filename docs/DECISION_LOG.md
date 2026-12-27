# Decision log contract (v1)

Lokahi emits exactly one masked NDJSON line per sealed ledger entry. The
ledger remains the source of record; the decision log is a streaming audit
export that is hash-chained and linked back to its ledger entry so an offline
verifier can check both chains.

## Record schema

Published as JSON Schema draft 2020-12 in
`docs/schemas/decision-log-v1.schema.json`. Every line carries the same keys:

| Field | Meaning |
| --- | --- |
| `v` | Schema version (`1`) |
| `log_seq` | Consecutive line number from `0` |
| `log_prev` | Previous `log_hash` (or `GENESIS` for line 0) |
| `log_hash` | `sha256` of the RFC 8785 canonical record without `log_hash` |
| `timestamp` | ISO-8601 UTC timestamp of the decision |
| `decision_id` | Decision identifier (falls back to receipt id) |
| `receipt_id` | Ledger entry hash |
| `principal` / `action` / `resource` | Who / what / on what (value-masked) |
| `verdict` / `outcome` / `on_fail` | Display verdict, four-valued outcome, on-fail action |
| `policy_version` | Policy or manifest version |
| `receipt_state` | `missing` / `recorded` / `verified` |
| `ledger_seq` / `ledger_hash` | Link to the companion ledger entry |
| `reasons` | Reason codes (no argument values) |
| `rule_id` | Decisive explain rule id when present |
| `trace_digest` | Explain trace id when present |
| `details` | Remaining request-side data, masked |
| `masking` | `{applied: bool, redactions: int}` (counts only, never raw values) |

## Masking

Two layers run in order and are both recursive, cycle-safe and non-mutating:

1. **Key-name masking** (existing semantics): keys whose normalised name
   matches the credential defaults (`key`, `token`, `secret`, `password`,
   `passwd`, `authorization`, `credential`) or operator `mask_keys` patterns
   are replaced with `[MASKED]`.
2. **Value masking** (`tools/lokahi_log_masking.py`): surviving strings are
   scanned for email (`[EMAIL]`), phone (`[PHONE]`), Luhn-valid payment card
   (`[CARD]`), national identifiers (`[AADHAAR]`, `[PAN]`), one-time codes
   (`[OTP]`) and inline secret assignments/bearer tokens (`[SECRET]`).
   Masking is idempotent; `masking.redactions` counts replacements.

Hashes, ids, timestamps, verdicts and rule ids are not value-masked. Core
fields `principal`, `resource` and `action` are value-masked. Split-field PII
(e.g. separate first/last name fields) is not detected by pattern rules and
should be masked with an operator `mask_keys` pattern.

## Hash chain and ledger handoff

`DecisionLogger` maintains `log_seq` / `log_prev` / `log_hash` and resumes
from the last valid line of a file sink (`ChainedFileSink`, append-only, no
rotation). A malformed or tampered tail refuses logger construction instead
of extending an unverified chain. `RotatingFileSink` remains available for
un-chained streams but is not the default chained sink because rotation drops
old lines and breaks single-file continuity.

`DecisionLogHandoff(logger, ledger)` populates `ledger_seq`, `receipt_id`,
`ledger_hash` and sets `receipt_state=verified` only when `ledger.verify()`
passes. Attach it once with `Ledger(on_append=handoff)`; the hook fires after
`_seal` for both `append` and `append_event`, so gateway, stdio, HTTP,
AuthZEN, relay and fail-secure entries all emit through one choke point.
Logging is fail-open: a sink or logger failure is counted and never changes a
verdict. Passthrough protocol messages create no ledger entry and are not
decisions.

## Offline verifier

```bash
python -m tools.verify_decision_log --log decisions.ndjson --ledger ledger.jsonl --json
python -m tools.verify_ledger --ledger ledger.jsonl --decision-log decisions.ndjson
```

The verifier checks schema, contiguous `log_seq`, `log_prev`/`log_hash`
recomputation, the companion ledger chain, every line's `ledger_seq` and
receipt/ledger hash linkage, duplicate links, and 100% coverage (every ledger
entry has exactly one log line, so a deleted head or tail fails). Exit codes:
`0` valid, `1` tamper/link/coverage failure, `2` missing/unreadable input,
`3` usage/infra error.

## Field mapping (neutral contract)

The schema is a self-contained decision-log envelope. The stable subset maps
directly to common policy-engine log concepts: decision id, policy version,
verdict/outcome, reason codes, masked input details, and an append-only
hash-chain link. `rule_id` / `trace_digest` carry the explain contract from
`docs/EXPLAIN.md`.

## OPA-compatible upload

`tools/lokahi_decision_log_upload.py` converts these records to OPA's
decision-log event shape and uploads them as gzip-compressed JSON arrays to
`POST /logs` (`lokahi decision-log upload --file decisions.ndjson --url URL`,
or `--console` to print events instead of posting). See
`docs/POLICY_CLI.md` for the event fields, defaults and retry behaviour.
