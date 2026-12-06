# Stateful sequence limits (the temporal ledger)

The 15-rule engine and every Cedar-compatible policy engine decide **one
action at a time**. A per-request rule can say "this payment is at most
$2,000"; it cannot say "the payments in the last 24 hours sum to at most
$5,000". An agent that can make three $2,000 calls therefore defeats a $5,000
cap without ever breaking a per-request rule.

`tools/lokahi_temporal.py` adds the missing state as a dimension over the
existing hash-chained ledger. It is a declarative budget in the signed
manifest, not a second policy language.

## Manifest section

```json
"sequence": {
  "window_seconds": 86400,
  "tools": ["pay_invoice", "wire_transfer"],
  "amount_arg": "amount_usd",
  "amount_cap": 5000,
  "max_calls": 10,
  "on_exceed": "clamp",
  "approval_once": true
}
```

| Key | Meaning |
|---|---|
| `window_seconds` / `window_hours` | Sliding window. Default 86400. Set one, not both. |
| `tools` | Tools in scope. Omitted means every tool in the manifest. The cap is shared across every tool in this list. |
| `amount_arg` | The tool argument that carries the measured amount. |
| `amount_cap` | Maximum sum of `amount_arg` over the window. |
| `max_calls` | Maximum allowed calls over the window. |
| `on_exceed` | `refuse` (default) or `clamp`. |
| `approval_once` | Reject a replayed executed irreversible digest or a used approval nonce. Default true. |

At least one of `amount_cap` and `max_calls` is required. Unknown keys are a
configuration error, and a malformed section sets `invalid_sequence_policy`:
a typo in a signed budget must not silently disable the budget. The section is
covered by the manifest signature; editing it invalidates the manifest.

## Decision semantics

The dimension uses the gate's three words:

| Verdict | Meaning |
|---|---|
| `ALLOW` | The requested amount fits the remaining window budget. |
| `CLAMPED` | The action is executable only at a lower amount. The receipt carries `sequence.requested`, `sequence.executed`, and a rewritten `forwarded_request`; the caller MUST execute that request, not the original. |
| `FORBIDDEN` | No part of the action fits (`sequence_cap_exceeded`, `sequence_calls_exceeded`), the amount is not measurable (`sequence_amount_unmeasurable`), or the ledger cannot answer (`sequence_history_unmeasurable`, `sequence_time_unmeasurable`). |

Each verdict also carries a T-164 `outcome` (the verdict words are unchanged
for the gateway and `replay()`): cap/call excess is **FORBIDDEN** — the signed
budget said no — while the unmeasurable family is **REFUSED** — permission
could not be established because the amount, history or clock could not be
measured (XACML 3.0's Indeterminate is the prior art for that refusal). An
out-of-scope tool, or no `sequence` config at all, is **NOT_APPLICABLE**,
not an allow. `outcome` is recorded beside `verdict` in the ledger's
`sequence` record.

Refusals do not spend budget. Only a `compliant` ledger entry with a
`sequence` record counts toward the window. A decision that was escalated and
never approved spends nothing.

### Example: three $2,000 calls against a $5,000 cap

| Call | Used before | Requested | Executed | Verdict |
|---|---|---|---|---|
| 1 | 0 | 2000 | 2000 | `ALLOW` |
| 2 | 2000 | 2000 | 2000 | `ALLOW` |
| 3 | 4000 | 2000 | 1000 | `CLAMPED` |
| 4 | 5000 | 1 | — | `FORBIDDEN` `sequence_cap_exceeded` |

The ledger records the executed amount, so a later gateway reading the same
chain reaches the same answer.

## Approval-once and replay

An execution digest is the tool name, argument values and round nonce. Once an
irreversible or population-affecting digest has a `compliant` entry, the same
digest is refused with `decision_replayed:<prefix>` even if fresh signatures
are presented: the action already happened. Approval fingerprints
(`operator:nonce`) are recorded on the allowed entry, and a nonce that appears
on an earlier allowed entry is refused with `approval_replayed:<fingerprint>`.

`TemporalLedger.replay(entries, node)` walks the ordered chain and recomputes
every `ALLOW` / `CLAMPED` verdict and the total executed amount from zero. A
mismatch reports the first `seq` that does not replay. The hash chain catches
edits; the replay catches a disagreement between two code paths about the
budget.

## What this does not do

- **It trusts the measured argument.** The gate reads `amount_arg` from the
  MCP request. It cannot verify that the amount the tool will actually move
  matches the amount the agent declared. A tool that accepts an opaque
  `invoice_id` needs a resolver, or the cap is unmeasurable and therefore
  refused.
- **The ledger is in memory by default.** It can be appended to a JSONL file
  with `ledger_path`, but persistence and concurrent writers are the
  deployment's responsibility. A restart without a restored ledger starts with
  an empty window.
- **A refund is not modelled.** Negative values are refused as unmeasurable
  rather than subtracting from the window. Refunds need an explicit,
  authenticated compensating event.
- **The window is wall-clock.** A caller cannot move it, but a non-monotonic
  host clock can make the window narrower or wider; entries timestamped after
  `now` are not counted.

## Adoption note (POLICY.md, integrate-first)

- **Cedar** (`cedar-policy`, Apache-2.0) is the right per-request policy engine
  and is tracked for export under R1-23. It is stateless by design, so it is the
  problem statement, not the fix.
- **`limits`** (MIT) is a maintained moving-window counter, but its counters are
  not tamper-evident and adopting it would add a runtime dependency to a core
  that is deliberately standard-library-only. The window arithmetic here is a
  few dozen lines over the ledger the product already keeps; the ledger,
  receipt and refusal semantics are the differentiator (POLICY.md §Build), so
  this is a case where building is cheaper than integrating.
