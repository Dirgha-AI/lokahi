# Explain traces (v1)

Every deny, escalation or indeterminate decision carries a deterministic JSON
trace: the decisive rule id, a canonical masked input object, and ordered rule
steps. Callers may request `notes`, `fails`-style levels via the `explain`
argument: `none`, `notes`, `fails` (default carried by every deny), or `full`.

Trace schema: `docs/schemas/explain-trace-v1.schema.json`.

## Levels

| Level | Steps included | Details |
| --- | --- | --- |
| `none` | none (legacy response only) | no trace |
| `notes` | every evaluated rule (decisive + short notes) | compact step fields only |
| `fails` | failing/error steps, decisive deny step fallback | compact step fields only |
| `full` | all evaluated rules including `pass`/`skipped` | per-step inputs and observed values |

Denies always carry at least a `fails` trace. Allows carry a trace only when a
level is requested. `evaluate(..., explain=...)`, `evaluate_rules(...,
explain=...)`, `gateway.intercept(..., explain=...)`, `DecideRequest.explain`,
the HTTP `?explain=` query parameter (auth-gated; never agent control
metadata) and the FastMCP `decide` tool all accept the same vocabulary.

## Determinism

- `now` is captured once per evaluation and injectable for tests.
- Inputs are canonicalised (sorted lists/keys) and masked with the decision-log
  masking pipeline; `inputs_digest` is the JCS SHA-256 of the masked inputs.
- `trace_hash = sha256(JCS(trace without trace_id/trace_hash))` and
  `trace_id = "sha256:" + sha256(JCS(trace with trace_hash))`; recomputing
  either must match byte-for-byte (`validate_trace`).
- Depth, item count and string length caps truncate oversized inputs
  fail-closed.

## Rule ID taxonomy

Manifest rules (normative order in the engine):

- `R1.manifest.unsigned`
- `R2.manifest.unverifiable`
- `R3.manifest.expired`
- `R4.forbidden_target`
- `R5.feature_out_of_manifest`
- `R5.physical_envelope`
- `R6.jurisdiction_mismatch`
- `R7.residency_violation`
- `R8.exception_rate_exceeded`
- `R9.within_manifest`
- `R13.suspended_by_ring`
- `R10.requester_in_ring`
- `R11.requester_operator_in_ring`
- `R12.declaring_party_in_ring`
- `R14.non_response`
- `R15.quorum`

Gateway layers:

- `G.failsecure`, `G.killswitch`, `G.tool_acl`, `G.tool_pinning`,
  `G.malformed_arguments`, `G.layer1_preflight`, `G.control_metadata`,
  `G.policy_error`, `G.sequence_error`, `G.tool_not_in_manifest`,
  `G.argument_policy`, `G.sequence_budget`, `G.content_classifier`,
  `G.threshold_consent`, `G.temporal_replay`, `G.decisions_tier`, `G.executor`

Generic ordered-rule evaluation uses `rule:<id>` (or `rule:<index>` when a
rule has no id); evaluation errors use `rule:evaluation_error`.

## Transport exposure

Gateway responses add `rule_id`, `inputs`, `trace` and `_meta.trace_digest`
to the receipt data; `lokahi_ops.DecideResult` carries the same fields;
AuthZEN responses put `rule_id`, `trace_digest` and `trace` in `context`;
the decision log records `rule_id` and `trace_digest`. Ledger entries may
carry optional `rule_id` / `explain_trace_digest` evidence fields; older
entries are unchanged.
