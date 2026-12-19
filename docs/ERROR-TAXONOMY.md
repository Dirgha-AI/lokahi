# Fail-closed error taxonomy and MCP gateway conformance (L6)

Lokahi refuses by default: silence means no. This document defines the finite
taxonomy every refusal uses and the fault-injection matrix that proves each
fault path is an explicit DENY with a named code and reason.

## The finite taxonomy

The closed set lives in `tools/lokahi_errors.py` (`CODES`, `ERRORS`). There is
no allow code. Every non-permitting decision carries a code from this list plus
a human-readable sentence; the legacy `reasons` strings are unchanged.

| Code | Human reason | Typical legacy reasons |
|---|---|---|
| `timeout` | A deadline or approval window elapsed before permission was established. | `non_response`, `*_timeout`, `timeout:<tool>` |
| `malformed_call` | The request was not a well-formed JSON-RPC tools/call message. | `malformed_call:*`, `malformed_arguments` |
| `unknown_rule` | A policy rule id, effect, or shape is not in the finite rule set. | `unknown_rule:<id>`, `indeterminate:unknown_rule_effect:*`, `indeterminate:malformed_rule:*` |
| `invalid_manifest` | The policy manifest is missing, malformed, or expired. | `expired_manifest`, `invalid_manifest` |
| `signature_invalid` | A required manifest, approval, or re-arm signature is missing or does not verify. | `unsigned_manifest`, `unverifiable_manifest`, `rearm_signature_invalid` |
| `policy_unavailable` | No usable tool policy is loaded, so permission cannot be established. | `no_tool_policy`, `invalid_tool_policy`, `invalid_sequence_policy`, `layer1_preflight_unavailable` |
| `approval_expired` | An approval for this call has expired and cannot count. | `approval_expired`, `approval_expired_at_execution` |
| `approval_required` | The call requires signed approval that has not been granted. | `insufficient_disjoint_consent` |
| `execution_failed` | A policy-allowed call could not be executed safely. | `execution_refused`, `executor_error:*`, `sandbox_error` |
| `policy_denied` | The signed policy refused this call. | `tool_not_in_manifest:*`, `forbidden_target:*`, `argument_out_of_policy:*`, `sequence_cap_exceeded:*`, kill-switch/ACL refusals |
| `internal_error` | The gate hit an internal error and failed closed. | `internal_error:*`, `secure_state:*_exception:*`, `indeterminate:evaluation_error:*`, `indeterminate:rule_error:*` |

Rules for classification:

1. **Closed set.** `lokahi_errors.code_for_reason()` maps a legacy reason to
   one code; `code_for_reasons()` picks the most specific code when a decision
   carries several reasons. Empty/unreadable reasons map to `internal_error`.
2. **Never an allow.** The classifier only chooses denial codes; an unknown
   ordinary policy reason maps to `policy_denied`.
3. **Named expired approvals.** When the out-of-band approval store holds an
   expired approval for the exact action digest and quorum is not met, the
   gateway appends `approval_expired` to the decision reasons. The approval
   still never counts toward quorum.
4. **Engine faults stay denials.** An engine evaluation exception becomes
   `indeterminate` (`REFUSED`) with `indeterminate:evaluation_error:<Type>`;
   a gateway cascade exception locks fail-secure and records
   `secure_state:cascade_exception:<Type>`. Even without a fail-secure manager
   the gateway returns an explicit `internal_error` DENY instead of raising.
5. **Malformed input is data, not passthrough.** A non-object JSON-RPC message,
   wrong `jsonrpc` version, missing method, non-object `params`, or missing
   tool name is refused with `malformed_call:*` before any policy layer. Only
   a well-formed non-`tools/call` request passes through.
6. **Unknown rules fail closed.** `evaluate_rules(..., known_rule_ids=...)`
   refuses a rule id outside the finite registry with `unknown_rule:<id>`
   (`indeterminate`, `allowed=False`). An unknown effect is also
   `indeterminate` and classifies as `unknown_rule`.

## Wire shape

A policy refusal (legacy JSON-RPC envelope from `LokahiMCPGateway.intercept`)
now carries the code and reason beside the existing fields:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "allowed": false,
  "error": {
    "code": -32001,
    "message": "LOKAHI_FORBIDDEN: malformed_call:invalid_params",
    "error_code": "malformed_call",
    "reason": "malformed_call:invalid_params",
    "data": {
      "verdict": "forbidden",
      "outcome": "REFUSED",
      "reasons": ["malformed_call:invalid_params"],
      "error_code": "malformed_call",
      "error_reason": "The request was not a well-formed JSON-RPC tools/call message.",
      "reason": "malformed_call:invalid_params"
    }
  }
}
```

MCP `tools/call` surfaces (`lokahi_ops.tool_result`) keep the T-150 shape — a
refusal is a tool-execution error (`isError: true`, no `structuredContent`) —
and expose the same fields under `_meta.lokahi` (`error_code`, `error_reason`,
`reason`, `reasons`). An allowed call has no `error_code`. A malformed JSON
line remains the JSON-RPC parse error (`code: -32700`, `message: "parse error"`,
`allowed: false`) for compatibility with the published wire contract.

CLI startup refusals (`lokahi`, `python -m tools.mcp_relay`) name the code:

```
lokahi: refusing to start: no manifest verification key (...) [error_code=signature_invalid]
```

The taxonomy itself is machine-readable:

```bash
python tools/lokahi_errors.py --json
```

## Fault-injection conformance matrix

`tools/conformance.py` runs these checks in-process, and
`tests/test_fail_closed_taxonomy.py` pins each one plus the CLI/JSON output:

| Fault injected | Required result |
|---|---|
| Approval window closes without quorum | DENY, `non_response`, `error_code=timeout` |
| Non-object / bad version / missing method / bad params / missing tool name / non-object arguments | DENY, `malformed_call:*`, `error_code=malformed_call` |
| Unknown rule id (`known_rule_ids`) or unknown effect | `indeterminate` / `allowed=False`, `unknown_rule:*`, `error_code=unknown_rule` |
| Unsigned manifest, wrong verification key, missing verifier at startup | DENY / startup refusal, `signature_invalid` |
| Missing tools policy / invalid tool policy | DENY, `policy_unavailable` |
| Expired manifest | DENY, `expired_manifest`, `error_code=invalid_manifest` |
| Engine exception during cascade | DENY, fail-secure lock, `error_code=internal_error`, ledger verifies |
| Expired approval for the action digest | DENY, `approval_expired`, `quorum_met=0`, `error_code=approval_expired` |

Run the targeted checks:

```bash
python -m pytest tests/test_fail_closed_taxonomy.py -q
python tools/conformance.py --json
```

The conformance CLI exits 0 only when every check passes; its `--json` output
lists each fault check by name with `passed` and `detail`.
