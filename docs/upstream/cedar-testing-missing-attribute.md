# Upstream draft: cedar-testing conformance test — missing attribute under agent schema

Status: **local draft — NOT SUBMITTED.** This file is the exact text
proposed for a Cedar testing/conformance contribution. Opening any
issue or PR upstream needs Salik's approval first; nothing here has
been filed. The local conformance case that pins the same behaviour
is `LC-045` in `conformance/v1/cases/045-cedar-missing-attribute-agent-schema.json`,
run by `conformance/v1/runner.py` (kind `cedar`) against
`tools/lokahi_policy_frontends.py`.

Target (confirm exact repository before filing): the Cedar policy
testing / conformance harness in the cedar-policy organisation.

---

## Proposed title

`[conformance] Missing context attribute under the agent schema must refuse, never permit`

## Proposed body

````markdown
### Summary

Add a conformance case: a `permit` whose `when` condition reads a
context attribute that the request does not carry must not produce a
permit. The expected result is a refusal whose diagnostics name the
missing attribute — an error, not a silent non-match and not an
explicit deny.

### Minimal repro

Policy:

```cedar
permit(principal, action == Action::"read_meter", resource)
  when { context.clearance == "approved" };
```

Request (agent schema supplies no `clearance`):

```json
{
  "principal": "User::alice",
  "action": "Action::read_meter",
  "resource": "Meter::M-104",
  "context": {}
}
```

Control: the same request with `"context": {"clearance": "approved"}`
is expected to permit.

### Expected vs actual

Expected:
- Absent `context.clearance` -> REFUSE (no permit), with a diagnostic
  identifying `context.clearance` as missing.
- The refusal is distinguishable from an explicit `forbid`/`Deny`:
  no rule said no; the decision could not be made.
  (In XACML terms: `Indeterminate`, not `Deny` and not `Permit`.)
- Present-and-approved `clearance` -> permit (control case).

Actual (Lokahi's deterministic Cedar-subset frontend today):
- Absent `context.clearance` -> `REFUSE` (correct direction: the
  permit does not match and the default is refuse), present
  `clearance == "approved"` -> `ALLOW`.
- But the refusal carries no named diagnostic at the evaluation
  layer: it collapses into the same default REFUSE as "no rule
  matched", so an operator cannot tell "attribute missing" from
  "policy said no" without re-deriving which operands were absent.
  This conformance case therefore also pins the diagnostic surface:
  `missing_attribute:context.clearance`.

### Why this case belongs in the suite

Agent-shaped requests routinely omit attributes a policy reads.
If a missing attribute could ever behave as "condition false,
keep evaluating" in a way that reaches a permit (a later permit,
a default-allow, or an `unless` whose negation succeeds on the
missing value), the gate fails open on exactly the requests that
carry the least information. The safe, testable contract is:
missing required attribute -> refuse, named, never permit.
````

## Local evidence

- Case: `conformance/v1/cases/045-cedar-missing-attribute-agent-schema.json`
  (`LC-045`, kind `cedar`, profile `agent`).
- Expected pinned there: `verdict: REFUSE`, `allowed: false`,
  `missing_attributes: ["context.clearance"]`,
  `reasons: ["missing_attribute:context.clearance"]`,
  `xacml_decision: Indeterminate`, `lokahi_outcome: REFUSED`,
  missing-attribute status.
- Implementation read first: `tools/lokahi_policy_frontends.py`
  (`parse_cedar_to_ir`, `evaluate_ir` — a condition whose operand
  cannot be resolved does not match, so an incomplete request
  fails closed rather than raising).
