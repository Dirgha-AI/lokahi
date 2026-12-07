# Upstream draft: cedar-policy issue — refuse-on-error diagnostics

Status: **local draft — NOT SUBMITTED.** This file is the exact text
proposed for an issue to the cedar-policy organisation. Opening the
issue needs Salik's approval first; nothing here has been filed.
Local evidence: `LC-045` in `conformance/v1/cases/` (kind `cedar`
in `conformance/v1/runner.py`), running against
`tools/lokahi_policy_frontends.py`.

Target (confirm exact repository before filing): the cedar-policy
organisation's Cedar policy/language repository.

---

## Proposed title

`Feature request: refuse-on-error diagnostics — evaluation errors must not read as Deny (or as a silent non-match)`

## Proposed body

````markdown
### Summary

When Cedar evaluation errors — for example a policy reads a context
attribute the request does not carry — the result should be able to
say so in a structured way: a refuse-on-error outcome with a
diagnostic naming the missing attribute (or the failing condition),
distinct from an explicit `forbid`/Deny and from "no rule matched".

Today a downstream gate built on a Cedar subset gets the safe
direction for free in the common case (the erroring permit does not
match, so the default refuses), but the refusal is
indistinguishable from a policy denial and from a no-match. Operators
cannot tell "fix the request/schema" from "change the policy", and
auditors cannot tell "a rule said no" from "we could not decide".

We propose, as an additive and preferably opt-in surface:

1. **Structured error diagnostics** on the evaluation result, e.g.
   `{"code": "missing_attribute", "attribute": "context.clearance",
   "policy_id": "<id>", "effect": "error"}`.
2. **A refuse-on-error mode** in which an evaluation error produces
   a refusal result (never a permit, never a skip to later permits)
   that carries those diagnostics — so a PEP can fail closed while
   still logging *why* it could not decide.
3. **A conformance case** pinning the missing-attribute behaviour
   (see the minimal repro below; our local equivalent is Lokahi
   conformance case LC-045).

### Minimal repro

Policy:

```cedar
permit(principal, action == Action::"read_meter", resource)
  when { context.clearance == "approved" };
```

Request — the agent schema supplies no `clearance`:

```json
{
  "principal": "User::alice",
  "action": "Action::read_meter",
  "resource": "Meter::M-104",
  "context": {}
}
```

Control: the same request with `"context": {"clearance": "approved"}`
permits.

### Expected vs actual

Expected:
- Absent `context.clearance` -> refusal, never a permit and never a
  fall-through to a later permit (including via an `unless` whose
  negated condition would otherwise succeed on the missing value).
- The result names the missing attribute in diagnostics.
- The refusal is classified as could-not-decide (XACML
  `Indeterminate` in our mapping; Lokahi outcome `REFUSED`), not as
  an explicit Deny from a matching `forbid`, and not as ALLOW.

Actual (our deterministic subset frontend, Lokahi
`tools/lokahi_policy_frontends.py`, profile `agent`):
- Absent `context.clearance` -> `REFUSE`; control with
  `clearance == "approved"` -> `ALLOW`. The direction is safe.
- But no diagnostic is emitted by evaluation: the refusal is the
  bare default, identical in shape to "no rule matched". Our
  conformance runner has to re-derive the missing operands to
  produce `missing_attribute:context.clearance`. That re-derivation
  is exactly the surface we are asking Cedar to provide natively,
  so every downstream gate does not reinvent it (and cannot get it
  subtly wrong, e.g. succeeding on `unless`).

### Compatibility

- Additive: existing permit/forbid results are unchanged; diagnostics
  appear only on erroring evaluations, and refuse-on-error can ship
  opt-in first.
- No new decision word is required upstream: we only ask that the
  error be *visible and named* where a decision is produced, so
  downstream vocabularies (ours: REFUSED -> XACML Indeterminate)
  can classify it without guessing.

### Questions for maintainers

1. Should a missing-attribute evaluation error be a Deny, an
   Indeterminate-style error result, or caller-configurable?
2. Is there an existing diagnostics/error channel we should use
   instead of a new field? If so, a conformance case pinning it
   would close this request.
3. Should refuse-on-error also cover type errors and unknown
   entity attributes, with the same diagnostic shape?
````

## Local evidence

- `conformance/v1/cases/045-cedar-missing-attribute-agent-schema.json`
  (`LC-045`): expects `INDETERMINATE` / `allowed: false`,
  `missing_attributes: ["context.clearance"]`,
  `xacml_decision: Indeterminate`, `lokahi_outcome: REFUSED`.
- Frontend read first: `tools/lokahi_policy_frontends.py`
  (`parse_cedar_to_ir`, `evaluate_ir`); robot-profile
  refuse-on-error for *parse* errors already exists there (T-163) —
  this draft asks for the analogous *evaluation-error* diagnostics.
