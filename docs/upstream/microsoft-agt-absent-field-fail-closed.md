# Upstream draft: Microsoft AGT conformance test — fail-closed meaning for an absent field

Status: **local draft — NOT SUBMITTED.** This file is the exact text
proposed as a conformance test / issue for Microsoft's Agent
Governance Toolkit (AGT). Filing it needs Salik's approval first;
nothing here has been filed. Local evidence: `LC-046` in
`conformance/v1/cases/046-agt-absent-field-fail-closed.json`
(kind `evaluate_rules` in `conformance/v1/runner.py`), running
`lokahi.evaluate_rules` in `tools/lokahi.py`.

Target (confirm exact repository before filing): Microsoft's Agent
Governance Toolkit (AGT).

---

## Proposed title

`[conformance] Pin fail-closed semantics for an absent field: missing required attribute must refuse, never skip to allow`

## Proposed body

````markdown
### Summary

Please pin, as a conformance case, what "fail closed" means when a
governance rule is gated on a field the agent request does not
carry. Our proposed contract:

1. The request is **not allowed** (no permit, no fall-through).
2. The gating rule is **not skipped** in favour of a later allow:
   "cannot read the condition" is not "condition is false".
3. The result is **named**: it carries a missing-attribute
   diagnostic (could-not-decide / indeterminate), distinct from a
   measured DENY (field present, value refused) and from
   NOT_APPLICABLE (no rule matched).

### Minimal repro (AGT-shaped rules)

Rules, evaluated in order:

```json
[
  {"id": "allow-read-approved", "effect": "allow",
   "conditions": {"tool": "read_meter", "clearance": "approved"}},
  {"id": "fallback-allow", "effect": "allow"}
]
```

Request attributes — note `clearance` is absent:

```json
{"tool": "read_meter"}
```

Controls:
- `{"tool": "read_meter", "clearance": "approved"}` -> ALLOW.
- `{"tool": "read_meter", "clearance": "guest"}` -> the first rule
  does not match on its measured value (whatever the policy set
  then decides, it must not be reported as "missing attribute").

### Expected vs actual

Expected:
- Absent `clearance` -> fail-closed refusal, classified
  could-not-decide (our words: verdict `indeterminate`, outcome
  `REFUSED`, XACML `Indeterminate` with missing-attribute status),
  reason `missing_attribute:clearance`, `allowed: false`.
- The unconditional `fallback-allow` rule is never reached: an
  erroring/unreadable condition stops evaluation, it does not
  degrade to "rule did not match, try the next rule".

Actual (Lokahi's ordered rule engine today, which this draft
proposes AGT model word-for-word):
- Exactly the expected behaviour above — see the local evidence.
  We raise this draft because the *wording* is not yet pinned in a
  shared conformance suite: an implementation that treats a
  missing field as a non-match would pass every present-field
  test and still fail open on the least-informed requests
  (`{"tool": "read_meter"}` reaching `fallback-allow` above).

If AGT already behaves this way, this draft simply asks for the
case to be added to AGT's conformance tests so the behaviour is
pinned against regressions. If it does not, we ask for the
fail-closed reading above to be adopted as the conformance
expectation.

### Why "absent" must differ from "false" and from "no match"

- Absent field: the gate lacks the fact it was asked to check —
  could not decide. Remedy: supply/measure the field, retry.
- Present-but-refused value: a rule matched and said no — DENY.
  Remedy: change the policy or the request.
- No rule matched: no policy decision was made — NOT_APPLICABLE.
  Remedy: none; it is not a permit.

Collapsing the first into either of the other two either lies on
the receipt (DENY) or opens the gate (fall-through to allow).
````

## Local evidence

- Case: `conformance/v1/cases/046-agt-absent-field-fail-closed.json`
  (`LC-046`, kind `evaluate_rules`).
- Expected pinned there: `verdict: indeterminate`,
  `outcome: REFUSED`, `on_fail: exception`, `allowed: false`,
  `reasons: ["missing_attribute:clearance"]`,
  `xacml_decision: Indeterminate`, `lokahi_outcome: REFUSED`,
  missing-attribute status — with a later unconditional allow rule
  present in the same rule set, proving no fall-through.
- Implementation read first: `tools/lokahi.py:evaluate_rules`
  (a missing condition attribute returns `indeterminate`
  immediately; see also `tests/test_engine_states.py`,
  `test_missing_attribute_is_indeterminate_fail_closed`).
