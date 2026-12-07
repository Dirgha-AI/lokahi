# Upstream draft: OWASP agent-control standard PR — add an UNMEASURABLE verdict

Status: **local draft — NOT SUBMITTED.** This file is the exact text
proposed for a pull request against the OWASP agent-control
standard. Opening the PR needs Salik's approval first; nothing here
has been filed. Local evidence: `LC-046` (absent required field ->
`indeterminate`/`REFUSED`) and `LC-045` (missing Cedar attribute ->
`REFUSE`/`Indeterminate`) in `conformance/v1/cases/`, plus the
existing local draft `docs/upstream/receipt-profile-proposal.md`
(`input_unmeasurable`, T-173).

Target (confirm exact repository/publication before filing): the
OWASP agent-control standard.

---

## Proposed PR title

`Add UNMEASURABLE verdict: could-not-establish is neither DENY nor ALLOW`

## Proposed PR body

````markdown
### Problem

A binary ALLOW/DENY verdict conflates two different refusals:

- **DENY** — a rule matched and said no (measured input, policy
  refused it). Remedy: change the policy or the request.
- **Could not establish permission** — a fact the decision needs
  was absent or unmeasurable at decision time (a required field is
  missing, an amount/history/clock cannot be read, an evaluation
  errored, the policy itself is unverifiable). No rule said no;
  nobody could say yes either. Remedy: fix the measurement/schema,
  then retry.

Forcing the second case into DENY makes receipts and audit logs lie
about *why* the gate refused, and — worse — invites implementers to
treat "no rule fired" as a pass when a required field is absent.
Agent control needs the distinction as a first-class verdict,
because agents routinely omit fields a policy reads.

### Proposed change

Add a verdict, `UNMEASURABLE`, alongside ALLOW, DENY (and any
existing NOT_APPLICABLE-style outcome):

| Verdict | Meaning | PEP action |
|---|---|---|
| `ALLOW` | Permission established | Proceed |
| `DENY` | A policy rule matched and refused measured input | Do not proceed; policy/request is at fault |
| `UNMEASURABLE` | Permission could not be established because required input was absent/unmeasurable, evaluation errored, or the policy was unverifiable | **Do not proceed** (fail closed); fix measurement/schema, then retry |
| `NOT_APPLICABLE` | No rule matched; no policy decision was made | Per existing standard text; never a permit by itself |

Normative points:

1. `UNMEASURABLE` MUST NOT be reported as `DENY`, and MUST NOT be
   treated as `ALLOW` by any conforming consumer.
2. A missing required field is `UNMEASURABLE`, never a silent
   non-match: evaluation does not skip a rule whose condition
   cannot be read and fall through to a later allow.
3. The verdict SHOULD carry a machine-readable reason naming the
   missing/unmeasurable input, e.g. `missing_attribute:clearance`
   (our local spelling; the standard may choose its own code).
4. XACML interop: `UNMEASURABLE` maps to `Indeterminate`
   (missing-attribute where a field is absent), `DENY` to `Deny`,
   `ALLOW` to `Permit` — the separation XACML already keeps and
   this draft revives for agent control.

### Minimal example

Rules (evaluated in order):

```json
[
  {"id": "allow-read-approved", "effect": "allow",
   "conditions": {"tool": "read_meter", "clearance": "approved"}},
  {"id": "fallback-allow", "effect": "allow"}
]
```

Request attributes — `clearance` is absent:

```json
{"tool": "read_meter"}
```

Expected: `UNMEASURABLE` (reason `missing_attribute:clearance`);
the fallback allow is never reached.
With `"clearance": "approved"` added, the same rules ALLOW.

### Expected vs actual

Expected (new standard text): the example above is UNMEASURABLE
fail-closed, distinctly not DENY and not ALLOW.

Actual (binary-verdict drafts/implementations without this
verdict): the example must be squeezed into DENY (a rule never
matched, so "denied" misstates the cause) or risks NOT_APPLICABLE/
fall-through (the absent field silently skips the first rule).
Our local rule engine already returns the proposed behaviour —
verdict `indeterminate`, outcome `REFUSED`, reason
`missing_attribute:clearance`, `allowed: false` — pin it as
conformance case LC-046; what is missing is the standard-level
word so independent implementations interoperate on it.

### Compatibility

- Additive: existing ALLOW/DENY results keep their meaning; only
  decisions that binary vocabularies currently misclassify move
  to `UNMEASURABLE`.
- Implementations that cannot yet emit it SHOULD map it to their
  closest refusal word internally but MUST NOT emit it as DENY on
  the wire once this text is adopted.

### Open questions for maintainers

1. Name: `UNMEASURABLE` vs `INDETERMINATE` vs `REFUSED`?
   (We propose UNMEASURABLE to name the remedy — measure the
   input — but will take the standard's word.)
2. Should unverifiable policy (unsigned/expired/wrong-key) be
   UNMEASURABLE too, or a separate policy-level error?
3. Should the reason code live in the verdict object (as above)
   or only in an attached diagnostics/receipt profile?
````

## Local evidence

- `conformance/v1/cases/046-agt-absent-field-fail-closed.json`
  (`LC-046`, kind `evaluate_rules`): absent `clearance` ->
  `verdict: indeterminate`, `outcome: REFUSED`, `allowed: false`,
  `reasons: ["missing_attribute:clearance"]`,
  `xacml_decision: Indeterminate`, even with a later unconditional
  allow rule present.
- `conformance/v1/cases/045-cedar-missing-attribute-agent-schema.json`
  (`LC-045`, kind `cedar`): the Cedar-frontend form of the same
  distinction, `REFUSE` -> `Indeterminate`/`REFUSED`.
- Prior art in-repo: `docs/SPEC.md` outcome vocabulary
  (REFUSED = permission could not be established -> XACML
  Indeterminate), `tools/lokahi_xacml.py`, and the receipt-profile
  draft in `docs/upstream/receipt-profile-proposal.md`.
