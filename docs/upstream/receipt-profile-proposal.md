# Proposal: agent-decision receipt profile — `input_unmeasurable` and the required partial bound

Status: local draft prepared by the Lokahi project. This document has
**not** been submitted upstream; submission needs its maintainer's
approval. It proposes a *profile* of the draft receipt format — a named
conformance target with required semantics — not vendor extensions: two
fields carried *inside* the signed receipt body, with emitter and
verifier rules, so any conforming implementation interoperates.

## The problem: DENY and REFUSE are indistinguishable in the draft

The draft receipt distinguishes a request a policy *denied* from one it
*allowed*, but its reason vocabulary has no code for "the gate could not
decide because a required input could not be measured". Both situations
therefore travel under refuse-shaped outcomes alike:

- **Policy denial.** A rule matched and said no (a deny-list hit, a cap
  exceeded, a barred destination). Permission was considered and refused
  on the merits.
- **Fail-closed refusal on unmeasurable input.** No rule said no; nobody
  could say yes either, because a fact the decision needs was unknown —
  an unmeasured residency, an unvalidated argument schema, an amount or
  history that cannot be read. The gate fails closed, but the receipt
  says only that it refused.

A verifier, an auditor, or a counterparty reading such a receipt cannot
tell a deliberate denial from an inability to decide. Those are different
facts with different remedies (change the policy or the request, versus
fix the measurement), different liability, and different retry semantics.
XACML 3.0 already separates them — `Deny` versus `Indeterminate`, where
Indeterminate means "the PDP could not determine a decision, e.g. a
required attribute was missing" — and Lokahi's four-valued outcome
vocabulary (ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE) revives that
separation in its own words. The draft receipt profile should carry the
same separation in a reason code.

A second, related gap: a receipt may assert a **partial** outcome — some
of a bounded allowance was consumed, the rest was not — without stating
the bound it is partial *against*. A partial claim with no limit, unit,
consumed amount, or remainder is unverifiable: nothing ties "partial" to
any quantity a verifier can check.

## Proposed profile item 1: the `input_unmeasurable` reason code

When a decision fails closed because a required input could not be
measured, the receipt's reason list carries the named code
`input_unmeasurable`, alongside any more specific detail reasons an
implementation keeps (for example which fact was unknown).

Semantics:

- `input_unmeasurable` means: permission could not be established
  because a fact the decision required was not measurable at decision
  time (unknown, unmeasured, or an unmeasurable schema/amount/history/
  clock).
- It is **not** a policy denial. A receipt carrying it classifies as a
  refusal-for-unestablished-permission (XACML `Indeterminate`), never as
  a denial-from-a-rule (`Deny`).
- It is **not** for measured-bad input. An input that was measured and
  found invalid (a schema that validated and failed, a residency measured
  as denied) is a denial on the merits and takes its own reason.
- Detail reasons remain implementation vocabulary; the profile code is
  the interoperable token a foreign verifier keys on.

Example (fail-closed refusal; the specific unknown fact rides along as
detail):

```json
{
  "decision": "REFUSE",
  "outcome": "REFUSED",
  "reasons": ["unknown_fact:principal_kind", "input_unmeasurable"]
}
```

Contrast with a policy denial, which never carries the code:

```json
{
  "decision": "REFUSE",
  "outcome": "FORBIDDEN",
  "reasons": ["tool_on_pack_deny_list"]
}
```

## Proposed profile item 2: a REQUIRED `bound` on `status=partial`

A receipt with `status: "partial"` MUST carry a `bound` object:

```json
{
  "status": "partial",
  "bound": {"limit": 100, "unit": "USD", "consumed": 30, "remainder": 70}
}
```

| Field | Meaning |
|---|---|
| `limit` | The total bound the partial outcome is measured against. |
| `unit` | The unit of `limit`, `consumed`, and `remainder` (non-empty string). |
| `consumed` | How much of the bound this outcome consumed. |
| `remainder` | What is left: `limit - consumed`. |

Invariants, all REQUIRED:

- `limit`, `consumed`, and `remainder` are finite numbers (>= 0);
  booleans and non-finite values are invalid.
- `unit` is a non-empty string, identical in meaning across the three
  numbers.
- `consumed <= limit`.
- `remainder == limit - consumed` exactly. A stated remainder that
  disagrees with the arithmetic is invalid, not "approximately right" —
  a verifier must never silently prefer one field over the other two.

Emitter and verifier rules:

- An emitter MUST NOT emit a `partial` receipt without a valid `bound`,
  and MUST NOT emit one with an invalid bound. Refusing to emit is the
  compliant behaviour; a bound-less partial is not a degraded receipt,
  it is a profile violation.
- A verifier MUST reject a `partial` receipt whose bound is missing or
  invalid, and MUST reject an invalid bound at any status.
- A bound at status `complete` (or with no status) is permitted but must
  still validate.

Invalid examples a conforming verifier rejects:

```json
{"status": "partial"}                                                        // no bound
{"limit": 100, "unit": "USD", "consumed": 130, "remainder": 0}               // consumed > limit
{"limit": 100, "unit": "USD", "consumed": 30, "remainder": 71}                // remainder != limit - consumed
{"limit": 100, "unit": "", "consumed": 30, "remainder": 70}                   // empty unit
```

## Compatibility story

- **Additive inside the signed body.** Both items live inside the signed
  receipt body, so the receipt hash and signature cover them; there is no
  unsigned side-channel a tamperer could edit. A pre-profile receipt
  simply lacks `status`/`bound` and the profile reason code, and keeps
  verifying exactly as before — same hashes, same signatures, same
  decision words. Nothing is renamed or removed.
- **Absence is conforming, invalidity is not.** A verifier conforming to
  this profile accepts a receipt with no `status`/`bound` (a pre-profile
  or non-partial receipt) and rejects only: a partial receipt without a
  bound, an invalid bound wherever it appears, and an unknown status.
  Downgrading a partial receipt to "complete" by deleting its bound
  changes the signed body and breaks the hash/signature.
- **No new decision words.** `input_unmeasurable` is a reason code, not a
  verdict: the decision/outcome words are unchanged, so existing deny/
  refuse/allow consumers keep working, and the XACML mapping
  (REFUSED → Indeterminate, FORBIDDEN → Deny) is preserved.
- **Spelling.** The profile field is `remainder`. Implementations whose
  internal bound type derives a `remaining` value normalise to
  `remainder` on the wire (`remainder == limit - consumed`); accepting
  `remaining` as an input alias is harmless provided both spellings, if
  both present, agree.

## Conformance summary

An implementation conforms to this profile when:

1. decisions taken on unmeasurable required input carry the reason code
   `input_unmeasurable` (with any detail reasons alongside);
2. `status="partial"` receipts always carry a bound satisfying the
   invariants above, and emitters refuse to emit partial receipts that
   do not;
3. verifiers reject missing/invalid bounds and unknown statuses as
   specified, while accepting pre-profile receipts unchanged.

## Open questions for the draft maintainers

- Should the status vocabulary be registered (`complete` / `partial` /
  others) by the draft, or versioned with the profile?
- Is exact equality on `remainder == limit - consumed` acceptable for
  float-carrying units, or should the profile require integer minor
  units (as money already does) for bound arithmetic?
- Should `unit` draw on a shared registry (currency codes, SI units), or
  is a profiled free string with non-emptiness the right constraint?

## Local implementation

Lokahi implements this profile in `tools/lokahi_dak.py`
(`validate_receipt_bound`, `receipt_profile_problems`, the step-1
`input_unmeasurable` reason, and issuer refusal of bound-less partials),
with the named code defined in `tools/lokahi.py` (`INPUT_UNMEASURABLE`),
checked again by the SCITT statement layer (`tools/lokahi_scitt.py`), and
tested in `tests/test_receipt_profile.py`.
