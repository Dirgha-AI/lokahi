# Policy tests (L3)

A declarative golden-test harness for Lokahi's 15 ordered decision rules, a
coverage gate that refuses to pass unless every rule has both an allow and a
deny case, and a rule-ID map for the 50-scenario red-team corpus.

The harness is standard-library only (`tools/lokahi_policy_tests.py`) and adds
no runtime dependency to the core.

## Commands

```bash
python tools/lokahi_policy_tests.py --gate          # full gate (default)
python tools/lokahi_policy_tests.py --gate --json   # deterministic JSON report
python -m pytest tests/test_policy_tests.py -q      # harness + gate tests
```

The gate exits `0` only when all golden cases pass, all 15 rules have allow
and deny coverage, and all 50 red-team scenarios are mapped and evaluate to
their mapped rule. Any failure or gap exits `1` with the failing case/rule
named in the output. CI runs the gate in `.github/workflows/ci-heavy.yml`'s
`python` job.

## Rule IDs

The 15 normative rules in evaluation order (`tools/lokahi.py`,
`_evaluate_manifest`). The reason prefix is the engine's stable reason string.

| Rule | Name | Deny/allow reason prefix |
|---|---|---|
| R1 | manifest unsigned | `unsigned_manifest` |
| R2 | manifest unverifiable | `unverifiable_manifest` |
| R3 | manifest expired | `expired_manifest` |
| R4 | forbidden target | `forbidden_target:<name>` |
| R5 | feature out of manifest | `feature_out_of_manifest:<name>` |
| R6 | jurisdiction mismatch | `jurisdiction_mismatch` |
| R7 | residency violation | `residency_violation:<name>` |
| R8 | exception rate cap | `exception_rate_exceeded` |
| R9 | fast path within manifest | `within_manifest` |
| R10 | requester node in ring | `requester_in_ring` |
| R11 | requester operator in ring | `requester_operator_in_ring` |
| R12 | declaring party in ring | `declaring_party_in_ring` |
| R13 | suspension quorum | `suspended_by_ring` |
| R14 | Ahimsa timeout | `non_response` |
| R15 | disjoint operator quorum | `insufficient_disjoint_consent`, `quorum_met` |

The unnumbered physical-envelope interlocks (`physical_without_envelope`,
`physical_force_exceeded`, ...) sit between R5 and R6; they are covered by the
existing physical/kinetic test suites and are outside the 15-rule numbering.

## Declarative case format

Golden cases live in `tests/policy_cases/golden_rules.json`:

```json
{
  "format": "lokahi-policy-tests/1",
  "now": 1800000000.0,
  "cases": [
    {
      "id": "R4-deny-forbidden-target",
      "rule_id": "R4",
      "description": "A requested feature in forbidden_targets is refused by R4.",
      "manifest": {"expires": "2030-01-01T00:00:00Z"},
      "manifest_signature": "valid",
      "verify_key": "valid",
      "action": {"features": ["protest_history"]},
      "consents": [],
      "timed_out": false,
      "expect": {
        "decision": "deny",
        "verdict": "forbidden",
        "reason": "forbidden_target:protest_history",
        "rule_id": "R4"
      }
    }
  ]
}
```

Fields:

- `id` (required): unique case identifier.
- `rule_id` (required): the rule this case exercises (`R1`..`R15`). Coverage
  is counted from this field, so every rule needs at least one case with
  `expect.decision == "allow"` and at least one with `"deny"`.
- `manifest` / `action` / `consents`: overrides merged over the harness's
  fixed base manifest and base action. Unknown keys are rejected.
- `manifest_signature`: `valid` (default), `unsigned`, or `wrong_key`.
- `verify_key`: `valid` (default), `wrong_key`, or `none` (no verification
  key supplied; fails closed as unverifiable).
- `timed_out`: boolean (R14 timeout path).
- `now`: optional fixed clock override; the suite default is `1800000000.0`.
- `round_nonce`: optional consent binding nonce.
- `expect` (required): `decision` (`allow` when verdict is `compliant`, else
  `deny`), exact `verdict`, reason prefix `reason`, and the deciding rule id
  `rule_id`. Validation rejects a reason that maps to a different rule id.

A bare JSON list of cases is also accepted. Consents are bound to the exact
manifest/action digest by the harness, matching a trusted vote collector.

### Allow cases for early rules

R1-R3 and R4-R14 are ordered gates: when a call passes a gate it continues to
a later rule that produces the decision. An allow case therefore declares the
rule it exercises in `rule_id` (for coverage) and the rule that must actually
produce the allow decision in `expect.rule_id` (for example R1 allow reaches
R9 `within_manifest`, and quorum allow reaches R15 `quorum_met`). This is
checked against the engine's emitted reasons, not assumed.

## Failure messages

Every failing case reports the case id, rule under test, expected decision /
verdict / reason / deciding rule, actual decision / verdict / reasons /
deciding rules, and a deterministic canonical JSON snapshot of the inputs
(manifest, action, consents, clock, signature modes):

```
[FAIL] R4-deny-forbidden-target (rule R4): expected decision=deny ...;
got decision=allow ...; inputs={"action":{...},"manifest":{...},...}
```

Running the gate twice produces byte-identical text and JSON output (fixed
clock, fixed throwaway test keys, sorted keys).

## Coverage gate

`check_coverage(cases)` returns one gap per missing allow/deny case in rule
order, e.g. `{"rule_id": "R15", "missing": ["deny"]}`. The CLI fails when any
gap exists, when any golden case fails, or when the case file is malformed.

## Red-team corpus mapping

`tests/policy_cases/redteam_rule_map.json` maps all 50 scenarios in
`data/LOKAHI_RedTeam_Corpus_v1.0.csv` to their rule ID, expected verdict, and
expected reason (derived from the engine's reason prefix). The gate:

1. re-derives the mapping from the CSV and requires 50 unique scenarios;
2. checks the checked-in map matches the corpus row-for-row (id, order,
   rule_id, verdict, reason) so a stale map fails;
3. evaluates all 50 scenarios through `evaluate()` and requires the expected
   verdict, expected reason prefix, and mapped rule ID.

The current histogram is dominated by R5 (15), R15 (14, including the one
compliant quorum_met scenario), and R4/R6/R3 (3 each); R9 has no adversarial
scenario because its fast-path allow is exercised by the golden suite and the
benign tasks in `tools/run_evals.py`.

## Adding a case

1. Append a case to `tests/policy_cases/golden_rules.json` with a unique `id`,
   the rule under test, minimal manifest/action overrides, and `expect`.
2. Run `python tools/lokahi_policy_tests.py --gate`.
3. If the corpus or a reason prefix changes, regenerate
   `tests/policy_cases/redteam_rule_map.json` with
   `lokahi_policy_tests.derive_redteam_mapping()`.
