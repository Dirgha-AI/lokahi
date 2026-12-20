# Policy static analysis lint (`lokahi-lint`)

`tools/lokahi_policy_lint.py` is a deterministic, stdlib-only static analyzer
for Lokahi policy documents; `tools/lokahi_lint.py` (console script
`lokahi-lint`) is its command-line surface. It catches authoring defects
before a policy is signed or loaded:

* **Shadowed rules** — an earlier catch-all or deny rule hides a later rule.
* **Conflicting rules** — an allow rule and a deny rule overlap on
  action/resource scope (and compatible conditions) without one fully
  covering the other.
* **Unreachable rules** — a rule with an empty scope (`in: []`) can never
  match.
* **Unknown / mistyped actions, effects and fields** — action scope values
  outside the optional action vocabulary, effect/verdict/class values outside
  the documented vocabulary, malformed condition operands or operators, and
  schema-unknown fields.
* **Missing typed inputs** — condition operands absent from `typed_inputs`,
  schema attributes used unguarded when not declared required, manifest tools
  with no `args` map, and physical tools with no `physical_envelope`.
* **Duplicate rule IDs** — repeated rule ids (and repeated pack deny entries).
* **Dead conditions** — contradictory conditions on one operand (two
  different equalities, an excluded value, an empty `in` list, crossed
  ordering bounds, a condition that contradicts the rule's scope) or
  malformed rule shapes.

## Supported documents

| Shape | Detection | Semantics checked |
|---|---|---|
| Canonical rule IR | `format == "lokahi-rule-ir/1"` or rules with `principal`/`action`/`resource` scopes | Deny/`REFUSE` wins over allow/`ALLOW` regardless of order |
| Ordered rule sets | bare JSON list, or object with `rules` and `effect` (optional `conditions` mapping/list) | First match wins |
| Manifests | object with `tools` (or manifest fields such as `node`, `informational`, `residency`) | Tool policy classes, typed `args` mapping to declared `informational` features, forbidden-target conflicts, physical-envelope requirement, unknown tool-policy keys |
| Policy packs | object with `tool_class_map` / `pack_id` | Tool classes, deny-list entries, obligation class names, embedded `policy_ir` / `ir` / `rules` |

A condition operand is a dotted identifier path. The optional `typed_inputs`
map declares the expected literal type of each operand (string/number/bool/
list/record, with `item_type` for lists). The optional `actions` /
`allowed_actions` list is the action vocabulary; both `Action::read_meter` and
`read_meter` spellings match an entry. A canonical rule IR document may also
carry a `schema` / `input_schema` document in the `lokahi-policy-schema/1`
format; it is checked with `lokahi_schema.validate_policy` and its findings map
onto lint codes.

## Findings and codes

Every finding is deterministic and carries `code`, `severity` (`error` or
`warning`), `message` (the reason), `rule_id` (and `rule_ids` for multi-rule
findings), plus optional `field`, `index` and `suggestion`. Findings are
sorted by `(rule_id, code, field, message)`.

| Code | Defect class |
|---|---|
| `shadowed_rule` | shadowed / hidden rule |
| `conflicting_rules` | overlapping allow vs deny rules |
| `unreachable_rule` | rule whose scope is empty |
| `unknown_action` / `mistyped_action` | unknown or mistyped action scope value |
| `unknown_effect` / `mistyped_effect` | unknown or mistyped effect/verdict/class |
| `unknown_field` / `mistyped_field` | unknown or mistyped field/operand/operator/literal |
| `missing_typed_input` | input not declared, required input unguarded, missing args/envelope |
| `duplicate_rule_id` | repeated rule id / deny-list entry |
| `dead_condition` | contradictory or unsatisfiable condition set |
| `malformed_rule` | malformed document/rule/condition shape or IR error list |

All definite authoring defects are errors; schema coverage warnings keep
warning severity.

## CLI

```bash
python tools/lokahi_lint.py policy.json
python tools/lokahi_lint.py --format json policy.json manifest.json
python tools/lokahi_lint.py --schema schema.json --actions read_meter,write_meter ir.json
python tools/lokahi_lint.py - < policy.json
```

Text output is one finding per line:

```text
path: rule_id: code [severity] message
```

JSON output is one object with `format: "lokahi-lint/1"`, per-file `reports`,
flattened `findings` (each with its `path`), and `summary` counts. Exit codes:
`0` clean or warnings only, `1` at least one error finding, `2` usage or I/O
error. The analyzer never raises on malformed policy input; malformed shapes
become findings.

Library use:

```python
from lokahi_policy_lint import lint_policy, lint_file

report = lint_policy(document, schema=..., actions=[...])
report.clean       # True when there are no findings
report.to_dict()   # deterministic JSON-safe report
```

## Planted defect gate and false-positive gate

* `tests/fixtures/policy_lint/planted_defects.json` lists planted fixtures,
  at least one per defect class, under `tests/fixtures/policy_lint/defects/`.
  `tests/test_policy_lint.py` asserts every planted defect is caught (100%).
* Benign fixtures under `tests/fixtures/policy_lint/benign/`, the shipped
  policy packs (`policies/*/*.manifest.json` and the DAK coding-agent pack),
  and a rule set generated from all 50 red-team golden scenarios must produce
  zero findings (0 false positives).

Run the targeted suite with:

```bash
python -m pytest tests/test_policy_lint.py -q
```

## Limits

The analyzer is conservative by design, not a solver: it proves simple
scope/condition coverage, overlap and contradiction relationships and leaves
undecidable constructs alone rather than guessing. A clean report means no
defect of the shapes above was found, not a proof of total policy correctness.
