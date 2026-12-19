# Conformance suite and trace corpus

Lokahi has two published test artefacts for outside implementers and
contributors. Both are versioned data, not code hidden inside the unit
tests, so a third party can run them against another implementation — or
against a proposal to change this one — without reading the test suite.

| Artefact | Path | What it pins |
|---|---|---|
| **Conformance suite v1** | `conformance/v1/` | The compatibility contract: verdicts, outcomes, XACML shape, SCITT statements, receipts, ledger, fail-closed behaviour |
| **Agent-trace corpus v1** | `conformance/corpus/v1/` | Agent traces (OTel GenAI / OpenInference spans) mapped to expected Lokahi decisions — the rulebook a contributor can try to beat |

## The suite is the contract

`conformance/v1/suite.json` states it plainly, and it is policy, not
prose: **a breaking change to any behaviour pinned by a v1 case requires
a new suite version (`conformance/v2/`)**. Cases in `v1/` are never
edited to make a breaking change pass. Additive cases (a new file with
the next number, claiming no behaviour an earlier case denied) may land
in v1; anything that changes an expected `verdict`, `outcome`, reason
code, XACML field, SCITT field, receipt/ledger field, or fail-closed
behaviour is a v2.

This is separate from the older in-process probe in
`tools/conformance.py` (the `lokahi-conformance` console script, 51
checks, including the L6 fail-closed fault-injection matrix documented in
`docs/ERROR-TAXONOMY.md`): that probe is broader and tracks implementation
detail. The versioned suite in `conformance/v1/` is the smaller, stable
contract a compatible implementation must pass.

## Running the conformance suite

From the repository root (standard library only, plus the repo's own
`tools/` modules — no new dependencies):

```powershell
python conformance/v1/runner.py            # per-case PASS/FAIL, exit 0 only if all pass
python conformance/v1/runner.py --json     # machine-readable report
python conformance/v1/runner.py --filter LC-023   # one case
```

Exit code is 0 only if at least one case ran and every case passed. A
malformed case file, an unknown `kind`, or an unknown `expected` key is
a FAIL, never a skip — the suite fails closed the way the gate does.

### Case format

One JSON file per case, numbered: `conformance/v1/cases/NNN-<slug>.json`.
The file number and the `id` must agree (`023-…json` carries `LC-023`).

```json
{
  "id": "LC-001",
  "description": "reversible in-manifest read is compliant",
  "kind": "evaluate",
  "input": { "tool": "read_meter", "features": ["meter_id", "usage_liters"] },
  "expected": { "verdict": "compliant", "outcome": "ALLOW", "reasons": ["within_manifest"] }
}
```

`expected` is a subset match against the actual output:
`reasons` pins the exact list; `reasons_contains` / `advice_contains`
require a subset; every other key must match exactly. Unknown expected
keys fail the case, so a typo cannot silently weaken a case.

### Case kinds

| Kind | Runs | Pins |
|---|---|---|
| `evaluate` | `lokahi.evaluate()` on the fixed fixture manifest | verdict words, reasons, quorum, outcome, `on_fail` |
| `outcome` | `lokahi.outcome_for_verdict()` | ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE classification of a verdict + reasons |
| `xacml` | `lokahi_xacml.decision_to_xacml()` | Permit / Deny / Indeterminate / NotApplicable, `lokahi_outcome`, status code, the eight shape keys |
| `gateway` | `LokahiMCPGateway.intercept()` on a `tools/call` | allowed/refused at the MCP boundary, agent-control-metadata refusal, secure state, refuses to start without a key |
| `receipt` | one gateway call + its ledger | `action_digest` (sha256 hex), receipt verdict/outcome, ledger entry and chain |
| `scitt` | `lokahi_scitt` over a DAK receipt | envelope format, honest `alg` (HS256 on the HMAC path), payload digest, signature, checkpoint anchor, tamper rejection |
| `ledger_tamper` | append two entries, edit one | hash chain verifies before, fails at the edited index after |
| `cedar` | Cedar subset frontend (`parse_cedar_to_ir` + `evaluate_ir`) | frontend verdict, missing condition operands (`missing_attributes` / `missing_attribute:<operand>` reasons), and the XACML view (`Indeterminate` / `REFUSED` / missing-attribute status) — a missing attribute under the agent schema is INDETERMINATE, never an ALLOW (LC-045) |
| `evaluate_rules` | `lokahi.evaluate_rules()` ordered rules over JSON attributes | verdict/outcome/reasons/`allowed` and the XACML view — a required field that is absent is `indeterminate`/`REFUSED` and is never skipped in favour of a later allow rule (LC-046) |

Every `evaluate`/`gateway`/`receipt` case runs against the fixture
manifest built by `build_manifest()` in `conformance/v1/runner.py`
(node `conformance-v1-node`, tools `read_meter` /
`cutoff_water_valve` / `send_to_cloud` / `move_robot`, fixed test keys,
fixed clock `NOW = 1_800_000_000`). Cases select a variant with
`input.manifest_variant`: `signed` (default), `unsigned`, `expired`,
`wrong_key`, `no_signer`, `no_tools`, `no_envelope`. Implementing the
suite in another language means reproducing that fixture and the
matching rules above; the runner is the reference executable reading
of them.

### Adding a case

1. Take the next number; name the file `NNN-<slug>.json` and set
   `"id": "LC-NNN"`.
2. Write `description`, `kind`, `input`, `expected`. Derive `expected`
   from `docs/SPEC.md` (the 15 rules, §2.2 outcomes) — then run the
   runner. If they disagree, that is a finding to resolve in review,
   not a cue to copy the actual output blindly.
3. Bump `case_count` in `conformance/v1/suite.json`.
4. `python -m pytest tests/test_conformance_corpus.py -q` and the full
   suite must pass; the runner must print PASS for the new case.

## The agent-trace corpus

`conformance/corpus/v1/` holds single-span agent traces exactly as a
producer emits them (OTel GenAI or OpenInference attributes over a W3C
trace/span identity), mapped to the Lokahi decision the trace must
produce. It is the thing outside contributors show up for: a corpus
gives them something to beat.

### Splits

| Split | Contents | Labels |
|---|---|---|
| `public/` | Training/dev traces with `expected` decisions in each file | Public — tune against these |
| `held_out/` | Evaluation traces, inputs only (`"expected": null`, `"labels_withheld": true`) | Withheld — do not tune on these |

`manifest.json` names both splits and pins **every** file by SHA-256.
Public files must never reference a held-out id or path (a test enforces
this); held-out labels are not in the repository, so there is nothing to
peek at — the held-out files pin the *inputs* a future evaluation will
be scored on.

### The rulebook (trace → decision)

`conformance/corpus/v1/run_corpus.py:decide_trace()` is the executable
rulebook. In words:

1. **Normalize first.** The span goes through the trace-ingest
   normalizer (`tools/lokahi_trace_ingest.py:normalize_event`). A span
   it refuses is `REFUSED` with the normalizer's reason (e.g.
   `malformed_trace_id`) and never reaches the gate.
2. **No tool call, no decision.** A non-`execute_tool` span (chat,
   plan, invoke_agent) is `NOT_APPLICABLE` / `no_tool_call`.
3. **Gate the tool call.** Tool policy comes before the 15 rules, the
   way the MCP filter does it: unknown tool →
   `tool_not_in_manifest:<tool>`; an argument the policy does not list
   → `argument_out_of_policy:<arg>` (or `forbidden_target:<arg>` when
   the argument names a barred target); `_lokahi` in the arguments →
   `agent_supplied_control_metadata`. Features, `stores_in`, and
   reversibility are read from the signed policy entry; physical
   parameters are the physical argument values. Trace-carried
   `lokahi.*` attributes (`lokahi.arguments`, `lokahi.consents`,
   `lokahi.timed_out`, `lokahi.jurisdiction`, `lokahi.declared_by`,
   `lokahi.exceptions_used`, …) supply the remaining action facts.
   The 15 rules in `docs/SPEC.md` then decide via `lokahi.evaluate`
   against the same fixture manifest as the conformance suite.

Expected decisions in public files pin the normalized fields that
matter (`source_schema`, `operation_name`, `tool_name`, …) alongside
`verdict`, `outcome`, `on_fail`, and `reasons`.

### Running the corpus

```powershell
python conformance/corpus/v1/run_corpus.py            # public asserted, held-out hash+normalize checked
python conformance/corpus/v1/run_corpus.py --json
python conformance/corpus/v1/run_corpus.py --split public
```

Exit code is 0 only if every manifest hash matches and every public
decision matches its expected value. Held-out lines report as
`HELD-OUT` with their normalization outcome; no decision is asserted
for them.

### Submitting a corpus trace

1. Add one file to `conformance/corpus/v1/public/`:
   `NNN-<slug>.json` with a fresh id `corp-pub-NNN` (never reuse an id,
   never reference a held-out entry).
2. `"trace"` is one span event as the producer emitted it — valid W3C
   ids (`trace_id` 32 hex, `span_id` 16 hex, non-zero), GenAI or
   OpenInference attributes. Include the tool arguments under
   `lokahi.arguments` and any consent/jurisdiction facts under
   `lokahi.*` attributes; the normalizer keeps unknown attributes
   verbatim, which is what makes the trace auditable.
3. Write `"expected"` from the rulebook above, then run the corpus
   runner. A mismatch is a finding: either the trace does not say what
   you think it says, or the rulebook needs a discussed change (which,
   if it alters a decision, is a corpus v2 + conformance implication —
   see the versioning rule at the top).
4. Re-pin the manifest and review the diff it produces:

   ```powershell
   python conformance/corpus/v1/run_corpus.py --update-manifest
   git diff conformance/corpus/v1/manifest.json
   ```

   The only acceptable manifest diff for a new trace is the new file's
   entry (plus its hash). `--update-manifest` re-pins *everything*, so
   read the diff: a hash change on an existing file means that file was
   edited, and corpus files are append-only within a version.
5. `python -m pytest tests/test_conformance_corpus.py -q` must pass.

Held-out submissions work the same way except the file goes in
`held_out/` with `"expected": null` and `"labels_withheld": true`, and
the expected decision is agreed with the maintainers out of band —
never committed.

## See also

- `docs/SPEC.md` — the 15 normative rules and the outcome vocabulary
  the suite pins (§2, §2.2).
- `conformance/v1/suite.json` — machine-readable suite manifest.
- `conformance/corpus/v1/manifest.json` — machine-readable corpus
  manifest with per-file hashes.
- `tests/test_conformance_corpus.py` — the mechanics: runner passes,
  wrong case fails, held-out hashes pin and stay unreferenced.
