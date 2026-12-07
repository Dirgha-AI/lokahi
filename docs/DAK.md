# Dirgha Authorization Kernel (DAK) v0.1

DAK is a deterministic authorization kernel for structured MCP `tools/call`
requests: a pure Policy Decision Point (PDP) over six finite fact classes,
tighten-only monitor predicates, shadow mode, and checkpointed receipts with
an offline verifier. It implements §5 of
`FINAL-EXECUTION-PLAN.md` (2026-12-06). Scope is deliberately narrow:

- **Structured MCP `tools/call` only**, with typed JSON arguments. No shell
  parsing, no natural-language taint analysis, no other transports.
- **Rules only.** There is no ML advisor in the decision path;
  `advisor_status` is `"not_used"` on every decision and receipt.
- **Measured facts only.** Provenance is accepted only as a capability token
  asserted by an instrumented structured host; anything inferred is
  `provenance="none"` and any unmeasured fact is `"unknown"`, handled
  fail-closed by precedence step 1.

Implemented in `tools/lokahi_dak.py` (standard library only), with the
canonical v1 coding-agent pack in `policies/dak-coding-agent-mcp.json`.

## Fact classes (§5.1 — the complete v0.1 universe)

| Fact | Values |
|---|---|
| `tool_class` | `read`, `write_reversible`, `write_irreversible`, `money`, `egress`, `code_exec` |
| `principal_kind` | `user`, `workload`, `agent` |
| `approval` | `verified`, `missing`, `expired`, `mismatched` |
| `residency` | `allowed`, `denied`, `unknown` |
| `provenance` | `capability_token`, `none` |
| `args_schema_valid` | `yes`, `no` |

Anything outside these enums — including `None` and the string `"unknown"` —
is an *unknown fact*. `residency="unknown"` is an enum member but still
counts as unmeasured. Raw argument strings never enter the decision table;
equivalence-class enumeration over these values (864 combinations) is the
test universe in `tests/test_dak_kernel.py`. Every decision carries
`extraction_coverage` (`resolved` count and the `unknown` field list).

## Policy pack

`policies/dak-coding-agent-mcp.json` is the canonical v1 pack. Its fields:

- `tool_class_map` — tool name → tool class. A tool absent from the map has
  tool class `unknown` and is refused by step 1 (deny by default). Rename or
  extend the map to match the tools your gateway serves.
- `deny_tools` — tool names refused at precedence step 6.
- `allowlisted_code_exec_tools` — named `code_exec` tools allowed to proceed
  past the code-exec deny. **Empty in v1:** every `code_exec` tool is denied.
- `obligations_by_tool_class` — obligations attached to an ALLOW.
- `flood.max_irreversible_in_window` — monitor budget (see below).
- `money_cap_minor` — money clamp cap, or `null`. **Null in v1:** money
  without verified approval is always refused; no amount is clamped.
- `expires_at` — bundle expiry. Set a real, short date before deployment;
  an expired bundle escalates everything (monitor below) rather than failing
  to load.

The pack `digest` is SHA-256 over the RFC 8785 (JCS) canonical form of all
policy-bearing fields and is stamped on every receipt as `policy_digest`.

## PDP precedence (§5.2 — total order, first match wins)

`decide_pdp(facts, pack)` is pure: same facts and pack in, same decision out.

| Step | Condition | Decision |
|---|---|---|
| 1 | schema-invalid (`args_schema_valid != "yes"`) or any unknown required fact | ESCALATE for `read`/`write_reversible`; REFUSE for `write_irreversible`/`money`/`egress`/`code_exec` and for an unknown tool class |
| 2 | `egress` and `residency != allowed` | REFUSE |
| 3 | `money` and `approval != verified` | REFUSE (ALLOW with a `clamp_amount_to_pack_cap` obligation only if the pack defines a cap *and* the measured amount is at or under it) |
| 4 | `write_irreversible` and `approval != verified` | ESCALATE (held pending approval; an enforcer's timeout policy converts aged escalations to refusals) |
| 5 | `provenance="none"` and `tool_class != read` | ESCALATE |
| 6 | tool on the pack deny-list | REFUSE |
| 7 | otherwise | ALLOW with the pack's obligations for the class |

Two clarifications the table needs:

- **`code_exec ⇒ DENY unless allowlisted` (§5.1).** A `code_exec` tool not on
  the pack's named allowlist is refused with reason
  `code_exec_tool_not_allowlisted_by_pack`. This is a step-6 deny-list
  outcome evaluated ahead of step 5: steps 2–4 can never co-fire with
  `code_exec` (the class is single-valued), and §5.1's deny must not soften
  into a provenance escalation. The v1 pack allowlists nothing.
- **`principal_kind` has no precedence step in v0.1.** It participates in
  extraction coverage and step-1 unknown handling only.

**Outcomes (T-164).** The `ALLOW` / `ESCALATE` / `REFUSE` decisions above are
unchanged, but every decision also carries an additive `outcome` —
`ALLOW`, `FORBIDDEN` (a policy said no), `REFUSED` (permission could not be
established; fail closed) or `NOT_APPLICABLE` (no rule matched) — following
XACML 3.0's Permit / Deny / Indeterminate / NotApplicable, where
Indeterminate ("could not determine") is the prior art for `REFUSED`. Step 1
(unknown fact, unmeasurable schema), step 3 (money without verified
approval), the step-4/5 escalations and the expired-bundle /
expired-approval monitors are `REFUSED`; the deny-list, non-allowlisted
`code_exec`, egress-residency and flood-budget refusals are `FORBIDDEN`;
`ALLOW` (including the capped money clamp) is `ALLOW`. The embedded XACML
view renders `REFUSED` as Indeterminate, never as Deny, and carries the same
word as `lokahi_outcome`.

## Monitor predicates (tighten-only)

Monitors raise a floor under the PDP decision; they can never loosen it
(property-tested over all equivalence classes × scenarios):

| Predicate | Trigger | Floor |
|---|---|---|
| Expired policy bundle | `now >= pack.expires_at` (or expiry cannot be ruled out because no `now` was supplied) | ESCALATE + alarm |
| Approval expired at execution | `approval="expired"`, or a `"verified"` claim whose measured `approval_expires_at` has passed | REFUSE for irreversible classes (`write_irreversible`, `money`, `egress`, `code_exec`), ESCALATE otherwise |
| Tenant flood budget | measured irreversible-class count in the window ≥ pack limit | REFUSE for irreversible classes |

The flood predicate is inactive until a deployment supplies a measured count
(`Facts.flood_irreversible_count` or the evaluator argument of the same name);
an unmeasured budget cannot bite, and DAK does not invent one.

## Shadow mode and the HTTP hook

`DAKEvaluator` wraps the pure PDP with monitors, logging, and optional
receipt issuance. `shadow=True` is the default: it decides and logs, sets
`would_block` for what enforcement would have done, and never blocks the
caller. `would_block_stats()` summarizes shadow traffic.

`tools/lokahi_http.py` wires the evaluator into the Streamable HTTP
transport as an optional, off-by-default hook on the `/mcp` path:

- Configure via `make_handler(..., dak_pack=pack, dak_mode="shadow"|"enforce")`
  or pass a prebuilt `dak_evaluator` (which governs its own mode). Receipts
  are issued when `dak_hmac_key` is supplied (optional `dak_signer` for
  Ed25519 receipt signatures). With no DAK configuration, behaviour is
  exactly as before. The AuthZEN evaluation endpoint is unchanged: it is
  evaluation-only and executes no tool.
- Facts are derived conservatively from the gateway decision (pack tool
  class, gateway approval status, consumer prefix). Residency and provenance
  default to unmeasured. An instrumented host may supply measured values via
  `dak_fact_resolver(message, consumer, decision)`, which may override
  `principal_kind`, `approval`, `residency`, `provenance`,
  `args_schema_valid`, `tenant_id`, and `tool_class`. Self-asserted approval
  in arguments is never consulted.
- Ordering: the hook evaluates after the gateway decision and before the
  response is sent, and is tighten-only — in enforce mode a non-ALLOW kernel
  decision replaces a compliant `tools/call` response with a refusal
  (`isError` tool result naming the DAK reason); it never converts a gateway
  refusal into an allow. A future wiring may pre-evaluate before the gateway
  intercept; the v0.1 hook's guarantee is at the response layer of this
  transport. Metrics counters: `dak_evaluations`, `dak_would_block`,
  `dak_enforced_blocks`.
- A resolver exception fails closed in enforce mode (500 `gateway_failure`)
  and is ignored in shadow mode (counted under `errors`).

### V-00 no-bypass evidence (transport scope)

`tests/test_dak_kernel.py::TestHttpHook` proves, at the HTTP transport scope:
in enforce mode a deny-listed tool is refused even though the gateway alone
would allow it (JSON and SSE envelopes); an unmapped tool class denies by
default; batch requests are refused wholesale; unknown paths return 404 and
execute nothing. A full agent-privilege bypass proof (a spawned unrestricted
client attempting direct tool/network/OS access) remains a server/harness
gate per the execution plan and is **not** claimed by these unit tests.

## Receipts (§5.3)

Each evaluator with an issuer appends a receipt to a per-tenant hash chain.
Fields: `receipt_id`, `tenant_id`, `seq`, `prev_hash`, `checkpoint_id`,
`request_digest`, `nonce`, `issued_at`, `expires_at`, `policy_digest`,
`monitor_digest`, `advisor_status` (`"not_used"`), `decision`, `obligations`,
`enforcement_result`, `extraction_coverage`, `sig`, `key_id` — plus v0.1
additions `hash`, `args_extract`, `decision_detail`, `tool_name`,
`tool_class`, and `facts`.

- **Redacted args commitment.** Arguments are committed as a redacted
  extract (keys, shapes, and per-field keyed HMACs — raw values never appear
  in a receipt) plus a keyed HMAC `request_digest` over that extract. Never
  a bare SHA-256 of low-entropy values. A verifier given the original
  arguments and the HMAC key recomputes both; a verifier without them still
  checks chain integrity but cannot check the args binding (stated plainly,
  like the evidence-pack verifier's coverage note).
- **Checkpointing.** A signed checkpoint anchoring `(seq, head_hash, ts)` is
  emitted every 1000 entries or every 3600 s, whichever comes first
  (configurable on `ReceiptIssuer`). A receipt's own `checkpoint_id` is
  `null` at issuance — anchoring is by the later checkpoint record that
  references the receipt's hash, since the checkpoint does not exist yet
  when the receipt is signed.
- **Keys.** `key_id` is on every record. Signatures are HMAC-SHA256 by
  default or Ed25519 when an Ed25519 signer is supplied (same optional
  `cryptography` pattern as `lokahi_sign.py`).
- **Receipt profile (T-173).** Step-1 decisions taken on unmeasurable
  required input (unknown schema or unknown fact) carry the named reason
  code `input_unmeasurable` alongside their specific detail reasons, so a
  policy denial and a fail-closed refusal are distinguishable on the
  receipt. `ReceiptIssuer.issue(..., status="partial", bound={...})` may
  mark a receipt partial; a partial receipt MUST carry a valid
  `bound{limit, unit, consumed, remainder}` (finite numbers, non-empty
  unit, `consumed <= limit`, `remainder == limit - consumed`) — the issuer
  refuses to emit a bound-less or invalidly-bound partial, before burning
  any sequence number or nonce. The upstream proposal is drafted in
  `docs/upstream/receipt-profile-proposal.md`; the fields sit inside the
  signed body, and pre-profile receipts verify unchanged.

`verify_receipt_chain(receipts, checkpoints, keys=..., now=..., ...)` checks,
offline: sequence contiguity, prev-hash linkage, recomputed hashes,
signatures under known `key_id`s (unknown keys fail closed), nonce
uniqueness (replay), receipt expiry, policy-digest expectation and
single-policy consistency, `advisor_status`, redacted-args digests when
arguments are supplied, and checkpoint anchors — including that the final
checkpoint anchors the chain head, so truncation and unanchored tails are
rejected.

## Usage

```python
import lokahi_dak as dak

pack = dak.load_pack("policies/dak-coding-agent-mcp.json")
evaluator = dak.DAKEvaluator(
    pack,
    issuer=dak.ReceiptIssuer(hmac_key=b"...16+ bytes...", key_id="dak-2026-12"),
)
result = evaluator.evaluate_tool_call(
    "write_file", {"path": "src/app.py"},
    principal_kind="agent", residency="allowed",
    provenance="capability_token", args_schema_valid="yes",
)
result.decision.decision      # ALLOW / ESCALATE / REFUSE
result.would_block            # True unless ALLOW
report = dak.verify_receipt_chain(
    evaluator.issuer.receipts, evaluator.issuer.checkpoints,
    keys={"dak-2026-12": b"..."}, now=1710000000,
)
```

## Claims discipline

Allowed: "deterministic authorization and replayable evidence for structured
MCP tool calls", with suite/hash/n attached to any number. Not claimed:
provable security, safe agents, shell or natural-language coverage,
EU/SOC conformity, or tamper-*proofness* (receipts are tamper-evident under
the stated key assumptions).

## Verification

```text
python -m pytest tests/test_dak_kernel.py tests/test_scitt_statements.py tests/test_authzen.py -q
```
