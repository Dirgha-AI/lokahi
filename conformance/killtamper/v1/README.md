# Lokahi kill/tamper rig v1 (SANC-306 / SW02)

End-to-end proof for the SW02 brief. Run from the repository root:

```bash
python conformance/killtamper/v1/rig.py --json-out /tmp/rig.json
```

The rig exits 0 only when every check passes and the findings register has no
open Critical/High entry.

## What it proves

1. **Lifecycle** — gate → approval → execution → receipt → evidence export →
   offline verification (`verify_evidence`, `verify_chain`).
2. **Tamper** — evidence packs, ledger entries, verdict chains, approvals and
   receipts reject mutation and forgery:
   - evidence: verdict/reasons/execution/chain link/action digest/pack
     signature/manifest signature, plus a forged re-hashed entry;
   - ledger: edit, reorder, delete middle, truncation detected by head hash;
   - verdict chain: tool-call arguments/format/features, decision, receipt
     payload, receipt extra field, anchor signature, proof leaf/extra field,
     manifest;
   - approvals: bad signature, wrong digest, expired, unknown operator,
     tampered decision, duplicate nonce, forged ring denied by the gateway.
3. **Replay** — same call, fresh approvals on an executed decision, approvals
   bound to another call, and approvals bound to another consumer are denied
   without executing.
4. **Kill boundaries** — `kill_worker.py` runs one gateway transaction against
   a durable ledger and exits hard (137) at each boundary:
   `before_decision`, `after_intent_before_execution`,
   `after_execution_before_ledger`, `after_ledger_before_receipt`,
   `after_receipt`. The parent verifies the ledger, checks that any receipt
   claiming execution matches a verified ledger entry, restarts the gateway
   from the durable ledger, and proves the retry never double-executes.
   The write-ahead execution intent (`<ledger>.intent`) closes the crash
   window between executor return and ledger append.
5. **Cross-caller parity** — one frozen action corpus (allow, forbidden
   target, unknown tool, irreversible without/with approvals, physical
   within/over envelope, forbidden argument) through the Python API, the MCP
   stdio gateway, HTTP JSON-RPC, AuthZEN, and the WASM pre-flight bridge.
6. **Findings register** — `findings.json` records every SANC-306 finding with
   severity and status; the rig fails if any Critical/High entry is open.

The WASM parity check requires the built module at
`tools/wasm_preflight/target/wasm32-unknown-unknown/release/lokahi_wasm_preflight.wasm`
(build with `rustup target add wasm32-unknown-unknown && cargo build --release
--target wasm32-unknown-unknown` in `tools/wasm_preflight`). A missing module
fails `parity.wasm_bridge_available` rather than silently skipping.
