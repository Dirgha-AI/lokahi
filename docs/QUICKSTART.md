# Quickstart — first gated decision in five minutes

This walks from a clean clone to a decision you can inspect, including an
approval round, an evidence pack, and the failure path.

Requires Python 3.10+ and, for the WebAssembly pre-flight, Rust. The engine
alone needs neither Rust nor any third-party package.

## 1. First success — stdlib only, nothing to install

The core engine has zero third-party dependencies, so the first proof
needs no `pip install` at all:

```bash
git clone https://github.com/Dirgha-AI/lokahi.git
cd lokahi
python3 tools/mcp_stdio_proxy.py --self-test        # 10/10 expected, stdlib only
lokahi --version   # installed package; from a source checkout use the next line
python3 tools/mcp_stdio_proxy.py --version          # same version, no install needed
```

Then allow one call and refuse another, with the Cedar frontend
(standard library only, robot profile):

```bash
PYTHONPATH=tools python3 - <<'PY'
from lokahi_policy_frontends import parse_cedar_to_ir, evaluate_ir
ir = parse_cedar_to_ir('permit(principal, action == Action::"read_meter", resource) when { context.meter_id == "M-104" }; forbid(principal, action == Action::"cutoff_water_valve", resource);', profile="robot")
print(evaluate_ir(ir, principal="User::alice", action="Action::read_meter", resource="Meter::M-104", context={"meter_id": "M-104"}))  # ALLOW
print(evaluate_ir(ir, principal="User::alice", action="Action::cutoff_water_valve", resource="Meter::M-104", context={"meter_id": "M-104"}))  # REFUSE: forbid always wins
PY
```

## 2. Install the extras for signing and WASM preflight

Only the signing path (Ed25519 keys, signed manifests and approvals) and
the WASM pre-flight need third-party packages:

```bash
python3 -m pip install "cryptography>=42.0" "wasmtime>=15.0"
```

Optional: build the pre-flight kernel.

```bash
rustup target add wasm32-unknown-unknown
(cd tools/wasm_preflight && cargo build --target wasm32-unknown-unknown --release)
```

## 3. Create a steward key and sign a manifest

```bash
python3 tools/lokahi_sign.py keygen --ed25519 --out steward.key
cp policies/utility/water-board.manifest.json manifest.unsigned.json
python3 tools/lokahi_sign.py manifest --key-file steward.key \
  --in manifest.unsigned.json --out manifest.json
```

`steward.key.pub` is written alongside. The gateway only needs the public key.

## 4. Create the consent ring

Two of three stewards must sign an irreversible action.

Each validator generates their own key on their own device and shares only
the public key — no single process ever holds every validator's private key:

```bash
# run by each steward, on their own machine:
python3 tools/lokahi_sign.py keygen --validator --operator validator:0 --out validator0.key
python3 tools/lokahi_sign.py keygen --validator --operator validator:1 --out validator1.key
python3 tools/lokahi_sign.py keygen --validator --operator validator:2 --out validator2.key

# run by the manifest steward, from the three .pub files only:
python3 tools/lokahi_sign.py register-validators --threshold 2 --n 3 \
  --out validators/approvers.json \
  --pubkey validator:0=validator0.key.pub \
  --pubkey validator:1=validator1.key.pub \
  --pubkey validator:2=validator2.key.pub
```

(The old one-process `keygen --threshold … --out-dir` mass-mint has been
removed and always refuses — there is no `--demo-only` exception in this
CLI; tests and demos generate key material in-process.)

## 5. Start the gateway

```bash
python3 tools/mcp_stdio_proxy.py \
  --manifest manifest.json \
  --key-file steward.key \
  --validator-keys validators/approvers.json \
  --preflight-wasm tools/wasm_preflight/target/wasm32-unknown-unknown/release/lokahi_wasm_preflight.wasm \
  --http-listen 127.0.0.1:8787 \
  --http-token local-dev-token \
  --ledger ledger.jsonl
```

Check it is alive:

```bash
curl -s localhost:8787/healthz
curl -s localhost:8787/readyz
```

## 6. Make a decision

A read is allowed immediately:

```bash
curl -s localhost:8787/mcp \
  -H 'Authorization: Bearer local-dev-token' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call",
       "params":{"name":"read_meter","arguments":{"meter_id":"M-104"}}}'
```

A valve cutoff escapes for consent:

```bash
curl -s localhost:8787/mcp \
  -H 'Authorization: Bearer local-dev-token' \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"tools/call",
       "params":{"name":"cutoff_water_valve","arguments":{"meter_id":"M-104"}}}'
```

The response contains `action_digest`. Two stewards sign it:

```bash
python3 tools/lokahi_approve.py --key-file validators/0.key \
  --operator validator:0 --node laptop-a \
  --digest <action_digest> --decision yes --approvals approvals.jsonl

python3 tools/lokahi_approve.py --key-file validators/1.key \
  --operator validator:1 --node laptop-b \
  --digest <action_digest> --decision yes --approvals approvals.jsonl
```

Repeat the same call; it is now `allowed: true` with `quorum_met`.

If nobody signs within the approval window, the retry is refused with
`non_response`. Silence is never consent.

## 7. Produce evidence an auditor can verify

```bash
python3 tools/lokahi_evidence.py build \
  --ledger ledger.jsonl --seq 1 --manifest manifest.json \
  --approvals approvals.jsonl --out evidence.json

# Verify with only the public key — no Lokahi install required
python3 tools/lokahi_evidence.py verify evidence.json \
  --manifest-key-file steward.key.pub
```

You should see every check pass. Tamper with `verdict` in `evidence.json` and
verification fails.

### Verify exit codes

Every offline verify CLI in `tools/` shares one exit-code contract
(Wave 5A-1; inconclusive is never a pass):

| Code | Meaning |
|---|---|
| 0 | Pass: every check established and green |
| 1 | Fail: a check affirmatively failed (tamper, hash/chain break, counterexample, drift, error findings) |
| 2 | Inconclusive / bounded: no verdict could be established (evidence absent/unreadable, a required key or verifier missing, an unsigned checkpoint anchor's signature not verified, a domain over the `--max-combinations` bound, insufficient provenance) |
| 3 | Usage / infra error: bad invocation (argparse), or an unreadable/malformed auxiliary input the caller supplied (key file, schema file, policy/domain file) |

This applies to `tools/verify_ledger.py`, `tools/lokahi_verify.py check`,
`tools/lokahi_receipt_compat.py verify` (`lokahi-receipt`), `lokahi-vla-verify`
(`tools/vla/rollout_receipt.py`), `tools/lokahi_checkpoint.py verify`,
`tools/lokahi_evidence.py verify|verify-range|verify-zip`,
`tools/lokahi_bundle.py verify`, `tools/lokahi_schema.py validate*`,
and `tools/lokahi_toolpin.py verify|check-manifest` (`tools/conformance.py`
and `tools/status_report.py` use 0/1 for their gates and 3 for usage/infra).
Verify commands accept `--json` for a machine-readable report where the
script surface needs one. Per-command authority remains each module's
docstring (e.g. `tools/verify_ledger.py`).

## 8. Prove the failure path

```bash
python3 tools/lokahi_demo_lock.py
```

It prints three states: allowed before the lock, refused with
secure_state_active after it, and allowed again only after a human re-arm.

In normal operation the lock engages by itself on any exception; the HTTP
`/readyz` endpoint then returns 503 and every call is refused with
`secure_state_active` until a human re-arms.

## 9. Run the conformance suite

```bash
python3 tools/conformance.py
python3 tools/conformance.py --http http://127.0.0.1:8787 --http-token local-dev-token
```

All checks should pass. This suite is the compatibility contract.

## 10. Decision log and explain traces

Every ledger entry can be exported as one masked, hash-chained NDJSON line
and verified offline:

```bash
python3 tools/mcp_stdio_proxy.py --manifest manifest.json --key-file manifest.key \
  --ledger ledger.jsonl --decision-log-path decisions.ndjson
python3 tools/verify_decision_log.py --log decisions.ndjson --ledger ledger.jsonl --json
```

Deny/escalate/indeterminate decisions return `rule_id`, `inputs` and a
deterministic `trace` (levels `notes`, `fails`, `full`); request a level with
`?explain=full` on HTTP or `explain=` in `lokahi_ops.DecideRequest`. See
`docs/DECISION_LOG.md` and `docs/EXPLAIN.md` for the contracts and schemas.

## Where to go next

- `docs/CONCEPTS.md` — the mental model in ten minutes.
- `tools/lokahi_policy_frontends.py` — compile the supported Cedar and Rego
  subsets into Lokahi rule IR; in the `robot` profile any erroring policy
  refuses (never skip-on-error). Covered by `tests/test_policy_frontends.py`.
- `docs/LOKAHI_VLA.md` — the VLA gate, for chunked robot policies, with a runnable example and the nine checks in order.
- `policies/` — sector starting points.
- `ROADMAP.md` — what is finished and what is not.
- `AUDIT_REPORT.md` — the defects this build fixed.
