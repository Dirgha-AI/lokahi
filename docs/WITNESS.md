# Dirgha Witness (`lokahi.witness`)

Dirgha Witness is folded into Lokahi as the internal package `lokahi.witness`
(source: `tools/witness/`). It is part of the `lokahi` package (`tools/witness/`
is mapped into the wheel) and runs in the same CI run as the rest of Lokahi:
every `hetu-witness/1` witness and `hetu-receipt/1` receipt is verified by this
code in CI, and the VLA rollout receipt (`lokahi-vla-receipt/1`) is verified by
`lokahi-vla-verify` in the same run. A rollout receipt can be bound into a
`hetu-receipt/1` envelope (`tools/vla/receipt_witness.py`, `lokahi-vla-bind`)
and verified against a `hetu-key-trust/1` store by
`lokahi-witness witness ledger receipts verify` in that same run.

## What is in the package

| Area | Module | Notes |
| --- | --- | --- |
| Witness verifier | `witness.verifier.verify_witness` | `hetu-witness/1`: RFC 8785 canonicalisation, BLAKE3-256 digest, Ed25519 signature, integer scoring, trust root, rotation chain, replay matchers, strict profile |
| Witness minter | `witness.verifier.mint_witness` | Lokahi IR → signed `hetu-policy/1` manifest + `hetu-witness/1` witness |
| Replay runner | `witness.runner.run_replay` | Host replay (`replay_witness_host`) and digest-pinned container replay (`replay_witness_container`) |
| Ledger primitives | `witness.ledger.*` | Merkle (RFC 6962), checkpoints, receipts, transparency log, anchors, key history/revocation |
| VLA receipt binding | `vla.receipt_witness` (`lokahi-vla-bind`) | Binds a `lokahi-vla-receipt/1` into a signed `hetu-receipt/1` envelope (integer/string-only body pinning the rollout digest and summary) and verifies both layers together; `--max-age` adds the receipt freshness window |
| Attestations | `witness.attestation.*` | DSSE envelope, Statement v1, 14 vetted predicates, policy verification, layout/TUF/Sigstore |
| Policy engine | `witness.policy.*` | Three-valued deny-by-default matcher engine |
| Monitor | `witness.monitor.*` | Split-view / consistency monitor |
| Adapter | `witness.adapter` | `dirgha.witness.v1` envelope and `validate_evaluation_verdict` (bounded evidence only) |
| Conformance | `witness.conformance.*` | IR vectors (16), attestation vectors (47) |
| Independent JS validator | `witness.verdict.independent.mjs`, `witness.verdict.witness_independent.mjs` | Node built-ins only: verdict arithmetic, witness verification, attestation subset |

Subnet and settlement code is archive-only and is not part of Lokahi.

## CLI

The `lokahi-witness` console script keeps the existing verbs (`anchor`,
`attest`, `verify`, `inspect`, `conformance`, `layout`, `run`, `record`,
`sign`, `trust`, `version`) and adds the witness verbs:

```
lokahi-witness witness verify --witness w.json --manifest m.json \
    --trust trust.json --prior prior.json --replay-run --strict --now 1798761600 --json
lokahi-witness witness replay --witness w.json --manifest m.json --replay host
lokahi-witness witness replay --scenario scenario.json --replay container --image repo@sha256:<64 hex>
lokahi-witness witness ledger <checkpoint|receipts|merkle|transparency|anchor|external> ...
lokahi-witness witness monitor ...
```

`witness verify` exit codes: `0` ALLOW, `1` REFUSE, `2` usage or missing
dependency, `3` ESCALATE (verification passed but a scoring input was absent).

## Secure-by-default profile

`verify(..., strict=True)` (CLI `--strict`) fails closed with a named `strict`
reason unless all of the following hold:

- a trust file is supplied and it pins `miner_key` (an embedded-pubkey
  signature is not identity);
- replay is re-derived (`run_replay=True` or a `replay_runner` callable);
- a prior corpus is supplied for novelty;
- a held manifest is supplied;
- no caller-supplied `replay_ok` is passed (it is refused and ignored).

`replay_runner` is a callable `(witness, manifest) -> report`; its report is
authoritative exactly like `run_replay`. A runner fault or malformed report is
a refusal, never a pass.

## Key history and revocation

`witness.ledger.revocation` defines one rule set shared by the witness trust
file, the attestation policy and the receipt trust store:

- `revoked_at` present: valid before `revoked_at`, revoked at/after it;
- `revoked: true` with no `revoked_at`: absolute revocation;
- `not_before` / `expires_at`: validity window; expired at/after `expires_at`;
- signed `hetu-revocation/1` statements may be carried in the trust file's
  `revocations` array and are verified against the pinned root anchors.

A trust file carrying revocation data (`revoked`, `revoked_at`, `key_history`,
`revocations`) without `now` fails closed at `key_revocation`.

## Independent Node.js validator

`tools/witness/verdict/independent.mjs` is the entry point (Node built-ins
only, no npm dependencies):

- `evaluate` / `batch`: `hetu-verdict/1` arithmetic (strict JSON parser,
  RFC 8785, BLAKE2b-256, matcher truth table);
- `witness` / `witness-batch`: `hetu-witness/1` verification mirroring
  `verify()` — schema, digest, Ed25519 signature, trace/claim checks, manifest
  and boundary binding, trust root, rotation chain, key revocation, replay
  matchers, integer scoring, strict profile;
- `attestation --vectors DIR`: DSSE envelope, Statement v1, predicates and
  policy vectors.

Parity gates (run in CI):

- 1,000 seeded verdict cases byte-identical Python vs Node
  (`tests/witness/test_verdict_determinism.py`);
- 1,000 seeded witness cases byte-identical Python vs Node
  (`tests/witness/test_js_witness_parity.py`);
- 33 attestation subset vectors pass in Node; the 14 layout/TUF/Sigstore
  vectors are Python-only and reported as skipped.

Known limits of the JS validator (fail-closed, never silent acceptance):

- the TR-7 rotation-ceremony chain (genesis-pinned walk and link-local
  root-change ceremonies) is not implemented in JS; a trust file pinning
  `genesis_root_key` or a presented root-change ceremony refuses at
  `rotation_ceremony` — use the Python verifier;
- Rego policies are not evaluated in JS; a policy carrying `rego` refuses at
  `rego_unsupported`;
- layout, TUF and Sigstore verification are Python-only.

## Conformance and tests

```
python -m pytest tests/witness -q
PYTHONPATH=tools python -m witness.conformance.run --vectors tools/witness/conformance/vectors
PYTHONPATH=tools python -m witness.conformance.run_attestations --vectors tools/witness/conformance/attestation_vectors
node tools/witness/verdict/independent.mjs attestation --vectors tools/witness/conformance/attestation_vectors
PYTHONPATH=tools python -m witness.verdict.cli check --seed 20261219 --count 1000
```

The `witness` extra installs `blake3`, `cryptography` and `jsonschema`;
verification falls back to the stdlib BLAKE3 and Ed25519 implementations when
the wheels are absent (signing requires `cryptography`).


## Offline transparency log (G-24)

`tools/lokahi_transparency.py` provides a local, offline RFC 6962 log: `merkle_root`,
`inclusion_proof`/`verify_inclusion`, `consistency_proof`/`verify_consistency` (detects a
split view), and a `TransparencyLog` that appends canonical records, signs a
`lokahi-transparency-checkpoint/1` tree head with Ed25519, and accepts witness cosignatures
(`cosign_checkpoint` / `verify_cosignature`). Everything verifies offline against trusted
public keys; there is no network anchor by default.
