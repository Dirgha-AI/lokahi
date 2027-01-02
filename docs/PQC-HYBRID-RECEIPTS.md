# Hybrid Ed25519 + ML-DSA (NIST FIPS 204) receipts

`hetu-receipt/1` signs the BLAKE3-256 digest of the RFC 8785 canonical envelope
(minus `signature`) with Ed25519. That leaves a "harvest now, decrypt later"
gap: a receipt captured today can be forged once a cryptographically relevant
quantum computer exists. `tools/witness/ledger/pq_receipts.py` closes it with a
**hybrid dual signature** — Ed25519 stays, and a NIST FIPS 204 ML-DSA signature
over the same digest sits beside it — without changing the envelope or the
classical signature.

## Crypto-agile `signature` header

`signature.alg` selects the scheme. `ed25519` is byte-for-byte what
`receipts.sign_receipt` already writes; the hybrid algs add `pq_alg`,
`pq_pubkey` and `pq_sig`.

| `alg` | `signature` members | Ed25519 | ML-DSA public key | ML-DSA signature |
|---|---|---:|---:|---:|
| `ed25519` | `alg`, `canonicalisation`, `hash`, `pubkey`, `sig`, `receipt_digest` | 32 B / 64 B | — | — |
| `ed25519+ml-dsa-44` | the six above + `pq_alg`, `pq_pubkey`, `pq_sig` | 32 B / 64 B | 1312 B | 2420 B |
| `ed25519+ml-dsa-65` | the six above + `pq_alg`, `pq_pubkey`, `pq_sig` | 32 B / 64 B | 1952 B | 3309 B |

`pubkey`/`pq_pubkey` are lowercase hex; `pq_alg` must equal `alg`. Both halves
sign the same 32-byte `receipt_digest`, so tampering the body, either public
key or either signature fails verification.

## Fail-closed verification policy

`verify_pq_receipt(receipt, *, ed25519_public_key_hex=None, pq_public_key_hex=None, require_pq=False, min_alg="ed25519")`
returns `PQVerifyResult(ok, verdict, algorithm, reason)` and never raises for a
receipt it refuses. `verdict` is `PASS` or `FAIL`.

* `require_pq=True` (or `min_alg="ed25519+ml-dsa-44"` / `"...-65"`) is the
  downgrade barrier: a classical-only receipt, a stripped PQ half or an
  unknown algorithm is a hard `FAIL`.
* `min_alg="ed25519+ml-dsa-44"` accepts ML-DSA-44 and ML-DSA-65;
  `min_alg="ed25519+ml-dsa-65"` accepts only ML-DSA-65.
* The classical-only `ed25519` receipt is accepted **only** when the policy
  allows it (`require_pq=False` and `min_alg="ed25519"`). Clients that must not
  accept a downgrade pin the key (`ed25519_public_key_hex`,
  `pq_public_key_hex`) and set `require_pq=True` or `min_alg`.

| Scenario | `reason` |
|---|---|
| `require_pq=True` and receipt `alg` is `ed25519` | `pq_required` |
| receipt `alg` ranks below `min_alg` | `algorithm_downgrade` |
| hybrid `alg` with `pq_alg`/`pq_pubkey`/`pq_sig` missing | `missing_pq_signature` |
| unknown `alg` (e.g. `ed25519+ml-dsa-87`) or `pq_alg != alg` | `unsupported_algorithm` |
| unknown `min_alg` or non-boolean `require_pq` | `unsupported_policy` |
| `canonicalisation`/`hash` not `RFC8785`/`blake3` | `unsupported_scheme` |
| body, `receipt_digest` or canonicalisation tampered | `digest_mismatch` |
| `sig` (Ed25519) tampered | `bad_signature` |
| `pq_sig` or `pq_pubkey` tampered | `bad_pq_signature` |
| `issuer` / pinned Ed25519 key mismatch | `key_mismatch` |
| pinned ML-DSA key mismatch | `pq_key_mismatch` |
| wrong sizes, non-lowercase hex, unknown members | `malformed` |
| `lokahi[pq]` not installed when ML-DSA is needed | `missing_dependency` |

The pre-hybrid `receipts.validate_receipt` knows only `alg == "ed25519"`: it
refuses a hybrid header as `malformed` rather than ignoring its PQ bytes, so
old verifiers fail closed too.

## Backends

ML-DSA comes from a real FIPS 204 implementation, imported lazily:

* `pqcrypto` (compiled PQClean) is preferred;
* `dilithium-py` (pure Python) is the fallback.

Install with `pip install 'lokahi[pq]'`. With neither installed the classical
cases still run and the ML-DSA cases skip naming that extra; `pq_backend()`
raises `ReceiptError("missing_dependency", ...)` — never a mock.

```bash
python -m witness.ledger.pq_receipts keygen --alg ed25519+ml-dsa-44 --out key.json
python -m witness.ledger.pq_receipts sign --key key.json --in unsigned.json --out signed.json
python -m witness.ledger.pq_receipts verify --receipt signed.json \
  --require-pq --min-alg ed25519+ml-dsa-44 --json
```

`verify` exits 0 on `PASS`, 1 on `FAIL`, 2 on usage or unreadable input.

## Benchmark

`scripts/bench_pq_receipts.py` times one full `sign_pq_receipt` and one full
`verify_pq_receipt` per iteration (envelope validation, BLAKE3, Ed25519 and
the real ML-DSA backend), aborts on any failed verification, and reports
p50/p95/p99 in microseconds plus compact-JSON receipt and signature sizes.

```bash
python scripts/bench_pq_receipts.py --iters 500 --json-out pq-bench.json
```

Reference run (`lane-lokahi`, 4 vCPU, Python 3.13, `pqcrypto` backend):

| Algorithm | Sign p50 (us) | Sign p95 (us) | Sign p99 (us) | Verify p50 (us) | Verify p95 (us) | Verify p99 (us) | Receipt (bytes) | Signature (bytes) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `ed25519` | 68.48 | 72.38 | 74.50 | 91.30 | 95.57 | 100.69 | 648 | 359 |
| `ed25519+ml-dsa-44` | 4561.62 | 4637.86 | 4722.96 | 228.13 | 247.02 | 280.05 | 8178 | 7889 |
| `ed25519+ml-dsa-65` | 6224.28 | 6290.89 | 6382.69 | 294.76 | 312.67 | 350.05 | 11236 | 10947 |

500 timed iterations, 50 warmup, `pqcrypto` (PQClean) backend. Relative to
classical `ed25519`: ML-DSA-44 adds +7530 bytes (+12.6x) to the compact-JSON
receipt and ML-DSA-65 adds +10588 bytes (+17.3x); signing p50 rises 66.6x /
90.9x and verification p50 rises 2.5x / 3.2x.

Reproduce with the command above; numbers are machine-specific and the JSON
output records host, backend, iteration count and percentiles.
