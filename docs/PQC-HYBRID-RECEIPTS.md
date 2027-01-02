# Hybrid Ed25519 + ML-DSA Receipts (NIST FIPS 204)

`tools/witness/pq_receipts.py` adds an optional post-quantum half to
`hetu-receipt/1` receipts without changing the existing `ed25519` format.

## Envelope

| `signature.alg` | Extra `signature` members |
|---|---|
| `ed25519` | none (byte-identical to `ledger.receipts.sign_receipt`) |
| `ed25519+ml-dsa-44` | `pq_alg`, `pq_pubkey` (1312 B), `pq_sig` (2420 B) |
| `ed25519+ml-dsa-65` | `pq_alg`, `pq_pubkey` (1952 B), `pq_sig` (3309 B) |

For hybrid algorithms both halves sign the same 32-byte BLAKE3 digest of the
RFC 8785 canonical envelope (minus `signature`); `pq_alg` names the exact
FIPS 204 parameter set and must equal `alg`.

## Verification policy (fail-closed)

`verify_pq_receipt(receipt, ed25519_public_key_hex=None, pq_public_key_hex=None,
require_pq=False, min_alg="ed25519")` returns `PQVerifyResult(ok, algorithm,
reason, detail)`; every fault is `FAIL`:

- `require_pq=True` refuses classical-only (`pq_required`);
- `min_alg="ed25519+ml-dsa-44"` refuses `ed25519` (`algorithm_downgrade`);
- hybrid `alg` missing `pq_alg`/`pq_pubkey`/`pq_sig` (`missing_pq_signature`);
- tampered `pq_sig`/`pq_pubkey` (`bad_pq_signature`), tampered `sig`
  (`bad_signature`), body (`digest_mismatch`), pin/issuer mismatch
  (`key_mismatch`, `pq_key_mismatch`), wrong sizes/scheme (`malformed`,
  `unsupported_scheme`), unknown algorithm/policy (`unsupported_algorithm`,
  `unsupported_policy`).

ML-DSA uses a real FIPS 204 library, imported lazily: `pqcrypto` (compiled
PQClean) first, then `dilithium-py`; a missing backend raises
`missing_dependency` ("pip install 'lokahi[pq]'"), never a mock or silent pass.

## Measured overhead (lane-lokahi, 4 vCPU, Python 3.13.5, pqcrypto, 500 iters)

`scripts/bench_pq_receipts.py --iters 500 --warmup 50`:

| Algorithm | Sign p50 µs | Sign p95 µs | Sign p99 µs | Verify p50 µs | Verify p95 µs | Verify p99 µs | Receipt bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ed25519` | 69.57 | 117.02 | 234.06 | 92.14 | 138.10 | 213.74 | 648 |
| `ed25519+ml-dsa-44` | 4614.42 | 4950.27 | 5188.83 | 226.82 | 308.35 | 347.23 | 8178 |
| `ed25519+ml-dsa-65` | 6313.70 | 6652.97 | 6819.93 | 289.96 | 378.42 | 413.32 | 11236 |

ML-DSA signing dominates (≈4.5–6.2 ms p50); verification stays sub-ms
(≈0.23–0.29 ms p50) and receipt JSON grows by ≈7.5–10.6 KiB.
