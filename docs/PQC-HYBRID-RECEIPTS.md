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

ML-DSA uses the final NIST FIPS 204 library, imported lazily: `dilithium-py`'s
`ML_DSA_44`/`ML_DSA_65` classes. Round-3 Dilithium (`Dilithium2/3`) and
`pqcrypto` are never used; without a FIPS 204 class the backend raises
`missing_dependency` ("pip install 'lokahi[pq]'"), never a mock, a round-3
signature or a silent pass.

Cross-runtime interop with `@noble/post-quantum@0.8.2` (Node) is proven by
`tests/witness/test_pq_fips204_interop.py`: pinned empty-context vectors in
`tests/witness/fixtures/noble_fips204_vectors.json` (four ML-DSA-44 and four
ML-DSA-65 key pairs, each with a hedged and a deterministic signature over a
32-byte digest) verify Noble -> Lokahi 4/4 per parameter set, reject 1-byte
tampers 4/4, and match Noble's deterministic signatures byte for byte in the
Lokahi -> Noble direction (live Node verification when `NOBLE_PQ_MODULE` is
set).

## Measured overhead (lane-lokahi, 4 vCPU, Python 3.13.5, dilithium-py 1.5.1, 500 iters)

`scripts/bench_pq_receipts.py --iters 500 --warmup 50`:

| Algorithm | Sign p50 µs | Sign p95 µs | Sign p99 µs | Verify p50 µs | Verify p95 µs | Verify p99 µs | Receipt bytes |
|---|---:|---:|---:|---:|---:|---:|---:|
| `ed25519` | 69.68 | 80.26 | 127.05 | 92.42 | 101.99 | 144.12 | 648 |
| `ed25519+ml-dsa-44` | 16857.05 | 47091.03 | 69484.14 | 4311.54 | 4908.89 | 5272.75 | 8178 |
| `ed25519+ml-dsa-65` | 28117.93 | 83866.24 | 139811.06 | 6743.63 | 7705.92 | 8101.55 | 11236 |

Pure-Python ML-DSA signing dominates (≈16.9–28.1 ms p50, with periodic GC
spikes in the p95/p99 tail); verification stays a few ms (≈4.3–6.7 ms p50)
and receipt JSON grows by ≈7.5–10.6 KiB.
