# Verdict chain: tool call -> decision -> receipt -> verdict -> anchor

`tools/lokahi_verdict_chain.py` is the offline, end-to-end evidence chain
for one policy decision. It joins the existing 15-rule engine to a signed
receipt envelope, a verdict record, and a Merkle epoch checkpoint, so an
auditor can verify the whole path from the original tool call to the
anchored verdict without running the gateway.

## Links

1. **Tool call** (`lokahi-tool-call/1`) — the normalised call, including
   requester, tool, arguments, derived features, reversibility and physical
   parameters. `tool_call_hash = SHA-256(JCS(tool_call))`.
2. **Decision** (`lokahi-decision-record/1`) — the engine's `Decision`
   (`verdict`, `outcome`, `on_fail`, `reasons`, `rule_ids`, quorum fields,
   obligations) plus the canonical action, action digest, policy digest,
   timestamp, consents and replay flags. `decision_hash` is
   `SHA-256(JCS(decision record without decision_hash))`.
3. **Receipt** (`v: 1`, `kind: lokahi.decision`) — a hash-chained envelope
   carrying `action`, `decision`, `rule_ids`, `timestamp`,
   `decision_hash`, `tool_call_hash`, `action_digest` and `policy_digest`.
   `hash = SHA-256(JCS({v, seq, prev, kind, payload}))`; the signature is
   over a domain-separated canonical preimage covering `hash`. The first
   link has `seq: 0` and `prev: "GENESIS"`.
4. **Verdict** (`lokahi-verdict-record/1`) — binds `receipt_hash`,
   `decision_hash`, `tool_call_hash`, `action_digest`, `policy_digest`,
   verdict/outcome/on-fail, rule ids and timestamp. `verdict_hash` is
   `SHA-256(JCS(verdict record without verdict_hash))`.
5. **Anchor** (`lokahi-epoch-checkpoint/1`) — a signed Merkle epoch
   checkpoint over the ordered verdict records: `tree_size`, `merkle_root`
   (RFC 6962-style `0x00` leaf / `0x01` node domain separation),
   `verdicts_digest`, `head_verdict_hash`, `receipt_chain_head`,
   `prev_checkpoint` and `issued_at`. `checkpoint_hash` commits to the
   anchor body. The bundle also carries the verdict's inclusion proof
   (`leaf_hash`, `leaf_index`, `tree_size`, `audit_path`).

All canonicalisation is RFC 8785 (`lokahi.canonical_jcs`); hashes are
SHA-256; signing uses the existing Lokahi signer interface (HMAC-SHA256 by
default, Ed25519 when supplied). No dependency is added.

## Build and verify

```python
from lokahi import Manifest, Signer
from lokahi_verdict_chain import build_chain, verify_chain

signer = Signer(key_bytes)
manifest = manifest_doc.sign(signer)
bundle = build_chain(tool_call, manifest, signer, now=1_800_000_000)
report = verify_chain(bundle, key_text)
assert report.ok, report.reasons
```

`verify_chain` is fail-closed and offline. It checks every structural link,
verifies the manifest signature, recomputes all hashes and digests,
re-evaluates the policy decision from the tool call and manifest (replay),
checks the receipt/verdict bindings and signatures, verifies the Merkle
inclusion proof, and verifies the anchor checkpoint and signature.

Named failure reasons include:

| Link | Example reasons |
|---|---|
| Links | `missing_link:tool_call`, `missing_link:decision`, `missing_link:receipt`, `missing_link:verdict`, `missing_link:anchor` |
| Manifest / policy | `manifest:signature_invalid`, `manifest:digest_mismatch` |
| Tool call / decision inputs | `tool_call:tampered`, `decision:inputs_tampered`, `decision:action_digest_mismatch` |
| Decision | `decision:hash_mismatch`, `decision:replay_mismatch` |
| Receipt | `receipt:hash_mismatch`, `receipt:chain_broken`, `receipt:decision_binding_mismatch`, `receipt:signature_invalid` |
| Verdict | `verdict:hash_mismatch`, `verdict:receipt_binding_mismatch`, `verdict:decision_binding_mismatch`, `verdict:leaf_mismatch`, `verdict:inclusion_invalid` |
| Anchor | `anchor:checkpoint_hash_mismatch`, `anchor:root_mismatch`, `anchor:tree_size_mismatch`, `anchor:head_mismatch`, `anchor:verdicts_digest_mismatch`, `anchor:signature_invalid` |

## Deterministic replay

`build_chain` is deterministic given the same tool call, manifest, signer,
clock and consents: the bundle canonical bytes and every hash are
byte-identical across repeats. `replay_decision(bundle, verifier)`
re-evaluates the policy engine from the bundle's tool call and manifest and
returns the canonical decision record; `verify_chain` compares it with the
stored record.

## CLI

```sh
python3 tools/lokahi_verdict_chain.py verify-chain <bundle.json> \
    --key-file <key.txt> [--json]
```

Exit codes: `0` verified, `1` verification failed (tamper or mismatch), `2`
bundle unreadable, `3` usage or missing/invalid key. The pinned fixture lives
in `tests/fixtures/verdict_chain/`.

## Multi-verdict epochs (G-23)

`tools/lokahi_verdict_epoch.py` anchors an ordered epoch of up to 1,024 tool
calls in one bundle (`format: "lokahi-verdict-chain-epoch/1"`):

```python
from lokahi_verdict_epoch import build_epoch_chain
from lokahi_verdict_chain import verify_chain

bundle = build_epoch_chain([call_a, call_b, call_c], manifest, signer, now=1_800_000_000)
report = verify_chain(bundle, key_text)
assert report.ok, report.reasons
```

Each entry carries its own `tool_call`, `decision`, `receipt` (chained through
`seq` 0..N-1 and `prev`), `verdict` (`seq` 0..N-1) and Merkle inclusion
`proof` (`leaf_index` and `tree_size` N); the bundle carries the manifest and
one signed `anchor` checkpoint with `tree_size: N`, the epoch Merkle root,
`verdicts_digest`, `head_verdict_hash` and `receipt_chain_head`.
`verify_chain` dispatches to `verify_epoch_chain` for this format and
verifies every entry (hash recomputation, policy replay, receipt/verdict
bindings, signatures, inclusion proof) and the anchor. Truncation, deletion,
reordering, duplication and any tamper fail closed with a named reason
(`anchor:tree_size_mismatch`, `entry[i]:verdict:inclusion_invalid`,
`entry[i]:receipt:chain_broken`, `entry[i]:decision:replay_mismatch`, ...).
The CLI `verify-chain` verifies either bundle format.

## Limits

- A single-call bundle (`lokahi-verdict-chain/1`) anchors one verdict
  (`tree_size: 1`). Multi-verdict epochs use the epoch bundle format above
  (one anchor over N verdicts, up to 1,024 entries).
- `verify_chain` also accepts a single-entry bundle whose proof is for an
  ordered epoch (`tree_size: N`), verifying the inclusion proof against the
  anchor Merkle root; truncation, reorder and deletion fail through
  inclusion-proof failure. Multi-entry epochs use the epoch format above.
- Verification requires the verification key for the manifest/receipt/anchor
  signer; without it the report fails with `missing_verification_key`
  rather than passing unchecked signatures.
- The chain proves integrity and policy replay, not that the tool server
  told the truth about its schema or that the signing key belongs to a
  distinct person.
