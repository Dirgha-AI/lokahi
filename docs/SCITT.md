# SCITT-shaped Signed Statements for DAK receipts

`tools/lokahi_scitt.py` wraps canonical DAK decision receipts
(`tools/lokahi_dak.py`, §5.3) as Signed Statements and verifies them fully
offline. The wrapped payload is an **in-toto v1 Statement**
(`https://in-toto.io/Statement/v1`) with predicate type **`agent-decision/v1`**;
the envelope mirrors the SCITT/COSE_Sign1 structure (protected header,
unprotected header with `kid`, payload, signature).

Honest scope, stated plainly:

- The default envelope is a **JSON envelope mirroring the COSE_Sign1
  structure**; `encode_cose_cbor` (below) emits a wire-compatible **CBOR
  COSE_Sign1** statement carrying the same payload and predicate.
- Verification is **offline**. No transparency service is contacted, no
  inclusion promise is issued, and no statement is submitted anywhere. A
  checkpoint anchor inside the predicate (below) is the v0.1 substitute for
  log inclusion evidence, and the full chain verifier
  (`lokahi_dak.verify_receipt_chain`) remains the authority for truncation
  and replay across a receipt series.

## Statement payload (in-toto)

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {"name": "dak-receipt:<receipt_id>", "digest": {"sha256": "<receipt hash>"}}
  ],
  "predicateType": "agent-decision/v1",
  "predicate": {
    "source": "lokahi-dak/1",
    "receipt": { "...full §5.3 DAK receipt..." },
    "decision": "ALLOW | ESCALATE | REFUSE",
    "policy_digest": "<pack digest stamped on the receipt>",
    "checkpoint": { "...checkpoint anchoring this receipt..." },
    "advisor_status": "not_used"
  }
}
```

The subject digest is the receipt `hash` (SHA-256 over the canonical receipt
body excluding `sig`/`hash`), binding the statement to the exact receipt.

## Envelope (SCITT-shaped Signed Statement)

```json
{
  "format": "scitt-signed-statement/1",
  "protected": {"alg": "EdDSA", "typ": "application-agent-decision+json"},
  "unprotected": {"kid": "<signer key id>"},
  "payload": "<base64url(canonical JSON statement)>",
  "payload_digest": {"sha256": "<SHA-256 of the decoded payload bytes>"},
  "signature": "<base64url(raw signature bytes)>",
  "signer_key_id": "<signer key id, duplicated for convenience>"
}
```

- **Signing input** mirrors the COSE_Sign1 Sig_structure:
  `["Signature1", protected, "", payload_b64]`, canonical-JCS encoded. The
  protected header and the exact presented payload string are both bound.
- **`alg: "EdDSA"`** when the signer is an Ed25519 signer
  (`lokahi_consent.Ed25519Signer`, the same optional-`cryptography` pattern
  as `lokahi_sign.py`). An HMAC signer is labelled **`HS256`** — never
  dressed up as EdDSA.
- `unprotected.kid` and `signer_key_id` must agree when both are present.

## CBOR COSE_Sign1 wire envelope (G-25)

`encode_cose_cbor(statement, signer=..., key_id=...)` emits the same in-toto
statement as an RFC 9052 / RFC 9943 CBOR COSE_Sign1 Signed Statement:
protected header CBOR map `{1: alg_id, 3: "application/agent-decision+json",
4: kid}` (`EdDSA` = -8, `HS256` = -5), payload bytes equal to the JSON
envelope payload, signature over the CBOR Sig_structure
`["Signature1", protected, b"", payload]`, serialised as the CBOR array
`[protected, {}, payload, signature]`. It accepts a JSON envelope from
`build_statement` or a raw in-toto Statement dict. `decode_cose_cbor` returns
the decoded statement, headers, alg and kid without verifying;
`verify_cose_cbor` runs the generic verifier on the CBOR bytes. The
receipt-level checks (subject binding, checkpoint anchor, policy digest,
expiry) still run by decoding the statement and passing it through the JSON
envelope checks, or by verifying the recovered receipt through
`lokahi_dak.verify_receipt_chain`. Pinned in `tests/test_scitt_cose_cbor.py`.

## Checkpoint anchors

A statement should carry the DAK checkpoint that anchors its receipt
(`head_hash == receipt.hash`, `seq == receipt.seq`) in
`predicate.checkpoint`, signed under the receipt issuer's `key_id`.
`wrap_receipts(receipts, checkpoints, ...)` attaches the anchor per receipt
and, by default, refuses to wrap an unanchored receipt. `build_statement`
signs what it is given — including a wrong anchor — because detecting that
mismatch is the verifier's job, not the signer's prerogative. One
structural exception: a receipt violating the receipt profile (T-173) —
`status="partial"` without a valid `bound{limit, unit, consumed,
remainder}`, or an invalid bound — is refused rather than wrapped, and
`verify_statement` re-checks the same rule (see
`docs/upstream/receipt-profile-proposal.md`).

## Offline verification

`verify_statement(statement, keys={kid: ...}, now=...)` never raises on
tampered input; it returns a `VerificationReport` and fails closed. Checks:

1. Envelope structure (`format`, supported `alg`, decodable payload/signature).
2. `payload_digest` equals SHA-256 of the decoded payload (1-byte tamper trips this).
3. Signature over the Sig_structure-shaped input under a known `kid`
   (unknown keys fail closed).
4. in-toto shape: exact `_type` and `predicateType == "agent-decision/v1"`.
5. Subject binding: subject digest/name match the embedded receipt.
6. Receipt integrity: embedded receipt `hash` recomputes.
7. Policy digest: predicate ↔ receipt consistency, and equality with
   `expected_policy_digest` when supplied.
8. `advisor_status == "not_used"` in predicate and receipt.
9. Receipt expiry at `now`.
10. Checkpoint anchor: present (unless `require_checkpoint=False`), hash and
    signature recompute, and `seq`/`head_hash` match the receipt.
11. Optionally, full receipt-chain verification when `receipt_chain` and
    `receipt_checkpoints` are supplied (this is where cross-receipt
    truncation and replay are detected).

Keyring entries are keyed by `kid`: for EdDSA, an `Ed25519Verifier`, a
64-hex-char public key, or raw 32-byte public key bytes; for HS256, verifier
objects or HMAC key bytes/text. Checkpoint keys are resolved from the same
keyring by the checkpoint's own `key_id`.

## Generic verification (anyone's statement)

`tools/lokahi_scitt_generic.py` verifies a SCITT-shaped Signed Statement
from **any** issuer, not only ours: `verify_generic_scitt_statement`
takes our JSON COSE_Sign1 mirror, a DSSE envelope
(`payloadType`/`payload`/`signatures`), or CBOR COSE_Sign1 bytes
(RFC 9052 §3 / RFC 9943 shape), verifies the signature against a
caller-supplied trusted key set (keys inside the envelope are never
trusted), and checks the payload is an in-toto v1 Statement with **any**
predicate type. The report carries `signature_valid`,
claimed `issuer_key_id`, `verified_key_id`, `predicate_type`, and
`origin` (`ours` / `foreign` / `unknown` -- unknown whenever the
signature does not verify; pass `our_key_ids` for key-based attribution).
Interop targets are documented in the module docstring -- **scitt-verifier**
(used as a shape oracle) and **proofbundle** (beta, single maintainer;
its DSSE shape verifies here) -- and neither is a dependency: parsing is
pure standard library, with `cryptography` remaining the repo's existing
optional extra for Ed25519 keys. Malformed input refuses cleanly
(`ok=False`, `malformed=True`), never raises. Our-semantics checks
(subject binding, checkpoint anchor, policy digest, expiry) stay in
`lokahi_scitt.verify_statement` above.

## Usage

```python
import lokahi_scitt as scitt
from lokahi_consent import Ed25519Signer

statement = scitt.build_statement(
    receipt, signer=signer, key_id="scitt-2026-12", checkpoint=checkpoint,
)
report = scitt.verify_statement(
    statement,
    keys={"scitt-2026-12": signer.public_bytes().hex(),
          "dak-2026-12": hmac_key_bytes},
    now=1710000000,
)
assert report.ok
```

## Verification

```text
python -m pytest tests/test_dak_kernel.py tests/test_scitt_statements.py tests/test_scitt_cose_cbor.py tests/test_authzen.py -q
```
