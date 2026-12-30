# Signed Policy Bundles, Versions, and Snapshot Tokens

Lokahi's policy bundle lifecycle is implemented in
`tools/lokahi_policy_bundles.py` and exposed through the CLI as
`lokahi bundle ...` (the same commands also work as
`python tools/lokahi_policy_bundles.py ...`).

## Bundle format (`lokahi-policy-bundle/v1`)

A bundle is one JSON document:

```json
{
  "format": "lokahi-policy-bundle/v1",
  "bundle_id": "safety",
  "version": 2,
  "payload": {"rules": [
    {"id": "deny-delete", "effect": "deny", "conditions": {"tool": "delete"}},
    {"id": "allow-read", "effect": "allow", "conditions": {"tool": "read"}}
  ]},
  "digest": "<sha256 of JCS canonical body>",
  "signatures": [{"alg": "ed25519", "signature": "<128 hex>", "kid": "release-1"}]
}
```

- `bundle_id` is a non-empty identifier of up to 128 characters from
  letters, digits, `.`, `_`, `:`, `-`.
- `version` is an integer >= 1.
- `payload` carries **exactly one** of:
  - `rules`: an ordered list of rule objects for `lokahi.evaluate_rules`
    (`effect`, optional `id`, `conditions`, `obligation`);
  - `manifest`: a Lokahi manifest object for the 15-rule engine.
- `digest` is the SHA-256 of the RFC 8785 (JCS) canonical bytes of the body
  (`format`, `bundle_id`, `version`, `payload`).
- `signatures` is a non-empty list of Ed25519 signatures over those same
  canonical bytes. Only `ed25519` is accepted; unknown algorithms, unsigned
  bundles, wrong keys, and tampered bodies are refused. Ed25519 uses the
  existing optional `signatures` extra (`cryptography`); without it signing
  and verification refuse with a typed error rather than downgrading.
- Unknown top-level or signature fields are refused.

### Manifest payload inputs

A manifest bundle is authenticated by the bundle's Ed25519 signature; the
15-rule engine then evaluates one call input deterministically:

```json
{
  "action": {
    "requester": "agent:mcp-client",
    "tool": "read_meter",
    "features": ["meter_id"],
    "jurisdiction": "IN-DL",
    "requester_operator": "org:local-operator"
  },
  "now": 1800000000.0,
  "consents": [],
  "timed_out": false,
  "round_nonce": ""
}
```

`action` and a numeric `now` are required; `consents`, `timed_out`, and
`round_nonce` are optional. Unbound consents are bound to the exact action
digest before evaluation, matching the offline simulator.

## Version store and rollback

`PolicyBundleStore` (a directory) stores immutable signed bundles under
`bundles/<bundle_id>/<version>.json` and an `index.json` with the activation
stack and active cursor.

- `activate(bundle, trusted_keys)` verifies the bundle signature and canonical
  digest before storing anything.
- A new version must be greater than every stored version. Re-activating the
  currently active version with the same digest is idempotent; the same
  `bundle_id`/`version` with a different digest, a stale unseen version, or a
  stored non-active version is refused as a version conflict.
- `rollback(bundle_id, trusted_keys=None)` moves the active pointer to the
  previous activated version after re-checking the stored bundle's digest
  (and signature when trusted keys are supplied). A tampered stored file is
  refused and the active pointer is unchanged. With no previous version,
  rollback refuses with `RollbackUnavailableError`.
- Activating a new version after a rollback truncates the forward history,
  while older stored files remain available by id/version.

## Snapshot tokens (`lokahi-snapshot-token/v1`)

A snapshot token captures the bundle id, version, and digest, the exact call
input, the serialized decision, a decision digest, and a token digest over
all of those fields:

```json
{
  "format": "lokahi-snapshot-token/v1",
  "bundle": {"bundle_id": "safety", "version": 2, "digest": "<64 hex>"},
  "input": {"tool": "read"},
  "decision": {"verdict": "compliant", "reasons": ["rule_allow:allow-read"], "...": "..."},
  "decision_digest": "<sha256 of JCS decision>",
  "digest": "<sha256 of JCS token body>"
}
```

- `verify_snapshot_token(token)` checks the shape, decision digest, and token
  digest; any edited field is refused as tampering.
- `replay_snapshot_token(token, bundle, trusted_keys=...)` verifies the
  bundle signature (when keys are supplied), requires the bundle id/version/
  digest to match the token, re-evaluates the token input, and requires the
  reproduced decision to be byte-identical under JCS. A forged token whose
  digest was recomputed but whose input no longer produces the recorded
  decision fails replay.

## CLI

```bash
# Sign a payload into a bundle (Ed25519 private key: ed25519:<seed> or PEM)
lokahi bundle sign --id safety --version 2 --payload rules.json \
    --key signing.key --out bundle.json [--kid release-1]

# Verify a bundle against trusted public key file(s)
lokahi bundle verify bundle.json --key signing.key.pub

# Activate and roll back stored versions
lokahi bundle activate bundle.json --key signing.key.pub --store ./store
lokahi bundle rollback --store ./store --bundle-id safety [--key signing.key.pub]

# Evaluate input and write a snapshot token
lokahi bundle decide bundle.json --key signing.key.pub \
    --input input.json --out token.json

# Replay the token against the bundle or the store
lokahi bundle replay --token token.json --bundle bundle.json --key signing.key.pub
lokahi bundle replay --token token.json --store ./store [--key signing.key.pub]
```

`sign` also accepts `--in unsigned.json` with
`{"bundle_id": ..., "version": ..., "payload": ...}`.

Exit codes: `0` verified/evaluated, `1` refused (tampered, unsigned, wrong
key, version conflict, no previous version, token/replay mismatch), `3`
usage or infrastructure error (bad invocation, unreadable file or key).

## Scope notes

This slice covers the bundle format, verifier, version store, snapshot token
replay, and CLI. The gateway loads the active bundle from a
`PolicyBundleStore` at startup when `bundle_store_path` is configured
(`bundle_store_bundle_id` is required only when the store holds more than one
bundle, and `bundle_trusted_keys` is always required), and a background
`BundleStoreWatcher` (default poll 1 s, configurable with
`bundle_store_poll_interval`) hot-swaps `gateway.bundle` and a bundle-derived
DAK evaluator when the store's active version changes on activation or
rollback; a failed refresh keeps the last good bundle and is recorded in the
watcher status.
