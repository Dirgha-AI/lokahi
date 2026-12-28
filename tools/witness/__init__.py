"""Dirgha Witness — folded into Lokahi as ``lokahi.witness``.

The witness layer is Lokahi's offline adjudication surface: signed refutation
witnesses (``hetu-witness/1`` with the ``dirgha.witness.v1`` adapter), the
deterministic replay runner, the Merkle/checkpoint/receipt ledger primitives,
in-toto attestation verification, the three-valued policy engine, the
split-view monitor, and the independent Node.js validator.

Layout (each subpackage is importable on its own; nothing here imports a
third-party package at import time):

* ``verifier`` — witness canonicalisation, digest, signature, scoring, trust
  root and rotation ceremony, replay trace evaluation.
* ``ledger`` — RFC 6962 Merkle trees, signed epoch heads, checkpoints,
  external anchors (RFC 3161 / transparency log), receipts, tiles.
* ``attestation`` — DSSE, in-toto Statement v1, predicates, policy, layouts,
  TUF offline, X.509, Sigstore/PEP 740 offline, Rego via OPA.
* ``ir`` — foreign receipt ingestion (hetu, lokahi, tracekit, vaara).
* ``policy`` — three-valued deny-by-default policy bundle engine + isolated
  worker.
* ``monitor`` — split-view detection, auditor and daemon.
* ``verdict`` — ``hetu-verdict/1`` reference and independent Node.js
  implementation plus the 1,000-case determinism harness.
* ``conformance`` — IR and attestation conformance vector runners.
* ``runner`` — digest-pinned replay runner and scenario builder.
* ``cli`` — the ``lokahi-witness`` command line (``witness verify``,
  ``witness replay``, ``witness ledger``, ``witness monitor`` and the
  attestation verbs).
* ``adapter`` — ``dirgha.witness.v1`` <-> ``hetu-witness/1`` mapping.

Subnet and settlement code is archive-only and intentionally not part of this
package.
"""

from __future__ import annotations

__all__ = ["SPEC_VERSION", "WITNESS_SCHEMA_VERSION", "ADAPTER_SPEC_VERSION"]

SPEC_VERSION = "hetu-witness/1"
WITNESS_SCHEMA_VERSION = "dirgha.witness.v1"
ADAPTER_SPEC_VERSION = "dirgha.witness.v1"
