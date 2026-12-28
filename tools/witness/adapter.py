"""``dirgha.witness.v1`` adapter — the Dirgha-native envelope around ``hetu-witness/1``.

The folded witness wire format stays ``hetu-witness/1`` byte-for-byte: its
canonical body, BLAKE3 digest and Ed25519 signature are unchanged, so every
existing witness, vector and trust file keeps verifying. ``dirgha.witness.v1``
is the Dirgha-native envelope that carries one such witness plus optional
bounded evidence:

    {
      "schema": "dirgha.witness.v1",
      "witness_spec": "hetu-witness/1",
      "witness": { ... the exact signed hetu-witness/1 object ... },
      "witness_digest": "<BLAKE3-256 hex of the canonical witness>",
      "evidence": [ ... optional bounded evidence records ... ]
    }

Rules:

* ``wrap`` refuses a witness whose spec is not ``hetu-witness/1`` or whose
  digest cannot be computed (floats, non-canonical values).
* ``unwrap`` refuses a document whose schema/spec is wrong, whose embedded
  witness digest differs from ``witness_digest``, or that carries evidence
  claiming to be more than bounded evidence.
* ``normalise`` accepts either a bare ``hetu-witness/1`` witness or a
  ``dirgha.witness.v1`` envelope and returns the ``hetu-witness/1`` witness
  for :func:`witness.verifier.verify_witness.verify`.
* Evidence is bounded only: an evidence record may never turn a REFUSE or
  ESCALATE into an ALLOW. ``EVALUATION_VERDICT`` certificates (for example a
  signed evaluation certificate from ``savvy-twinsight``) are accepted as
  bounded evidence and validated for shape, never as an authorization.
"""

from __future__ import annotations

import copy
from typing import Any, Mapping

from .verifier.verify_witness import (
    CanonicalisationError,
    SPEC_VERSION,
    witness_digest,
)

ADAPTER_SCHEMA = "dirgha.witness.v1"
WITNESS_SPEC = SPEC_VERSION  # "hetu-witness/1"

_EVIDENCE_KINDS = ("EVALUATION_VERDICT",)


class WitnessAdapterError(ValueError):
    """The document is not a valid dirgha.witness.v1 envelope or witness."""

    def __init__(self, code: str, detail: str = "") -> None:
        self.code = code
        self.detail = detail
        super().__init__("%s: %s" % (code, detail) if detail else code)


def is_hetu_witness(document: Any) -> bool:
    return isinstance(document, Mapping) and document.get("spec_version") == WITNESS_SPEC


def is_dirgha_witness(document: Any) -> bool:
    return isinstance(document, Mapping) and document.get("schema") == ADAPTER_SCHEMA


def _refuse_floats(value: Any, path: str = "$") -> None:
    if isinstance(value, float):
        raise WitnessAdapterError("float_not_permitted", "%s is a float" % path)
    if isinstance(value, Mapping):
        for key, item in value.items():
            _refuse_floats(item, "%s.%s" % (path, key))
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _refuse_floats(item, "%s[%d]" % (path, index))


def validate_evaluation_verdict(certificate: Any) -> dict[str, Any]:
    """Validate a signed ``EVALUATION_VERDICT`` certificate as bounded evidence.

    Expected shape (the ``savvy-twinsight`` emitter contract):

        {
          "kind": "EVALUATION_VERDICT",
          "version": "...",
          "product": "savvy-twinsight",
          "gate": {"schema": ..., "status": ..., "run": ...,
                   "dataset": {"name": ..., "n_pairs": int, "digest": ...},
                   "counts": {...}, "tolerance": ...},
          "configHash": "...",
          "issuedAt": int, "expiresAt": int,
          "signatures": [{"alg": "Ed25519", "keyId": ..., "value": ...}]
        }

    Returns a normalised bounded-evidence record. Raises
    :class:`WitnessAdapterError` on a malformed certificate. The record is
    evidence only: it never authorises anything.
    """
    if not isinstance(certificate, Mapping):
        raise WitnessAdapterError("invalid_evidence", "certificate must be a JSON object")
    _refuse_floats(certificate)
    if certificate.get("kind") != "EVALUATION_VERDICT":
        raise WitnessAdapterError(
            "invalid_evidence", "kind must be EVALUATION_VERDICT"
        )
    if not isinstance(certificate.get("product"), str) or not certificate["product"]:
        raise WitnessAdapterError("invalid_evidence", "product must be a non-empty string")
    gate = certificate.get("gate")
    if not isinstance(gate, Mapping):
        raise WitnessAdapterError("invalid_evidence", "gate must be an object")
    for name in ("schema", "status", "run"):
        if not isinstance(gate.get(name), str) or not gate[name]:
            raise WitnessAdapterError("invalid_evidence", "gate.%s must be a non-empty string" % name)
    dataset = gate.get("dataset")
    if not isinstance(dataset, Mapping):
        raise WitnessAdapterError("invalid_evidence", "gate.dataset must be an object")
    if not isinstance(dataset.get("name"), str) or not dataset["name"]:
        raise WitnessAdapterError("invalid_evidence", "gate.dataset.name must be a non-empty string")
    n_pairs = dataset.get("n_pairs")
    if not isinstance(n_pairs, int) or isinstance(n_pairs, bool) or n_pairs < 0:
        raise WitnessAdapterError("invalid_evidence", "gate.dataset.n_pairs must be a non-negative integer")
    if not isinstance(dataset.get("digest"), str) or not dataset["digest"]:
        raise WitnessAdapterError("invalid_evidence", "gate.dataset.digest must be a non-empty string")
    issued_at = certificate.get("issuedAt")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool) or issued_at < 0:
        raise WitnessAdapterError("invalid_evidence", "issuedAt must be a non-negative integer")
    expires_at = certificate.get("expiresAt")
    if expires_at is not None:
        if not isinstance(expires_at, int) or isinstance(expires_at, bool) or expires_at < 0:
            raise WitnessAdapterError(
                "invalid_evidence", "expiresAt must be a non-negative integer or null"
            )
        if expires_at < issued_at:
            raise WitnessAdapterError("invalid_evidence", "expiresAt precedes issuedAt")
    signatures = certificate.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise WitnessAdapterError("invalid_evidence", "signatures must be a non-empty array")
    for index, signature in enumerate(signatures):
        if not isinstance(signature, Mapping):
            raise WitnessAdapterError("invalid_evidence", "signatures[%d] must be an object" % index)
        if signature.get("alg") != "Ed25519":
            raise WitnessAdapterError("invalid_evidence", "signatures[%d].alg must be Ed25519" % index)
        for name in ("keyId", "value"):
            if not isinstance(signature.get(name), str) or not signature[name]:
                raise WitnessAdapterError(
                    "invalid_evidence", "signatures[%d].%s must be a non-empty string" % (index, name)
                )
    return {
        "kind": "EVALUATION_VERDICT",
        "bounded": True,
        "never_allow": True,
        "product": certificate["product"],
        "gate_schema": gate["schema"],
        "gate_status": gate["status"],
        "dataset_digest": dataset["digest"],
        "n_pairs": n_pairs,
        "issued_at": certificate["issuedAt"],
        "expires_at": expires_at,
        "signature_count": len(signatures),
        "certificate": copy.deepcopy(dict(certificate)),
    }


def _validate_evidence(evidence: Any) -> list[dict[str, Any]]:
    if evidence is None:
        return []
    if not isinstance(evidence, list):
        raise WitnessAdapterError("invalid_evidence", "evidence must be an array")
    out: list[dict[str, Any]] = []
    for index, item in enumerate(evidence):
        if not isinstance(item, Mapping):
            raise WitnessAdapterError("invalid_evidence", "evidence[%d] must be an object" % index)
        if item.get("bounded") is not True or item.get("never_allow") is not True:
            raise WitnessAdapterError(
                "unbounded_evidence",
                "evidence[%d] must declare bounded=true and never_allow=true" % index,
            )
        kind = item.get("kind")
        if kind not in _EVIDENCE_KINDS:
            raise WitnessAdapterError(
                "invalid_evidence", "evidence[%d].kind %r is not supported" % (index, kind)
            )
        out.append(copy.deepcopy(dict(item)))
    return out


def wrap(
    witness: Mapping[str, Any],
    *,
    evidence: list[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Wrap a ``hetu-witness/1`` witness in a ``dirgha.witness.v1`` envelope."""
    if not isinstance(witness, Mapping):
        raise WitnessAdapterError("invalid_witness", "witness must be a JSON object")
    if witness.get("spec_version") != WITNESS_SPEC:
        raise WitnessAdapterError(
            "unsupported_witness_spec",
            "expected spec_version %s, got %r" % (WITNESS_SPEC, witness.get("spec_version")),
        )
    _refuse_floats(witness)
    try:
        digest = witness_digest(witness).hex()
    except CanonicalisationError as exc:
        raise WitnessAdapterError("canonicalisation", str(exc)) from exc
    envelope: dict[str, Any] = {
        "schema": ADAPTER_SCHEMA,
        "witness_spec": WITNESS_SPEC,
        "witness": copy.deepcopy(dict(witness)),
        "witness_digest": digest,
    }
    checked = _validate_evidence(evidence)
    if checked:
        envelope["evidence"] = checked
    return envelope


def unwrap(document: Mapping[str, Any]) -> dict[str, Any]:
    """Return the embedded ``hetu-witness/1`` witness from a v1 envelope."""
    if not isinstance(document, Mapping):
        raise WitnessAdapterError("invalid_envelope", "document must be a JSON object")
    if document.get("schema") != ADAPTER_SCHEMA:
        raise WitnessAdapterError(
            "unsupported_schema",
            "expected schema %s, got %r" % (ADAPTER_SCHEMA, document.get("schema")),
        )
    if document.get("witness_spec") != WITNESS_SPEC:
        raise WitnessAdapterError(
            "unsupported_witness_spec",
            "expected witness_spec %s, got %r" % (WITNESS_SPEC, document.get("witness_spec")),
        )
    witness = document.get("witness")
    if not isinstance(witness, Mapping):
        raise WitnessAdapterError("invalid_witness", "witness must be a JSON object")
    if witness.get("spec_version") != WITNESS_SPEC:
        raise WitnessAdapterError(
            "unsupported_witness_spec",
            "embedded witness spec_version must be %s" % WITNESS_SPEC,
        )
    _refuse_floats(witness)
    try:
        digest = witness_digest(witness).hex()
    except CanonicalisationError as exc:
        raise WitnessAdapterError("canonicalisation", str(exc)) from exc
    claimed = document.get("witness_digest")
    if claimed != digest:
        raise WitnessAdapterError(
            "digest_mismatch",
            "envelope witness_digest %r != recomputed %s" % (claimed, digest),
        )
    _validate_evidence(document.get("evidence"))
    return copy.deepcopy(dict(witness))


def normalise(document: Mapping[str, Any]) -> dict[str, Any]:
    """Accept a bare ``hetu-witness/1`` witness or a ``dirgha.witness.v1`` envelope."""
    if is_dirgha_witness(document):
        return unwrap(document)
    if is_hetu_witness(document):
        return copy.deepcopy(dict(document))
    raise WitnessAdapterError(
        "unsupported_schema",
        "document is neither %s nor %s" % (ADAPTER_SCHEMA, WITNESS_SPEC),
    )


def verify(document: Mapping[str, Any], **kwargs: Any):
    """Verify either witness shape with :func:`verify_witness.verify`."""
    from .verifier.verify_witness import verify as _verify

    return _verify(normalise(document), **kwargs)
