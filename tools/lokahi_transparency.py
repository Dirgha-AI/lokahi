# -*- coding: utf-8 -*-
"""Offline transparency log with RFC 6962 proofs and witness cosigning.

This is the offline half of G-24. It implements an append-only Merkle log over
canonical decision records, signed tree heads (checkpoints) and witness
cosignatures, with no network dependency and no external service:

* **Leaves and nodes** — RFC 6962 domain separation (``sha256(0x00 || leaf)``
  and ``sha256(0x01 || left || right)``); the hashes are byte-identical to the
  verdict-chain Merkle helpers so the two proofs agree.
* **Inclusion proof** — recompute the root from one leaf and its audit path.
* **Consistency proof** — prove an append-only transition from the old tree
  size/root to the new one, so a split view is detected (RFC 6962 §2.1.2).
* **Checkpoint** — ``lokahi-transparency-checkpoint/1`` signed with Ed25519 by
  the log operator; any independent witness can add a cosignature over the
  same canonical checkpoint bytes. Both verify offline against trusted public
  keys.

Standard library only; Ed25519 uses the optional ``signatures`` extra
(``cryptography``) and refuses when absent rather than downgrading.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

from lokahi import canonical_jcs

CHECKPOINT_FORMAT = "lokahi-transparency-checkpoint/1"
EMPTY_ROOT = hashlib.sha256(b"").hexdigest()


class TransparencyError(ValueError):
    """The log proof or checkpoint is malformed or fails verification."""


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise TransparencyError("tree must have at least two leaves")
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def _node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(
        b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)
    ).hexdigest()


def leaf_hash(record: Any) -> str:
    """RFC 6962 leaf hash of a canonicalisable record."""
    return hashlib.sha256(b"\x00" + canonical_jcs(record)).hexdigest()


def merkle_root(leaf_hashes: Sequence[str]) -> str:
    if not leaf_hashes:
        return EMPTY_ROOT
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(len(leaf_hashes))
    return _node(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


def inclusion_proof(leaf_hashes: Sequence[str], index: int) -> list[str]:
    """RFC 6962 audit path for ``index`` in the tree of ``leaf_hashes``."""
    if (isinstance(index, bool) or not isinstance(index, int)
            or index < 0 or index >= len(leaf_hashes)):
        raise TransparencyError("inclusion proof index out of range")

    def path(hashes: Sequence[str], idx: int) -> list[str]:
        n = len(hashes)
        if n == 1:
            return []
        k = _largest_power_of_two_less_than(n)
        if idx < k:
            return path(hashes[:k], idx) + [merkle_root(hashes[k:])]
        return path(hashes[k:], idx - k) + [merkle_root(hashes[:k])]

    return path(list(leaf_hashes), index)


def verify_inclusion(leaf: str, index: int, tree_size: int,
                     audit_path: Sequence[str], root: str) -> bool:
    """Recompute the root from one leaf and its audit path."""
    if (isinstance(index, bool) or not isinstance(index, int)
            or isinstance(tree_size, bool) or not isinstance(tree_size, int)
            or tree_size < 1 or index < 0 or index >= tree_size):
        return False
    if not isinstance(audit_path, Sequence):
        return False
    path = list(audit_path)
    position = 0

    def rebuild(node_hash: str, leaf_index: int, size: int) -> Optional[str]:
        nonlocal position
        if size == 1:
            return node_hash
        k = _largest_power_of_two_less_than(size)
        if leaf_index < k:
            left = rebuild(node_hash, leaf_index, k)
            if left is None or position >= len(path):
                return None
            sibling = path[position]
            position += 1
            try:
                return _node(left, sibling)
            except (ValueError, TypeError):
                return None
        right = rebuild(node_hash, leaf_index - k, size - k)
        if right is None or position >= len(path):
            return None
        sibling = path[position]
        position += 1
        try:
            return _node(sibling, right)
        except (ValueError, TypeError):
            return None

    try:
        computed = rebuild(leaf, index, tree_size)
    except (ValueError, TypeError):
        return False
    return computed is not None and position == len(path) and computed == root


def _subproof(m: int, hashes: Sequence[str], b: bool, out: list[str]) -> None:
    n = len(hashes)
    if m == n:
        if not b:
            out.append(merkle_root(hashes))
        return
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        _subproof(m, hashes[:k], b, out)
        out.append(merkle_root(hashes[k:]))
    else:
        _subproof(m - k, hashes[k:], False, out)
        out.append(merkle_root(hashes[:k]))


def consistency_proof(leaf_hashes: Sequence[str], old_size: int) -> list[str]:
    """RFC 6962 consistency proof from ``old_size`` to the current tree."""
    n = len(leaf_hashes)
    if isinstance(old_size, bool) or not isinstance(old_size, int):
        raise TransparencyError("old_size must be an integer")
    if old_size < 0 or old_size > n:
        raise TransparencyError("old_size out of range")
    if old_size in (0, n):
        return []
    out: list[str] = []
    _subproof(old_size, list(leaf_hashes), True, out)
    return out


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def verify_consistency(old_size: int, old_root: str, new_size: int,
                       new_root: str, proof: Sequence[str]) -> bool:
    """Verify an RFC 6962 consistency proof (append-only log check)."""
    if (isinstance(old_size, bool) or isinstance(new_size, bool)
            or not isinstance(old_size, int) or not isinstance(new_size, int)):
        return False
    if old_size > new_size or old_size < 0:
        return False
    if not isinstance(proof, (list, tuple)):
        return False
    if old_size == 0:
        if list(proof):
            return False
        if old_root != EMPTY_ROOT:
            return False
        if new_size == 0:
            return new_root == EMPTY_ROOT
        return (
            isinstance(new_root, str) and len(new_root) == 64 and new_root != EMPTY_ROOT
        )
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    nodes = list(proof)
    if not nodes:
        return False
    node = old_size - 1
    last_node = new_size - 1
    while node % 2 == 1:
        node //= 2
        last_node //= 2
    if _is_power_of_two(old_size):
        first, second = old_root, old_root
    else:
        first = nodes[0]
        second = nodes[0]
        nodes = nodes[1:]
    for sibling in nodes:
        if last_node == 0:
            return False
        try:
            if node % 2 == 1 or node == last_node:
                first = _node(sibling, first)
                second = _node(sibling, second)
                while node != 0 and node % 2 == 0:
                    node //= 2
                    last_node //= 2
            else:
                second = _node(second, sibling)
        except (ValueError, TypeError):
            return False
        node //= 2
        last_node //= 2
    return last_node == 0 and first == old_root and second == new_root


def checkpoint_body(origin: str, tree_size: int, root_hash: str,
                    timestamp: float) -> dict[str, Any]:
    if not isinstance(origin, str) or not origin:
        raise TransparencyError("origin must be a non-empty string")
    if isinstance(tree_size, bool) or not isinstance(tree_size, int) or tree_size < 0:
        raise TransparencyError("tree_size must be a non-negative integer")
    return {
        "format": CHECKPOINT_FORMAT,
        "origin": origin,
        "tree_size": tree_size,
        "root_hash": root_hash,
        "timestamp": float(timestamp),
    }


def checkpoint_bytes(body: Mapping[str, Any]) -> bytes:
    return canonical_jcs(dict(body))


def _derived_kid(public_key_hex: str) -> str:
    raw = bytes.fromhex(public_key_hex)
    if len(raw) != 32:
        raise TransparencyError("public key must be a raw 32-byte Ed25519 key")
    return "sha256:" + hashlib.sha256(raw).hexdigest()[:16]


def cosign_checkpoint(body: Mapping[str, Any], signer, *, name: str,
                      kid: Optional[str] = None) -> dict[str, str]:
    """Sign a checkpoint with an Ed25519 signer (log operator or witness)."""
    signer_kid = kid or _derived_kid(signer.public_bytes().hex())
    return {
        "name": name,
        "alg": "ed25519",
        "kid": signer_kid,
        "signature": signer.sign(checkpoint_bytes(body)),
    }


def verify_cosignature(body: Mapping[str, Any], cosignature: Mapping[str, Any],
                       trusted_public_keys: Iterable[str]) -> bool:
    """True iff ``cosignature`` is a valid Ed25519 signature by a trusted key."""
    from lokahi_consent import Ed25519Verifier

    if not isinstance(cosignature, Mapping) or not isinstance(body, Mapping):
        return False
    if body.get("format") != CHECKPOINT_FORMAT:
        return False
    if not isinstance(body.get("origin"), str) or not body.get("origin"):
        return False
    if isinstance(body.get("tree_size"), bool) or not isinstance(body.get("tree_size"), int):
        return False
    if not isinstance(body.get("root_hash"), str) or not isinstance(body.get("timestamp"), (int, float)):
        return False
    if cosignature.get("alg") != "ed25519":
        return False
    kid = cosignature.get("kid")
    signature = cosignature.get("signature")
    if not isinstance(kid, str) or not isinstance(signature, str):
        return False
    for public_key_hex in trusted_public_keys:
        if not isinstance(public_key_hex, str) or not public_key_hex:
            continue
        key = public_key_hex.lower()
        try:
            if key.startswith("sha256:"):
                if key != kid:
                    continue
                raise ValueError("raw public key required to verify")
            if _derived_kid(key) != kid:
                continue
            verifier = Ed25519Verifier.from_public_bytes(bytes.fromhex(key))
        except Exception:
            continue
        if verifier.verify(checkpoint_bytes(body), signature):
            return True
    return False


@dataclass
class SignedCheckpoint:
    body: dict[str, Any]
    signatures: list[dict[str, str]]

    def to_dict(self) -> dict[str, Any]:
        document = dict(self.body)
        document["signatures"] = [dict(sig) for sig in self.signatures]
        return document


class TransparencyLog:
    """Append-only Merkle log with signed checkpoints and witness cosigning."""

    def __init__(self, origin: str = "lokahi-transparency") -> None:
        if not isinstance(origin, str) or not origin:
            raise TransparencyError("origin must be a non-empty string")
        self.origin = origin
        self.records: list[dict[str, Any]] = []
        self.leaves: list[str] = []

    def __len__(self) -> int:
        return len(self.leaves)

    def append(self, record: Mapping[str, Any]) -> str:
        if not isinstance(record, Mapping):
            raise TransparencyError("log record must be an object")
        materialised = dict(record)
        digest = leaf_hash(materialised)
        self.records.append(materialised)
        self.leaves.append(digest)
        return digest

    def root(self, tree_size: Optional[int] = None) -> str:
        size = len(self.leaves) if tree_size is None else tree_size
        if size < 0 or size > len(self.leaves):
            raise TransparencyError("tree_size out of range")
        return merkle_root(self.leaves[:size])

    def inclusion(self, index: int, tree_size: Optional[int] = None) -> dict[str, Any]:
        size = len(self.leaves) if tree_size is None else tree_size
        if size < 0 or size > len(self.leaves):
            raise TransparencyError("tree_size out of range")
        return {
            "leaf_hash": self.leaves[index],
            "leaf_index": index,
            "tree_size": size,
            "audit_path": inclusion_proof(self.leaves[:size], index),
        }

    def consistency(self, old_size: int) -> list[str]:
        return consistency_proof(self.leaves, old_size)

    def checkpoint(self, signer=None, *, timestamp: float,
                   witnesses: Sequence[tuple[str, Any]] = (),
                   tree_size: Optional[int] = None) -> SignedCheckpoint:
        size = len(self.leaves) if tree_size is None else tree_size
        body = checkpoint_body(self.origin, size, self.root(size), timestamp)
        signatures: list[dict[str, str]] = []
        if signer is not None:
            signatures.append(cosign_checkpoint(body, signer, name=self.origin))
        for name, witness_signer in witnesses:
            signatures.append(cosign_checkpoint(body, witness_signer, name=name))
        return SignedCheckpoint(body=body, signatures=signatures)
