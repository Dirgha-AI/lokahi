# -*- coding: utf-8 -*-
"""Opt-in Ed25519 signing of Lokahi ledger entries.

Algorithm: the signature for one entry is
``signer.sign(lokahi.canonical(entry minus "hash" minus "signature"))``
rendered as lowercase hex (the ``lokahi_consent.Ed25519Signer.sign``
convention). That is exactly the payload ``tools.verify_ledger`` recomputes
when ``--key`` is supplied, so a signed ledger verifies BOTH ways:
``Ledger.verify()`` (which recomputes the entry ``hash`` over the entry
*including* the signature) and ``python -m tools.verify_ledger --key <pub>``
(which then also checks each signature). The signature is seated *inside*
the entry hash: ``Ledger._seal`` assigns it before the hash is computed, so
neither check can pass on a tampered entry and the chain/verifier
equivalence pinned by ``tests/test_verify_ledger.py`` is preserved.

Signing is opt-in and off by default. With no signer configured, entries
carry no ``signature`` field and are byte-identical to a ledger written
before this module existed. The gateway turns signing on with the
``LOKAHI_LEDGER_SIGN_KEY`` environment variable (see
``tools/mcp_stdio_proxy.py``); library callers may instead pass a signer to
``Ledger(signer=...)``. Signing lives at the ``Ledger`` layer rather than in
the gateway's ``_record``: ``_record`` delegates entry construction to
``Ledger.append``/``_seal``, and the relay's post-dispatch records,
kill-switch pauses and fail-secure events append through the same
``Ledger`` object. Sealing every entry through the one ``_seal`` choke point
keeps a chain uniformly signed instead of a signed/unsigned mix that
``--key`` verification would (correctly) fail closed on.

Key custody — read this before enabling: the signing key is an Ed25519
*private seed*. Anyone who holds it can forge ledger entries that verify
against your published public key, indistinguishably from the gateway's own
entries. Keep the key file at ``0600`` permissions in a directory only the
gateway operator can read, never commit it, and prefer a key-file path in
the environment variable over inline key text (environment values leak
through process listings and crash dumps). Signing proves *which key*
sealed an entry; it does not prove the key's owner intended that specific
entry if the seed was shared.

This module is standard-library only at import: ``cryptography`` is reached
lazily, only when a key is actually loaded, mirroring
``lokahi_consent``/``lokahi_receipt_compat``. With the ``cryptography``
extra absent, loading a signing key raises ``ValueError`` — callers (the
gateway, at startup) must fail loud rather than silently fall back to
unsigned entries.
"""

from __future__ import annotations

import os
import re
import sys
from typing import Any

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import canonical  # noqa: E402

__all__ = [
    "ENV_VAR",
    "sign_entry",
    "signer_from_text",
    "load_signer",
]

#: Environment variable the gateway reads (once, at startup) to enable
#: ledger signing. Mirrors the manifest-key convention
#: (``LOKAHI_MANIFEST_KEY`` / ``--key-file`` in ``mcp_stdio_proxy``): the
#: value may be the key text itself or a path to a key file.
ENV_VAR = "LOKAHI_LEDGER_SIGN_KEY"

_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


def sign_entry(entry: dict, signer: Any) -> str:
    """Return the hex Ed25519 ledger signature for ``entry``.

    The signed payload is ``lokahi.canonical(entry without "hash" and
    without "signature")`` — the same bytes ``tools.verify_ledger``
    recomputes for its optional ``--key`` check, with ``hash`` excluded so
    the signature can be seated inside the entry hash. ``entry`` may still
    carry ``hash``/``signature`` keys (e.g. when re-signing a sealed entry
    in a test); both are stripped here. ``signer`` is any object with
    ``sign(payload: bytes) -> str`` returning hex, in practice a
    ``lokahi_consent.Ed25519Signer``. The caller is responsible for
    assigning the result into the entry *before* its hash is computed
    (``Ledger._seal`` does this); signing an entry whose hash already
    exists produces a signature no verifier sequence accepts as sealed.
    """
    payload = canonical({k: v for k, v in entry.items() if k not in ("hash", "signature")})
    return signer.sign(payload)


def signer_from_text(text: str):
    """Build an ``Ed25519Signer`` from key text.

    Accepted forms mirror the repo's existing Ed25519 key loading
    (``lokahi_receipt_compat.load_private_key``, the private-key counterpart
    of the public-key forms ``tools.verify_ledger`` accepts):

    * ``ed25519:<64 hex>`` — the private-seed form ``lokahi_sign keygen
      --ed25519`` writes;
    * a bare 64-char hex seed — always interpreted as a *seed* here, never
      as a public key (a ``.pub`` file fed in by mistake will sign with the
      wrong key and fail verification; prefer the explicit prefix);
    * a PEM PKCS8 private key (``-----BEGIN PRIVATE KEY-----``).

    Public-key-only forms (``ed25519pub:<hex>``, PEM SPKI) are rejected:
    they cannot sign. Raises ``ValueError`` for malformed text and when the
    ``cryptography`` package is absent — never a silent fallback.
    """
    from lokahi_consent import Ed25519Signer
    from lokahi_receipt_compat import load_private_key

    return Ed25519Signer(load_private_key(text.strip()))


def load_signer(value: str):
    """Resolve a signing-key value (env var or file path) to an ``Ed25519Signer``.

    Mirrors the manifest-key convention in ``mcp_stdio_proxy`` (inline
    ``LOKAHI_MANIFEST_KEY`` text or a ``--key-file`` path): if ``value`` is
    recognisably key text — PEM, ``ed25519:<hex>``, or a bare 64-char hex
    seed — it is parsed inline; anything else is treated as a path to a key
    file whose contents are parsed the same way. An unreadable path raises
    ``OSError``; malformed key text raises ``ValueError``.
    """
    text = value.strip()
    if not text:
        raise ValueError(f"{ENV_VAR} is set but empty; refusing to guess at a signing key")
    if text.startswith("-----BEGIN") or text.startswith("ed25519:") or _HEX64.match(text):
        return signer_from_text(text)
    with open(text, encoding="utf-8") as f:
        return signer_from_text(f.read())
