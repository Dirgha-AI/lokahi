# -*- coding: utf-8 -*-
"""Verified principal identity (WP-A1).

A ``Principal`` is the identity a Lokahi decision is evaluated against. It is
derived only from a credential the transport verified itself, never from a
request header a caller can choose:

* OAuth bearer JWT -- the ``sub`` claim. A token the verifier accepted with
  no usable ``sub`` falls back to its OAuth ``client_id`` (the same rule
  ``lokahi_oauth.Claims.client_id`` applies); a token with neither is refused
  with ``PrincipalError``, never collapsed onto a shared anonymous identity.
  When the verifier accepts more than one issuer the value is qualified as
  ``<issuer>#<value>`` so two issuers that reuse a subject cannot collide.
* static bearer token -- ``bearer_principals[token]`` when configured, else
  ``bearer:<sha256(token)[:16]>`` (a fingerprint, never the token itself).
* basic auth -- ``basic:<username>``.
* SPIFFE x509-SVID -- the verified SPIFFE ID; its PEP is the fingerprint.
* client certificate -- the configured principal, fingerprint ``cert:<...>``.
* unauthenticated loopback -- the signed manifest node as ``node:<node>``
  (``from_manifest``).

``x-dirgha-principal`` is never trusted on its own:
``trusted_header_principal`` returns the header value only when the socket
peer address is inside an explicitly configured ``trusted_pep_ips`` allowlist.
Everywhere else the header is ignored and the identity comes from the
verified credential.
"""
from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence

PRINCIPAL_HEADER = "x-dirgha-principal"

KIND_OAUTH = "oauth"
KIND_BEARER = "bearer"
KIND_BASIC = "basic"
KIND_SPIFFE = "spiffe"
KIND_CLIENT_CERT = "client_cert"
KIND_MANIFEST = "manifest"

_MAX_ASSERTED_LENGTH = 512


class PrincipalError(ValueError):
    """Raised when a verified credential cannot be resolved to a principal."""


@dataclass(frozen=True)
class Principal:
    """The evaluated identity: who a decision is about.

    ``credential_fingerprint`` is the public PEP identity (client id, token
    fingerprint, certificate fingerprint); it is never the credential itself.
    """

    id: str
    kind: str
    credential_fingerprint: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "credential_fingerprint": self.credential_fingerprint,
        }


def qualify(issuer_prefix: str, value: str) -> str:
    """Qualify ``value`` with ``<issuer>#`` when the verifier has several issuers."""
    return f"{issuer_prefix}{value}" if issuer_prefix else value


def from_oauth(
    subject: Any,
    client_id: Any = None,
    *,
    issuer_prefix: str = "",
    credential_fingerprint: Optional[str] = None,
) -> Principal:
    """Principal for a verified OAuth bearer token.

    Prefer the token's ``sub``. Fallback rule: a token with no usable ``sub``
    falls back to its ``client_id`` (the OAuth client acting for the caller);
    a token with neither is refused with ``PrincipalError``.
    """
    subject_text = subject.strip() if isinstance(subject, str) else ""
    client_text = client_id.strip() if isinstance(client_id, str) else ""
    chosen = subject_text or client_text
    if not chosen:
        raise PrincipalError("oauth_token_has_no_subject_or_client_id")
    return Principal(
        id=qualify(issuer_prefix, chosen),
        kind=KIND_OAUTH,
        credential_fingerprint=credential_fingerprint,
    )


def bearer_fingerprint(token: str) -> str:
    return "bearer:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def from_bearer(
    token: str, principal_map: Optional[Mapping[str, str]] = None
) -> Principal:
    """Principal for a static bearer token (mapped principal or fingerprint)."""
    if not isinstance(token, str) or not token:
        raise PrincipalError("empty_bearer_token")
    fingerprint = bearer_fingerprint(token)
    mapped = principal_map.get(token) if isinstance(principal_map, Mapping) else None
    if isinstance(mapped, str) and mapped.strip():
        return Principal(
            id=mapped.strip(), kind=KIND_BEARER, credential_fingerprint=fingerprint
        )
    return Principal(id=fingerprint, kind=KIND_BEARER, credential_fingerprint=fingerprint)


def from_basic(username: str) -> Principal:
    if not isinstance(username, str) or not username:
        raise PrincipalError("empty_basic_username")
    ident = "basic:" + username
    return Principal(id=ident, kind=KIND_BASIC, credential_fingerprint=ident)


def from_spiffe(spiffe_id: str, pep: Optional[str] = None) -> Principal:
    if not isinstance(spiffe_id, str) or not spiffe_id:
        raise PrincipalError("empty_spiffe_id")
    return Principal(id=spiffe_id, kind=KIND_SPIFFE, credential_fingerprint=pep)


def from_client_cert(principal: str, fingerprint: str) -> Principal:
    if not isinstance(principal, str) or not principal:
        raise PrincipalError("empty_client_cert_principal")
    return Principal(
        id=principal,
        kind=KIND_CLIENT_CERT,
        credential_fingerprint="cert:" + str(fingerprint)[:16],
    )


def from_manifest(node: str) -> Principal:
    """Principal for an unauthenticated local call: the signed manifest node."""
    if not isinstance(node, str) or not node:
        raise PrincipalError("empty_manifest_node")
    return Principal(id="node:" + node, kind=KIND_MANIFEST, credential_fingerprint=None)


def parse_trusted_pep_ips(values: Optional[Iterable[Any]]) -> tuple:
    """Normalise a ``trusted_pep_ips`` allowlist into network objects.

    Accepts single addresses and CIDR networks (IPv4 or IPv6). An empty or
    ``None`` value means no peer may assert a principal through a header.
    """
    networks = []
    if values is None:
        return ()
    if isinstance(values, (str, bytes)):
        raise PrincipalError(
            "trusted_pep_ips must be an iterable of addresses or networks"
        )
    for raw in values:
        if not isinstance(raw, str) or not raw.strip():
            raise PrincipalError("trusted_pep_ips entries must be non-empty strings")
        try:
            networks.append(ipaddress.ip_network(raw.strip(), strict=False))
        except ValueError as exc:
            raise PrincipalError(f"invalid trusted_pep_ips entry {raw!r}: {exc}") from exc
    return tuple(networks)


def peer_is_trusted(peer_ip: Optional[str], trusted_pep_ips: Sequence[Any]) -> bool:
    if not trusted_pep_ips or not peer_ip:
        return False
    try:
        address = ipaddress.ip_address(str(peer_ip))
    except ValueError:
        return False
    candidates = [address]
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        candidates.append(mapped)
    for network in trusted_pep_ips:
        if not isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
            try:
                network = ipaddress.ip_network(str(network), strict=False)
            except ValueError:
                continue
        for candidate in candidates:
            if candidate.version == network.version and candidate in network:
                return True
    return False


def trusted_header_principal(
    headers: Any,
    *,
    peer_ip: Optional[str],
    trusted_pep_ips: Sequence[Any],
) -> Optional[str]:
    """Return ``x-dirgha-principal`` only from an allowlisted peer.

    ``headers`` may be an ``email.message.Message`` (``self.headers``) or a
    plain mapping; lookup is case-insensitive. No allowlist configured, or a
    peer outside it, means the header is ignored (``None``).
    """
    if not peer_is_trusted(peer_ip, trusted_pep_ips):
        return None
    value = None
    if hasattr(headers, "get"):
        value = headers.get(PRINCIPAL_HEADER)
    if value is None and isinstance(headers, Mapping):
        for key, candidate in headers.items():
            if isinstance(key, str) and key.lower() == PRINCIPAL_HEADER:
                value = candidate
                break
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value or len(value) > _MAX_ASSERTED_LENGTH:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        return None
    return value
