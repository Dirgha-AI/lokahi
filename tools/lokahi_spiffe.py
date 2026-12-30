# -*- coding: utf-8 -*-
"""SPIFFE workload identity (X.509-SVID) for the HTTP gateway (G-10).

A SPIFFE SVID is an X.509 certificate whose Subject Alternative Name carries a
single URI of the form ``spiffe://<trust-domain>/<path>``. This module parses
and validates that identity and extracts it from a peer certificate so the
gateway can bind the evaluated principal to the workload identity presented
over mutual TLS instead of a shared bearer token.

The certificate chain itself is verified by the TLS layer (``tls_client_ca``
on the gateway); this module only reads the verified certificate's SPIFFE URI
SAN and enforces the configured trust domains. Nothing here imports a SPIRE
or SPIFFE Python package: ``cryptography`` is the optional ``signatures``
extra and is imported lazily.
"""
from __future__ import annotations

import re
from typing import Any, Iterable, Optional

__all__ = [
    "SpiffeError",
    "validate_trust_domain",
    "validate_trust_domains",
    "parse_spiffe_id",
    "uri_sans_from_der",
    "spiffe_ids_from_der",
    "spiffe_principal_from_der",
]

_MAX_ID_LENGTH = 2048
_DOMAIN_RE = re.compile(r"[a-z0-9._-]+")
_SEGMENT_RE = re.compile(r"[A-Za-z0-9._-]+")
TRUST_DOMAIN = "trust_domain"


class SpiffeError(ValueError):
    """A SPIFFE ID or SVID could not be accepted. ``code`` names the reason."""

    def __init__(self, message: str, code: str = "spiffe_error") -> None:
        super().__init__(message)
        self.code = code


def validate_trust_domain(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise SpiffeError("trust domain must be a non-empty string", "trust_domain_invalid")
    if len(value) > 255 or not _DOMAIN_RE.fullmatch(value):
        raise SpiffeError(
            f"trust domain {value!r} is not a valid SPIFFE trust domain",
            "trust_domain_invalid",
        )
    return value


def validate_trust_domains(values: Optional[Iterable[str]]) -> tuple[str, ...]:
    """Validate the configured trust-domain allowlist (order kept, deduped)."""
    if values is None:
        return ()
    if isinstance(values, str):
        values = [values]
    try:
        items = list(values)
    except TypeError as exc:
        raise SpiffeError(
            "spiffe_trust_domains must be an iterable of trust-domain strings",
            "trust_domain_invalid",
        ) from exc
    out: list[str] = []
    for item in items:
        domain = validate_trust_domain(item)
        if domain not in out:
            out.append(domain)
    return tuple(out)


def parse_spiffe_id(value: Any) -> dict[str, Any]:
    """Parse ``spiffe://<trust-domain>/<path>`` into its parts.

    Raises :class:`SpiffeError` with a named ``code`` for any malformed ID.
    """
    if not isinstance(value, str) or not value:
        raise SpiffeError("SPIFFE ID must be a non-empty string", "spiffe_id_invalid")
    if len(value) > _MAX_ID_LENGTH:
        raise SpiffeError("SPIFFE ID exceeds 2048 bytes", "spiffe_id_invalid")
    if any(ch in value for ch in " \t\r\n?#"):
        raise SpiffeError("SPIFFE ID contains forbidden characters", "spiffe_id_invalid")
    scheme = "spiffe://"
    if not value.startswith(scheme):
        raise SpiffeError("SPIFFE ID must start with spiffe://", "spiffe_id_invalid")
    rest = value[len(scheme):]
    if not rest:
        raise SpiffeError("SPIFFE ID is missing a trust domain", "spiffe_id_invalid")
    if rest.startswith("/"):
        raise SpiffeError("SPIFFE ID trust domain is empty", "spiffe_id_invalid")
    if "/" not in rest:
        domain, path = rest, None
    else:
        domain, _, path = rest.partition("/")
    validate_trust_domain(domain)
    segments: list[str] = []
    if path is not None:
        if not path:
            raise SpiffeError("SPIFFE ID path is empty after '/'", "spiffe_id_invalid")
        if path.endswith("/"):
            raise SpiffeError("SPIFFE ID path has an empty trailing segment", "spiffe_id_invalid")
        for segment in path.split("/"):
            if not segment or segment in (".", "..") or not _SEGMENT_RE.fullmatch(segment):
                raise SpiffeError(
                    f"SPIFFE ID path segment {segment!r} is invalid",
                    "spiffe_id_invalid",
                )
            segments.append(segment)
    return {
        "id": value,
        "scheme": "spiffe",
        "trust_domain": domain,
        "path": "/" + "/".join(segments) if segments else "",
        "segments": segments,
    }


def uri_sans_from_der(der: bytes) -> list[str]:
    """Return every URI SAN on a DER-encoded X.509 certificate."""
    if not isinstance(der, (bytes, bytearray)) or not der:
        raise SpiffeError("certificate DER is empty", "certificate_invalid")
    try:
        from cryptography import x509
    except ImportError as exc:  # pragma: no cover - exercised when the extra is absent
        raise SpiffeError(
            "SPIFFE SVID parsing needs the signatures extra (cryptography)",
            "signatures_extra_missing",
        ) from exc
    try:
        cert = x509.load_der_x509_certificate(bytes(der))
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    except Exception as exc:  # noqa: BLE001 - any parse failure is a refusal
        raise SpiffeError("certificate could not be parsed", "certificate_invalid") from exc
    return [str(uri) for uri in san.get_values_for_type(x509.UniformResourceIdentifier)]


def spiffe_ids_from_der(der: bytes) -> list[str]:
    """Return every ``spiffe://`` URI SAN on a DER-encoded X.509 certificate."""
    return [uri for uri in uri_sans_from_der(der) if uri.startswith("spiffe://")]


def spiffe_principal_from_der(
    der: bytes,
    trusted_domains: Iterable[str],
    *,
    certificate_fingerprint: Optional[str] = None,
) -> dict[str, Any]:
    """Resolve the SPIFFE principal carried by a verified peer certificate.

    The certificate must carry exactly one ``spiffe://`` URI SAN and its trust
    domain must be in ``trusted_domains``. Any failure raises
    :class:`SpiffeError` with a named ``code`` (``svid_uri_missing``,
    ``svid_uri_ambiguous``, ``svid_trust_domain_untrusted`` or an ID/cert
    error); the caller fails closed.
    """
    domains = validate_trust_domains(trusted_domains)
    if not domains:
        raise SpiffeError("no SPIFFE trust domains configured", "trust_domain_invalid")
    uris = uri_sans_from_der(der)
    ids = [uri for uri in uris if uri.startswith("spiffe://")]
    if not ids:
        raise SpiffeError("certificate has no SPIFFE URI SAN", "svid_uri_missing")
    if len(uris) != 1:
        raise SpiffeError(
            "certificate must carry exactly one URI SAN (the SPIFFE ID)",
            "svid_uri_ambiguous",
        )
    parsed = parse_spiffe_id(ids[0])
    if parsed["trust_domain"] not in domains:
        raise SpiffeError(
            f"SPIFFE trust domain {parsed['trust_domain']!r} is not trusted",
            "svid_trust_domain_untrusted",
        )
    fingerprint = (certificate_fingerprint or "").lower().replace(":", "")
    fingerprint = fingerprint[:16]
    return {
        "principal": parsed["id"],
        "pep": "spiffe:" + fingerprint if fingerprint else "spiffe:",
        "trust_domain": parsed["trust_domain"],
        "path": parsed["path"],
        "fingerprint": fingerprint,
    }
