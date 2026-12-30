# -*- coding: utf-8 -*-
"""SPIFFE workload identity (X.509-SVID) authentication on the HTTP gateway (G-10).

The gateway can bind the evaluated principal to the SPIFFE ID carried in a
mutual-TLS client certificate (an X.509-SVID): the certificate chain is
verified against ``tls_client_ca``, the single ``spiffe://`` URI SAN is read
from the verified certificate, its trust domain must be in
``spiffe_trust_domains``, and the resulting principal is the full SPIFFE ID.
"""
from __future__ import annotations

import datetime
import ipaddress
import json
import os
import ssl
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

import lokahi_spiffe as spiffe  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import HttpTransportError, build_server  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"spiffe-test-manifest-key-00000000"
SVID_ID = "spiffe://example.org/ns/default/sa/agent"


def _manifest() -> Manifest:
    manifest = Manifest(
        node="spiffe-node",
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="spiffe-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            },
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(_manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore())


def _payload(subject_id: str = SVID_ID) -> dict:
    return {
        "subject": {"type": "workload", "id": subject_id},
        "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
        "resource": {"type": "tool", "id": "read_meter", "properties": {"synthetic": True}},
        "context": {"source": "spiffe-test"},
    }


def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _cert(subject_cn, issuer_key, issuer_name, *, ca=False, uris=None, ip=None):
    key = _key()
    if issuer_key is None:
        issuer_key = key
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(issuer_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False,
            ),
            critical=True,
        )
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH,
                                   x509.ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
    sans = []
    if ip:
        sans.append(x509.IPAddress(ipaddress.ip_address(ip)))
    for uri in uris or []:
        sans.append(x509.UniformResourceIdentifier(uri))
    if sans:
        builder = builder.add_extension(
            x509.SubjectAlternativeName(sans), critical=False,
        )
    cert = builder.sign(issuer_key, hashes.SHA256())
    return cert, key


def _write_pem(directory, stem, cert, key):
    cert_path = os.path.join(directory, stem + ".pem")
    key_path = os.path.join(directory, stem + ".key")
    with open(cert_path, "wb") as handle:
        handle.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(key_path, "wb") as handle:
        handle.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
    return cert_path, key_path


def _post(url, payload, context=None):
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=5, context=context) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


class TestSpiffeIdParsing(unittest.TestCase):
    def test_parses_trust_domain_and_path(self):
        parsed = spiffe.parse_spiffe_id(SVID_ID)
        self.assertEqual(parsed["trust_domain"], "example.org")
        self.assertEqual(parsed["path"], "/ns/default/sa/agent")
        self.assertEqual(parsed["segments"], ["ns", "default", "sa", "agent"])
        self.assertEqual(spiffe.parse_spiffe_id("spiffe://example.org")["path"], "")

    def test_rejects_malformed_ids(self):
        for bad in (
            "", "http://example.org/a", "spiffe://", "spiffe:///path",
            "spiffe://Example.org/a", "spiffe://example.org/", "spiffe://example.org/a/",
            "spiffe://example.org//a", "spiffe://example.org/./a", "spiffe://example.org/../a",
            "spiffe://example.org/a b", "spiffe://example.org/a?x=1", "spiffe://example.org/a#frag",
            "spiffe://bad domain/a", "spiffe://example.org\n", None, 7,
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(spiffe.SpiffeError):
                    spiffe.parse_spiffe_id(bad)

    def test_trust_domain_allowlist_is_validated_and_deduped(self):
        self.assertEqual(
            spiffe.validate_trust_domains(["example.org", "example.org", "prod.internal"]),
            ("example.org", "prod.internal"),
        )
        self.assertEqual(spiffe.validate_trust_domains("example.org"), ("example.org",))
        with self.assertRaises(spiffe.SpiffeError):
            spiffe.validate_trust_domains(["Bad Domain"])
        with self.assertRaises(spiffe.SpiffeError):
            spiffe.validate_trust_domains([""])
        with self.assertRaises(spiffe.SpiffeError):
            spiffe.validate_trust_domains(["example.org\n"])


class TestSpiffeCertificateParsing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SPIFFE Test CA")])
        cls.ca_cert, cls.ca_key = _cert("SPIFFE Test CA", None, cls.ca_name, ca=True)
        cls.svid_cert, _ = _cert("agent", cls.ca_key, cls.ca_name, uris=[SVID_ID])
        cls.plain_cert, _ = _cert("plain", cls.ca_key, cls.ca_name)
        cls.multi_cert, _ = _cert(
            "multi", cls.ca_key, cls.ca_name,
            uris=[SVID_ID, "spiffe://example.org/ns/default/sa/other"],
        )
        cls.mixed_cert, _ = _cert(
            "mixed", cls.ca_key, cls.ca_name,
            uris=[SVID_ID, "https://example.org/x"],
        )
        cls.http_cert, _ = _cert("http", cls.ca_key, cls.ca_name, uris=["https://example.org/x"])

    def _der(self, cert):
        return cert.public_bytes(serialization.Encoding.DER)

    def test_extracts_spiffe_uri_san(self):
        self.assertEqual(spiffe.spiffe_ids_from_der(self._der(self.svid_cert)), [SVID_ID])
        self.assertEqual(spiffe.spiffe_ids_from_der(self._der(self.plain_cert)), [])
        self.assertEqual(spiffe.spiffe_ids_from_der(self._der(self.http_cert)), [])

    def test_principal_requires_exactly_one_trusted_spiffe_id(self):
        resolved = spiffe.spiffe_principal_from_der(
            self._der(self.svid_cert), ["example.org"], certificate_fingerprint="ABCDEF",
        )
        self.assertEqual(resolved["principal"], SVID_ID)
        self.assertEqual(resolved["trust_domain"], "example.org")
        self.assertEqual(resolved["pep"], "spiffe:abcdef")
        with self.assertRaises(spiffe.SpiffeError) as ctx:
            spiffe.spiffe_principal_from_der(self._der(self.svid_cert), ["prod.org"])
        self.assertEqual(ctx.exception.code, "svid_trust_domain_untrusted")
        with self.assertRaises(spiffe.SpiffeError) as ctx:
            spiffe.spiffe_principal_from_der(self._der(self.plain_cert), ["example.org"])
        self.assertEqual(ctx.exception.code, "svid_uri_missing")
        with self.assertRaises(spiffe.SpiffeError) as ctx:
            spiffe.spiffe_principal_from_der(self._der(self.multi_cert), ["example.org"])
        self.assertEqual(ctx.exception.code, "svid_uri_ambiguous")
        with self.assertRaises(spiffe.SpiffeError) as ctx:
            spiffe.spiffe_principal_from_der(self._der(self.mixed_cert), ["example.org"])
        self.assertEqual(ctx.exception.code, "svid_uri_ambiguous")


class TestGatewaySpiffeAuth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SPIFFE Gateway CA")])
        cls.ca_cert, cls.ca_key = _cert("SPIFFE Gateway CA", None, cls.ca_name, ca=True)
        cls.server_cert, cls.server_key = _cert(
            "localhost", cls.ca_key, cls.ca_name, ip="127.0.0.1",
        )
        cls.svid_cert, cls.svid_key = _cert(
            "agent", cls.ca_key, cls.ca_name, uris=[SVID_ID],
        )
        cls.untrusted_cert, cls.untrusted_key = _cert(
            "agent", cls.ca_key, cls.ca_name, uris=["spiffe://other.org/ns/default/sa/agent"],
        )
        cls.no_spiffe_cert, cls.no_spiffe_key = _cert("plain", cls.ca_key, cls.ca_name)

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.certs = {
            "ca": _write_pem(self.tmp.name, "ca", self.ca_cert, self.ca_key)[0],
            "server_cert": _write_pem(self.tmp.name, "server", self.server_cert, self.server_key)[0],
            "server_key": _write_pem(self.tmp.name, "server", self.server_cert, self.server_key)[1],
            "svid_cert": _write_pem(self.tmp.name, "svid", self.svid_cert, self.svid_key)[0],
            "svid_key": _write_pem(self.tmp.name, "svid", self.svid_cert, self.svid_key)[1],
            "untrusted_cert": _write_pem(self.tmp.name, "untrusted", self.untrusted_cert, self.untrusted_key)[0],
            "untrusted_key": _write_pem(self.tmp.name, "untrusted", self.untrusted_cert, self.untrusted_key)[1],
            "plain_cert": _write_pem(self.tmp.name, "plain", self.no_spiffe_cert, self.no_spiffe_key)[0],
            "plain_key": _write_pem(self.tmp.name, "plain", self.no_spiffe_cert, self.no_spiffe_key)[1],
        }
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.tmp.cleanup()

    def _start(self, **kwargs):
        server = build_server(_gateway(), "127.0.0.1", 0, **kwargs)
        self.port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.servers.append(server)
        return server

    def _client_context(self, cert_name: str) -> ssl.SSLContext:
        ctx = ssl.create_default_context(cafile=self.certs["ca"])
        ctx.load_cert_chain(self.certs[cert_name + "_cert"], self.certs[cert_name + "_key"])
        return ctx

    def _spiffe_server(self):
        return self._start(
            tls_certfile=self.certs["server_cert"],
            tls_keyfile=self.certs["server_key"],
            tls_client_ca=self.certs["ca"],
            tls_require_client_cert=True,
            spiffe_trust_domains=["example.org"],
        )

    def test_configuration_requires_verified_client_certificates(self):
        with self.assertRaises(HttpTransportError):
            self._start(
                tls_certfile=self.certs["server_cert"],
                tls_keyfile=self.certs["server_key"],
                tls_client_ca=self.certs["ca"],
                spiffe_trust_domains=["example.org"],
            )
        with self.assertRaises(HttpTransportError):
            self._start(
                tls_certfile=self.certs["server_cert"],
                tls_keyfile=self.certs["server_key"],
                tls_client_ca=self.certs["ca"],
                tls_require_client_cert=True,
                spiffe_trust_domains=["Bad Domain"],
            )

    def test_svid_principal_is_bound_to_transport_identity(self):
        self._spiffe_server()
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        ctx = self._client_context("svid")
        status, body = _post(url, _payload(), ctx)
        self.assertEqual(status, 200, body)
        self.assertTrue(body["decision"])
        status, body = _post(url, _payload("spiffe://example.org/ns/default/sa/other"), ctx)
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "principal_mismatch")

    def test_untrusted_trust_domain_is_refused(self):
        self._spiffe_server()
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        status, body = _post(url, _payload("spiffe://other.org/ns/default/sa/agent"),
                             self._client_context("untrusted"))
        self.assertEqual(status, 401)
        self.assertEqual(body["reason"], "svid_trust_domain_untrusted")

    def test_certificate_without_spiffe_uri_is_refused(self):
        self._spiffe_server()
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        status, body = _post(url, _payload(), self._client_context("plain"))
        self.assertEqual(status, 401)
        self.assertEqual(body["reason"], "svid_uri_missing")


if __name__ == "__main__":
    unittest.main()
