# -*- coding: utf-8 -*-
"""Native TLS, client-certificate and Basic auth for the HTTP gateway (G-38).

The built-in server was HTTP-only and trusted a bearer token or nothing. These
tests pin the native transport options: a TLS listener with a stdlib SSLContext,
optional mutual TLS with a per-fingerprint principal map, Basic auth with a
constant-time password compare, and bound principal resolution for both.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from cryptography import x509  # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import HttpTransportError, build_server  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"tls-test-manifest-key-0000000000"


def _manifest() -> Manifest:
    manifest = Manifest(
        node="tls-node",
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="tls-steward",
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


def _payload(subject_id: str = "basic:alice") -> dict:
    return {
        "subject": {"type": "workload", "id": subject_id},
        "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
        "resource": {"type": "tool", "id": "read_meter", "properties": {"synthetic": True}},
        "context": {"source": "tls-test"},
    }


def _key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _cert(subject_cn: str, issuer_key, issuer_name, *, ca: bool, ip: str | None = None):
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
    if ip:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip))]),
            critical=False,
        )
    cert = builder.sign(issuer_key, hashes.SHA256())
    return cert, key


def _write_pem(directory: str, stem: str, cert, key) -> tuple[str, str]:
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


def _post(url: str, payload: dict, headers: dict, context: ssl.SSLContext | None = None):
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", **headers},
    )
    try:
        with urllib.request.urlopen(request, timeout=5, context=context) as response:
            return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)


class _CertsMixin:
    @classmethod
    def make_certs(cls, directory: str):
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Lokahi Test CA")])
        ca_cert, ca_key = _cert("Lokahi Test CA", None, ca_name, ca=True)
        server_cert, server_key = _cert("localhost", ca_key, ca_name, ca=False, ip="127.0.0.1")
        client_cert, client_key = _cert("pep-client", ca_key, ca_name, ca=False)
        untrusted_cert, untrusted_key = _cert("other-client", ca_key, ca_name, ca=False)
        paths = {
            "ca": _write_pem(directory, "ca", ca_cert, ca_key)[0],
            "server_cert": _write_pem(directory, "server", server_cert, server_key)[0],
            "server_key": _write_pem(directory, "server", server_cert, server_key)[1],
            "client_cert": _write_pem(directory, "client", client_cert, client_key)[0],
            "client_key": _write_pem(directory, "client", client_cert, client_key)[1],
            "untrusted_cert": _write_pem(directory, "untrusted", untrusted_cert, untrusted_key)[0],
            "untrusted_key": _write_pem(directory, "untrusted", untrusted_cert, untrusted_key)[1],
        }
        paths["client_fingerprint"] = hashlib.sha256(
            client_cert.public_bytes(serialization.Encoding.DER)
        ).hexdigest()
        return paths


class TestNativeHttpAuth(_CertsMixin, unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.certs = self.make_certs(self.tmp.name)
        self.servers = []

    def tearDown(self):
        for server in self.servers:
            server.shutdown()
            server.server_close()
        self.tmp.cleanup()

    def _start(self, **kwargs):
        server = build_server(_gateway(), "127.0.0.1", 0, **kwargs)
        self.port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.servers.append(server)
        return server

    # -- validation -----------------------------------------------------
    def test_tls_files_must_be_configured_together(self):
        with self.assertRaises(HttpTransportError):
            build_server(_gateway(), "127.0.0.1", 0, tls_certfile=self.certs["server_cert"])
        with self.assertRaises(HttpTransportError):
            build_server(
                _gateway(), "127.0.0.1", 0,
                tls_certfile=self.certs["server_cert"], tls_keyfile=self.certs["server_key"],
                tls_require_client_cert=True,
            )

    def test_basic_auth_users_are_validated(self):
        for bad in ({"alice": ""}, {"": "pw"}, {"a:b": "pw"}, {"alice": 5}, ["alice"]):
            with self.subTest(bad=bad):
                with self.assertRaises(HttpTransportError):
                    build_server(_gateway(), "127.0.0.1", 0, basic_auth_users=bad)

    # -- TLS ------------------------------------------------------------
    def test_tls_listener_serves_https_and_refuses_plaintext(self):
        server = self._start(
            tls_certfile=self.certs["server_cert"],
            tls_keyfile=self.certs["server_key"],
        )
        self.assertTrue(server.tls_enabled)
        ctx = ssl.create_default_context(cafile=self.certs["ca"])
        url = f"https://127.0.0.1:{self.port}/v1/health"
        with urllib.request.urlopen(url, timeout=5, context=ctx) as response:
            self.assertEqual(response.status, 200)
            self.assertEqual(json.loads(response.read().decode("utf-8"))["status"], "ok")
        plain = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/v1/health", method="GET"
        )
        with self.assertRaises(Exception):
            urllib.request.urlopen(plain, timeout=5)

    # -- Basic auth -----------------------------------------------------
    def test_basic_auth_required_and_constant_time_password_check(self):
        self._start(basic_auth_users={"alice": "correct-horse"})
        url = f"http://127.0.0.1:{self.port}/access/v1/evaluation"
        status, body, headers = _post(url, _payload(), {})
        self.assertEqual(status, 401)
        self.assertIn("Basic", headers.get("WWW-Authenticate", headers.get("Www-Authenticate", "")))
        wrong = base64.b64encode(b"alice:wrong-password").decode()
        status, _, _ = _post(url, _payload(), {"Authorization": f"Basic {wrong}"})
        self.assertEqual(status, 401)
        good = base64.b64encode(b"alice:correct-horse").decode()
        status, body, _ = _post(url, _payload("basic:alice"), {"Authorization": f"Basic {good}"})
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])

    def test_basic_auth_principal_is_bound(self):
        self._start(basic_auth_users={"alice": "correct-horse"})
        url = f"http://127.0.0.1:{self.port}/access/v1/evaluation"
        good = base64.b64encode(b"alice:correct-horse").decode()
        status, body, _ = _post(
            url, _payload("agent:someone-else"), {"Authorization": f"Basic {good}"}
        )
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "principal_mismatch")

    # -- mutual TLS -----------------------------------------------------
    def test_mutual_tls_maps_client_certificate_to_bound_principal(self):
        self._start(
            tls_certfile=self.certs["server_cert"],
            tls_keyfile=self.certs["server_key"],
            tls_client_ca=self.certs["ca"],
            tls_require_client_cert=True,
            client_cert_principals={self.certs["client_fingerprint"]: "agent:pep-client"},
        )
        server_ctx = ssl.create_default_context(cafile=self.certs["ca"])
        server_ctx.load_cert_chain(self.certs["client_cert"], self.certs["client_key"])
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        status, body, _ = _post(url, _payload("agent:pep-client"), {}, context=server_ctx)
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        status, body, _ = _post(url, _payload("agent:other"), {}, context=server_ctx)
        self.assertEqual(status, 403)
        self.assertEqual(body["error"], "principal_mismatch")

    def test_mutual_tls_refuses_a_client_without_a_certificate(self):
        self._start(
            tls_certfile=self.certs["server_cert"],
            tls_keyfile=self.certs["server_key"],
            tls_client_ca=self.certs["ca"],
            tls_require_client_cert=True,
            client_cert_principals={self.certs["client_fingerprint"]: "agent:pep-client"},
        )
        ctx = ssl.create_default_context(cafile=self.certs["ca"])
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        with self.assertRaises(Exception):
            _post(url, _payload(), {}, context=ctx)

    def test_untrusted_ca_signed_client_certificate_is_refused(self):
        self._start(
            tls_certfile=self.certs["server_cert"],
            tls_keyfile=self.certs["server_key"],
            tls_client_ca=self.certs["ca"],
            tls_require_client_cert=True,
            client_cert_principals={self.certs["client_fingerprint"]: "agent:pep-client"},
        )
        ctx = ssl.create_default_context(cafile=self.certs["ca"])
        ctx.load_cert_chain(self.certs["untrusted_cert"], self.certs["untrusted_key"])
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        status, body, _ = _post(url, _payload("agent:pep-client"), {}, context=ctx)
        self.assertEqual(status, 401)
        self.assertEqual(body.get("reason"), "client_cert_untrusted")

    def test_combined_basic_and_client_cert_accepts_a_cert_only_client(self):
        self._start(
            tls_certfile=self.certs["server_cert"],
            tls_keyfile=self.certs["server_key"],
            tls_client_ca=self.certs["ca"],
            tls_require_client_cert=True,
            basic_auth_users={"alice": "correct-horse"},
            client_cert_principals={self.certs["client_fingerprint"]: "agent:pep-client"},
        )
        ctx = ssl.create_default_context(cafile=self.certs["ca"])
        ctx.load_cert_chain(self.certs["client_cert"], self.certs["client_key"])
        url = f"https://127.0.0.1:{self.port}/access/v1/evaluation"
        status, body, _ = _post(url, _payload("agent:pep-client"), {}, context=ctx)
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        good = base64.b64encode(b"alice:correct-horse").decode()
        status, body, _ = _post(url, _payload("basic:alice"),
                                {"Authorization": f"Basic {good}"}, context=ctx)
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])

    def test_client_cert_principals_require_tls_at_construction(self):
        with self.assertRaises(HttpTransportError):
            build_server(_gateway(), "127.0.0.1", 0,
                         client_cert_principals={"00" * 32: "agent:x"})
        with self.assertRaises(HttpTransportError):
            build_server(_gateway(), "127.0.0.1", 0,
                         tls_certfile=self.certs["server_cert"],
                         tls_keyfile=self.certs["server_key"],
                         client_cert_principals={"00" * 32: "agent:x"})

    def test_serve_forwards_tls_options_to_build_server(self):
        from unittest import mock
        import lokahi_http

        fake_server = mock.MagicMock()
        fake_server.serve_forever = mock.MagicMock()
        with mock.patch.object(lokahi_http, "build_server", return_value=fake_server) as patched:
            lokahi_http.serve(
                _gateway(), "127.0.0.1", 0,
                tls_certfile=self.certs["server_cert"],
                tls_keyfile=self.certs["server_key"],
                tls_client_ca=self.certs["ca"],
                tls_require_client_cert=True,
                basic_auth_users={"alice": "pw"},
                client_cert_principals={"00" * 32: "agent:x"},
            )
        kwargs = patched.call_args.kwargs
        self.assertEqual(kwargs["tls_certfile"], self.certs["server_cert"])
        self.assertEqual(kwargs["tls_keyfile"], self.certs["server_key"])
        self.assertEqual(kwargs["tls_client_ca"], self.certs["ca"])
        self.assertTrue(kwargs["tls_require_client_cert"])
        self.assertEqual(kwargs["basic_auth_users"], {"alice": "pw"})
        self.assertIn("client_cert_principals", kwargs)


if __name__ == "__main__":
    unittest.main()
