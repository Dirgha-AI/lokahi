# -*- coding: utf-8 -*-
"""Signed policy bundles (OPA parity gap 1).

Covers create+verify round-trips (directory and tar.gz, HMAC and Ed25519,
including the PEM CLI), and every refusal the loader must make: tampered
file, missing file, unlisted extra file, bad signature, untrusted key, and
unknown alg -- plus the `lokahi_http` startup wiring (verified bundle
loaded and bound, refusal stops startup).

Run: python -m pytest tests/test_bundle.py
"""
import copy
import json
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi import Signer  # noqa: E402
from lokahi_bundle import (  # noqa: E402
    BundleError,
    BundleFormatError,
    BundleIntegrityError,
    BundleSignatureError,
    UnknownAlgorithmError,
    UntrustedKeyError,
    create_bundle,
    load_bundle,
    verify_bundle,
)
from lokahi_http import HttpTransportError, build_server, make_handler  # noqa: E402

try:
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519 = True
except Exception:  # pragma: no cover - cryptography absent
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519 = False

HMAC_KEY = b"bundle-test-hmac-key-000000000000"
OTHER_HMAC_KEY = b"bundle-test-other-key-00000000000"

PACK = {
    "pack_id": "bundle-test-pack",
    "version": "1",
    "tool_class_map": {"read_meter": "read", "cut_valve": "write_irreversible"},
    "deny_tools": ["cut_valve"],
}


def _source_dir(root: Path) -> Path:
    src = root / "src"
    (src / "policy").mkdir(parents=True)
    (src / "data").mkdir(parents=True)
    (src / "policy" / "pack.json").write_text(json.dumps(PACK), encoding="utf-8")
    (src / "policy" / "note.json").write_text(json.dumps({"note": "generic policy json"}), encoding="utf-8")
    (src / "data" / "info.json").write_text(json.dumps({"region": "IN-DL"}), encoding="utf-8")
    (src / "README.txt").write_bytes(b"bundle me\n")
    return src


def _flip_hex(text: str) -> str:
    return ("0" if text[0] != "0" else "1") + text[1:]


class BundleCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.src = _source_dir(self.root)

    def tearDown(self):
        self._tmp.cleanup()

    def make_dir_bundle(self, key=HMAC_KEY, **kw) -> Path:
        out = self.root / "bundle-dir"
        create_bundle(self.src, key, out, **kw)
        return out

    def rewrite_signatures(self, bundle: Path, mutate) -> Path:
        doc = json.loads((bundle / "signatures.json").read_text(encoding="utf-8"))
        mutate(doc)
        (bundle / "signatures.json").write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")
        return bundle


class TestRoundTrip(BundleCase):
    def test_directory_round_trip_hmac(self):
        bundle = self.make_dir_bundle()
        manifest = verify_bundle(bundle, [HMAC_KEY])
        self.assertEqual(manifest["format"], "lokahi-bundle/v1")
        listed = {f["path"] for f in manifest["files"]}
        self.assertEqual(listed, {"policy/pack.json", "policy/note.json", "data/info.json", "README.txt"})

        loaded = load_bundle(bundle, HMAC_KEY)  # a single key (not a list) is accepted
        self.assertEqual(loaded.policies["policy/pack.json"], PACK)
        self.assertEqual(loaded.policies["policy/note.json"], {"note": "generic policy json"})
        self.assertEqual(loaded.data["data/info.json"], {"region": "IN-DL"})
        self.assertEqual(loaded.files["README.txt"], b"bundle me\n")
        self.assertEqual(loaded.signatures[0]["alg"], "hmac-sha256")

    def test_verify_with_signer_object_and_key_text(self):
        bundle = self.make_dir_bundle()
        loaded = load_bundle(bundle, Signer(HMAC_KEY))
        self.assertIn("policy/pack.json", loaded.policies)
        manifest = verify_bundle(bundle, {"release-1": HMAC_KEY.decode("utf-8")})
        self.assertEqual(manifest["format"], "lokahi-bundle/v1")

    @unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
    def test_tar_gz_round_trip_ed25519(self):
        signer = Ed25519Signer.generate()
        bundle = self.root / "bundle.tar.gz"
        create_bundle(self.src, signer, bundle, kid="release-1")
        verifier = Ed25519Verifier.from_public_bytes(signer.public_bytes())
        loaded = load_bundle(bundle, verifier)
        self.assertEqual(loaded.policies["policy/pack.json"], PACK)
        self.assertEqual(loaded.signatures[0]["alg"], "ed25519")
        self.assertEqual(loaded.signatures[0]["kid"], "release-1")
        # kid-keyed trusted keys select only the named key
        self.assertEqual(verify_bundle(bundle, {"release-1": "ed25519pub:" + signer.public_bytes().hex()})["format"], "lokahi-bundle/v1")
        with self.assertRaises(BundleSignatureError):
            verify_bundle(bundle, {"other": "ed25519pub:" + signer.public_bytes().hex()})

    @unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
    def test_ed25519_pem_trusted_key(self):
        from cryptography.hazmat.primitives import serialization

        signer = Ed25519Signer.generate()
        bundle = self.make_dir_bundle(key=signer)
        pem_pub = signer._public_key.public_bytes(  # noqa: SLF001 - test fixture key
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("utf-8")
        loaded = load_bundle(bundle, pem_pub)
        self.assertEqual(loaded.data["data/info.json"], {"region": "IN-DL"})

    def test_create_refuses_empty_source(self):
        empty = self.root / "empty"
        empty.mkdir()
        with self.assertRaises(BundleFormatError):
            create_bundle(empty, HMAC_KEY, self.root / "empty-bundle")


class TestRefusals(BundleCase):
    def test_tampered_file_refused(self):
        bundle = self.make_dir_bundle()
        target = bundle / "policy" / "pack.json"
        doc = json.loads(target.read_text(encoding="utf-8"))
        doc["deny_tools"] = []  # attacker quietly un-denies a tool
        target.write_text(json.dumps(doc), encoding="utf-8")
        with self.assertRaises(BundleIntegrityError):
            verify_bundle(bundle, [HMAC_KEY])

    def test_tampered_tarball_refused(self):
        bundle = self.root / "bundle.tar.gz"
        create_bundle(self.src, HMAC_KEY, bundle)
        # Rebuild the tar with one payload byte changed (same size).
        rebuilt = self.root / "tampered.tar.gz"
        with tarfile.open(bundle, "r:gz") as src_tar, tarfile.open(rebuilt, "w:gz") as dst_tar:
            for member in src_tar.getmembers():
                data = src_tar.extractfile(member).read()
                if member.name == "policy/pack.json":
                    data = data.replace(b"bundle-test-pack", b"bundle-test-pacK")
                info = tarfile.TarInfo(member.name)
                info.size = len(data)
                dst_tar.addfile(info, __import__("io").BytesIO(data))
        with self.assertRaises(BundleIntegrityError):
            verify_bundle(rebuilt, [HMAC_KEY])

    def test_missing_file_refused(self):
        bundle = self.make_dir_bundle()
        (bundle / "data" / "info.json").unlink()
        with self.assertRaises(BundleIntegrityError):
            load_bundle(bundle, [HMAC_KEY])

    def test_unlisted_extra_file_refused(self):
        bundle = self.make_dir_bundle()
        (bundle / "policy" / "sneaked.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(BundleIntegrityError):
            verify_bundle(bundle, [HMAC_KEY])

    def test_bad_signature_refused(self):
        bundle = self.make_dir_bundle()
        self.rewrite_signatures(bundle, lambda d: d["signatures"][0].update(
            signature=_flip_hex(d["signatures"][0]["signature"])))
        with self.assertRaises(BundleSignatureError):
            verify_bundle(bundle, [HMAC_KEY])

    def test_untrusted_key_refused(self):
        bundle = self.make_dir_bundle()
        with self.assertRaises(UntrustedKeyError):
            verify_bundle(bundle, [OTHER_HMAC_KEY])

    @unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
    def test_untrusted_ed25519_key_refused(self):
        signer = Ed25519Signer.generate()
        bundle = self.make_dir_bundle(key=signer)
        stranger = Ed25519Signer.generate()
        with self.assertRaises(UntrustedKeyError):
            verify_bundle(bundle, [Ed25519Verifier.from_public_bytes(stranger.public_bytes())])

    def test_unknown_alg_refused(self):
        bundle = self.make_dir_bundle()
        self.rewrite_signatures(bundle, lambda d: d["signatures"][0].update(alg="ml-dsa-65"))
        with self.assertRaises(UnknownAlgorithmError):
            verify_bundle(bundle, [HMAC_KEY])

    def test_unknown_alg_refused_even_with_valid_signature_present(self):
        # Appending a bogus-alg entry must not slip past behind a good one.
        bundle = self.make_dir_bundle()
        def mutate(doc):
            doc["signatures"].append({"alg": "none", "signature": "00"})

        self.rewrite_signatures(bundle, mutate)
        with self.assertRaises(UnknownAlgorithmError):
            load_bundle(bundle, [HMAC_KEY])

    def test_no_trusted_keys_refused(self):
        bundle = self.make_dir_bundle()
        with self.assertRaises(BundleSignatureError):
            verify_bundle(bundle, [])
        with self.assertRaises(BundleSignatureError):
            verify_bundle(bundle, None)

    def test_tar_path_traversal_refused(self):
        import io

        evil = self.root / "evil.tar.gz"
        with tarfile.open(evil, "w:gz") as tar:
            for name, data in (
                ("manifest.json", json.dumps({"format": "lokahi-bundle/v1", "files": []}).encode()),
                ("signatures.json", json.dumps({"signatures": [{"alg": "hmac-sha256", "signature": "00"}]}).encode()),
                ("../escape.txt", b"pwned"),
            ):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
        with self.assertRaises(BundleFormatError):
            verify_bundle(evil, [HMAC_KEY])


class TestCli(BundleCase):
    def run_cli(self, *args) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, str(ROOT / "tools" / "lokahi_bundle.py"), *args],
            capture_output=True, text=True, cwd=str(ROOT),
        )

    def test_hmac_cli_create_and_verify(self):
        key = self.root / "hmac.key"
        key.write_text(HMAC_KEY.decode("utf-8") + "\n", encoding="utf-8")
        bundle = self.root / "cli-bundle.tar.gz"
        created = self.run_cli("create", str(self.src), "--key", str(key), "--out", str(bundle))
        self.assertEqual(created.returncode, 0, created.stderr)
        verified = self.run_cli("verify", str(bundle), "--key", str(key))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("OK:", verified.stdout)

        # Tamper with one payload file in a directory copy: CLI must refuse.
        tampered = self.root / "cli-tampered"
        create_bundle(self.src, HMAC_KEY, tampered)
        (tampered / "README.txt").write_text("tampered\n", encoding="utf-8")
        refused = self.run_cli("verify", str(tampered), "--key", str(key))
        self.assertNotEqual(refused.returncode, 0)
        self.assertIn("refused", refused.stderr)

    @unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
    def test_ed25519_pem_cli_create_and_verify(self):
        from cryptography.hazmat.primitives import serialization

        signer = Ed25519Signer.generate()
        priv_pem = signer._private_key.private_bytes(  # noqa: SLF001 - test fixture key
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        pub_pem = signer._public_key.public_bytes(  # noqa: SLF001 - test fixture key
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        # The public PEM cannot create; both must round-trip through the CLI.
        priv = self.root / "signing-private.pem"
        pub = self.root / "signing-public.pem"
        priv.write_bytes(priv_pem)
        pub.write_bytes(pub_pem)
        bundle = self.root / "pem-bundle.tar.gz"
        created = self.run_cli("create", str(self.src), "--key", str(priv), "--out", str(bundle))
        self.assertEqual(created.returncode, 0, created.stderr)
        verified = self.run_cli("verify", str(bundle), "--key", str(pub))
        self.assertEqual(verified.returncode, 0, verified.stderr)

        stranger_pem = Ed25519Signer.generate()._public_key.public_bytes(  # noqa: SLF001
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        other_pub = self.root / "stranger-public.pem"
        other_pub.write_bytes(stranger_pem)
        refused = self.run_cli("verify", str(bundle), "--key", str(other_pub))
        self.assertNotEqual(refused.returncode, 0)


class TestHttpWiring(BundleCase):
    def _gateway(self):
        return types.SimpleNamespace()

    def test_verified_bundle_loaded_and_bound(self):
        bundle = self.make_dir_bundle()
        gateway = self._gateway()
        make_handler(gateway, bundle_path=str(bundle), bundle_trusted_keys=[HMAC_KEY])
        self.assertEqual(gateway.bundle.policies["policy/pack.json"], PACK)
        self.assertEqual(gateway.bundle.data["data/info.json"], {"region": "IN-DL"})

    def test_bundle_path_without_trusted_keys_refused(self):
        bundle = self.make_dir_bundle()
        with self.assertRaises(HttpTransportError):
            make_handler(self._gateway(), bundle_path=str(bundle))

    def test_tampered_bundle_refuses_startup(self):
        bundle = self.make_dir_bundle()
        (bundle / "policy" / "pack.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(HttpTransportError):
            make_handler(self._gateway(), bundle_path=str(bundle), bundle_trusted_keys=[HMAC_KEY])
        with self.assertRaises(HttpTransportError):
            build_server(self._gateway(), "127.0.0.1", 0,
                         bundle_path=str(bundle), bundle_trusted_keys=[HMAC_KEY])

    def test_untrusted_bundle_refuses_startup(self):
        bundle = self.make_dir_bundle()
        with self.assertRaises(HttpTransportError):
            make_handler(self._gateway(), bundle_path=str(bundle), bundle_trusted_keys=[OTHER_HMAC_KEY])

    def test_bundle_pack_becomes_dak_pack(self):
        # The bundle's DAK pack is adopted (shadow by default) -- proven by
        # the handler deciding with the pack's tool classes at request time
        # would need a full gateway; here we assert construction succeeds
        # with the pack present and the pack is a valid PolicyPack.
        from lokahi_dak import PolicyPack

        bundle = self.make_dir_bundle()
        gateway = self._gateway()
        make_handler(gateway, bundle_path=str(bundle), bundle_trusted_keys=[HMAC_KEY], dak_mode="shadow")
        pack = PolicyPack.from_dict(gateway.bundle.policies["policy/pack.json"])
        self.assertEqual(pack.pack_id, "bundle-test-pack")

    def test_invalid_dak_named_policy_refuses_startup(self):
        bad_src = self.root / "bad-src"
        (bad_src / "policy").mkdir(parents=True)
        (bad_src / "policy" / "pack.json").write_text(
            json.dumps({"pack_id": "x", "version": "1", "tool_class_map": {"t": "bogus_class"}}),
            encoding="utf-8",
        )
        bundle = self.root / "bad-bundle"
        create_bundle(bad_src, HMAC_KEY, bundle)
        with self.assertRaises(HttpTransportError):
            make_handler(self._gateway(), bundle_path=str(bundle), bundle_trusted_keys=[HMAC_KEY])


if __name__ == "__main__":
    unittest.main()
