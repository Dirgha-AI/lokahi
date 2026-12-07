# -*- coding: utf-8 -*-
"""Generic SCITT verifier: anyone's Signed Statement, not only ours (T-174).

Covers ``lokahi_scitt_generic`` against the interop shapes documented there
-- **without** depending on the reference projects: a foreign issuer's
DSSE-enveloped in-toto statement (proofbundle shape) and a foreign issuer's
CBOR COSE_Sign1 statement (scitt-verifier / RFC 9943 shape) are built here
with the standard library (plus the repo's optional Ed25519 signer) and
must verify structurally, while our own statement must still report as
ours, a wrong key must fail, and malformed input must refuse cleanly
(never raise).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import inspect
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
import lokahi_scitt_generic as generic  # noqa: E402
from lokahi import Signer  # noqa: E402

BASE_NOW = 1_700_000_000.0
HMAC_KEY = b"scitt-test-hmac-key-012345"
HMAC_KID = "dak-test-1"
HS_KID = "scitt-test-hmac-1"
WRONG_KEY = b"wrong-hmac-key-0123456789"
FOREIGN_DSSE_KID = "foreign-dsse-issuer-1"
FOREIGN_HMAC_KEY = b"foreign-dsse-hmac-key-01"
FOREIGN_CBOR_KID = "foreign-cbor-issuer-1"
FOREIGN_CBOR_KEY = b"foreign-cbor-hmac-key-01"
FOREIGN_PREDICATE = "https://example.org/foreign-predicate/v1"

try:
    from lokahi_consent import Ed25519Signer

    _ED_SIGNER = Ed25519Signer.from_private_bytes(bytes(range(32, 64)))
    _ED_PUB_HEX = _ED_SIGNER.public_bytes().hex()
    _ED_AVAILABLE = True
except Exception:  # noqa: BLE001 - cryptography is a soft dependency
    _ED_SIGNER = None
    _ED_PUB_HEX = ""
    _ED_AVAILABLE = False


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def foreign_statement(predicate_type=FOREIGN_PREDICATE):
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": "artifact.py", "digest": {"sha256": "aa" * 32}}
        ],
        "predicateType": predicate_type,
        "predicate": {"builder": "someone-else", "result": "pass"},
    }


def dsse_pae(payload_type: str, payload: bytes) -> bytes:
    # Independent re-derivation of the DSSE PAE (not the module's helper).
    t = payload_type.encode("utf-8")
    return (
        b"DSSEv1 " + str(len(t)).encode() + b" " + t
        + b" " + str(len(payload)).encode() + b" " + payload
    )


def build_dsse(statement, *, key=FOREIGN_HMAC_KEY, kid=FOREIGN_DSSE_KID,
               payload_type="application/vnd.in-toto+json", payload_bytes=None):
    if payload_bytes is None:
        payload_bytes = json.dumps(statement, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(key, dsse_pae(payload_type, payload_bytes), hashlib.sha256).digest()
    return {
        "payloadType": payload_type,
        "payload": b64(payload_bytes),
        "signatures": [{"keyid": kid, "sig": b64(sig)}],
    }


# -- tiny independent CBOR encoder (test oracle; the module has its own) ----

def _head(major, arg):
    if arg < 24:
        return bytes([(major << 5) | arg])
    if arg < 256:
        return bytes([(major << 5) | 24, arg])
    if arg < 65536:
        return bytes([(major << 5) | 25]) + arg.to_bytes(2, "big")
    return bytes([(major << 5) | 27]) + arg.to_bytes(8, "big")


def cbor_enc(value):
    if isinstance(value, int) and not isinstance(value, bool):
        return _head(0, value) if value >= 0 else _head(1, -1 - value)
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return _head(2, len(raw)) + raw
    if isinstance(value, str):
        raw = value.encode("utf-8")
        return _head(3, len(raw)) + raw
    if isinstance(value, (list, tuple)):
        return _head(4, len(value)) + b"".join(cbor_enc(v) for v in value)
    if isinstance(value, dict):
        return _head(5, len(value)) + b"".join(
            cbor_enc(k) + cbor_enc(v) for k, v in value.items()
        )
    raise AssertionError(f"test encoder cannot encode {type(value)}")


def build_cbor_cose(statement, *, alg, kid, sign):
    """sign(signing_input_bytes) -> signature bytes, injected by the test."""
    payload_bytes = json.dumps(statement, separators=(",", ":")).encode("utf-8")
    protected = cbor_enc({1: alg, 3: "application/vnd.in-toto+json", 4: kid.encode("utf-8")})
    signing_input = cbor_enc(["Signature1", protected, b"", payload_bytes])
    signature = sign(signing_input)
    return cbor_enc([protected, {4: kid.encode("utf-8")}, payload_bytes, signature])


def make_our_statement():
    pack = dak.load_pack(os.path.join(ROOT, "policies", "dak-coding-agent-mcp.json"))
    issuer = dak.ReceiptIssuer(
        hmac_key=HMAC_KEY, key_id=HMAC_KID, checkpoint_every=1, ttl_seconds=300
    )
    evaluator = dak.DAKEvaluator(pack, issuer=issuer)
    evaluator.evaluate_tool_call(
        "read_file", {"path": "file-0.txt"},
        principal_kind="agent", residency="allowed",
        provenance="capability_token", now=BASE_NOW, nonce="generic-nonce-0",
    )
    checkpoint = issuer.checkpoints[0]
    return scitt.build_statement(
        issuer.receipts[0], signer=Signer(HMAC_KEY), key_id=HS_KID, checkpoint=checkpoint
    )


class TestOurStatementVerifiesGenerically(unittest.TestCase):
    def setUp(self):
        self.statement = make_our_statement()
        self.keys = {HS_KID: HMAC_KEY, HMAC_KID: HMAC_KEY}

    def test_our_statement_verifies_and_reports_ours(self):
        report = generic.verify_generic_scitt_statement(self.statement, trusted_keys=self.keys)
        self.assertTrue(report.ok, report.render())
        self.assertTrue(report.signature_valid)
        self.assertTrue(report.in_toto_valid)
        self.assertFalse(report.malformed)
        self.assertEqual(report.issuer_key_id, HS_KID)
        self.assertEqual(report.verified_key_id, HS_KID)
        self.assertEqual(report.predicate_type, "agent-decision/v1")
        self.assertEqual(report.origin, "ours")
        self.assertTrue(report.is_ours)
        self.assertFalse(report.is_foreign)
        self.assertEqual(report.envelope_format, "cose-sign1-json")

    def test_report_dict_carries_the_required_fields(self):
        as_dict = generic.verify_generic_scitt_statement(
            self.statement, keys=self.keys
        ).to_dict()
        self.assertEqual(as_dict["signature_valid"], True)
        self.assertEqual(as_dict["issuer_key_id"], HS_KID)
        self.assertEqual(as_dict["predicate_type"], "agent-decision/v1")
        self.assertEqual(as_dict["origin"], "ours")
        self.assertEqual(as_dict["is_ours"], True)
        self.assertEqual(as_dict["is_foreign"], False)

    def test_our_key_ids_drive_attribution(self):
        ours = generic.verify_generic_scitt_statement(
            self.statement, trusted_keys=self.keys, our_key_ids={HS_KID}
        )
        self.assertEqual(ours.origin, "ours")
        # Same valid signature, but the caller does not claim this kid as
        # theirs: attribution follows the caller's key list, never a guess.
        foreign = generic.verify_generic_scitt_statement(
            self.statement, trusted_keys=self.keys, our_key_ids={"someone-else-1"}
        )
        self.assertTrue(foreign.signature_valid)
        self.assertEqual(foreign.origin, "foreign")

    def test_wrong_key_fails_and_origin_stays_unknown(self):
        report = generic.verify_generic_scitt_statement(
            self.statement, trusted_keys={HS_KID: WRONG_KEY}
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.signature_valid)
        self.assertIsNone(report.verified_key_id)
        self.assertEqual(report.issuer_key_id, HS_KID)  # claimed, untrusted
        self.assertEqual(report.origin, "unknown")

    def test_no_trusted_keys_fails_closed(self):
        report = generic.verify_generic_scitt_statement(self.statement)
        self.assertFalse(report.ok)
        self.assertFalse(report.signature_valid)
        self.assertEqual(report.origin, "unknown")


class TestForeignDsseVerifies(unittest.TestCase):
    def test_foreign_dsse_verifies_structurally(self):
        env = build_dsse(foreign_statement())
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertTrue(report.ok, report.render())
        self.assertTrue(report.signature_valid)
        self.assertTrue(report.in_toto_valid)
        self.assertEqual(report.issuer_key_id, FOREIGN_DSSE_KID)
        self.assertEqual(report.verified_key_id, FOREIGN_DSSE_KID)
        self.assertEqual(report.predicate_type, FOREIGN_PREDICATE)
        self.assertEqual(report.origin, "foreign")
        self.assertTrue(report.is_foreign)
        self.assertFalse(report.is_ours)
        self.assertEqual(report.envelope_format, "dsse")

    def test_foreign_dsse_wrong_key_fails(self):
        env = build_dsse(foreign_statement())
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: WRONG_KEY}
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.signature_valid)
        self.assertEqual(report.origin, "unknown")
        self.assertEqual(report.predicate_type, FOREIGN_PREDICATE)

    def test_foreign_dsse_unknown_kid_fails_closed(self):
        env = build_dsse(foreign_statement())
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={"another-kid": FOREIGN_HMAC_KEY}
        )
        self.assertFalse(report.signature_valid)
        self.assertIn("unknown signer kid", report.check("signature")["detail"])

    def test_foreign_dsse_tampered_payload_fails(self):
        env = build_dsse(foreign_statement())
        tampered = foreign_statement()
        tampered["predicate"]["result"] = "fail"
        env["payload"] = b64(json.dumps(tampered).encode("utf-8"))
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.signature_valid)
        self.assertEqual(report.origin, "unknown")

    def test_foreign_dsse_empty_keyid_uses_single_trusted_key(self):
        env = build_dsse(foreign_statement(), kid="")
        report = generic.verify_generic_scitt_statement(env, hmac_key=FOREIGN_HMAC_KEY)
        self.assertTrue(report.ok, report.render())
        self.assertTrue(report.signature_valid)
        self.assertEqual(report.origin, "foreign")

    def test_dsse_wrapper_is_unwrapped(self):
        env = {"signed_statement": build_dsse(foreign_statement())}
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertTrue(report.ok, report.render())

    def test_strict_verifier_still_rejects_foreign_but_generic_accepts(self):
        # lokahi_scitt is ours-only by design; the generic verifier is the
        # structural one. Both behaviours are pinned here on purpose.
        env = build_dsse(foreign_statement())
        strict = scitt.verify_statement(
            env, keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(strict.ok)
        generic_report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertTrue(generic_report.ok, generic_report.render())


class TestForeignCborVerifies(unittest.TestCase):
    def test_foreign_cbor_hs256_verifies(self):
        env = build_cbor_cose(
            foreign_statement(), alg=-5, kid=FOREIGN_CBOR_KID,
            sign=lambda data: hmac.new(FOREIGN_CBOR_KEY, data, hashlib.sha256).digest(),
        )
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_CBOR_KID: FOREIGN_CBOR_KEY}
        )
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.envelope_format, "cose-sign1-cbor")
        self.assertEqual(report.alg, "HS256")
        self.assertEqual(report.issuer_key_id, FOREIGN_CBOR_KID)
        self.assertEqual(report.predicate_type, FOREIGN_PREDICATE)
        self.assertEqual(report.origin, "foreign")

    def test_foreign_cbor_wrong_key_fails(self):
        env = build_cbor_cose(
            foreign_statement(), alg=-5, kid=FOREIGN_CBOR_KID,
            sign=lambda data: hmac.new(FOREIGN_CBOR_KEY, data, hashlib.sha256).digest(),
        )
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_CBOR_KID: WRONG_KEY}
        )
        self.assertFalse(report.signature_valid)
        self.assertEqual(report.origin, "unknown")

    def test_foreign_json_cose_with_b64_cbor_protected_verifies(self):
        # COSE JSON serialisation: protected header is base64 CBOR bytes,
        # and the signature is over the CBOR Sig_structure (not our JCS).
        statement = foreign_statement()
        payload_bytes = json.dumps(statement, separators=(",", ":")).encode("utf-8")
        protected = cbor_enc({1: -5, 4: b"foreign-json-cbor-1"})
        signing_input = cbor_enc(["Signature1", protected, b"", payload_bytes])
        signature = hmac.new(FOREIGN_CBOR_KEY, signing_input, hashlib.sha256).digest()
        env = {
            "protected": b64(protected),
            "unprotected": {"kid": "foreign-json-cbor-1"},
            "payload": b64(payload_bytes),
            "signature": b64(signature),
        }
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={"foreign-json-cbor-1": FOREIGN_CBOR_KEY}
        )
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.alg, "HS256")
        self.assertEqual(report.origin, "foreign")

    @unittest.skipUnless(_ED_AVAILABLE, "cryptography (Ed25519) not available")
    def test_foreign_cbor_eddsa_verifies(self):
        env = build_cbor_cose(
            foreign_statement(), alg=-8, kid="foreign-ed-1",
            sign=lambda data: bytes.fromhex(_ED_SIGNER.sign(data)),
        )
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={"foreign-ed-1": _ED_PUB_HEX}
        )
        self.assertTrue(report.ok, report.render())
        self.assertEqual(report.alg, "EdDSA")
        self.assertEqual(report.issuer_key_id, "foreign-ed-1")
        self.assertEqual(report.origin, "foreign")


class TestAlgConfusionRefused(unittest.TestCase):
    """Regression (red-team blocker 1): the envelope ``alg`` is attacker
    controlled, so it must never select the verification algorithm. An
    HS256 envelope HMAC-signed with a trusted *raw Ed25519 public key*
    must fail under that key -- public keys are public, so accepting it
    would let anyone forge a statement. HMAC works only where the caller
    configured an HMAC secret (shape, structured metadata, ``hmac_key=``).
    """

    RAW_ED_PUB = _ED_SIGNER.public_bytes() if _ED_AVAILABLE else bytes(range(100, 132))
    ED_KID = "ed-kid"

    def _hs256_cbor(self, key):
        return build_cbor_cose(
            foreign_statement(), alg=-5, kid=self.ED_KID,
            sign=lambda data: hmac.new(key, data, hashlib.sha256).digest(),
        )

    def test_hs256_signed_with_raw_ed_pub_fails_under_trusted_ed_key(self):
        env = self._hs256_cbor(self.RAW_ED_PUB)
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={self.ED_KID: self.RAW_ED_PUB}
        )
        self.assertFalse(report.ok, report.render())
        self.assertFalse(report.signature_valid)
        self.assertIsNone(report.verified_key_id)
        self.assertEqual(report.origin, "unknown")
        self.assertEqual(report.alg, "HS256")

    def test_hs256_signed_with_hex64_ed_pub_fails_under_trusted_ed_hex_key(self):
        if not _ED_AVAILABLE:
            self.skipTest("cryptography (Ed25519) not available")
        env = self._hs256_cbor(_ED_SIGNER.public_bytes())
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={self.ED_KID: _ED_PUB_HEX}
        )
        self.assertFalse(report.signature_valid, report.render())

    def test_same_bytes_verify_when_explicitly_configured_as_hmac(self):
        env = self._hs256_cbor(self.RAW_ED_PUB)
        structured = generic.verify_generic_scitt_statement(
            env, trusted_keys={self.ED_KID: {"alg": "HS256", "key": self.RAW_ED_PUB}}
        )
        self.assertTrue(structured.ok, structured.render())
        as_hmac_key = generic.verify_generic_scitt_statement(
            env, hmac_key=self.RAW_ED_PUB
        )
        self.assertTrue(as_hmac_key.ok, as_hmac_key.render())

    def test_unknown_alg_never_falls_back_to_hmac(self):
        env = build_cbor_cose(
            foreign_statement(), alg=9999, kid=FOREIGN_CBOR_KID,
            sign=lambda data: hmac.new(FOREIGN_CBOR_KEY, data, hashlib.sha256).digest(),
        )
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_CBOR_KID: FOREIGN_CBOR_KEY}
        )
        self.assertFalse(report.ok, report.render())
        self.assertFalse(report.signature_valid)

    def test_eddsa_envelope_under_plain_hmac_bytes_fails(self):
        if not _ED_AVAILABLE:
            self.skipTest("cryptography (Ed25519) not available")
        env = build_cbor_cose(
            foreign_statement(), alg=-8, kid=FOREIGN_CBOR_KID,
            sign=lambda data: hmac.new(FOREIGN_CBOR_KEY, data, hashlib.sha256).digest(),
        )
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_CBOR_KID: FOREIGN_CBOR_KEY}
        )
        self.assertFalse(report.signature_valid, report.render())


class TestMalformedRefusesCleanly(unittest.TestCase):
    def assert_refused(self, value, *, malformed=True):
        report = generic.verify_generic_scitt_statement(
            value, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY, HS_KID: HMAC_KEY}
        )
        self.assertFalse(report.ok, report.render())
        self.assertEqual(report.malformed, malformed, report.render())
        self.assertEqual(report.origin, "unknown")
        return report

    def test_garbage_inputs_refuse_without_raising(self):
        for value in (
            None,
            42,
            [],
            {},
            "not json at all {{{",
            b"\x83\x01\x02",          # truncated CBOR array
            b"\xff\xff",              # CBOR break at top level
            {"payload": "!!!not-base64", "signature": "AAAA"},
            {"payloadType": "application/vnd.in-toto+json",
             "payload": b64(b"{}"), "signatures": []},
            {"payloadType": "application/vnd.in-toto+json",
             "payload": b64(b"{}")},  # no signatures at all
            foreign_statement(),       # bare statement, no envelope/signature
        ):
            with self.subTest(value=repr(value)[:60]):
                self.assert_refused(value)

    def test_signed_non_json_payload_is_malformed_but_signature_honest(self):
        env = build_dsse(None, payload_bytes=b"hello, not json")
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertFalse(report.ok)
        self.assertTrue(report.malformed)
        self.assertTrue(report.signature_valid)  # the signature really is good
        self.assertFalse(report.in_toto_valid)
        self.assertIsNone(report.predicate_type)
        self.assertEqual(report.origin, "unknown")

    def test_signed_non_intoto_json_fails_shape_not_malformed(self):
        env = build_dsse({"hello": "world"})
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.malformed)
        self.assertTrue(report.signature_valid)
        self.assertFalse(report.in_toto_valid)
        self.assertIsNone(report.predicate_type)

    def test_signed_intoto_missing_subject_fails_shape(self):
        statement = foreign_statement()
        del statement["subject"]
        env = build_dsse(statement)
        report = generic.verify_generic_scitt_statement(
            env, trusted_keys={FOREIGN_DSSE_KID: FOREIGN_HMAC_KEY}
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.in_toto_valid)
        self.assertEqual(report.predicate_type, FOREIGN_PREDICATE)
        self.assertFalse(report.check("in-toto statement shape")["passed"])


class TestInteropDocumentation(unittest.TestCase):
    def test_docstring_names_interop_targets_and_non_dependency(self):
        doc = (generic.__doc__ or "").lower().replace("*", "")
        self.assertIn("scitt-verifier", doc)
        self.assertIn("proofbundle", doc)
        self.assertIn("not depended on", doc)
        self.assertIn("do not import", doc)

    def test_module_source_imports_neither_target(self):
        source = inspect.getsource(generic)
        self.assertNotIn("import proofbundle", source)
        self.assertNotIn("scitt_verifier", source)
        self.assertNotIn("scitt-verifier", source.split('"""', 2)[-1])


if __name__ == "__main__":
    unittest.main()
