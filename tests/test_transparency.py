# -*- coding: utf-8 -*-
"""Offline transparency log: RFC 6962 proofs, checkpoints and witness cosigning (G-24)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi_consent import Ed25519Signer  # noqa: E402
from lokahi_transparency import (  # noqa: E402
    EMPTY_ROOT,
    TransparencyError,
    TransparencyLog,
    checkpoint_body,
    consistency_proof,
    cosign_checkpoint,
    inclusion_proof,
    leaf_hash,
    merkle_root,
    verify_cosignature,
    verify_consistency,
    verify_inclusion,
)


def _populate(log, count):
    for i in range(count):
        log.append({"seq": i, "entry": f"decision-{i}"})


class TestMerkleProofs(unittest.TestCase):
    def test_inclusion_proofs_verify_for_every_leaf_and_size(self):
        for count in range(1, 12):
            hashes = [leaf_hash({"seq": i}) for i in range(count)]
            root = merkle_root(hashes)
            for index in range(count):
                proof = inclusion_proof(hashes, index)
                self.assertTrue(verify_inclusion(hashes[index], index, count, proof, root))

    def test_tampered_leaf_or_proof_is_refused(self):
        hashes = [leaf_hash({"seq": i}) for i in range(7)]
        root = merkle_root(hashes)
        proof = inclusion_proof(hashes, 3)
        self.assertFalse(verify_inclusion(leaf_hash({"seq": 99}), 3, 7, proof, root))
        broken = list(proof)
        broken[0] = "00" * 32
        self.assertFalse(verify_inclusion(hashes[3], 3, 7, broken, root))

    def test_consistency_proofs_verify_for_all_small_size_pairs(self):
        hashes = [leaf_hash({"seq": i}) for i in range(10)]
        for old_size in range(0, 11):
            for new_size in range(old_size, 11):
                old_root = merkle_root(hashes[:old_size])
                new_root = merkle_root(hashes[:new_size])
                proof = consistency_proof(hashes[:new_size], old_size)
                self.assertTrue(
                    verify_consistency(old_size, old_root, new_size, new_root, proof),
                    f"old={old_size} new={new_size}",
                )

    def test_split_view_is_detected_by_consistency(self):
        first = [leaf_hash({"seq": i}) for i in range(4)]
        other = list(first[:2]) + [leaf_hash({"seq": 999})] + first[2:]
        old_root = merkle_root(first[:2])
        new_root = merkle_root(first[:4])
        forged_root = merkle_root(other[:4])
        proof = consistency_proof(first[:4], 2)
        self.assertTrue(verify_consistency(2, old_root, 4, new_root, proof))
        self.assertFalse(verify_consistency(2, old_root, 4, forged_root, proof))

    def test_bad_proof_shapes_fail_closed(self):
        hashes = [leaf_hash({"seq": i}) for i in range(3)]
        root = merkle_root(hashes)
        self.assertFalse(verify_inclusion(hashes[0], 5, 3, [], root))
        self.assertFalse(verify_inclusion(hashes[0], 0, 3, "not-a-list", root))
        self.assertFalse(verify_consistency(5, root, 3, root, []))
        self.assertFalse(verify_consistency(2, root, 3, root, []))

    def test_empty_tree_root_is_the_empty_hash(self):
        self.assertEqual(merkle_root([]), EMPTY_ROOT)

    def test_size_zero_consistency_pins_the_empty_root(self):
        hashes = [leaf_hash({"seq": i}) for i in range(3)]
        root = merkle_root(hashes)
        self.assertTrue(verify_consistency(0, EMPTY_ROOT, 3, root, []))
        self.assertTrue(verify_consistency(0, EMPTY_ROOT, 0, EMPTY_ROOT, []))
        self.assertFalse(verify_consistency(0, "a" * 64, 3, root, []))
        self.assertFalse(verify_consistency(0, EMPTY_ROOT, 0, "b" * 64, []))
        self.assertFalse(verify_consistency(0, EMPTY_ROOT, 3, EMPTY_ROOT, []))
        self.assertFalse(verify_consistency(0, EMPTY_ROOT, 3, root, ["00" * 32]))

    def test_cosignature_requires_a_valid_checkpoint_shape(self):
        body = checkpoint_body("log", 1, merkle_root([leaf_hash({"a": 1})]), 1.0)
        signer = Ed25519Signer.generate()
        sig = cosign_checkpoint(body, signer, name="log")
        self.assertFalse(verify_cosignature(dict(body, format="other"), sig,
                                            [signer.public_bytes().hex()]))
        self.assertFalse(verify_cosignature({"root_hash": "x"}, sig,
                                            [signer.public_bytes().hex()]))


class TestTransparencyLog(unittest.TestCase):
    def setUp(self):
        self.log = TransparencyLog("lokahi-test-log")
        self.witness = Ed25519Signer.generate()
        self.operator = Ed25519Signer.generate()

    def test_log_inclusion_and_consistency_through_the_log_api(self):
        _populate(self.log, 6)
        old_version = self.log.checkpoint(
            self.operator, timestamp=1000.0, tree_size=3
        )
        _populate(self.log, 2)
        new_version = self.log.checkpoint(
            self.operator, timestamp=1001.0, witnesses=[("witness-a", self.witness)]
        )
        proof = self.log.consistency(3)
        self.assertTrue(verify_consistency(
            3, old_version.body["root_hash"], 8, new_version.body["root_hash"], proof
        ))
        record = self.log.inclusion(4)
        self.assertTrue(verify_inclusion(
            record["leaf_hash"], record["leaf_index"], record["tree_size"],
            record["audit_path"], self.log.root(),
        ))

    def test_checkpoint_signature_and_witness_cosignature_verify_offline(self):
        _populate(self.log, 4)
        signed = self.log.checkpoint(
            self.operator, timestamp=2000.0, witnesses=[("witness-a", self.witness)]
        )
        self.assertEqual(len(signed.signatures), 2)
        operator_sig, witness_sig = signed.signatures
        self.assertTrue(verify_cosignature(
            signed.body, operator_sig, [self.operator.public_bytes().hex()]))
        self.assertTrue(verify_cosignature(
            signed.body, witness_sig, [self.witness.public_bytes().hex()]))
        self.assertFalse(verify_cosignature(
            signed.body, witness_sig, [self.operator.public_bytes().hex()]))
        self.assertEqual(witness_sig["name"], "witness-a")
        import hashlib
        expected = 'sha256:' + hashlib.sha256(self.witness.public_bytes()).hexdigest()[:16]
        self.assertEqual(witness_sig['kid'], expected)

    def test_tampered_checkpoint_body_fails_cosignature_verification(self):
        _populate(self.log, 4)
        signed = self.log.checkpoint(self.operator, timestamp=3000.0)
        sig = signed.signatures[0]
        tampered = dict(signed.body, tree_size=5)
        self.assertFalse(verify_cosignature(
            tampered, sig, [self.operator.public_bytes().hex()]))

    def test_cosign_refuses_malformed_or_untrusted_inputs(self):
        body = checkpoint_body("log", 1, merkle_root([leaf_hash({"a": 1})]), 1.0)
        sig = cosign_checkpoint(body, self.operator, name="log")
        self.assertFalse(verify_cosignature(body, {"alg": "hmac", "kid": sig["kid"], "signature": sig["signature"]}, [self.operator.public_bytes().hex()]))
        self.assertFalse(verify_cosignature(body, sig, []))
        self.assertFalse(verify_cosignature(body, "not-a-dict", [self.operator.public_bytes().hex()]))

    def test_append_refuses_non_mapping_records(self):
        with self.assertRaises(TransparencyError):
            self.log.append(["not", "a", "mapping"])
        self.assertEqual(len(self.log), 0)


if __name__ == "__main__":
    unittest.main()
