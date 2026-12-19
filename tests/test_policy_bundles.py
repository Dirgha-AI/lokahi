# -*- coding: utf-8 -*-
"""Signed policy bundles, version/rollback store, and snapshot tokens (L5).

Covers: Ed25519 sign/verify round-trips (rules and manifest payloads), JCS
canonical digest reproducibility, every refusal the loader must make
(tampered body, unsigned, wrong key, unknown alg, malformed payload), version
store activation + rollback + conflict/tamper refusal, and snapshot tokens
whose decisions replay byte-identically or are rejected when tampered.

Run: python -m pytest tests/test_policy_bundles.py -q
"""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi import Signer, canonical_jcs  # noqa: E402
from lokahi_policy_bundles import (  # noqa: E402
    POLICY_BUNDLE_FORMAT,
    SNAPSHOT_TOKEN_FORMAT,
    BundleNotFoundError,
    BundleStoreError,
    BundleVersionConflictError,
    PolicyBundleFormatError,
    PolicyBundleInputError,
    PolicyBundleIntegrityError,
    PolicyBundleSignatureError,
    PolicyBundleStore,
    RollbackUnavailableError,
    SnapshotTokenError,
    SnapshotTokenReplayError,
    SnapshotTokenTamperedError,
    UntrustedBundleKeyError,
    bundle_digest,
    create_snapshot_token,
    evaluate_policy_bundle,
    replay_snapshot_token,
    sign_policy_bundle,
    verify_policy_bundle,
    verify_policy_bundle_file,
    verify_snapshot_token,
    write_policy_bundle,
)

try:
    from lokahi_consent import Ed25519Signer, Ed25519Verifier

    _ED25519 = True
except Exception:  # pragma: no cover - cryptography absent
    Ed25519Signer = None  # type: ignore
    Ed25519Verifier = None  # type: ignore
    _ED25519 = False

RULES = [
    {"id": "deny-delete", "effect": "deny", "conditions": {"tool": "delete"}},
    {"id": "allow-read", "effect": "allow", "conditions": {"tool": "read"}},
]

MANIFEST = {
    "node": "robot:policy-bundle-01",
    "informational": ["meter_id"],
    "forbidden_targets": ["unlock"],
    "jurisdiction": "IN-DL",
    "residency": ["IN"],
    "exceptions": {"safety_critical": 2, "window_hours": 24},
    "expires": "2030-01-01T00:00:00Z",
    "steward": "did:web:policy-bundles.example/steward",
}

NOW = 1_800_000_000.0  # 2027-01-15T08:00:00Z, before MANIFEST expires


def _pub(signer) -> Ed25519Verifier:
    return Ed25519Verifier.from_public_bytes(signer.public_bytes())


def _recompute_digest(bundle: dict) -> dict:
    """Attacker helper: recompute the unkeyed digest after tampering the body."""
    out = copy.deepcopy(bundle)
    body = {
        "format": out["format"],
        "bundle_id": out["bundle_id"],
        "version": out["version"],
        "payload": out["payload"],
    }
    out["digest"] = hashlib.sha256(canonical_jcs(body)).hexdigest()
    return out


@unittest.skipUnless(_ED25519, "cryptography (optional Ed25519 extra) not installed")
class BundleCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.signer = Ed25519Signer.generate()
        self.verifier = _pub(self.signer)

    def tearDown(self):
        self._tmp.cleanup()

    def make_bundle(self, *, bundle_id="safety", version=1, payload=None, signer=None, key_id=None):
        return sign_policy_bundle(
            bundle_id,
            version,
            {"rules": copy.deepcopy(RULES)} if payload is None else payload,
            signer or self.signer,
            key_id=key_id,
        )

    def write_bundle(self, bundle, name="bundle.json") -> Path:
        path = self.root / name
        write_policy_bundle(path, bundle)
        return path

    def write_keypair(self, signer=None, stem="key") -> tuple[Path, Path]:
        signer = signer or self.signer
        priv = self.root / f"{stem}.key"
        pub = self.root / f"{stem}.pub"
        priv.write_text("ed25519:" + signer.private_bytes().hex() + "\n", encoding="ascii")
        pub.write_text(signer.public_bytes().hex() + "\n", encoding="ascii")
        return priv, pub


class TestSignAndVerify(BundleCase):
    def test_round_trip_and_digest_is_jcs_reproducible(self):
        bundle = self.make_bundle(key_id="release-1")
        self.assertEqual(bundle["format"], POLICY_BUNDLE_FORMAT)
        self.assertEqual(bundle["bundle_id"], "safety")
        self.assertEqual(bundle["version"], 1)
        body = {
            "format": POLICY_BUNDLE_FORMAT,
            "bundle_id": "safety",
            "version": 1,
            "payload": {"rules": RULES},
        }
        expected = hashlib.sha256(canonical_jcs(body)).hexdigest()
        self.assertEqual(bundle["digest"], expected)
        self.assertEqual(bundle_digest("safety", 1, {"rules": RULES}), expected)
        self.assertEqual(bundle["signatures"][0]["alg"], "ed25519")
        self.assertEqual(bundle["signatures"][0]["kid"], "release-1")

        verified = verify_policy_bundle(bundle, self.verifier)
        self.assertEqual(verified["digest"], expected)
        self.assertEqual(verified["payload"]["rules"], RULES)

        path = self.write_bundle(bundle)
        loaded = verify_policy_bundle_file(path, [self.verifier.public_bytes()])
        self.assertEqual(loaded["bundle_id"], "safety")
        self.assertEqual(loaded["version"], 1)

    def test_ed25519_signature_is_deterministic(self):
        first = self.make_bundle()
        second = self.make_bundle()
        self.assertEqual(first["digest"], second["digest"])
        self.assertEqual(first["signatures"], second["signatures"])

    def test_hmac_signer_is_refused(self):
        with self.assertRaises(PolicyBundleSignatureError):
            sign_policy_bundle("safety", 1, {"rules": RULES}, Signer(b"hmac-not-allowed-000000"))

    def test_kid_mapping_selects_the_named_key(self):
        bundle = self.make_bundle(key_id="k1")
        stranger = Ed25519Signer.generate()
        self.assertEqual(
            verify_policy_bundle(bundle, {"k1": self.verifier, "other": _pub(stranger)})["bundle_id"],
            "safety",
        )
        with self.assertRaises(UntrustedBundleKeyError):
            verify_policy_bundle(bundle, {"other": _pub(stranger)})

    def test_manifest_payload_signs_and_verifies(self):
        bundle = self.make_bundle(payload={"manifest": copy.deepcopy(MANIFEST)})
        verified = verify_policy_bundle(bundle, self.verifier)
        self.assertEqual(verified["payload"]["manifest"]["node"], MANIFEST["node"])


class TestVerifyRefusals(BundleCase):
    def test_tampered_payload_is_rejected(self):
        bundle = self.make_bundle()
        bundle["payload"]["rules"][0]["effect"] = "allow"  # quietly turn deny into allow
        with self.assertRaises(PolicyBundleIntegrityError):
            verify_policy_bundle(bundle, self.verifier)

    def test_tampered_payload_with_recomputed_digest_fails_signature(self):
        bundle = self.make_bundle()
        bundle["payload"]["rules"][0]["effect"] = "allow"
        forged = _recompute_digest(bundle)
        with self.assertRaises(UntrustedBundleKeyError):
            verify_policy_bundle(forged, self.verifier)

    def test_tampered_id_or_version_fails_signature(self):
        bundle = self.make_bundle()
        for field, value in (("bundle_id", "other"), ("version", 2)):
            forged = copy.deepcopy(bundle)
            forged[field] = value
            with self.assertRaises(UntrustedBundleKeyError, msg=field):
                verify_policy_bundle(_recompute_digest(forged), self.verifier)

    def test_unsigned_bundle_is_rejected(self):
        bundle = self.make_bundle()
        for bad in ([], None, [{"alg": "ed25519"}]):
            doc = copy.deepcopy(bundle)
            doc["signatures"] = bad
            with self.assertRaises(PolicyBundleFormatError):
                verify_policy_bundle(doc, self.verifier)
        missing = copy.deepcopy(bundle)
        del missing["signatures"]
        with self.assertRaises(PolicyBundleFormatError):
            verify_policy_bundle(missing, self.verifier)

    def test_wrong_key_is_rejected(self):
        bundle = self.make_bundle()
        stranger = Ed25519Signer.generate()
        with self.assertRaises(UntrustedBundleKeyError):
            verify_policy_bundle(bundle, _pub(stranger))

    def test_no_trusted_keys_is_rejected(self):
        bundle = self.make_bundle()
        for keys in (None, [], {}):
            with self.assertRaises(PolicyBundleSignatureError):
                verify_policy_bundle(bundle, keys)

    def test_unknown_alg_is_rejected_even_with_a_valid_signature(self):
        bundle = self.make_bundle()
        bundle["signatures"].append({"alg": "none", "signature": "00"})
        with self.assertRaises(UntrustedBundleKeyError):
            verify_policy_bundle(bundle, self.verifier)

    def test_bad_signature_hex_is_rejected(self):
        bundle = self.make_bundle()
        bundle["signatures"][0]["signature"] = "00" * 64
        with self.assertRaises(UntrustedBundleKeyError):
            verify_policy_bundle(bundle, self.verifier)

    def test_unknown_top_level_field_is_rejected(self):
        bundle = self.make_bundle()
        bundle["note"] = "unsigned metadata"
        with self.assertRaises(PolicyBundleFormatError):
            verify_policy_bundle(bundle, self.verifier)

    def test_malformed_payloads_are_rejected_at_sign(self):
        bad_payloads = [
            {},
            {"rules": RULES, "manifest": MANIFEST},
            {"rules": "not-a-list"},
            {"rules": [{"id": "no-effect"}]},
            {"rules": [{"effect": "allow", "when": "not-callable"}]},
            {"manifest": {"node": "missing-required-fields"}},
            {"rules": [{"effect": "allow", "conditions": {"x": float("nan")}}]},
        ]
        for payload in bad_payloads:
            with self.assertRaises(PolicyBundleFormatError, msg=repr(payload)):
                sign_policy_bundle("safety", 1, payload, self.signer)

    def test_malformed_identity_is_rejected_at_sign(self):
        for bundle_id, version in (("", 1), ("../escape", 1), ("a/b", 1), ("safety", 0), ("safety", True)):
            with self.assertRaises(PolicyBundleFormatError, msg=(bundle_id, version)):
                sign_policy_bundle(bundle_id, version, {"rules": RULES}, self.signer)


class TestDecisionEvaluation(BundleCase):
    def test_rules_decision_is_deterministic(self):
        bundle = self.make_bundle()
        allowed = evaluate_policy_bundle(bundle, {"tool": "read"})
        self.assertEqual(allowed["verdict"], "compliant")
        self.assertEqual(allowed["reasons"], ["rule_allow:allow-read"])
        self.assertTrue(allowed["allowed"])
        denied = evaluate_policy_bundle(bundle, {"tool": "delete"})
        self.assertEqual(denied["verdict"], "forbidden")
        self.assertEqual(denied["reasons"], ["rule_deny:deny-delete"])
        no_match = evaluate_policy_bundle(bundle, {"tool": "write"})
        self.assertEqual(no_match["verdict"], "not_applicable")
        self.assertFalse(no_match["allowed"])

    def test_rule_obligation_is_serialized(self):
        rules = [{
            "id": "allow-meter",
            "effect": "allow",
            "conditions": {"tool": "read"},
            "obligation": {"kind": "clamp", "limit": 5, "consumed": 2, "attribute": "calls"},
        }]
        bundle = self.make_bundle(payload={"rules": rules})
        decision = evaluate_policy_bundle(bundle, {"tool": "read"})
        self.assertEqual(decision["verdict"], "compliant")
        self.assertEqual(decision["obligations"][0]["remaining"], 3)

    def test_tampered_bundle_is_not_evaluated(self):
        bundle = self.make_bundle()
        bundle["payload"]["rules"][0]["effect"] = "allow"
        with self.assertRaises(PolicyBundleIntegrityError):
            evaluate_policy_bundle(bundle, {"tool": "delete"})

    def test_manifest_payload_evaluates_with_15_rules(self):
        bundle = self.make_bundle(payload={"manifest": copy.deepcopy(MANIFEST)})
        action = {
            "requester": "agent:mcp-client",
            "tool": "read_meter",
            "features": ["meter_id"],
            "jurisdiction": "IN-DL",
            "requester_operator": "org:local-operator",
        }
        ok = evaluate_policy_bundle(bundle, {"action": action, "now": NOW})
        self.assertEqual(ok["verdict"], "compliant")
        self.assertEqual(ok["reasons"], ["within_manifest"])

        forbidden_action = dict(action, features=["unlock"])
        forbidden = evaluate_policy_bundle(bundle, {"action": forbidden_action, "now": NOW})
        self.assertEqual(forbidden["verdict"], "forbidden")
        self.assertEqual(forbidden["reasons"], ["forbidden_target:unlock"])

        expired = evaluate_policy_bundle(bundle, {"action": action, "now": 1_900_000_000.0})
        self.assertEqual(expired["verdict"], "forbidden")
        self.assertEqual(expired["reasons"], ["expired_manifest"])

    def test_manifest_payload_refuses_bad_input(self):
        bundle = self.make_bundle(payload={"manifest": copy.deepcopy(MANIFEST)})
        action = {
            "requester": "agent:mcp-client",
            "tool": "read_meter",
            "features": ["meter_id"],
            "jurisdiction": "IN-DL",
        }
        with self.assertRaises(PolicyBundleInputError):
            evaluate_policy_bundle(bundle, {"action": action})  # no deterministic clock
        with self.assertRaises(PolicyBundleInputError):
            evaluate_policy_bundle(bundle, {"now": NOW})  # no action
        with self.assertRaises(PolicyBundleInputError):
            evaluate_policy_bundle(bundle, {"action": action, "now": NOW, "extra": 1})
        with self.assertRaises(PolicyBundleInputError):
            evaluate_policy_bundle(bundle, {"action": dict(action, features="meter_id"), "now": NOW})


class TestPolicyBundleStore(BundleCase):
    def make_store(self) -> PolicyBundleStore:
        return PolicyBundleStore(self.root / "store")

    def test_activate_and_rollback(self):
        store = self.make_store()
        b1 = self.make_bundle(version=1)
        b2 = self.make_bundle(version=2, payload={"rules": RULES[:1]})
        r1 = store.activate(b1, self.verifier)
        self.assertEqual((r1["active_version"], r1["previous_version"], r1["changed"]), (1, None, True))
        r2 = store.activate(b2, self.verifier)
        self.assertEqual((r2["active_version"], r2["previous_version"]), (2, 1))
        self.assertEqual(store.active("safety")["version"], 2)

        rolled = store.rollback("safety")
        self.assertEqual((rolled["active_version"], rolled["previous_version"]), (1, 2))
        self.assertEqual(store.active("safety")["digest"], b1["digest"])
        with self.assertRaises(RollbackUnavailableError):
            store.rollback("safety")
        self.assertEqual(store.active("safety")["version"], 1)

        # Reopening the store keeps the state.
        reopened = self.make_store()
        self.assertEqual(reopened.active("safety")["version"], 1)
        self.assertEqual(reopened.status("safety")["history"], [1, 2])

    def test_activate_after_rollback_truncates_redo_and_can_rollback(self):
        store = self.make_store()
        store.activate(self.make_bundle(version=1), self.verifier)
        store.activate(self.make_bundle(version=2), self.verifier)
        store.rollback("safety")
        b3 = self.make_bundle(version=3)
        report = store.activate(b3, self.verifier)
        self.assertEqual(report["history"], [1, 3])
        self.assertEqual(report["active_version"], 3)
        self.assertEqual(store.rollback("safety")["active_version"], 1)
        self.assertEqual(store.get("safety", 2)["version"], 2)  # stored, off the stack

    def test_idempotent_reactivation_of_active_version(self):
        store = self.make_store()
        b1 = self.make_bundle(version=1)
        store.activate(b1, self.verifier)
        again = store.activate(b1, self.verifier)
        self.assertFalse(again["changed"])
        self.assertEqual(again["history"], [1])

    def test_version_conflict_same_version_different_content(self):
        store = self.make_store()
        b1 = self.make_bundle(version=1)
        store.activate(b1, self.verifier)
        conflicting = self.make_bundle(version=1, payload={"rules": RULES[:1]})
        with self.assertRaises(BundleVersionConflictError):
            store.activate(conflicting, self.verifier)
        self.assertEqual(store.active("safety")["digest"], b1["digest"])
        self.assertEqual(store.status("safety")["versions"], [{"version": 1, "digest": b1["digest"]}])

    def test_stale_or_already_stored_non_active_version_conflicts(self):
        store = self.make_store()
        b2 = self.make_bundle(version=2)
        store.activate(b2, self.verifier)
        stale = self.make_bundle(version=1)  # never stored, but older than v2
        with self.assertRaises(BundleVersionConflictError):
            store.activate(stale, self.verifier)

        b3 = self.make_bundle(version=3)
        store.activate(b3, self.verifier)
        store.rollback("safety")  # active v2; v3 stored but not active
        with self.assertRaises(BundleVersionConflictError):
            store.activate(b3, self.verifier)

    def test_tampered_or_untrusted_bundle_never_activates(self):
        store = self.make_store()
        good = self.make_bundle(version=1)
        tampered = copy.deepcopy(good)
        tampered["payload"]["rules"][0]["effect"] = "allow"
        with self.assertRaises(PolicyBundleIntegrityError):
            store.activate(tampered, self.verifier)
        stranger = Ed25519Signer.generate()
        with self.assertRaises(UntrustedBundleKeyError):
            store.activate(good, _pub(stranger))
        with self.assertRaises(BundleNotFoundError):
            store.active("safety")

    def test_stored_file_tamper_is_refused_on_read_and_rollback(self):
        store = self.make_store()
        b1 = self.make_bundle(version=1)
        b2 = self.make_bundle(version=2)
        store.activate(b1, self.verifier)
        store.activate(b2, self.verifier)

        stored_v1 = self.root / "store" / "bundles" / "safety" / "1.json"
        doc = json.loads(stored_v1.read_text(encoding="utf-8"))
        doc["payload"]["rules"][0]["effect"] = "allow"
        stored_v1.write_text(json.dumps(doc), encoding="utf-8")

        with self.assertRaises(PolicyBundleIntegrityError):
            store.rollback("safety")
        self.assertEqual(store.status("safety")["active_version"], 2)
        with self.assertRaises(PolicyBundleIntegrityError):
            store.get("safety", 1)

    def test_rollback_with_key_reverifies_stored_signature(self):
        store = self.make_store()
        store.activate(self.make_bundle(version=1), self.verifier)
        store.activate(self.make_bundle(version=2), self.verifier)
        stranger = Ed25519Signer.generate()
        with self.assertRaises(UntrustedBundleKeyError):
            store.rollback("safety", trusted_keys=_pub(stranger))
        self.assertEqual(store.status("safety")["active_version"], 2)
        report = store.rollback("safety", trusted_keys=self.verifier)
        self.assertEqual(report["active_version"], 1)

    def test_activate_accepts_path_and_rollback_rejects_unknown_bundle(self):
        store = self.make_store()
        path = self.write_bundle(self.make_bundle(version=1))
        report = store.activate(path, self.verifier)
        self.assertEqual(report["active_version"], 1)
        with self.assertRaises(BundleNotFoundError):
            store.rollback("missing")

    def test_corrupt_index_is_refused(self):
        store_dir = self.root / "bad-store"
        store_dir.mkdir()
        (store_dir / "index.json").write_text("{ not json", encoding="utf-8")
        with self.assertRaises(BundleStoreError):
            PolicyBundleStore(store_dir)


class TestSnapshotTokens(BundleCase):
    def test_token_shape_and_byte_identical_replay(self):
        bundle = self.make_bundle(version=3, payload={"rules": RULES})
        token = create_snapshot_token(bundle, {"tool": "read"})
        self.assertEqual(token["format"], SNAPSHOT_TOKEN_FORMAT)
        self.assertEqual(
            token["bundle"],
            {"bundle_id": "safety", "version": 3, "digest": bundle["digest"]},
        )
        self.assertEqual(token["input"], {"tool": "read"})
        self.assertEqual(token["decision"]["verdict"], "compliant")
        self.assertEqual(
            token["decision_digest"],
            hashlib.sha256(canonical_jcs(token["decision"])).hexdigest(),
        )
        self.assertEqual(verify_snapshot_token(token)["digest"], token["digest"])

        replayed = replay_snapshot_token(token, bundle, trusted_keys=self.verifier)
        self.assertEqual(canonical_jcs(replayed), canonical_jcs(token["decision"]))
        self.assertEqual(replayed, token["decision"])

    def test_manifest_decision_replays_byte_identically(self):
        bundle = self.make_bundle(payload={"manifest": copy.deepcopy(MANIFEST)})
        inputs = {
            "action": {
                "requester": "agent:mcp-client",
                "tool": "read_meter",
                "features": ["meter_id"],
                "jurisdiction": "IN-DL",
            },
            "now": NOW,
        }
        token = create_snapshot_token(bundle, inputs)
        self.assertEqual(token["decision"]["verdict"], "compliant")
        replayed = replay_snapshot_token(token, bundle, trusted_keys=self.verifier)
        self.assertEqual(canonical_jcs(replayed), canonical_jcs(token["decision"]))

    def test_tampered_token_fields_are_rejected(self):
        bundle = self.make_bundle()
        token = create_snapshot_token(bundle, {"tool": "read"})
        mutations = [
            lambda t: t.__setitem__("input", {"tool": "delete"}),
            lambda t: t["decision"].__setitem__("verdict", "forbidden"),
            lambda t: t["bundle"].__setitem__("version", 9),
            lambda t: t["bundle"].__setitem__("digest", "0" * 64),
            lambda t: t.__setitem__("decision_digest", "0" * 64),
            lambda t: t.__setitem__("digest", "0" * 64),
            lambda t: t.__setitem__("extra", "unsigned"),
        ]
        for mutate in mutations:
            forged = copy.deepcopy(token)
            mutate(forged)
            with self.assertRaises(SnapshotTokenError):
                verify_snapshot_token(forged)
            with self.assertRaises(SnapshotTokenError):
                replay_snapshot_token(forged, bundle, trusted_keys=self.verifier)

    def test_forged_token_with_recomputed_digest_fails_replay(self):
        bundle = self.make_bundle()
        token = create_snapshot_token(bundle, {"tool": "read"})
        forged = copy.deepcopy(token)
        forged["input"] = {"tool": "delete"}  # decision still says compliant
        body = {
            "format": forged["format"],
            "bundle": forged["bundle"],
            "input": forged["input"],
            "decision": forged["decision"],
            "decision_digest": forged["decision_digest"],
        }
        forged["digest"] = hashlib.sha256(canonical_jcs(body)).hexdigest()
        self.assertEqual(verify_snapshot_token(forged)["digest"], forged["digest"])
        with self.assertRaises(SnapshotTokenReplayError):
            replay_snapshot_token(forged, bundle, trusted_keys=self.verifier)

    def test_replay_refuses_wrong_or_tampered_bundle(self):
        bundle = self.make_bundle(version=1)
        token = create_snapshot_token(bundle, {"tool": "read"})

        other_version = self.make_bundle(version=2)
        with self.assertRaises(SnapshotTokenReplayError):
            replay_snapshot_token(token, other_version, trusted_keys=self.verifier)

        tampered = copy.deepcopy(bundle)
        tampered["payload"]["rules"][1]["effect"] = "deny"
        with self.assertRaises(PolicyBundleIntegrityError):
            replay_snapshot_token(token, tampered, trusted_keys=self.verifier)
        with self.assertRaises(PolicyBundleIntegrityError):
            replay_snapshot_token(token, tampered)  # digest check even without a key

        stranger = Ed25519Signer.generate()
        with self.assertRaises(UntrustedBundleKeyError):
            replay_snapshot_token(token, bundle, trusted_keys=_pub(stranger))

    def test_token_for_deny_and_no_match_replay(self):
        bundle = self.make_bundle()
        for inputs, verdict in (
            ({"tool": "delete"}, "forbidden"),
            ({"tool": "write"}, "not_applicable"),
        ):
            token = create_snapshot_token(bundle, inputs)
            self.assertEqual(token["decision"]["verdict"], verdict)
            self.assertEqual(
                canonical_jcs(replay_snapshot_token(token, bundle, trusted_keys=self.verifier)),
                canonical_jcs(token["decision"]),
            )


class TestCli(BundleCase):
    def run_cli(self, *args, script="mcp_stdio_proxy.py") -> subprocess.CompletedProcess:
        cmd = [sys.executable, str(ROOT / "tools" / script), *args]
        if script == "mcp_stdio_proxy.py":
            cmd.insert(2, "bundle")
        return subprocess.run(cmd, capture_output=True, text=True, cwd=str(ROOT), timeout=120)

    def write_json(self, name: str, doc) -> Path:
        path = self.root / name
        path.write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_sign_verify_activate_rollback_decide_replay(self):
        priv, pub = self.write_keypair()
        payload = self.write_json("rules.json", {"rules": RULES})
        b1 = self.root / "b1.json"
        signed = self.run_cli(
            "sign", "--id", "safety", "--version", "1", "--payload", str(payload),
            "--key", str(priv), "--out", str(b1),
        )
        self.assertEqual(signed.returncode, 0, signed.stderr)
        self.assertIn("wrote signed policy bundle safety v1", signed.stdout)

        verified = self.run_cli("verify", str(b1), "--key", str(pub))
        self.assertEqual(verified.returncode, 0, verified.stderr)
        self.assertIn("OK:", verified.stdout)

        # Tamper the signed file: verify must refuse with exit 1.
        tampered_path = self.write_json(
            "tampered.json",
            {**json.loads(b1.read_text(encoding="utf-8")), "bundle_id": "evil"},
        )
        tampered = self.run_cli("verify", str(tampered_path), "--key", str(pub))
        self.assertEqual(tampered.returncode, 1)
        self.assertIn("refused", tampered.stderr)

        # Activate v1, sign + activate v2, then roll back to v1.
        store = str(self.root / "store")
        activated = self.run_cli("activate", str(b1), "--key", str(pub), "--store", store)
        self.assertEqual(activated.returncode, 0, activated.stderr)
        payload2 = self.write_json("rules2.json", {"rules": RULES[:1]})
        b2 = self.root / "b2.json"
        self.assertEqual(
            self.run_cli(
                "sign", "--id", "safety", "--version", "2", "--payload", str(payload2),
                "--key", str(priv), "--out", str(b2),
            ).returncode,
            0,
        )
        self.assertEqual(
            self.run_cli("activate", str(b2), "--key", str(pub), "--store", store).returncode, 0
        )
        rolled = self.run_cli("rollback", "--store", store, "--bundle-id", "safety", "--json")
        self.assertEqual(rolled.returncode, 0, rolled.stderr)
        self.assertEqual(json.loads(rolled.stdout)["active_version"], 1)
        no_prev = self.run_cli("rollback", "--store", store, "--bundle-id", "safety")
        self.assertEqual(no_prev.returncode, 1)
        self.assertIn("no previous version", no_prev.stderr)

        # Version conflict: same id/version with different payload refused.
        conflict_payload = self.write_json("rules-conflict.json", {"rules": RULES[:1]})
        conflict = self.root / "conflict.json"
        self.assertEqual(
            self.run_cli(
                "sign", "--id", "safety", "--version", "1", "--payload", str(conflict_payload),
                "--key", str(priv), "--out", str(conflict),
            ).returncode,
            0,
        )
        refused = self.run_cli("activate", str(conflict), "--key", str(pub), "--store", store)
        self.assertEqual(refused.returncode, 1)
        self.assertIn("version conflict", refused.stderr)

        # Snapshot token decide + replay, including replay from the store.
        input_path = self.write_json("input.json", {"tool": "read"})
        token_path = self.root / "token.json"
        decided = self.run_cli(
            "decide", str(b1), "--key", str(pub), "--input", str(input_path), "--out", str(token_path)
        )
        self.assertEqual(decided.returncode, 0, decided.stderr)
        replayed = self.run_cli(
            "replay", "--token", str(token_path), "--bundle", str(b1), "--key", str(pub), "--json"
        )
        self.assertEqual(replayed.returncode, 0, replayed.stderr)
        self.assertEqual(json.loads(replayed.stdout)["verdict"], "compliant")
        from_store = self.run_cli(
            "replay", "--token", str(token_path), "--store", store, "--key", str(pub)
        )
        self.assertEqual(from_store.returncode, 0, from_store.stderr)
        self.assertIn("replayed:", from_store.stdout)

        # Tamper the token: replay refuses with exit 1.
        token_doc = json.loads(token_path.read_text(encoding="utf-8"))
        token_doc["input"] = {"tool": "delete"}
        tampered_token = self.write_json("tampered-token.json", token_doc)
        bad_replay = self.run_cli(
            "replay", "--token", str(tampered_token), "--bundle", str(b1), "--key", str(pub)
        )
        self.assertEqual(bad_replay.returncode, 1)
        self.assertIn("refused", bad_replay.stderr)

        # Unreadable key file is a usage/infra error (exit 3).
        missing_key = self.run_cli("verify", str(b1), "--key", str(self.root / "missing.key"))
        self.assertEqual(missing_key.returncode, 3)

    def test_direct_module_cli_accepts_both_forms(self):
        priv, pub = self.write_keypair()
        payload = self.write_json("rules-direct.json", {"rules": RULES})
        out = self.root / "direct.json"
        result = self.run_cli(
            "sign", "--id", "direct", "--version", "1", "--payload", str(payload),
            "--key", str(priv), "--out", str(out), script="lokahi_policy_bundles.py",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        verify = self.run_cli(
            "verify", str(out), "--key", str(pub), script="lokahi_policy_bundles.py"
        )
        self.assertEqual(verify.returncode, 0, verify.stderr)


if __name__ == "__main__":
    unittest.main()
