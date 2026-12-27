# -*- coding: utf-8 -*-
"""Regression tests for the SANC-306 hardening fixes beyond principal binding.

Covers the write-ahead execution intent, strict verdict-chain tamper checks,
fail-closed verifier behaviour on malformed nested input, non-ASCII/NaN
signature and manifest handling, and the threshold-consent requester-node
conflict rule.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi  # noqa: E402
import lokahi_evidence as evidence  # noqa: E402
import lokahi_policy_bundles as bundles  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
import lokahi_verdict_chain as vchain  # noqa: E402
from lokahi import (  # noqa: E402
    Approval,
    Ledger,
    Manifest,
    Signer,
    accept_approvals,
    canonical,
    compute_action_digest,
)
from mcp_stdio_proxy import (  # noqa: E402
    ApprovalStore,
    LokahiMCPGateway,
    call_nonce,
)

NOW = 1_800_000_000.0
KEY = b"hardening-regressions-key-0000000"
APPROVER_KEYS = {
    "op:alice": b"hardening-regressions-alice-00001",
    "op:bob": b"hardening-regressions-bob-0000002",
    "op:carol": b"hardening-regressions-carol-00003",
}


def _manifest(**overrides):
    kwargs = {
        "node": "hardening-node",
        "informational": ["meter_id", "valve_id"],
        "forbidden_targets": ["protest_history"],
        "jurisdiction": "IN-DL",
        "residency": ["IN", "IN-DL"],
        "exceptions": {"safety_critical": 2, "window_hours": 24},
        "expires": "2030-01-01T00:00:00Z",
        "steward": "did:web:hardening.example/steward",
        "approval_window_seconds": 900,
        "tools": {
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "cut_valve": {"class": "irreversible", "args": {"valve_id": "valve_id"}},
        },
    }
    kwargs.update(overrides)
    return Manifest(**kwargs).sign(Signer(KEY))


def _call(tool, arguments, msg_id=1):
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }


class RecordingExecutor:
    def __init__(self):
        self.calls = []

    def execute(self, tool, arguments=None, **kwargs):
        self.calls.append((tool, dict(arguments or {})))
        return {
            "ok": True,
            "tool": tool,
            "backend": "recording",
            "sandboxed": True,
            "exit_code": 0,
            "stdout": "executed",
            "stderr": "",
            "output": "executed",
            "reason": "",
            "duration_seconds": 0.0,
        }


def _approvals_for(manifest, call, nonces=("n1", "n2", "n3")):
    nonce = call_nonce(call["params"]["name"], call["params"]["arguments"])
    action = lokahi.Action(
        requester="consumer:agent:test",
        tool=call["params"]["name"],
        features=["valve_id"],
        jurisdiction=manifest.jurisdiction,
        requester_operator="org:local-operator",
        reversible=False,
        population_affecting=False,
        stores_in=[],
        declared_by=None,
    )
    digest = compute_action_digest(manifest, action, nonce)
    approvals = []
    for operator, nonce_value in zip(("op:alice", "op:bob", "op:carol"), nonces):
        approvals.append(
            Approval(
                operator,
                "device-" + operator,
                "yes",
                digest,
                "2030-01-01T00:00:00Z",
                nonce_value,
            ).sign(Signer(APPROVER_KEYS[operator]))
        )
    return approvals


class TestExecutionIntent(unittest.TestCase):
    def test_crash_after_execution_before_ledger_blocks_retry(self):
        manifest = _manifest()
        call = _call("cut_valve", {"valve_id": "V-1"})
        approvals = _approvals_for(manifest, call)
        approvers = {op: Signer(key) for op, key in APPROVER_KEYS.items()}
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            executor = RecordingExecutor()
            gateway = LokahiMCPGateway(
                manifest,
                Signer(KEY),
                approvers=approvers,
                approval_store=ApprovalStore(approvals=approvals),
                default_requester="consumer:agent:test",
                ledger_path=ledger_path,
                tool_executor=executor,
            )

            def crash(*_args, **_kwargs):
                raise RuntimeError("simulated crash before ledger append")

            gateway._record = crash
            gateway.intercept(call, now=NOW)
            self.assertEqual(len(executor.calls), 1)
            self.assertFalse(os.path.exists(ledger_path))
            self.assertTrue(os.path.exists(ledger_path + ".intent"))

            retry_executor = RecordingExecutor()
            restarted = LokahiMCPGateway(
                manifest,
                Signer(KEY),
                approvers=approvers,
                approval_store=ApprovalStore(approvals=approvals),
                default_requester="consumer:agent:test",
                ledger_path=ledger_path,
                tool_executor=retry_executor,
            )
            response = restarted.intercept(call, now=NOW + 10)
            self.assertFalse(response["allowed"])
            self.assertIn("execution_intent_unresolved", response["error"]["data"]["reasons"])
            self.assertEqual(retry_executor.calls, [])

    def test_execution_intent_check_and_set_is_atomic(self):
        manifest = _manifest()
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            gateway = LokahiMCPGateway(
                manifest,
                Signer(KEY),
                approvers={},
                default_requester="consumer:agent:test",
                ledger_path=ledger_path,
            )
            barrier = threading.Barrier(8)
            results = []
            lock = threading.Lock()

            def worker():
                barrier.wait()
                outcome = gateway._execution_intent_problem("digest-race")
                with lock:
                    results.append(outcome)

            threads = [threading.Thread(target=worker) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join()
            self.assertEqual(results.count(None), 1, results)
            self.assertEqual(results.count("execution_intent_unresolved"), 7, results)

    def test_normal_execution_is_ledgered_and_clears_intent(self):
        manifest = _manifest()
        call = _call("cut_valve", {"valve_id": "V-1"})
        approvals = _approvals_for(manifest, call)
        approvers = {op: Signer(key) for op, key in APPROVER_KEYS.items()}
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            executor = RecordingExecutor()
            gateway = LokahiMCPGateway(
                manifest,
                Signer(KEY),
                approvers=approvers,
                approval_store=ApprovalStore(approvals=approvals),
                default_requester="consumer:agent:test",
                ledger_path=ledger_path,
                tool_executor=executor,
            )
            response = gateway.intercept(call, now=NOW)
            self.assertTrue(response["allowed"])
            self.assertTrue(response["lokahi_receipt"]["execution"]["ok"])
            self.assertFalse(os.path.exists(ledger_path + ".intent"))
            entries = Ledger.from_jsonl(ledger_path).entries
            self.assertEqual(entries[-1]["execution"]["ok"], True)
            bundle = evidence.build_evidence(
                entries, len(entries) - 1, manifest, pack_signer=Signer(KEY), created_at=NOW
            )
            report = evidence.verify_evidence(bundle, manifest_key=KEY.decode(), pack_key=KEY.decode())
            self.assertTrue(report.ok, [c for c in report.checks if not c["passed"]])


class TestVerdictChainStrictness(unittest.TestCase):
    def setUp(self):
        self.manifest = _manifest()
        self.bundle = vchain.build_chain(
            {
                "requester": "consumer:agent:test",
                "requester_operator": "org:local-operator",
                "tool": "read_meter",
                "arguments": {"meter_id": "M-1"},
            },
            self.manifest,
            Signer(KEY),
            now=NOW,
        )

    def test_baseline_verifies(self):
        self.assertTrue(vchain.verify_chain(self.bundle, KEY.decode()).ok)

    def test_ignored_tool_call_fields_are_bound(self):
        for path, value in (
            (["tool_call", "format"], "tampered/1"),
            (["tool_call", "features"], "tampered"),
            (["tool_call", "unknown_field"], {"x": 1}),
        ):
            bad = copy.deepcopy(self.bundle)
            cursor = bad
            for step in path[:-1]:
                cursor = cursor[step]
            cursor[path[-1]] = value
            report = vchain.verify_chain(bad, KEY.decode())
            self.assertFalse(report.ok, path)

    def test_receipt_and_proof_extra_fields_are_refused(self):
        bad_receipt = copy.deepcopy(self.bundle)
        bad_receipt["receipt"]["id"] = "forged"
        self.assertFalse(vchain.verify_chain(bad_receipt, KEY.decode()).ok)
        bad_proof = copy.deepcopy(self.bundle)
        bad_proof["proof"]["context"] = {"x": 1}
        self.assertFalse(vchain.verify_chain(bad_proof, KEY.decode()).ok)
        missing_path = copy.deepcopy(self.bundle)
        del missing_path["proof"]["audit_path"]
        self.assertFalse(vchain.verify_chain(missing_path, KEY.decode()).ok)


class TestVerifierFailClosed(unittest.TestCase):
    def test_evidence_verifier_does_not_raise_on_malformed_nested_values(self):
        manifest = _manifest()
        gateway = LokahiMCPGateway(
            manifest,
            Signer(KEY),
            approvers={},
            default_requester="consumer:agent:test",
        )
        gateway.intercept(_call("read_meter", {"meter_id": "M-1"}), now=NOW)
        bundle = evidence.build_evidence(
            gateway.ledger.entries, 0, manifest, pack_signer=Signer(KEY), created_at=NOW
        )
        for path, value in (
            (["chain"], []),
            (["approvals"], "not-a-list"),
            (["approvals"], [1]),
            (["decision"], []),
        ):
            mutated = copy.deepcopy(bundle)
            cursor = mutated
            for step in path[:-1]:
                cursor = cursor[step]
            cursor[path[-1]] = value
            report = evidence.verify_evidence(mutated, manifest_key=KEY.decode(), pack_key=KEY.decode())
            self.assertFalse(report.ok, path)

    def test_scitt_verifier_does_not_raise_on_non_canonical_protected_header(self):
        statement = {
            "format": scitt.ENVELOPE_FORMAT,
            "protected": {"alg": "HS256", "x": "\ud800"},
            "unprotected": {"kid": "k1"},
            "payload": "e30",
            "payload_digest": {"sha256": "0" * 64},
            "signature": "AAAA",
        }
        report = scitt.verify_statement(statement, keys={"k1": b"scitt-secret-key-0000000000"}, now=NOW)
        self.assertFalse(report.ok)
        statement["protected"] = {"alg": "HS256", "x": float("nan")}
        report = scitt.verify_statement(statement, keys={"k1": b"scitt-secret-key-0000000000"}, now=NOW)
        self.assertFalse(report.ok)

    def test_scitt_checkpoint_signature_type_is_fail_closed(self):
        payload = {
            "_type": scitt.STATEMENT_TYPE,
            "predicateType": scitt.PREDICATE_TYPE,
            "subject": [],
            "predicate": {
                "receipt": {},
                "checkpoint": {
                    "head_hash": "0" * 64,
                    "seq": 0,
                    "hash": "0" * 64,
                    "key_id": "k1",
                    "sig": 123,
                },
            },
        }
        payload_bytes = json.dumps(payload).encode("utf-8")
        statement = {
            "format": scitt.ENVELOPE_FORMAT,
            "protected": {"alg": "HS256"},
            "unprotected": {"kid": "k1"},
            "payload": base64.urlsafe_b64encode(payload_bytes).rstrip(b"=").decode("ascii"),
            "payload_digest": {"sha256": hashlib.sha256(payload_bytes).hexdigest()},
            "signature": "AAAA",
        }
        report = scitt.verify_statement(
            statement, keys={"k1": b"scitt-secret-key-0000000000"}, now=NOW
        )
        self.assertFalse(report.ok)

    def test_ledger_verify_rejects_non_finite_canon_version(self):
        ledger = Ledger()
        ledger.entries = [
            {
                "seq": 0,
                "prev": lokahi.GENESIS,
                "canon": float("inf"),
                "hash": "0" * 64,
            }
        ]
        ok, bad = ledger.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 0)

    def test_manifest_and_approval_verify_return_false_on_non_canonical_fields(self):
        manifest = _manifest()
        manifest.node = "\ud800"
        self.assertFalse(manifest.verify(Signer(KEY)))
        manifest = _manifest()
        manifest.exceptions = {"safety_critical": float("nan")}
        self.assertFalse(manifest.verify(Signer(KEY)))
        approval = Approval("op:alice", "\ud800", "yes", "0" * 64, "2030-01-01T00:00:00Z", "n1")
        approval.signature = Signer(APPROVER_KEYS["op:alice"]).sign(b"x")
        self.assertFalse(approval.verify(Signer(APPROVER_KEYS["op:alice"])))

    def test_signer_verify_rejects_non_ascii_signature(self):
        signer = Signer(KEY)
        self.assertFalse(signer.verify(b"payload", "\u00e9" * 64))

    def test_manifest_from_dict_rejects_infinite_window(self):
        data = _manifest().to_dict()
        data["approval_window_seconds"] = float("inf")
        with self.assertRaises(ValueError):
            Manifest.from_dict(data)

    def test_policy_bundle_path_with_nul_raises_policy_error(self):
        with self.assertRaises(bundles.PolicyBundleError):
            bundles.verify_policy_bundle("bad\x00path", [])


class TestThresholdConsentRequesterNode(unittest.TestCase):
    def test_requester_node_approval_is_refused_in_threshold_path(self):
        from lokahi_consent import ConsentFramework, Ed25519Signer, Ed25519Verifier, Threshold

        manifest = _manifest(consent_threshold={"m": 2, "n": 3})
        validators = {}
        signers = {}
        for index, operator in enumerate(("op:alice", "op:bob", "op:carol")):
            signer = Ed25519Signer.from_private_bytes(bytes([index + 1]) * 32)
            signers[operator] = signer
            validators[operator] = Ed25519Verifier.from_public_bytes(signer.public_bytes())
        framework = ConsentFramework(manifest, validators, threshold=Threshold(2, 3))
        store = ApprovalStore()
        gateway = LokahiMCPGateway(
            manifest,
            Signer(KEY),
            approvers={},
            approval_store=store,
            default_requester="consumer:agent:test",
            consent_framework=framework,
        )
        call = _call("cut_valve", {"valve_id": "V-1"})
        first = gateway.intercept(call, now=NOW)
        self.assertFalse(first["allowed"])
        digest = gateway.ledger.entries[-1]["action_digest"]
        self.assertTrue(digest)
        from lokahi_consent import Approval as ConsentApproval

        for operator, node, nonce in (
            ("op:alice", "consumer:agent:test", "n1"),
            ("op:bob", "device-bob", "n2"),
        ):
            approval = ConsentApproval(
                operator, node, "yes", digest, "2030-01-01T00:00:00Z", nonce
            ).sign(signers[operator])
            store.add(approval)
        second = gateway.intercept(call, now=NOW + 1)
        self.assertFalse(second["allowed"])
        self.assertIn("requester_in_ring", second["error"]["data"]["reasons"])


if __name__ == "__main__":
    unittest.main()
