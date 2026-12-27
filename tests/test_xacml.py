# -*- coding: utf-8 -*-
"""XACML-shaped decision serialisation tests (T-250).

Covers every verdict vocabulary Lokahi serialises today (engine, operation
layer, DAK, ledger entry, UI row, evidence bundle) mapping onto the four
XACML Decision values, presence of determining_policies / obligations /
advice / status{code} / policy_version, the signed DAK receipt embedding,
the AuthZEN embedding, and round-trip stability.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_authzen as authzen  # noqa: E402
import lokahi_dak as dak  # noqa: E402
import lokahi_ops as ops  # noqa: E402
import lokahi_xacml as xacml  # noqa: E402
from lokahi import Decision as EngineDecision  # noqa: E402
from lokahi import Manifest, Signer, canonical_jcs  # noqa: E402

KEY = b"xacml-test-manifest-key-0123456789"
HMAC_KEY = b"xacml-test-hmac-key-0123456789"
BASE_NOW = 1_700_000_000.0

SHAPE_KEYS = {"decision", "lokahi_outcome", "on_fail", "determining_policies", "obligations", "advice", "status", "policy_version"}


def pack_data(**overrides):
    data = {
        "pack_id": "xacml-test-pack",
        "version": "3",
        "tool_class_map": {
            "read_file": "read",
            "delete_file": "write_irreversible",
            "charge_card": "money",
            "blocked_write": "write_reversible",
        },
        "deny_tools": ["blocked_write"],
        "allowlisted_code_exec_tools": [],
        "obligations_by_tool_class": {
            "read": ["log", "receipt"],
            "money": ["log", "verified_approval"],
        },
        "flood": {"max_irreversible_in_window": 100},
        "money_cap_minor": None,
        "expires_at": "2030-01-01T00:00:00Z",
    }
    data.update(overrides)
    return data


def make_pack(**overrides):
    return dak.PolicyPack.from_dict(pack_data(**overrides))


def valid_facts(base_class="read", **overrides):
    fields = {
        "tool_name": {"read": "read_file", "money": "charge_card",
                      "write_irreversible": "delete_file",
                      "write_reversible": "blocked_write"}[base_class],
        "tool_class": base_class,
        "principal_kind": "agent",
        "approval": "verified",
        "residency": "allowed",
        "provenance": "capability_token",
        "args_schema_valid": "yes",
    }
    fields.update(overrides)
    return dak.Facts(**fields)


def manifest():
    m = Manifest(
        node="xacml-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="xacml-steward",
        tools={
            "read_meter": {"class": "read", "stores_in": ["IN-DL"], "args": {"meter_id": "meter_id"}},
            "cut_valve": {"class": "irreversible", "stores_in": ["IN-DL"], "args": {"valve_id": "valve_id"}},
        },
        approval_window_seconds=60,
    )
    return m.sign(Signer(KEY))


class TestVerdictMapping(unittest.TestCase):
    def test_permit_words(self):
        for word in ("compliant", "allow", "allowed", "permit", "permitted", "pass", "ALLOW", "Compliant"):
            with self.subTest(word=word):
                out = xacml.decision_to_xacml({"verdict": word, "reasons": ["r"]})
                self.assertEqual(out["decision"], "Permit")
                self.assertEqual(out["status"]["code"], xacml.STATUS_OK)

    def test_clamped_words_are_permit_with_clamp_advice(self):
        for word in ("clamped", "clamped_allowed", "compliant_clamped"):
            with self.subTest(word=word):
                out = xacml.decision_to_xacml({"verdict": word, "reasons": ["sequence_clamped:x"]})
                self.assertEqual(out["decision"], "Permit")
                self.assertEqual(out["status"]["code"], xacml.STATUS_OK)
                values = [a["value"] for adv in out["advice"] for a in adv["attribute_assignments"]]
                self.assertIn(True, values)

    def test_deny_words(self):
        # T-164: bare refuse/refused words left this list -- without reasons
        # they are REFUSED/Indeterminate (see test_outcome_vocabulary.py);
        # with a concrete deny reason they are Deny again.
        for word in ("forbidden", "forbid", "deny", "denied",
                     "block", "blocked", "reject", "rejected", "FORBIDDEN"):
            with self.subTest(word=word):
                out = xacml.decision_to_xacml({"verdict": word, "reasons": ["no"]})
                self.assertEqual(out["decision"], "Deny")
                self.assertEqual(out["status"]["code"], xacml.STATUS_OK)
        out = xacml.decision_to_xacml(
            {"verdict": "REFUSE", "reasons": ["tool_on_pack_deny_list"]})
        self.assertEqual(out["decision"], "Deny")
        self.assertEqual(out["lokahi_outcome"], "FORBIDDEN")

    def test_escalate_is_indeterminate_missing_attribute(self):
        for word in ("escalate", "escalated", "pending", "ESCALATE"):
            with self.subTest(word=word):
                out = xacml.decision_to_xacml({"verdict": word, "reasons": ["insufficient_disjoint_consent"]})
                self.assertEqual(out["decision"], "Indeterminate")
                self.assertEqual(out["status"]["code"], xacml.STATUS_MISSING_ATTRIBUTE)
                self.assertEqual(out["obligations"], [])

    def test_passthrough_is_not_applicable_without_determining_policies(self):
        for word in ("passthrough", "not_applicable", "no_policy_matched"):
            with self.subTest(word=word):
                out = xacml.decision_to_xacml({"verdict": word})
                self.assertEqual(out["decision"], "NotApplicable")
                self.assertEqual(out["status"]["code"], xacml.STATUS_OK)
                self.assertEqual(out["determining_policies"], [])
                self.assertEqual(out["obligations"], [])

    def test_cerbos_effect_no_match_is_not_applicable(self):
        # T-249: Cerbos's EFFECT_NO_MATCH -- "denied because nothing
        # matched" -- is XACML NotApplicable / Lokahi NOT_APPLICABLE in
        # every input shape, distinct from Deny and Indeterminate, and
        # round-trips stably. No determining policies: nothing matched.
        sources = [
            "EFFECT_NO_MATCH",
            {"verdict": "EFFECT_NO_MATCH"},
            {"decision": "EFFECT_NO_MATCH"},
            {"effect": "EFFECT_NO_MATCH"},
            {"effect": "NO_MATCH"},
            {"Decision": "EFFECT_NO_MATCH",
             "Status": {"StatusCode": {"Value": xacml.STATUS_OK}}},
        ]
        for source in sources:
            with self.subTest(source=source):
                out = xacml.decision_to_xacml(source)
                self.assertEqual(out["decision"], "NotApplicable")
                self.assertEqual(out["lokahi_outcome"], "NOT_APPLICABLE")
                self.assertEqual(out["status"]["code"], xacml.STATUS_OK)
                self.assertEqual(out["determining_policies"], [])
                self.assertEqual(out["obligations"], [])
                self.assertNotIn(out["decision"], ("Permit", "Deny", "Indeterminate"))
                self.assertEqual(xacml.decision_to_xacml(out), out)

    def test_unknown_missing_and_error_words_fail_closed_indeterminate(self):
        sources = [
            {"verdict": "frobnicate"},
            {"verdict": "unmeasurable"},
            {"verdict": "unknown"},
            {"verdict": "error", "reasons": ["boom"]},
            {"verdict": None},
            {"verdict": ""},
            {},
            None,
            {"error": "gateway_failure"},
        ]
        for source in sources:
            with self.subTest(source=source):
                out = xacml.decision_to_xacml(source)
                self.assertEqual(out["decision"], "Indeterminate")
                self.assertEqual(out["status"]["code"], xacml.STATUS_PROCESSING_ERROR)
                self.assertNotEqual(out["decision"], "Permit")

    def test_bool_decision(self):
        self.assertEqual(xacml.decision_to_xacml({"decision": True})["decision"], "Permit")
        self.assertEqual(xacml.decision_to_xacml({"decision": False})["decision"], "Deny")
        self.assertEqual(xacml.xacml_decision_for_verdict("compliant"), "Permit")
        self.assertEqual(xacml.xacml_decision_for_verdict("???"), "Indeterminate")


class TestShapeAndRoundTrip(unittest.TestCase):
    CORPUS = []

    def setUp(self):
        pack = make_pack()
        self.CORPUS = [
            {"verdict": "compliant", "reasons": ["within_manifest"], "node": "n1"},
            {"verdict": "forbidden", "reasons": ["forbidden_target:x"], "node": "n1"},
            {"verdict": "escalate", "reasons": ["insufficient_disjoint_consent"]},
            {"verdict": "passthrough"},
            {"verdict": "what-is-this"},
            dak.decide_pdp(valid_facts("read"), pack),
            dak.decide_pdp(valid_facts("write_reversible"), pack),
            dak.decide_pdp(valid_facts("read", provenance="none", tool_class="write_reversible",
                                       tool_name="blocked_write"), pack),
            EngineDecision("compliant", ["quorum_met"]),
            {"decision": "ALLOW", "reason": "allow", "reasons": ["allow"],
             "obligations": ["log"], "step": 7},
            ops.DecideResult(allowed=True, verdict="compliant", reasons=["within_manifest"],
                             action_digest="d", ledger_seq=0, ledger_hash="h",
                             approval_status="not_requested", response={}),
            {"decision": True},
            # capitalised XACML 3.0 spelling
            {"Decision": "Deny", "Status": {"StatusCode": {"Value": xacml.STATUS_OK}},
             "Obligations": [{"ObligationId": "log", "FulfillOn": "Deny"}]},
        ]

    def test_shape_keys_always_present(self):
        for source in self.CORPUS:
            with self.subTest(source=type(source).__name__):
                out = xacml.decision_to_xacml(source)
                self.assertEqual(set(out), SHAPE_KEYS)
                self.assertIn(out["decision"], xacml.XACML_DECISIONS)
                self.assertIsInstance(out["determining_policies"], list)
                self.assertIsInstance(out["obligations"], list)
                self.assertIsInstance(out["advice"], list)
                self.assertEqual(set(out["status"]), {"code", "message", "detail"})
                self.assertTrue(out["status"]["code"].startswith("urn:oasis:names:tc:xacml:1.0:status:"))
                self.assertIsInstance(out["policy_version"], str)
                for entry in out["determining_policies"]:
                    self.assertEqual(
                        set(entry), {"policy_id", "policy_version", "policy_issuer", "policy_digest"})
                for entry in out["obligations"]:
                    self.assertEqual(set(entry), {"id", "fulfill_on", "attribute_assignments"})
                    self.assertIn(entry["fulfill_on"], ("Permit", "Deny"))

    def test_round_trip_stability(self):
        for source in self.CORPUS:
            with self.subTest(source=type(source).__name__):
                once = xacml.decision_to_xacml(source)
                twice = xacml.decision_to_xacml(once)
                self.assertEqual(once, twice)
                restored = json.loads(json.dumps(once))
                self.assertEqual(once, xacml.decision_to_xacml(restored))
                self.assertEqual(canonical_jcs(once), canonical_jcs(twice))

    def test_reasons_are_advice_not_obligations(self):
        out = xacml.decision_to_xacml({"verdict": "forbidden", "reasons": ["forbidden_target:x"]})
        self.assertEqual(out["obligations"], [])
        values = [a["value"] for adv in out["advice"] for a in adv["attribute_assignments"]]
        self.assertIn("forbidden_target:x", values)
        self.assertIn("forbidden", values)  # original verdict preserved

    def test_explicit_overrides_are_normalised(self):
        out = xacml.decision_to_xacml(
            {"verdict": "compliant", "reasons": ["within_manifest"]},
            policy_version="2026-12-01",
            determining_policies=[{"PolicyIdentifier": "p1", "PolicyVersion": "2026-12-01"}],
            obligations=[{"ObligationId": "log", "FulfillOn": "permit",
                          "AttributeAssignment": [{"AttributeId": "sink", "Value": "ledger"}]}, "receipt"],
            advice=[{"Id": "note", "AttributeAssignment": [{"AttributeId": "k", "Value": "v"}]}],
        )
        self.assertEqual(out["policy_version"], "2026-12-01")
        self.assertEqual(out["determining_policies"][0]["policy_id"], "p1")
        self.assertEqual(out["obligations"][0]["id"], "log")
        self.assertEqual(out["obligations"][0]["fulfill_on"], "Permit")
        self.assertEqual(out["obligations"][0]["attribute_assignments"],
                         [{"attribute_id": "sink", "value": "ledger"}])
        self.assertEqual(out["obligations"][1]["id"], "receipt")
        self.assertEqual(out["advice"][0]["id"], "note")
        # Overrides survive a round trip.
        self.assertEqual(out, xacml.decision_to_xacml(out))

    def test_obligations_on_indeterminate_are_demoted_to_advice(self):
        out = xacml.decision_to_xacml(
            {"verdict": "escalate", "reasons": ["pending_approval"], "obligations": ["log"]})
        self.assertEqual(out["decision"], "Indeterminate")
        self.assertEqual(out["obligations"], [])
        ids = [adv["id"] for adv in out["advice"]]
        self.assertIn("lokahi:suppressed-obligations", ids)

    def test_policy_version_from_source_and_param(self):
        row = {"verdict": "ALLOW", "policy_version": "2026-12-01", "reasons": []}
        self.assertEqual(xacml.decision_to_xacml(row)["policy_version"], "2026-12-01")
        self.assertEqual(
            xacml.decision_to_xacml(row, policy_version="override")["policy_version"], "override")


class TestRealDecisionShapes(unittest.TestCase):
    def test_engine_decision_object(self):
        self.assertEqual(
            xacml.decision_to_xacml(EngineDecision("compliant", ["within_manifest"]))["decision"], "Permit")
        # T-164: an unsigned manifest is not a policy denial -- there is no
        # established policy to apply -- so it is REFUSED/Indeterminate, not
        # Deny. (Pre-T-164 this asserted Deny; the legacy verdict word is
        # still "forbidden" on the Decision itself.)
        unsigned = EngineDecision("forbidden", ["unsigned_manifest"])
        self.assertEqual(unsigned.verdict, "forbidden")
        out = xacml.decision_to_xacml(unsigned)
        self.assertEqual(out["decision"], "Indeterminate")
        self.assertEqual(out["lokahi_outcome"], "REFUSED")
        escalated = xacml.decision_to_xacml(EngineDecision("escalate", ["insufficient_disjoint_consent"]))
        self.assertEqual(escalated["decision"], "Indeterminate")

    def test_ledger_entry_and_evidence_bundle(self):
        entry = {"seq": 0, "ts": 1700000000, "node": "xacml-node", "requester": "agent:1",
                 "tool": "read_meter", "verdict": "forbidden",
                 "reasons": ["tool_not_in_manifest:read_meter"], "prev": "0" * 64, "hash": "ab" * 32}
        out = xacml.decision_to_xacml(entry)
        self.assertEqual(out["decision"], "Deny")
        self.assertEqual(out["determining_policies"][0]["policy_id"], "lokahi-manifest:xacml-node")
        bundle = {"format": "lokahi-evidence/1", "node": "xacml-node", "decision": entry,
                  "manifest": {}}
        self.assertEqual(xacml.decision_to_xacml(bundle), out)

    def test_ui_decision_log_row(self):
        row = {"time": "2026-12-01T00:00:00Z", "principal": "agent:1", "action": "read_meter",
               "resource": "acct-9", "verdict": "ALLOW", "policy_version": "2026-12-01",
               "receipt_id": "r1", "receipt_state": "verified", "reasons": ["within_manifest"]}
        out = xacml.decision_to_xacml(row)
        self.assertEqual(out["decision"], "Permit")
        self.assertEqual(out["policy_version"], "2026-12-01")

    def test_ops_decide_result_object_and_method(self):
        result = ops.DecideResult(
            allowed=True, verdict="compliant", reasons=["within_manifest"],
            action_digest="d", ledger_seq=3, ledger_hash="h",
            approval_status="not_requested", response={})
        out = result.to_xacml_response(policy_version="9")
        self.assertEqual(out["decision"], "Permit")
        self.assertEqual(out["policy_version"], "9")
        self.assertEqual(out, xacml.decision_to_xacml(result.to_dict(), policy_version="9"))

    def test_ops_decide_through_gateway(self):
        import mcp_stdio_proxy

        gateway = mcp_stdio_proxy.LokahiMCPGateway(
            manifest(), Signer(KEY), approvers={},
            approval_store=mcp_stdio_proxy.ApprovalStore())
        allowed = ops.decide(gateway, ops.DecideRequest(
            tool="read_meter", arguments={"meter_id": "M-1"}, now=BASE_NOW))
        out = allowed.to_xacml_response()
        self.assertEqual(out["decision"], "Permit")
        self.assertTrue(out["determining_policies"])
        refused = ops.decide(gateway, ops.DecideRequest(
            tool="drop_everything", arguments={}, now=BASE_NOW))
        self.assertEqual(refused.to_xacml_response()["decision"], "Deny")

    def test_dak_decisions_and_obligations(self):
        pack = make_pack()
        allow = dak.decide_pdp(valid_facts("read"), pack)
        out = allow.to_xacml_response(policy_version=pack.version)
        self.assertEqual(out["decision"], "Permit")
        self.assertEqual([o["id"] for o in out["obligations"]], ["log", "receipt"])
        self.assertTrue(all(o["fulfill_on"] == "Permit" for o in out["obligations"]))
        self.assertEqual(out["policy_version"], "3")

        refuse = dak.decide_pdp(valid_facts("write_reversible"), pack)
        self.assertEqual(refuse.decision, "REFUSE")
        self.assertEqual(refuse.to_xacml_response()["decision"], "Deny")

        escalate = dak.decide_pdp(
            valid_facts("write_reversible", provenance="none"), pack)
        self.assertEqual(escalate.decision, "ESCALATE")
        eout = escalate.to_xacml_response()
        self.assertEqual(eout["decision"], "Indeterminate")
        self.assertEqual(eout["status"]["code"], xacml.STATUS_MISSING_ATTRIBUTE)
        self.assertEqual(eout["obligations"], [])

    def test_dak_money_clamp_obligation(self):
        pack = make_pack(money_cap_minor=500)
        decision = dak.decide_pdp(
            valid_facts("money", approval="missing", amount_minor=100), pack)
        self.assertEqual(decision.decision, "ALLOW")
        out = decision.to_xacml_response()
        self.assertEqual(out["decision"], "Permit")
        self.assertIn("clamp_amount_to_pack_cap", [o["id"] for o in out["obligations"]])

    def test_dak_receipt_carries_signed_xacml_and_still_verifies(self):
        pack = make_pack()
        issuer = dak.ReceiptIssuer(hmac_key=HMAC_KEY, tenant_id="default")
        evaluator = dak.DAKEvaluator(pack, shadow=False, issuer=issuer)
        result = evaluator.evaluate(valid_facts("read"), args={"path": "/x"}, now=BASE_NOW,
                                    nonce="xacml-nonce-1")
        receipt = result.receipt
        self.assertIsNotNone(receipt)
        self.assertEqual(receipt["policy_version"], "3")
        embedded = receipt["xacml_response"]
        self.assertEqual(embedded["decision"], "Permit")
        self.assertEqual(embedded["policy_version"], "3")
        self.assertEqual(embedded["determining_policies"][0]["policy_id"], "xacml-test-pack")
        self.assertEqual(embedded["determining_policies"][0]["policy_digest"], pack.digest)
        self.assertEqual([o["id"] for o in embedded["obligations"]], ["log", "receipt"])
        # The receipt itself round-trips to the embedded document.
        self.assertEqual(xacml.receipt_to_xacml(receipt), embedded)
        checkpoint = issuer.checkpoint(now=BASE_NOW + 1, force=True)
        report = dak.verify_receipt_chain(
            issuer.receipts, [checkpoint], hmac_key=HMAC_KEY, now=BASE_NOW + 10)
        self.assertTrue(report.ok, report.render())


class TestAuthZENEmbedding(unittest.TestCase):
    def _request(self):
        return authzen.parse_request({
            "subject": {"type": "workload", "id": "agent:xacml-test"},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
            "resource": {"type": "tool", "id": "read_meter"},
            "context": {},
        })

    def _result(self, **overrides):
        base = dict(allowed=True, verdict=ops.COMPLIANT, reasons=["within_manifest"],
                    action_digest="digest", ledger_seq=1, ledger_hash="hash",
                    approval_status="not_requested", response={})
        base.update(overrides)
        return ops.DecideResult(**base)

    def test_decision_response_embeds_xacml_additively(self):
        request = self._request()
        response = authzen.decision_response(
            self._result(), request, policy_version="2026-12-01")
        # Existing AuthZEN surface is unchanged.
        self.assertTrue(response["decision"])
        self.assertEqual(response["context"]["consumer"], "agent:xacml-test")
        self.assertEqual(response["context"]["action_digest"], "digest")
        self.assertEqual(response["context"]["ledger_seq"], 1)
        # New XACML view.
        embedded = response["context"]["xacml"]
        self.assertEqual(set(embedded), SHAPE_KEYS)
        self.assertEqual(embedded["decision"], "Permit")
        self.assertEqual(embedded["policy_version"], "2026-12-01")
        self.assertEqual(embedded["determining_policies"][0]["policy_version"], "2026-12-01")

    def test_decision_response_deny_escalate_passthrough(self):
        request = self._request()
        denied = authzen.decision_response(
            self._result(allowed=False, verdict=ops.FORBIDDEN, reasons=["forbidden_target:x"]),
            request)
        self.assertFalse(denied["decision"])
        self.assertEqual(denied["context"]["xacml"]["decision"], "Deny")

        escalated = authzen.decision_response(
            self._result(allowed=False, verdict=ops.ESCALATE,
                         reasons=["insufficient_disjoint_consent"],
                         approval_status="pending"), request)
        self.assertFalse(escalated["decision"])
        self.assertEqual(escalated["context"]["xacml"]["decision"], "Indeterminate")
        self.assertEqual(
            escalated["context"]["xacml"]["status"]["code"], xacml.STATUS_MISSING_ATTRIBUTE)

        passthrough = authzen.decision_response(
            self._result(verdict=ops.PASSTHROUGH, reasons=[]), request)
        self.assertFalse(passthrough["decision"])  # AuthZEN bool stays fail-closed
        self.assertEqual(passthrough["context"]["xacml"]["decision"], "NotApplicable")

    def test_error_response_embeds_indeterminate(self):
        response = authzen.error_response("gateway_failure", request_id="r-1")
        self.assertFalse(response["decision"])
        self.assertEqual(response["context"]["error"], "gateway_failure")
        embedded = response["context"]["xacml"]
        self.assertEqual(embedded["decision"], "Indeterminate")
        self.assertEqual(embedded["status"]["code"], xacml.STATUS_PROCESSING_ERROR)


class TestAuthZENLiveHTTP(unittest.TestCase):
    def test_live_authzen_response_carries_xacml(self):
        import mcp_stdio_proxy
        from lokahi_http import ThreadingHTTPServer, make_handler

        gateway = mcp_stdio_proxy.LokahiMCPGateway(
            manifest(), Signer(KEY), approvers={},
            approval_store=mcp_stdio_proxy.ApprovalStore())
        handler = make_handler(gateway, bearer_tokens=["xacml-token"], principal_binding="pep")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:

            def post(tool, arguments):
                payload = {
                    "subject": {"type": "workload", "id": "agent:xacml-test"},
                    "action": {"name": tool, "properties": arguments},
                    "resource": {"type": "tool", "id": tool},
                    "context": {},
                }
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}{authzen.AUTHZEN_PATH}",
                    data=json.dumps(payload).encode("utf-8"),
                    headers={"Content-Type": "application/json",
                             "Authorization": "Bearer xacml-token"},
                    method="POST")
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            body = post("read_meter", {"meter_id": "M-1"})
            self.assertTrue(body["decision"])
            self.assertEqual(body["context"]["xacml"]["decision"], "Permit")

            body = post("cut_valve", {"valve_id": "V-1"})
            self.assertFalse(body["decision"])
            self.assertEqual(body["context"]["xacml"]["decision"], "Indeterminate")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
