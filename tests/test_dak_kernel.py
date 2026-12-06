# -*- coding: utf-8 -*-
"""DAK v0.1 kernel tests: exhaustive equivalence classes, pairwise precedence,
monitor tighten-only property, shadow/enforce, receipts, and V-00 (HTTP scope).
"""
from __future__ import annotations

import copy
import itertools
import json
import os
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

BASE_NOW = 1_700_000_000.0
HMAC_KEY = b"dak-test-hmac-key-0123456789"
KEY_ID = "dak-test-1"

TOOL_BY_CLASS = {
    "read": "read_file",
    "write_reversible": "write_file",
    "write_irreversible": "delete_file",
    "money": "charge_card",
    "egress": "fetch_url",
    "code_exec": "run_shell",
}
IRREVERSIBLE = {"write_irreversible", "money", "egress", "code_exec"}


def pack_data(**overrides):
    data = {
        "pack_id": "dak-test-pack",
        "version": "1",
        "tool_class_map": {
            **{tool: cls for cls, tool in TOOL_BY_CLASS.items()},
            "blocked_write": "write_reversible",
            "blocked_read": "read",
            "send_email": "egress",
        },
        "deny_tools": ["blocked_write", "blocked_read", "send_email"],
        "allowlisted_code_exec_tools": [],
        "obligations_by_tool_class": {
            "read": ["log"],
            "write_reversible": ["log"],
            "write_irreversible": ["log", "verified_approval"],
            "money": ["log", "verified_approval"],
            "egress": ["log"],
            "code_exec": ["log"],
        },
        "flood": {"max_irreversible_in_window": 100, "window_seconds": 3600},
        "money_cap_minor": None,
        "expires_at": "2030-01-01T00:00:00Z",
    }
    data.update(overrides)
    return data


def make_pack(**overrides):
    return dak.PolicyPack.from_dict(pack_data(**overrides))


def valid_facts(base_class="read", **overrides):
    fields = {
        "tool_name": TOOL_BY_CLASS[base_class],
        "tool_class": base_class,
        "principal_kind": "agent",
        "approval": "verified",
        "residency": "allowed",
        "provenance": "capability_token",
        "args_schema_valid": "yes",
    }
    fields.update(overrides)
    return dak.Facts(**fields)


class TestPolicyPack(unittest.TestCase):
    def test_repo_pack_loads_and_digest_is_stable(self):
        path = os.path.join(ROOT, "policies", "dak-coding-agent-mcp.json")
        pack_a = dak.load_pack(path)
        pack_b = dak.load_pack(path)
        self.assertEqual(pack_a.pack_id, "dak-coding-agent-mcp")
        self.assertEqual(pack_a.version, "1")
        self.assertEqual(pack_a.digest, pack_b.digest)
        self.assertEqual(len(pack_a.digest), 64)
        self.assertEqual(pack_a.tool_class_for("run_shell"), "code_exec")
        self.assertEqual(pack_a.allowlisted_code_exec_tools, frozenset())
        self.assertIn("download_and_execute", pack_a.deny_tools)

    def test_pack_rejects_unknown_tool_class(self):
        with self.assertRaises(ValueError):
            make_pack(tool_class_map={"x": "shell"})
        with self.assertRaises(ValueError):
            make_pack(obligations_by_tool_class={"shell": ["log"]})

    def test_pack_expiry_flag(self):
        expired = make_pack(expires_at=int(BASE_NOW) - 10)
        self.assertTrue(expired.is_expired(BASE_NOW))
        future = make_pack()
        self.assertFalse(future.is_expired(BASE_NOW))
        # Expiry present but now unmeasured cannot rule out expiry.
        self.assertTrue(expired.is_expired(None))
        self.assertFalse(make_pack(expires_at=None).is_expired(None))


class TestExhaustiveEquivalenceClasses(unittest.TestCase):
    """Enumerate ALL finite equivalence-class combinations (§5.1 universe)."""

    def _expected(self, tc, pk, ap, res, prov, schema):
        if schema != "yes" or res == "unknown":
            return ("REFUSE" if tc in IRREVERSIBLE else "ESCALATE"), 1
        if tc == "code_exec":
            return "REFUSE", 6
        if tc == "egress" and res != "allowed":
            return "REFUSE", 2
        if tc == "money" and ap != "verified":
            return "REFUSE", 3
        if tc == "write_irreversible" and ap != "verified":
            return "ESCALATE", 4
        if prov == "none" and tc != "read":
            return "ESCALATE", 5
        return "ALLOW", 7

    def test_all_864_combinations_match_spec_precedence(self):
        pack = make_pack(deny_tools=[])
        combos = itertools.product(
            dak.TOOL_CLASSES, dak.PRINCIPAL_KINDS, dak.APPROVALS,
            dak.RESIDENCIES, dak.PROVENANCES, dak.SCHEMA_VALID_VALUES,
        )
        allow_count = 0
        total = 0
        for tc, pk, ap, res, prov, schema in combos:
            total += 1
            facts = dak.Facts(
                tool_name=TOOL_BY_CLASS[tc], tool_class=tc, principal_kind=pk,
                approval=ap, residency=res, provenance=prov, args_schema_valid=schema,
            )
            decision = dak.decide_pdp(facts, pack)
            expected_decision, expected_step = self._expected(tc, pk, ap, res, prov, schema)
            self.assertEqual(
                (decision.decision, decision.step), (expected_decision, expected_step),
                f"tc={tc} pk={pk} ap={ap} res={res} prov={prov} schema={schema}",
            )
            self.assertEqual(decision.advisor_status, "not_used")
            self.assertIn(decision.decision, dak.DECISIONS)
            if decision.decision == "ALLOW":
                allow_count += 1
                self.assertTrue(decision.obligations)
            else:
                self.assertEqual(decision.obligations, ())
        self.assertEqual(total, 864)
        # Residency only gates egress, so non-egress ALLOWs span allowed+denied:
        # read 48 + write_reversible 24 + egress 12 + money 6 + write_irreversible 6.
        self.assertEqual(allow_count, 96)

    def test_out_of_enum_values_are_unknown_facts_step1(self):
        pack = make_pack()
        decision = dak.decide_pdp(valid_facts("read", tool_class="executable"), pack)
        self.assertEqual((decision.decision, decision.step), ("REFUSE", 1))
        decision = dak.decide_pdp(valid_facts("read", principal_kind=None), pack)
        self.assertEqual((decision.decision, decision.step), ("ESCALATE", 1))
        self.assertIn("unknown_fact:principal_kind", decision.reasons)
        decision = dak.decide_pdp(valid_facts("read", args_schema_valid="maybe"), pack)
        self.assertEqual((decision.decision, decision.step), ("ESCALATE", 1))
        self.assertEqual(decision.reason, "args_schema_unknown")
        self.assertEqual(decision.extraction_coverage["resolved"], 5)


class TestPairwisePrecedence(unittest.TestCase):
    def test_conflicting_steps_resolve_in_total_order(self):
        pack = make_pack()
        cases = [
            # name, overrides on a class base, decision, step, reason fragment
            ("schema-invalid beats money-approval",
             valid_facts("money", args_schema_valid="no", approval="missing"),
             "REFUSE", 1, "args_schema_invalid"),
            ("schema-invalid reversible escalates",
             valid_facts("write_reversible", args_schema_valid="no"),
             "ESCALATE", 1, "args_schema_invalid"),
            ("unknown principal beats provenance",
             valid_facts("write_reversible", principal_kind="unknown", provenance="none"),
             "ESCALATE", 1, "unknown_fact:principal_kind"),
            ("egress residency beats provenance",
             valid_facts("egress", residency="denied", provenance="none"),
             "REFUSE", 2, "egress_residency_not_allowed"),
            ("egress residency beats approval n/a + schema step1 wins over step2",
             valid_facts("egress", residency="denied", args_schema_valid="no"),
             "REFUSE", 1, "args_schema_invalid"),
            ("money approval beats provenance",
             valid_facts("money", approval="missing", provenance="none"),
             "REFUSE", 3, "money_approval_not_verified"),
            ("money verified falls through to provenance",
             valid_facts("money", provenance="none"),
             "ESCALATE", 5, "provenance_none_for_non_read_tool"),
            ("write-irreversible approval beats provenance",
             valid_facts("write_irreversible", approval="expired", provenance="none"),
             "ESCALATE", 4, "write_irreversible_approval_not_verified"),
            ("provenance beats deny-list",
             valid_facts("write_reversible", tool_name="blocked_write", provenance="none"),
             "ESCALATE", 5, "provenance_none_for_non_read_tool"),
            ("deny-list fires when earlier steps pass",
             valid_facts("write_reversible", tool_name="blocked_write"),
             "REFUSE", 6, "tool_on_pack_deny_list"),
            ("deny-listed read still refuses at step 6",
             valid_facts("read", tool_name="blocked_read", provenance="none"),
             "REFUSE", 6, "tool_on_pack_deny_list"),
            ("code_exec denied outright, not escalated by provenance",
             valid_facts("code_exec", provenance="none"),
             "REFUSE", 6, "code_exec_tool_not_allowlisted_by_pack"),
            ("unknown residency on egress refuses at step 1",
             valid_facts("egress", residency="unknown"),
             "REFUSE", 1, "unknown_fact:residency"),
            ("unknown residency on read escalates at step 1",
             valid_facts("read", residency="unknown"),
             "ESCALATE", 1, "unknown_fact:residency"),
            ("allow carries pack obligations",
             valid_facts("money"),
             "ALLOW", 7, "allow"),
        ]
        for name, facts, exp_decision, exp_step, exp_reason in cases:
            with self.subTest(name=name):
                decision = dak.decide_pdp(facts, pack)
                self.assertEqual(decision.decision, exp_decision)
                self.assertEqual(decision.step, exp_step)
                self.assertEqual(decision.reason, exp_reason)
        allow = dak.decide_pdp(valid_facts("money"), pack)
        self.assertEqual(allow.obligations, ("log", "verified_approval"))

    def test_code_exec_allowlist_is_exact_and_still_provenance_bound(self):
        pack = make_pack(allowlisted_code_exec_tools=["run_shell"])
        decision = dak.decide_pdp(valid_facts("code_exec"), pack)
        self.assertEqual(decision.decision, "ALLOW")
        decision = dak.decide_pdp(
            valid_facts("code_exec", tool_name="execute_code"), pack
        )
        self.assertEqual(decision.decision, "REFUSE")
        decision = dak.decide_pdp(
            valid_facts("code_exec", provenance="none"), pack
        )
        self.assertEqual(decision.decision, "ESCALATE")
        self.assertEqual(decision.step, 5)

    def test_money_clamp_only_under_pack_cap_with_measured_amount(self):
        pack = make_pack(money_cap_minor=1000)
        clamped = dak.decide_pdp(
            valid_facts("money", approval="missing", amount_minor=500), pack
        )
        self.assertEqual(clamped.decision, "ALLOW")
        self.assertEqual(clamped.step, 3)
        self.assertIn("clamp_amount_to_pack_cap", clamped.obligations)
        over = dak.decide_pdp(
            valid_facts("money", approval="missing", amount_minor=1500), pack
        )
        self.assertEqual(over.decision, "REFUSE")
        unmeasured = dak.decide_pdp(
            valid_facts("money", approval="missing", amount_minor=None), pack
        )
        self.assertEqual(unmeasured.decision, "REFUSE")
        # The v1 posture (no cap) never clamps.
        self.assertEqual(
            dak.decide_pdp(valid_facts("money", approval="missing", amount_minor=1), make_pack()).decision,
            "REFUSE",
        )


class TestMonitors(unittest.TestCase):
    def _final(self, facts, pack, **kw):
        base = dak.decide_pdp(facts, pack)
        monitor = dak.evaluate_monitors(facts, pack, now=kw.pop("now", BASE_NOW), **kw)
        return base, monitor, dak.combine_decision(base, monitor)

    def test_expired_bundle_escalates_allow_and_alarms(self):
        pack = make_pack(expires_at=int(BASE_NOW) - 5)
        base, monitor, final = self._final(valid_facts("read"), pack)
        self.assertEqual(base.decision, "ALLOW")
        self.assertEqual(monitor.floor, "ESCALATE")
        self.assertTrue(monitor.alarm)
        self.assertEqual(final.decision, "ESCALATE")
        self.assertEqual(final.decided_by, "monitor")
        self.assertIn("policy_bundle_expired", final.monitor_triggers)

    def test_expired_bundle_never_loosens_a_refusal(self):
        pack = make_pack(expires_at=int(BASE_NOW) - 5)
        _, _, final = self._final(
            valid_facts("write_reversible", tool_name="blocked_write"), pack
        )
        self.assertEqual(final.decision, "REFUSE")

    def test_flood_budget_refuses_irreversible_classes_only(self):
        pack = make_pack()
        base, monitor, final = self._final(
            valid_facts("write_irreversible"), pack, flood_irreversible_count=100
        )
        self.assertEqual(base.decision, "ALLOW")
        self.assertEqual(final.decision, "REFUSE")
        self.assertIn("tenant_flood_budget_exceeded", monitor.triggers)
        _, _, under = self._final(
            valid_facts("write_irreversible"), pack, flood_irreversible_count=99
        )
        self.assertEqual(under.decision, "ALLOW")
        _, _, read = self._final(
            valid_facts("read"), pack, flood_irreversible_count=10_000
        )
        self.assertEqual(read.decision, "ALLOW")

    def test_approval_expiry_recheck_at_execution(self):
        pack = make_pack()
        facts = valid_facts("money", approval_expires_at=BASE_NOW - 1)
        base, _, final = self._final(facts, pack)
        self.assertEqual(base.decision, "ALLOW")
        self.assertEqual(final.decision, "REFUSE")
        self.assertIn("approval_expired_at_execution", final.monitor_triggers)
        fresh = valid_facts("money", approval_expires_at=BASE_NOW + 60)
        _, _, final_fresh = self._final(fresh, pack)
        self.assertEqual(final_fresh.decision, "ALLOW")
        expired_enum_read = valid_facts("read", approval="expired")
        _, _, final_read = self._final(expired_enum_read, pack)
        self.assertEqual(final_read.decision, "ESCALATE")

    def test_monitors_tighten_only_over_all_classes_and_scenarios(self):
        scenarios = [
            {"now": BASE_NOW},
            {"now": BASE_NOW, "flood_irreversible_count": 10_000},
        ]
        packs = [make_pack(), make_pack(expires_at=int(BASE_NOW) - 1)]
        for tc, pk, ap, res, prov, schema in itertools.product(
            dak.TOOL_CLASSES, dak.PRINCIPAL_KINDS, dak.APPROVALS,
            dak.RESIDENCIES, dak.PROVENANCES, dak.SCHEMA_VALID_VALUES,
        ):
            facts = dak.Facts(
                tool_name=TOOL_BY_CLASS[tc], tool_class=tc, principal_kind=pk,
                approval=ap, residency=res, provenance=prov, args_schema_valid=schema,
                approval_expires_at=BASE_NOW - 1,
            )
            for pack in packs:
                for scenario in scenarios:
                    base = dak.decide_pdp(facts, pack)
                    monitor = dak.evaluate_monitors(facts, pack, **scenario)
                    final = dak.combine_decision(base, monitor)
                    self.assertGreaterEqual(
                        dak.decision_rank(final.decision), dak.decision_rank(base.decision),
                        f"loosened! {facts} pack_expired={pack.expires_at}",
                    )


class TestEvaluatorShadowEnforce(unittest.TestCase):
    def test_shadow_is_default_and_never_blocks(self):
        evaluator = dak.DAKEvaluator(make_pack())
        self.assertTrue(evaluator.shadow)
        result = evaluator.evaluate_tool_call(
            "blocked_write", {"path": "x"},
            principal_kind="agent", residency="allowed", provenance="capability_token",
        )
        self.assertEqual(result.decision.decision, "REFUSE")
        self.assertTrue(result.would_block)
        self.assertFalse(result.blocked)
        self.assertEqual(result.enforcement_result, "shadow_not_enforced")
        stats = evaluator.would_block_stats()
        self.assertEqual(stats["would_block"], 1)
        self.assertEqual(stats["by_decision"]["REFUSE"], 1)

    def test_enforce_blocks_non_allow_only(self):
        evaluator = dak.DAKEvaluator(make_pack(), shadow=False)
        denied = evaluator.evaluate_tool_call(
            "blocked_write", {"path": "x"},
            principal_kind="agent", residency="allowed", provenance="capability_token",
        )
        self.assertTrue(denied.blocked)
        allowed = evaluator.evaluate_tool_call(
            "read_file", {"path": "x"},
            principal_kind="agent", residency="allowed", provenance="capability_token",
        )
        self.assertFalse(allowed.blocked)
        self.assertEqual(allowed.enforcement_result, "enforced_allow")
        self.assertEqual(allowed.decision.to_dict()["advisor_status"], "not_used")


class ReceiptHelpers:
    def issue_chain(self, n=3, checkpoint_every=3, now=BASE_NOW):
        issuer = dak.ReceiptIssuer(
            hmac_key=HMAC_KEY, key_id=KEY_ID,
            checkpoint_every=checkpoint_every, ttl_seconds=300,
        )
        evaluator = dak.DAKEvaluator(make_pack(), issuer=issuer)
        for i in range(n):
            evaluator.evaluate_tool_call(
                "read_file", {"path": f"file-{i}.txt", "count": i},
                principal_kind="agent", residency="allowed",
                provenance="capability_token", now=now, nonce=f"nonce-{i}",
            )
        return evaluator, issuer


class TestReceipts(ReceiptHelpers, unittest.TestCase):
    def test_chain_verifies_with_checkpoint_anchor(self):
        _, issuer = self.issue_chain()
        report = dak.verify_receipt_chain(
            issuer.receipts, issuer.checkpoints,
            keys={KEY_ID: HMAC_KEY}, now=BASE_NOW,
        )
        self.assertTrue(report.ok, report.render())
        self.assertEqual(issuer.checkpoints[-1]["seq"], 2)
        first = issuer.receipts[0]
        self.assertEqual(first["prev_hash"], dak.GENESIS_HASH)
        required = {
            "receipt_id", "tenant_id", "seq", "prev_hash", "checkpoint_id",
            "request_digest", "nonce", "issued_at", "expires_at", "policy_digest",
            "monitor_digest", "advisor_status", "decision", "obligations",
            "enforcement_result", "extraction_coverage", "sig", "key_id",
        }
        self.assertTrue(required.issubset(set(first)))
        self.assertEqual(first["advisor_status"], "not_used")

    def test_args_are_redacted_and_digest_recomputes(self):
        _, issuer = self.issue_chain(n=1, checkpoint_every=1)
        receipt = issuer.receipts[0]
        serialized = json.dumps(receipt)
        self.assertNotIn("file-0.txt", serialized)
        self.assertEqual(receipt["args_extract"]["path"]["_type"], "str")
        self.assertIn("_hmac", receipt["args_extract"]["path"])
        good = dak.verify_receipt_chain(
            issuer.receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY},
            now=BASE_NOW,
            args_by_receipt_id={receipt["receipt_id"]: {"path": "file-0.txt", "count": 0}},
        )
        self.assertTrue(good.ok, good.render())
        bad = dak.verify_receipt_chain(
            issuer.receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY},
            now=BASE_NOW,
            args_by_receipt_id={receipt["receipt_id"]: {"path": "file-0.txt", "count": 9}},
        )
        self.assertFalse(bad.ok)
        self.assertFalse(bad.check("redacted args digest")["passed"])

    def test_tampered_receipt_rejected(self):
        _, issuer = self.issue_chain()
        receipts = copy.deepcopy(issuer.receipts)
        receipts[1]["decision"] = "REFUSE"
        report = dak.verify_receipt_chain(
            receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.check("receipt hashes")["passed"])

    def test_one_byte_serialized_tamper_rejected(self):
        _, issuer = self.issue_chain()
        text = json.dumps(issuer.receipts[1])
        marker = '"hash": "'
        idx = text.index(marker) + len(marker)
        flipped = "0" if text[idx] != "0" else "1"
        tampered = json.loads(text[:idx] + flipped + text[idx + 1:])
        receipts = [issuer.receipts[0], tampered, issuer.receipts[2]]
        report = dak.verify_receipt_chain(
            receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(report.ok)

    def test_truncation_and_missing_anchor_rejected(self):
        _, issuer = self.issue_chain()
        truncated = dak.verify_receipt_chain(
            issuer.receipts[:-1], issuer.checkpoints,
            keys={KEY_ID: HMAC_KEY}, now=BASE_NOW,
        )
        self.assertFalse(truncated.ok)
        self.assertFalse(truncated.check("checkpoint anchors")["passed"])
        unanchored = dak.verify_receipt_chain(
            issuer.receipts, (), keys={KEY_ID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(unanchored.ok)
        self.assertFalse(unanchored.check("checkpoint anchors")["passed"])

    def test_middle_drop_rejected(self):
        _, issuer = self.issue_chain()
        receipts = [issuer.receipts[0], issuer.receipts[2]]
        report = dak.verify_receipt_chain(
            receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.check("chain sequence")["passed"])

    def test_replay_nonce_rejected_by_issuer_and_verifier(self):
        _, issuer = self.issue_chain(n=2, checkpoint_every=2)
        evaluator = dak.DAKEvaluator(make_pack(), issuer=issuer)
        with self.assertRaises(dak.ReplayNonceError):
            evaluator.evaluate_tool_call(
                "read_file", {"path": "again.txt"},
                principal_kind="agent", residency="allowed",
                provenance="capability_token", now=BASE_NOW, nonce="nonce-0",
            )
        # Forge a correctly signed duplicate-nonce receipt: verifier must
        # still reject on replay grounds specifically.
        receipts = copy.deepcopy(issuer.receipts)
        body = {k: v for k, v in receipts[1].items() if k not in ("sig", "hash")}
        body["nonce"] = receipts[0]["nonce"]
        receipts[1]["nonce"] = body["nonce"]
        receipts[1]["hash"] = dak.body_hash(body)
        receipts[1]["sig"] = dak.sign_body(body, Signer(HMAC_KEY))
        report = dak.verify_receipt_chain(
            receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY}, now=BASE_NOW
        )
        self.assertFalse(report.ok)
        self.assertFalse(report.check("nonce uniqueness (replay)")["passed"])

    def test_expired_receipt_and_wrong_policy_and_unknown_key_rejected(self):
        _, issuer = self.issue_chain()
        expired = dak.verify_receipt_chain(
            issuer.receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY},
            now=BASE_NOW + 10_000,
        )
        self.assertFalse(expired.check("receipt expiry")["passed"])
        wrong_policy = dak.verify_receipt_chain(
            issuer.receipts, issuer.checkpoints, keys={KEY_ID: HMAC_KEY},
            now=BASE_NOW, expected_policy_digest="00" * 32,
        )
        self.assertFalse(wrong_policy.check("policy digest")["passed"])
        unknown_key = dak.verify_receipt_chain(
            issuer.receipts, issuer.checkpoints, keys={"other-kid": HMAC_KEY},
            now=BASE_NOW,
        )
        self.assertFalse(unknown_key.check("receipt signatures")["passed"])

    def test_time_based_checkpoint(self):
        issuer = dak.ReceiptIssuer(
            hmac_key=HMAC_KEY, key_id=KEY_ID,
            checkpoint_every=1000, checkpoint_interval_seconds=60, ttl_seconds=3600,
        )
        evaluator = dak.DAKEvaluator(make_pack(), issuer=issuer)
        for i, now in enumerate([BASE_NOW, BASE_NOW + 120]):
            evaluator.evaluate_tool_call(
                "read_file", {"path": f"f{i}"},
                principal_kind="agent", residency="allowed",
                provenance="capability_token", now=now, nonce=f"t-{i}",
            )
        self.assertTrue(issuer.checkpoints)
        self.assertEqual(issuer.checkpoints[-1]["seq"], 1)


# ---------------------------------------------------------------------------
# HTTP hook + V-00 (transport scope)
# ---------------------------------------------------------------------------

MANIFEST_KEY = b"dak-http-test-manifest-key-0000"
TOKEN = "dak-http-test-bearer"


def _http_manifest():
    manifest = Manifest(
        node="dak-http-node",
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="dak-http-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            }
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(MANIFEST_KEY))
    return manifest


def _resolver(message, consumer, decision):
    return {
        "principal_kind": "agent",
        "approval": "missing",
        "residency": "allowed",
        "provenance": "capability_token",
        "args_schema_valid": "yes",
    }


class TestHttpHook(unittest.TestCase):
    def setUp(self):
        self.gateway = LokahiMCPGateway(
            _http_manifest(), Signer(MANIFEST_KEY),
            approvers={}, approval_store=ApprovalStore(),
        )

    @staticmethod
    def _free_port():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _serve(self, **handler_kwargs):
        handler = make_handler(self.gateway, bearer_tokens=[TOKEN], **handler_kwargs)
        port = self._free_port()
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        return server, thread, port

    @staticmethod
    def _stop(server, thread):
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    def _call(self, port, payload, *, accept=None, path="/mcp"):
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"}
        if accept:
            headers["Accept"] = accept
        request = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=json.dumps(payload).encode("utf-8"), headers=headers, method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, response.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    @staticmethod
    def _tools_call():
        return {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "read_meter", "arguments": {"meter_id": "M-1"}},
        }

    def _pack(self, **overrides):
        data = pack_data()
        data["tool_class_map"] = {"read_meter": "read"}
        data.update(overrides)
        return dak.PolicyPack.from_dict(data)

    def test_shadow_hook_logs_would_block_and_changes_nothing(self):
        pack = self._pack(deny_tools=["read_meter"])
        evaluator = dak.DAKEvaluator(pack)  # shadow by default
        server, thread, port = self._serve(dak_evaluator=evaluator, dak_fact_resolver=_resolver)
        try:
            status, text = self._call(port, self._tools_call())
            self.assertEqual(status, 200)
            self.assertIn("LOKAHI_COMPLIANT", text)
            self.assertTrue(evaluator.log[-1]["would_block"])
            self.assertEqual(evaluator.log[-1]["decision_detail"]["decision"], "REFUSE")
        finally:
            self._stop(server, thread)

    def test_enforce_hook_blocks_despite_gateway_allow_v00(self):
        pack = self._pack(deny_tools=["read_meter"])
        evaluator = dak.DAKEvaluator(pack, shadow=False)
        server, thread, port = self._serve(dak_evaluator=evaluator, dak_fact_resolver=_resolver)
        try:
            status, text = self._call(port, self._tools_call())
            self.assertEqual(status, 200)
            body = json.loads(text)
            self.assertTrue(body["result"]["isError"])
            self.assertIn("dak_refuse:tool_on_pack_deny_list", body["result"]["content"][0]["text"])
            self.assertNotIn("LOKAHI_COMPLIANT", text)
            # SSE envelope carries the same refusal, not a compliant stream.
            _, sse_text = self._call(port, self._tools_call(), accept="text/event-stream")
            self.assertIn("dak_refuse:tool_on_pack_deny_list", sse_text)
            # Bypass-shaped alternates do not execute the tool either:
            # batch is refused wholesale, unknown paths are 404.
            status, _ = self._call(port, [self._tools_call()])
            self.assertEqual(status, 400)
            status, _ = self._call(port, self._tools_call(), path="/not-mcp")
            self.assertEqual(status, 404)
        finally:
            self._stop(server, thread)

    def test_enforce_unknown_tool_class_denies_by_default(self):
        evaluator = dak.DAKEvaluator(self._pack(tool_class_map={}), shadow=False)
        server, thread, port = self._serve(dak_evaluator=evaluator, dak_fact_resolver=_resolver)
        try:
            _, text = self._call(port, self._tools_call())
            body = json.loads(text)
            self.assertTrue(body["result"]["isError"])
            self.assertIn("unknown_fact:tool_class", body["result"]["content"][0]["text"])
        finally:
            self._stop(server, thread)

    def test_enforce_allows_when_kernel_allows_and_off_is_unchanged(self):
        evaluator = dak.DAKEvaluator(self._pack(deny_tools=[]), shadow=False)
        server, thread, port = self._serve(dak_evaluator=evaluator, dak_fact_resolver=_resolver)
        try:
            _, text = self._call(port, self._tools_call())
            self.assertIn("LOKAHI_COMPLIANT", text)
        finally:
            self._stop(server, thread)
        # Default (no DAK configuration): identical compliant behaviour, and a
        # pack configured through make_handler kwargs defaults to shadow.
        server, thread, port = self._serve()
        try:
            _, text = self._call(port, self._tools_call())
            self.assertIn("LOKAHI_COMPLIANT", text)
        finally:
            self._stop(server, thread)
        server, thread, port = self._serve(
            dak_pack=self._pack(deny_tools=["read_meter"]), dak_fact_resolver=_resolver
        )
        try:
            _, text = self._call(port, self._tools_call())
            self.assertIn("LOKAHI_COMPLIANT", text)  # shadow default: log-only
        finally:
            self._stop(server, thread)


if __name__ == "__main__":
    unittest.main()
