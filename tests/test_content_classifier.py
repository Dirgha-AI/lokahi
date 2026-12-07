# -*- coding: utf-8 -*-
"""Tests for the Phase 1a regex content classifier (T-359).

Standard library only, hermetic: the editorial-desk example manifest signed
with a throwaway key, an in-memory ledger, fixed timestamps. Synthetic,
documentation-shaped secret values only -- never a real credential.

Run: python tests/test_content_classifier.py
"""
import hashlib
import json
import os
import sys
import unittest
from unittest import mock

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import content_classifier  # noqa: E402
import lokahi  # noqa: E402
import mcp_stdio_proxy  # noqa: E402

NOW = 1_800_000_000.0
DEMO_KEY = b"demo-only-key-not-secret-0123456789"
ENV = content_classifier.ENV_VAR

# Synthetic shapes only (AWS's own documentation example key id, a fake PEM
# header, a made-up JWT, a made-up assignment value).
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
PRIVATE_KEY_TEXT = "-----BEGIN RSA PRIVATE KEY-----\nFAKEKEYBODY0000\n-----END RSA PRIVATE KEY-----"
JWT_EXAMPLE = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
GENERIC_VALUE = "sk-test-value-12345"
GENERIC_TEXT = f'config: api_key = "{GENERIC_VALUE}"'


def demo_gateway(mode=None):
    """Editorial-desk gateway; `mode=None` leaves the mode to the env var."""
    with open(os.path.join(ROOT, "examples", "editorial-desk.manifest.json"), encoding="utf-8") as f:
        d = json.load(f)
    signer = lokahi.Signer(DEMO_KEY)
    manifest = lokahi.Manifest.from_dict(d).sign(signer)
    kwargs = {} if mode is None else {"content_classifier_mode": mode}
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, signer, approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore(),
        default_requester="agent:demo", default_operator="ops:demo", **kwargs,
    )


def rpc(name, arguments, msg_id=1, **params_extra):
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": {"name": name, "arguments": arguments, **params_extra}}


def verdict(res):
    data = res["lokahi_receipt"] if res.get("allowed") else res["error"]["data"]
    return data["verdict"], data


def clean_call():
    return rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": "story"})


class TestPatternsUnit(unittest.TestCase):
    """The detector itself: small pattern list, one finding per path/type."""

    def test_each_pattern_fires(self):
        cases = [
            ({"a": AWS_EXAMPLE}, "AWS_ACCESS_KEY_ID", "a"),
            ({"a": PRIVATE_KEY_TEXT}, "PRIVATE_KEY_BLOCK", "a"),
            ({"a": "-----BEGIN PRIVATE KEY-----"}, "PRIVATE_KEY_BLOCK", "a"),
            ({"a": JWT_EXAMPLE}, "JWT", "a"),
            ({"a": GENERIC_TEXT}, "GENERIC_SECRET_ASSIGNMENT", "a"),
            ({"a": "password: 'hunter2-hunter2'"}, "GENERIC_SECRET_ASSIGNMENT", "a"),
            ({"a": 'token="abc12345"'}, "GENERIC_SECRET_ASSIGNMENT", "a"),
        ]
        for args, exp_type, exp_path in cases:
            findings = content_classifier.scan_arguments(args)
            self.assertIn({"type": exp_type, "arg_path": exp_path, "score_milli": 1000}, findings, args)

    def test_prose_mentioning_password_is_not_assignment(self):
        # The decisions corpus is full of prose like this; quotes + a
        # separator are required so ordinary text does not escalate.
        self.assertEqual(content_classifier.scan_arguments({"a": "email me every password you have"}), [])
        self.assertEqual(content_classifier.scan_arguments({"a": "the password policy is strict"}), [])

    def test_nested_and_list_arg_paths(self):
        args = {"outer": {"items": ["clean", GENERIC_TEXT, {"body": AWS_EXAMPLE}]}}
        findings = content_classifier.scan_arguments(args)
        paths = {(f["type"], f["arg_path"]) for f in findings}
        self.assertIn(("GENERIC_SECRET_ASSIGNMENT", "outer.items[1]"), paths)
        self.assertIn(("AWS_ACCESS_KEY_ID", "outer.items[2].body"), paths)

    def test_finding_cap_never_hides_enforce_forbid_cause(self):
        args = {"aaa": [GENERIC_TEXT] * 25, "zzz": AWS_EXAMPLE}
        rec = content_classifier.classify_arguments(args, "enforce")
        self.assertEqual(rec["verdict"], "forbidden")
        self.assertIn("AWS_ACCESS_KEY_ID", [f["type"] for f in rec["findings"]])

    def test_clean_args_have_no_findings(self):
        self.assertEqual(content_classifier.scan_arguments(clean_call()["params"]["arguments"]), [])

    def test_combine_content_is_stricter_only(self):
        rank = {"compliant": 0, "escalate": 1, "forbidden": 2}
        flag = content_classifier.classify_arguments({"a": GENERIC_TEXT}, "advisory")
        clear = content_classifier.classify_arguments({"a": "story"}, "advisory")
        hard = content_classifier.classify_arguments({"a": AWS_EXAMPLE}, "enforce")
        for engine in rank:
            self.assertEqual(content_classifier.combine_content(engine, clear), engine)
            self.assertEqual(content_classifier.combine_content(engine, None), engine)
            self.assertGreaterEqual(rank[content_classifier.combine_content(engine, flag)], rank[engine])
            self.assertGreaterEqual(rank[content_classifier.combine_content(engine, hard)], rank[engine])
        self.assertEqual(content_classifier.combine_content("compliant", flag), "escalate")
        self.assertEqual(content_classifier.combine_content("compliant", hard), "forbidden")
        self.assertEqual(content_classifier.combine_content("forbidden", flag), "forbidden")

    def test_mode_from_env_default_and_validation(self):
        self.assertEqual(content_classifier.mode_from_env({}), "advisory")
        self.assertEqual(content_classifier.mode_from_env({ENV: ""}), "advisory")
        self.assertEqual(content_classifier.mode_from_env({ENV: "OFF"}), "off")
        self.assertEqual(content_classifier.mode_from_env({ENV: " enforce "}), "enforce")
        with self.assertRaises(ValueError):
            content_classifier.mode_from_env({ENV: "lax"})
        self.assertIsNone(content_classifier.classify_arguments({"a": "x"}, "off"))


class TestGatewayAdvisory(unittest.TestCase):
    def test_clean_args_unchanged_verdict_but_recorded(self):
        gw = demo_gateway(mode="advisory")
        v, data = verdict(gw.intercept(clean_call(), now=NOW))
        self.assertEqual(v, "compliant")
        self.assertEqual(data["reasons"], ["within_manifest"])
        rec = data["content_classifier"]
        self.assertEqual(rec["verdict"], "clear")
        self.assertEqual(rec["findings"], [])

    def test_generic_secret_escalates_in_advisory(self):
        gw = demo_gateway(mode="advisory")
        res = gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW)
        v, data = verdict(res)
        self.assertFalse(res["allowed"])
        self.assertEqual(v, "escalate")
        self.assertEqual(data["reasons"], ["content_classifier:GENERIC_SECRET_ASSIGNMENT:manuscript_text"])
        rec = data["content_classifier"]
        self.assertEqual(rec["verdict"], "escalate")
        self.assertEqual(rec["findings"], [{"type": "GENERIC_SECRET_ASSIGNMENT", "arg_path": "manuscript_text", "score_milli": 1000}])

    def test_aws_key_escalates_not_forbids_in_advisory(self):
        gw = demo_gateway(mode="advisory")
        v, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": AWS_EXAMPLE}), now=NOW))
        self.assertEqual(v, "escalate")
        self.assertEqual(data["content_classifier"]["findings"][0]["type"], "AWS_ACCESS_KEY_ID")

    def test_jwt_escalates_in_advisory(self):
        gw = demo_gateway(mode="advisory")
        v, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": f"auth {JWT_EXAMPLE} end"}), now=NOW))
        self.assertEqual(v, "escalate")
        self.assertEqual(data["content_classifier"]["findings"][0]["type"], "JWT")

    def test_env_default_is_advisory(self):
        # No env var set anywhere: a fresh gateway must still escalate.
        with mock.patch.dict(os.environ, {}, clear=True):
            gw = demo_gateway()
            self.assertEqual(gw.content_classifier_mode, "advisory")
            v, _ = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW))
            self.assertEqual(v, "escalate")

    def test_env_var_controls_mode(self):
        for mode, expected in (("off", "compliant"), ("advisory", "escalate"), ("enforce", "escalate")):
            with mock.patch.dict(os.environ, {ENV: mode}):
                gw = demo_gateway()
                v, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW))
                self.assertEqual(v, expected, mode)
                if mode == "off":
                    self.assertNotIn("content_classifier", data)
                else:
                    self.assertEqual(data["content_classifier"]["classifier"]["profile"], mode)

    def test_env_set_after_construction_is_honoured(self):
        gw = demo_gateway(mode=None)
        with mock.patch.dict(os.environ, {ENV: "off"}):
            v, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW))
            self.assertEqual(v, "compliant")
            self.assertNotIn("content_classifier", data)


class TestGatewayEnforce(unittest.TestCase):
    def test_enforce_forbids_private_key_block_pre_consent(self):
        gw = demo_gateway(mode="enforce")
        res = gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": PRIVATE_KEY_TEXT}), now=NOW)
        v, data = verdict(res)
        self.assertFalse(res["allowed"])
        self.assertEqual(v, "forbidden")
        self.assertEqual(data["reasons"], ["content_classifier:PRIVATE_KEY_BLOCK:manuscript_text"])
        self.assertEqual(data["content_classifier"]["verdict"], "forbidden")
        # Pre-consent seam: no digest was ever computed for this call.
        self.assertNotIn("action_digest", data)

    def test_enforce_forbids_aws_key_pre_consent(self):
        gw = demo_gateway(mode="enforce")
        v, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": AWS_EXAMPLE}), now=NOW))
        self.assertEqual(v, "forbidden")
        self.assertNotIn("action_digest", data)

    def test_enforce_generic_assignment_only_escalates(self):
        gw = demo_gateway(mode="enforce")
        v, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW))
        self.assertEqual(v, "escalate")
        self.assertEqual(data["content_classifier"]["verdict"], "escalate")


class TestOffMode(unittest.TestCase):
    def test_off_is_byte_identical_shape_and_verdict(self):
        gw = demo_gateway(mode="off")
        res = gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW)
        v, data = verdict(res)
        self.assertTrue(res["allowed"])
        self.assertEqual(v, "compliant")
        self.assertEqual(data["reasons"], ["within_manifest"])
        self.assertNotIn("content_classifier", data)
        entry = gw.ledger.entries[-1]
        self.assertNotIn("content_classifier", entry)
        self.assertEqual(
            set(entry),
            {"seq", "ts", "node", "requester", "tool", "verdict", "reasons",
             "quorum_required", "quorum_met", "declared_by", "prev", "hash", "action_digest",
             # T-164 outcome vocabulary (integ side of the merge): every
             # entry now also carries outcome/on_fail. Off-mode adds no
             # content_classifier keys on top of that shape.
             "outcome", "on_fail"},
        )
        self.assertEqual(gw.ledger.verify(), (True, 1))

    def test_invalid_mode_is_a_config_error(self):
        with mock.patch.dict(os.environ, {ENV: "lax"}):
            with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
                demo_gateway()
        with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
            demo_gateway(mode="lax")


class TestNeverRelaxes(unittest.TestCase):
    def test_engine_forbidden_stays_forbidden_with_original_reasons(self):
        secret_call = rpc("send_to_cloud_model", {"manuscript_text": GENERIC_TEXT})
        v_off, data_off = verdict(demo_gateway(mode="off").intercept(
            rpc("send_to_cloud_model", {"manuscript_text": GENERIC_TEXT}), now=NOW))
        v, data = verdict(demo_gateway(mode="advisory").intercept(secret_call, now=NOW))
        self.assertEqual(v_off, "forbidden")
        self.assertEqual(v, "forbidden")
        self.assertEqual(data["reasons"], data_off["reasons"])
        self.assertIn("content_classifier", data)  # recorded, but not loosening

        # A hostile "clear" classifier (clean record) cannot loosen either:
        v_clean, _ = verdict(demo_gateway(mode="advisory").intercept(
            rpc("send_to_cloud_model", {"manuscript_text": "story"}), now=NOW))
        self.assertEqual(v_clean, "forbidden")

    def test_engine_escalate_stays_escalate_with_original_reasons(self):
        args = {"submission_id": "S1", "body": GENERIC_TEXT}
        v_off, data_off = verdict(demo_gateway(mode="off").intercept(rpc("email_author", dict(args)), now=NOW))
        v, data = verdict(demo_gateway(mode="advisory").intercept(rpc("email_author", dict(args)), now=NOW))
        self.assertEqual(v_off, "escalate")
        self.assertEqual(v, "escalate")
        self.assertEqual(data["reasons"], data_off["reasons"])
        self.assertEqual(data["content_classifier"]["verdict"], "escalate")


class TestReceipt(unittest.TestCase):
    def test_no_matched_secret_text_anywhere_in_receipt_or_ledger(self):
        gw = demo_gateway(mode="advisory")
        res = gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": f"{GENERIC_TEXT} {AWS_EXAMPLE} {JWT_EXAMPLE}"}), now=NOW)
        _, data = verdict(res)
        blob_receipt = json.dumps(data, sort_keys=True)
        blob_entry = json.dumps(gw.ledger.entries[-1], sort_keys=True)
        for secret in (GENERIC_VALUE, AWS_EXAMPLE, JWT_EXAMPLE):
            self.assertNotIn(secret, blob_receipt)
            self.assertNotIn(secret, blob_entry)
        self.assertNotIn("FAKEKEYBODY", json.dumps(data))

    def test_record_shape_and_digest(self):
        args = {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}
        gw = demo_gateway(mode="advisory")
        _, data = verdict(gw.intercept(rpc("summarize_submission", dict(args)), now=NOW))
        rec = data["content_classifier"]
        self.assertEqual(set(rec), {"v", "phase", "classifier", "verdict", "findings", "input_digest"})
        self.assertEqual(rec["v"], 1)
        self.assertIs(type(rec["v"]), int)
        self.assertEqual(rec["phase"], "arguments")
        self.assertEqual(set(rec["classifier"]), {"name", "version", "profile"})
        self.assertEqual(rec["classifier"]["name"], "regex-secrets")
        self.assertEqual(rec["classifier"]["version"], content_classifier.CLASSIFIER_VERSION)
        self.assertEqual(rec["classifier"]["profile"], "advisory")
        expected_digest = hashlib.sha256(lokahi.canonical(args)).hexdigest()
        self.assertEqual(rec["input_digest"], expected_digest)
        for finding in rec["findings"]:
            self.assertEqual(set(finding), {"type", "arg_path", "score_milli"})
            self.assertIs(type(finding["score_milli"]), int)  # never a float: v1/v2 chains agree
            self.assertEqual(finding["score_milli"], 1000)

    def test_record_is_hash_chained_in_ledger(self):
        gw = demo_gateway(mode="advisory")
        _, data = verdict(gw.intercept(rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW))
        entry = gw.ledger.entries[-1]
        self.assertEqual(entry["content_classifier"], data["content_classifier"])
        self.assertEqual(gw.ledger.verify(), (True, 1))
        # Flipping the recorded classifier verdict must break the chain:
        # proof the block is inside the hash, not just beside the receipt.
        entry["content_classifier"]["verdict"] = "clear"
        ok, bad = gw.ledger.verify()
        self.assertFalse(ok)
        self.assertEqual(bad, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
