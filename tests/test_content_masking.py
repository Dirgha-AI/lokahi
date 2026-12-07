# -*- coding: utf-8 -*-
"""Tests for Phase 1b opt-in argument masking (T-359).

Standard library only, hermetic: the editorial-desk example manifest signed
with a throwaway key, an in-memory ledger, fixed timestamps. Synthetic,
documentation-shaped secret values only -- never a real credential.

Run: python tests/test_content_masking.py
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
MASK_ENV = content_classifier.MASK_ENV_VAR

# Synthetic shapes only (same fixtures as test_content_classifier.py).
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
PRIVATE_KEY_TEXT = "-----BEGIN RSA PRIVATE KEY-----\nFAKEKEYBODY0000\n-----END RSA PRIVATE KEY-----"
JWT_EXAMPLE = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
GENERIC_VALUE = "sk-test-value-12345"
GENERIC_TEXT = f'config: api_key = "{GENERIC_VALUE}"'


def demo_gateway(mode=None, mask=None):
    """Editorial-desk gateway; None leaves the setting to the env var."""
    with open(os.path.join(ROOT, "examples", "editorial-desk.manifest.json"), encoding="utf-8") as f:
        d = json.load(f)
    signer = lokahi.Signer(DEMO_KEY)
    manifest = lokahi.Manifest.from_dict(d).sign(signer)
    kwargs = {}
    if mode is not None:
        kwargs["content_classifier_mode"] = mode
    if mask is not None:
        kwargs["content_classifier_mask"] = mask
    return mcp_stdio_proxy.LokahiMCPGateway(
        manifest, signer, approvers={}, approval_store=mcp_stdio_proxy.ApprovalStore(),
        default_requester="agent:demo", default_operator="ops:demo", **kwargs,
    )


def rpc(name, arguments, msg_id=1, **params_extra):
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": {"name": name, "arguments": arguments, **params_extra}}


def verdict(res):
    data = res["lokahi_receipt"] if res.get("allowed") else res["error"]["data"]
    return data["verdict"], data


def expected_digest(gw, arguments):
    """Recompute the gateway digest for summarize_submission over `arguments`."""
    action = lokahi.Action(
        requester="agent:demo",
        tool="summarize_submission",
        features=["manuscript_text", "submission_id"],
        jurisdiction="IN-DL",
        requester_operator="ops:demo",
        purpose="mcp:summarize_submission",
        reversible=True,
    )
    nonce = mcp_stdio_proxy.call_nonce("summarize_submission", arguments)
    return lokahi.compute_action_digest(gw.manifest, action, nonce)


def masked_text(text):
    return text.replace(JWT_EXAMPLE, "[REDACTED:JWT]")


class TestMaskArgumentsUnit(unittest.TestCase):
    """The pure masker: same regexes, spans only, input untouched."""

    def test_mask_replaces_spans_nested_lists_and_multiple_per_string(self):
        args = {
            "outer": {
                "items": [
                    "clean",
                    f"aws {AWS_EXAMPLE} and again {AWS_EXAMPLE} end",
                    {"body": f"token {JWT_EXAMPLE} tail", "n": 7, "flag": True, "none": None},
                ]
            },
            "pem": PRIVATE_KEY_TEXT,
        }
        findings = content_classifier.scan_arguments(args)
        masked, record = content_classifier.mask_arguments(args, findings)
        self.assertEqual(
            masked["outer"]["items"][1],
            "aws [REDACTED:AWS_ACCESS_KEY_ID] and again [REDACTED:AWS_ACCESS_KEY_ID] end",
        )
        self.assertEqual(masked["outer"]["items"][2]["body"], "token [REDACTED:JWT] tail")
        self.assertEqual(masked["outer"]["items"][2]["n"], 7)
        self.assertIs(masked["outer"]["items"][2]["flag"], True)
        self.assertIsNone(masked["outer"]["items"][2]["none"])
        # Span-only: the PEM header is replaced, the body/END lines the
        # pattern never matched are left exactly as they were.
        self.assertEqual(
            masked["pem"],
            "[REDACTED:PRIVATE_KEY_BLOCK]\nFAKEKEYBODY0000\n-----END RSA PRIVATE KEY-----",
        )
        self.assertEqual(
            record,
            [
                {"type": "AWS_ACCESS_KEY_ID", "arg_path": "outer.items[1]"},
                {"type": "JWT", "arg_path": "outer.items[2].body"},
                {"type": "PRIVATE_KEY_BLOCK", "arg_path": "pem"},
            ],
        )

    def test_masked_output_rescans_clean_for_masked_types(self):
        args = {"a": AWS_EXAMPLE, "b": f"x {JWT_EXAMPLE} y", "c": PRIVATE_KEY_TEXT}
        masked, record = content_classifier.mask_arguments(
            args, content_classifier.scan_arguments(args)
        )
        self.assertEqual(len(record), 3)
        remaining = {f["type"] for f in content_classifier.scan_arguments(masked)}
        self.assertFalse(remaining & content_classifier.MASKABLE_TYPES, remaining)

    def test_masking_uses_the_scanner_regex_table(self):
        # Single source of truth, pinned by identity (not a retyped copy).
        for ftype in content_classifier.MASKABLE_TYPES:
            self.assertIs(
                content_classifier._PATTERN_BY_NAME[ftype],
                next(p.regex for p in content_classifier.PATTERNS if p.name == ftype),
            )
        self.assertTrue(content_classifier.MASKABLE_TYPES <= {p.name for p in content_classifier.PATTERNS})

    def test_generic_assignment_is_not_masked(self):
        args = {"a": GENERIC_TEXT}
        masked, record = content_classifier.mask_arguments(
            args, content_classifier.scan_arguments(args)
        )
        self.assertEqual(masked, args)
        self.assertEqual(record, [])
        # ...and it is still there to be found on a rescan (it escalates
        # through verdict composition; it is simply never rewritten).
        self.assertIn(
            "GENERIC_SECRET_ASSIGNMENT",
            [f["type"] for f in content_classifier.scan_arguments(masked)],
        )

    def test_input_is_never_mutated_and_result_is_a_copy(self):
        args = {"outer": {"items": [AWS_EXAMPLE, {"body": JWT_EXAMPLE}]}}
        snapshot = json.loads(json.dumps(args))
        masked, _ = content_classifier.mask_arguments(
            args, content_classifier.scan_arguments(args)
        )
        self.assertEqual(args, snapshot)
        self.assertIsNot(masked, args)
        self.assertIsNot(masked["outer"], args["outer"])
        self.assertIsNot(masked["outer"]["items"], args["outer"]["items"])
        # Mutating the masked copy must not reach the caller's structure.
        masked["outer"]["items"].append("mutated")
        masked["outer"]["items"][1]["body"] = "mutated"
        self.assertEqual(args, snapshot)

    def test_mask_cap_mirrors_the_scanner_record_cap(self):
        args = {f"k{i:02d}": AWS_EXAMPLE for i in range(25)}
        findings = content_classifier.scan_arguments(args)
        self.assertEqual(len(findings), 25)
        masked, record = content_classifier.mask_arguments(args, findings)
        self.assertEqual(len(record), content_classifier.MAX_FINDINGS)
        still = [p for p, v in masked.items() if v == AWS_EXAMPLE]
        self.assertEqual(len(still), 25 - content_classifier.MAX_FINDINGS)

    def test_mask_env_helpers_exact_spellings(self):
        self.assertFalse(content_classifier.mask_from_env({}))
        self.assertFalse(content_classifier.mask_from_env({MASK_ENV: ""}))
        self.assertFalse(content_classifier.mask_from_env({MASK_ENV: "  "}))
        for on in ("on", "1", "true", "ON", " True "):
            self.assertTrue(content_classifier.mask_from_env({MASK_ENV: on}), on)
        for off in ("off", "0", "false", "OFF"):
            self.assertFalse(content_classifier.mask_from_env({MASK_ENV: off}), off)
        for bad in ("yes", "enable", "2", "y"):
            with self.assertRaises(ValueError, msg=bad):
                content_classifier.mask_from_env({MASK_ENV: bad})
        self.assertTrue(content_classifier.normalize_mask(True))
        self.assertFalse(content_classifier.normalize_mask(False))
        self.assertTrue(content_classifier.normalize_mask("on"))
        with self.assertRaises(ValueError):
            content_classifier.normalize_mask(1)
        with self.assertRaises(ValueError):
            content_classifier.normalize_mask("bogus")


class TestGatewayMasking(unittest.TestCase):
    def test_dispatch_receives_masked_args_and_digest_binds_masked_bytes(self):
        gw = demo_gateway(mode="enforce", mask=True)
        original_text = f"auth {JWT_EXAMPLE} end"
        msg = rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": original_text})
        res = gw.intercept(msg, now=NOW)
        v, data = verdict(res)
        self.assertTrue(res["allowed"], res)
        self.assertEqual(v, "compliant")
        # Dispatch: the forwarded request carries masked bytes...
        forwarded_args = res["forwarded_request"]["params"]["arguments"]
        self.assertEqual(forwarded_args["manuscript_text"], masked_text(original_text))
        # ...while the caller's message was never mutated.
        self.assertEqual(msg["params"]["arguments"]["manuscript_text"], original_text)
        # Digest/consent bind the masked copy; input_digest binds the scan.
        gw_args_masked = {"submission_id": "S1", "manuscript_text": masked_text(original_text)}
        self.assertEqual(data["action_digest"], expected_digest(gw, gw_args_masked))
        self.assertNotEqual(
            data["action_digest"],
            expected_digest(gw, {"submission_id": "S1", "manuscript_text": original_text}),
        )
        rec = data["content_classifier"]
        self.assertEqual(rec["findings"], [{"type": "JWT", "arg_path": "manuscript_text", "score_milli": 1000}])
        self.assertEqual(rec["masked"], [{"type": "JWT", "arg_path": "manuscript_text"}])
        self.assertEqual(
            rec["input_digest"],
            hashlib.sha256(lokahi.canonical({"submission_id": "S1", "manuscript_text": original_text})).hexdigest(),
        )
        # The masked evidence is inside the hash chain, not beside it.
        self.assertEqual(gw.ledger.entries[-1]["content_classifier"], rec)
        self.assertEqual(gw.ledger.verify(), (True, 1))

    def test_forbidden_findings_are_never_rescued_by_masking(self):
        for secret, ftype in ((AWS_EXAMPLE, "AWS_ACCESS_KEY_ID"), (PRIVATE_KEY_TEXT, "PRIVATE_KEY_BLOCK")):
            gw = demo_gateway(mode="enforce", mask=True)
            res = gw.intercept(
                rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": secret}), now=NOW
            )
            v, data = verdict(res)
            self.assertFalse(res["allowed"])
            self.assertEqual(v, "forbidden", ftype)
            self.assertEqual(data["reasons"], [f"content_classifier:{ftype}:manuscript_text"])
            self.assertNotIn("action_digest", data)
            self.assertNotIn("masked", data["content_classifier"])

    def test_generic_assignment_still_escalates_and_digest_covers_original(self):
        gw = demo_gateway(mode="enforce", mask=True)
        res = gw.intercept(
            rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}), now=NOW
        )
        v, data = verdict(res)
        self.assertFalse(res["allowed"])
        self.assertEqual(v, "escalate")
        self.assertNotIn("masked", data["content_classifier"])
        self.assertEqual(
            data["action_digest"],
            expected_digest(gw, {"submission_id": "S1", "manuscript_text": GENERIC_TEXT}),
        )

    def test_unmasked_generic_alongside_masked_jwt_still_escalates(self):
        gw = demo_gateway(mode="enforce", mask=True)
        original_text = f"{GENERIC_TEXT} then {JWT_EXAMPLE}"
        res = gw.intercept(
            rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": original_text}), now=NOW
        )
        v, data = verdict(res)
        self.assertFalse(res["allowed"])
        self.assertEqual(v, "escalate")
        self.assertEqual(data["reasons"], ["content_classifier:GENERIC_SECRET_ASSIGNMENT:manuscript_text"])
        rec = data["content_classifier"]
        self.assertEqual(rec["masked"], [{"type": "JWT", "arg_path": "manuscript_text"}])
        self.assertEqual(
            data["action_digest"],
            expected_digest(gw, {"submission_id": "S1", "manuscript_text": masked_text(original_text)}),
        )

    def test_advisory_mode_never_masks_even_with_toggle_on(self):
        for gw in (demo_gateway(mode="advisory", mask=True),):
            res = gw.intercept(
                rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}), now=NOW
            )
            v, data = verdict(res)
            self.assertFalse(res["allowed"])
            self.assertEqual(v, "escalate")
            self.assertNotIn("masked", data["content_classifier"])
            self.assertEqual(
                data["action_digest"],
                expected_digest(gw, {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}),
            )

    def test_mask_off_or_unset_leaves_enforce_byte_identical(self):
        # Unset (env-driven, cleared environment): no masking, JWT escalates.
        with mock.patch.dict(os.environ, {}, clear=True):
            gw = demo_gateway(mode="enforce")
            self.assertFalse(gw.content_classifier_mask)
            res = gw.intercept(
                rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}), now=NOW
            )
            v, data = verdict(res)
            self.assertEqual(v, "escalate")
            self.assertNotIn("masked", data["content_classifier"])
            self.assertEqual(
                data["action_digest"],
                expected_digest(gw, {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}),
            )
        # Explicit off spellings behave the same.
        for off in ("off", "0", "false"):
            with mock.patch.dict(os.environ, {MASK_ENV: off}):
                gw = demo_gateway(mode="enforce")
                self.assertFalse(gw.content_classifier_mask, off)

    def test_mask_env_on_spellings_enable_masking(self):
        for on in ("on", "1", "true"):
            with mock.patch.dict(os.environ, {MASK_ENV: on}):
                gw = demo_gateway(mode="enforce")
                res = gw.intercept(
                    rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}), now=NOW
                )
                v, data = verdict(res)
                self.assertTrue(res["allowed"], (on, res))
                self.assertEqual(v, "compliant", on)
                self.assertEqual(
                    res["forwarded_request"]["params"]["arguments"]["manuscript_text"],
                    "[REDACTED:JWT]",
                    on,
                )

    def test_mask_env_set_after_construction_is_honoured(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            gw = demo_gateway(mode="enforce")
        with mock.patch.dict(os.environ, {MASK_ENV: "on"}):
            res = gw.intercept(
                rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}), now=NOW
            )
            v, _ = verdict(res)
            self.assertTrue(res["allowed"], res)
            self.assertEqual(v, "compliant")
            self.assertEqual(
                res["forwarded_request"]["params"]["arguments"]["manuscript_text"], "[REDACTED:JWT]"
            )

    def test_off_mode_with_mask_on_is_still_the_1a_off_shape(self):
        gw = demo_gateway(mode="off", mask=True)
        res = gw.intercept(
            rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}), now=NOW
        )
        v, data = verdict(res)
        self.assertTrue(res["allowed"], res)
        self.assertEqual(v, "compliant")
        self.assertNotIn("content_classifier", data)
        # No scan in off mode, so nothing to mask: original bytes dispatch.
        self.assertEqual(
            res["forwarded_request"]["params"]["arguments"]["manuscript_text"], JWT_EXAMPLE
        )

    def test_no_masked_field_when_nothing_was_maskable(self):
        gw = demo_gateway(mode="enforce", mask=True)
        res = gw.intercept(
            rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": "story"}), now=NOW
        )
        v, data = verdict(res)
        self.assertEqual(v, "compliant")
        self.assertEqual(data["content_classifier"]["findings"], [])
        self.assertNotIn("masked", data["content_classifier"])


class TestMaskEnvFailSecure(unittest.TestCase):
    def test_invalid_mask_env_is_a_startup_config_error(self):
        with mock.patch.dict(os.environ, {MASK_ENV: "yes"}):
            with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
                demo_gateway(mode="enforce")
        with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
            demo_gateway(mode="enforce", mask="bogus")
        with self.assertRaises(mcp_stdio_proxy.GatewayConfigError):
            demo_gateway(mode="enforce", mask=1)

    def test_invalid_mask_env_mid_run_fails_secure_at_the_seam(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            gw = demo_gateway(mode="enforce")
        with mock.patch.dict(os.environ, {MASK_ENV: "bogus"}):
            res = gw.intercept(
                rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": JWT_EXAMPLE}), now=NOW
            )
            v, data = verdict(res)
            self.assertFalse(res["allowed"])
            self.assertEqual(v, "forbidden")
            self.assertEqual(data["reasons"], ["content_classifier_invalid_mask"])
            self.assertNotIn("action_digest", data)
            self.assertEqual(gw.ledger.verify(), (True, 1))

    def test_secret_values_absent_from_receipt_and_ledger_when_masking(self):
        gw = demo_gateway(mode="enforce", mask=True)
        text = f"{GENERIC_TEXT} {JWT_EXAMPLE}"
        res = gw.intercept(
            rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": text}), now=NOW
        )
        _, data = verdict(res)
        blob_receipt = json.dumps(data, sort_keys=True)
        blob_entry = json.dumps(gw.ledger.entries[-1], sort_keys=True)
        for secret in (GENERIC_VALUE, JWT_EXAMPLE):
            self.assertNotIn(secret, blob_receipt)
            self.assertNotIn(secret, blob_entry)
        self.assertEqual(gw.ledger.verify(), (True, 1))


if __name__ == "__main__":
    unittest.main(verbosity=2)
