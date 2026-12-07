# -*- coding: utf-8 -*-
"""Tests for Phase 1d checksum-validated payment patterns (T-359).

Standard library only, hermetic. The PANs are the published industry
test numbers (Visa/Mastercard documentation numbers) and the IBANs are
the canonical ISO 13616 examples -- documentation-shaped values only,
never a real credential.

Run: python tests/test_content_payment_patterns.py
"""
import hashlib
import json
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import content_classifier  # noqa: E402
import lokahi  # noqa: E402
import mcp_stdio_proxy  # noqa: E402

NOW = 1_800_000_000.0
DEMO_KEY = b"demo-only-key-not-secret-0123456789"

VISA = "4111111111111111"
VISA_INVALID = "4111111111111112"  # final digit changed: Luhn fails
MC = "5500005555555559"
MC_INVALID = "5500005555555558"  # final digit changed: Luhn fails
VISA_HYPHEN = "4111-1111-1111-1111"
VISA_SPACED = "4111 1111 1111 1111"
VISA_SPACED_INVALID = "4111 1111 1111 1112"
IBAN_GB_SPACED = "GB29 NWBK 6016 1331 9268 19"
IBAN_GB = "GB29NWBK60161331926819"
IBAN_GB_INVALID = "GB29 NWBK 6016 1331 9268 18"  # last digit changed: mod-97 fails
IBAN_DE = "DE89370400440532013000"
IBAN_DE_INVALID = "DE89370400440532013001"  # last digit changed: mod-97 fails

AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
JWT_EXAMPLE = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"


def types_at(args, path="a"):
    return [f["type"] for f in content_classifier.scan_arguments(args) if f["arg_path"] == path]


class TestValidatorHookShape(unittest.TestCase):
    """The hook itself: existing patterns untouched, payment ones gated."""

    def test_existing_four_patterns_have_no_validator(self):
        by_name = {p.name: p for p in content_classifier.PATTERNS}
        for name in ("AWS_ACCESS_KEY_ID", "PRIVATE_KEY_BLOCK", "JWT", "GENERIC_SECRET_ASSIGNMENT"):
            self.assertIsNone(by_name[name].validator, name)
        for name in ("CREDIT_CARD", "IBAN"):
            self.assertTrue(callable(by_name[name].validator), name)

    def test_payment_types_maskable_but_never_forbid_types(self):
        self.assertIn("CREDIT_CARD", content_classifier.MASKABLE_TYPES)
        self.assertIn("IBAN", content_classifier.MASKABLE_TYPES)
        self.assertNotIn("CREDIT_CARD", content_classifier.HIGH_CONFIDENCE_TYPES)
        self.assertNotIn("IBAN", content_classifier.HIGH_CONFIDENCE_TYPES)
        self.assertEqual(
            content_classifier.HIGH_CONFIDENCE_TYPES,
            frozenset({"AWS_ACCESS_KEY_ID", "PRIVATE_KEY_BLOCK"}),
        )

    def test_validators_never_raise_on_malformed_input(self):
        bad_values = (None, 42, 4.5, b"4111111111111111", "", "x", "-", [], {}, "4111-1111")
        for bad in bad_values:
            self.assertFalse(content_classifier._credit_card_checksum_ok(bad), bad)
        for bad in bad_values + ("GB29", "GB29 NWBK", "123456789012345678"):
            self.assertFalse(content_classifier._iban_checksum_ok(bad), bad)


class TestCreditCardPattern(unittest.TestCase):
    def test_known_valid_test_pans_fire(self):
        for pan in (VISA, MC, VISA_HYPHEN, VISA_SPACED, f"card {VISA} end"):
            findings = content_classifier.scan_arguments({"a": pan})
            self.assertIn(
                {"type": "CREDIT_CARD", "arg_path": "a", "score_milli": 1000},
                findings,
                pan,
            )

    def test_luhn_invalid_near_misses_rejected(self):
        for pan in (VISA_INVALID, MC_INVALID, VISA_SPACED_INVALID, "4111-1111-1111-1112"):
            self.assertEqual(content_classifier.scan_arguments({"a": pan}), [], pan)

    def test_short_and_long_digit_strings_rejected(self):
        self.assertEqual(content_classifier.scan_arguments({"a": "411111111111"}), [])  # 12 digits
        self.assertEqual(content_classifier.scan_arguments({"a": "4111-1111-1111"}), [])  # 12 grouped
        self.assertEqual(
            content_classifier.scan_arguments({"a": "41111111111111111111"}), []
        )  # 20 digits: no word-bounded prefix match

    def test_embedded_in_longer_alphanumeric_token_rejected(self):
        self.assertEqual(content_classifier.scan_arguments({"a": f"x{VISA}"}), [])
        self.assertEqual(content_classifier.scan_arguments({"a": f"{VISA}x"}), [])

    def test_mixed_separators_rejected_canonical_grouping_only(self):
        # Deliberate conservatism: one consistent separator (back-reference).
        self.assertEqual(content_classifier.scan_arguments({"a": "4111-1111 1111-1111"}), [])
        # Amex 4-6-5 grouping deliberately does not match grouped; the
        # ungrouped 15-digit form still does.
        self.assertEqual(content_classifier.scan_arguments({"a": "3782 822463 10005"}), [])
        self.assertIn("CREDIT_CARD", types_at({"a": "378282246310005"}))

    def test_invalid_candidate_does_not_hide_valid_one_in_same_string(self):
        findings = content_classifier.scan_arguments({"a": f"{VISA_INVALID} then {MC}"})
        self.assertEqual(
            findings,
            [{"type": "CREDIT_CARD", "arg_path": "a", "score_milli": 1000}],
        )


class TestIbanPattern(unittest.TestCase):
    def test_valid_ibans_fire(self):
        for iban in (IBAN_GB_SPACED, IBAN_GB, IBAN_DE, f"iban {IBAN_GB_SPACED} end", f"iban {IBAN_DE} end"):
            findings = content_classifier.scan_arguments({"a": iban})
            self.assertIn(
                {"type": "IBAN", "arg_path": "a", "score_milli": 1000},
                findings,
                iban,
            )

    def test_mod97_invalid_rejected(self):
        for iban in (IBAN_GB_INVALID, IBAN_DE_INVALID):
            self.assertEqual(content_classifier.scan_arguments({"a": iban}), [], iban)

    def test_lowercase_iban_is_not_a_finding(self):
        # Pinned choice: the regex is upper-case only, so a lower-case
        # IBAN never reaches the (upper-casing) mod-97 validator.
        for iban in (IBAN_GB.lower(), IBAN_GB_SPACED.lower(), IBAN_DE.lower()):
            self.assertEqual(content_classifier.scan_arguments({"a": iban}), [], iban)

    def test_too_short_shape_rejected_by_length_gate(self):
        self.assertEqual(content_classifier.scan_arguments({"a": "GB29 NWBK 6016"}), [])


class TestFindingsShapeAndReceiptHygiene(unittest.TestCase):
    def test_findings_carry_type_path_and_int_score_only(self):
        findings = content_classifier.scan_arguments({"card": VISA, "iban": IBAN_DE})
        self.assertEqual(
            findings,
            [
                {"type": "CREDIT_CARD", "arg_path": "card", "score_milli": 1000},
                {"type": "IBAN", "arg_path": "iban", "score_milli": 1000},
            ],
        )
        for finding in findings:
            self.assertEqual(set(finding), {"type", "arg_path", "score_milli"})
            self.assertIs(type(finding["score_milli"]), int)

    def test_secret_digits_absent_from_record(self):
        rec = content_classifier.classify_arguments(
            {"card": VISA_HYPHEN, "iban": IBAN_GB_SPACED, "de": IBAN_DE}, "advisory"
        )
        blob = json.dumps(rec, sort_keys=True)
        for secret in (VISA, VISA_HYPHEN, VISA_SPACED, IBAN_GB, IBAN_GB_SPACED, IBAN_DE):
            self.assertNotIn(secret, blob)
        self.assertEqual(rec["verdict"], "escalate")
        self.assertEqual(
            {f["type"] for f in rec["findings"]}, {"CREDIT_CARD", "IBAN"}
        )

    def test_existing_patterns_still_fire_alongside_payment_ones(self):
        text = f"{AWS_EXAMPLE} {JWT_EXAMPLE} {VISA} {IBAN_DE}"
        types_found = {f["type"] for f in content_classifier.scan_arguments({"a": text})}
        self.assertEqual(
            types_found, {"AWS_ACCESS_KEY_ID", "JWT", "CREDIT_CARD", "IBAN"}
        )


class TestPaymentModeSemantics(unittest.TestCase):
    def test_enforce_escalates_but_never_forbids_payment_types(self):
        for value in (VISA, IBAN_DE, IBAN_GB_SPACED):
            rec = content_classifier.classify_arguments({"a": value}, "enforce")
            self.assertEqual(rec["verdict"], "escalate", value)
            self.assertFalse(content_classifier.has_high_confidence(rec["findings"]), value)

    def test_advisory_escalates_payment_types(self):
        for value in (VISA, IBAN_DE):
            rec = content_classifier.classify_arguments({"a": value}, "advisory")
            self.assertEqual(rec["verdict"], "escalate", value)


class TestPaymentMasking(unittest.TestCase):
    def test_masking_round_trip_rescans_clean_arguments(self):
        args = {
            "card": f"pay {VISA_HYPHEN} now",
            "iban": f"pay {IBAN_GB_SPACED} now",
            "de": IBAN_DE,
            "nested": {"items": [f"x {MC} y"]},
        }
        masked, record = content_classifier.mask_arguments(
            args, content_classifier.scan_arguments(args)
        )
        self.assertEqual(masked["card"], "pay [REDACTED:CREDIT_CARD] now")
        self.assertEqual(masked["iban"], "pay [REDACTED:IBAN] now")
        self.assertEqual(masked["de"], "[REDACTED:IBAN]")
        self.assertEqual(masked["nested"]["items"][0], "x [REDACTED:CREDIT_CARD] y")
        # Input never mutated, record carries types/paths only.
        self.assertEqual(args["card"], f"pay {VISA_HYPHEN} now")
        blob = json.dumps(record, sort_keys=True)
        for secret in (VISA, MC, IBAN_GB_SPACED, IBAN_DE):
            self.assertNotIn(secret, blob)
        remaining = {f["type"] for f in content_classifier.scan_arguments(masked)}
        self.assertFalse(remaining & content_classifier.MASKABLE_TYPES, remaining)

    def test_masking_replaces_only_validator_passing_spans(self):
        # The Luhn-invalid candidate at the same path is not a finding
        # and must not be rewritten: masking replaces the exact
        # validated regex span only.
        args = {"a": f"{VISA_INVALID} {VISA}"}
        masked, record = content_classifier.mask_arguments(
            args, content_classifier.scan_arguments(args)
        )
        self.assertEqual(masked["a"], f"{VISA_INVALID} [REDACTED:CREDIT_CARD]")
        self.assertEqual(record, [{"type": "CREDIT_CARD", "arg_path": "a"}])
        self.assertEqual(content_classifier.scan_arguments(masked), [])

    def test_response_scan_and_mask_round_trip_same_table(self):
        resp = {
            "content": [{"type": "text", "text": f"card {VISA} iban {IBAN_DE}"}],
            "structuredContent": {"ok": True},
        }
        findings = content_classifier.scan_response_text(resp)
        self.assertEqual(
            findings,
            [
                {"type": "CREDIT_CARD", "response_path": "result.content[0].text", "score_milli": 1000},
                {"type": "IBAN", "response_path": "result.content[0].text", "score_milli": 1000},
            ],
        )
        masked, record = content_classifier.mask_response_text(resp, findings)
        self.assertEqual(
            masked["content"][0]["text"],
            "card [REDACTED:CREDIT_CARD] iban [REDACTED:IBAN]",
        )
        remaining = {f["type"] for f in content_classifier.scan_response_text(masked)}
        self.assertFalse(remaining & content_classifier.MASKABLE_TYPES, remaining)
        blob = json.dumps(record, sort_keys=True)
        for secret in (VISA, IBAN_DE):
            self.assertNotIn(secret, blob)


def demo_gateway(mode=None, mask=None):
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


def rpc(name, arguments, msg_id=1):
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": {"name": name, "arguments": arguments}}


def verdict(res):
    data = res["lokahi_receipt"] if res.get("allowed") else res["error"]["data"]
    return data["verdict"], data


class TestGatewayPaymentSemantics(unittest.TestCase):
    """End-to-end seam: escalate (never forbid) without mask; with
    enforce+mask the PAN/IBAN is redacted before dispatch (the
    documented operator opt-in consequence)."""

    def call(self, gw, text):
        return gw.intercept(
            rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": text}),
            now=NOW,
        )

    def test_enforce_without_mask_escalates_not_forbids(self):
        for text, ftype in ((VISA, "CREDIT_CARD"), (IBAN_DE, "IBAN")):
            res = self.call(demo_gateway(mode="enforce", mask=False), text)
            v, data = verdict(res)
            self.assertEqual(v, "escalate", text)
            self.assertEqual(
                data["reasons"], [f"content_classifier:{ftype}:manuscript_text"], text
            )
            self.assertNotIn("masked", data["content_classifier"])

    def test_enforce_with_mask_redacts_payment_values_and_proceeds(self):
        for text, ftype in ((VISA, "CREDIT_CARD"), (IBAN_GB_SPACED, "IBAN")):
            gw = demo_gateway(mode="enforce", mask=True)
            msg = rpc("summarize_submission", {"submission_id": "S1", "manuscript_text": text})
            res = gw.intercept(msg, now=NOW)
            v, data = verdict(res)
            self.assertTrue(res["allowed"], (text, res))
            self.assertEqual(v, "compliant", text)
            self.assertEqual(
                res["forwarded_request"]["params"]["arguments"]["manuscript_text"],
                f"[REDACTED:{ftype}]",
                text,
            )
            # Caller's message untouched; secrets absent from record/ledger.
            self.assertEqual(msg["params"]["arguments"]["manuscript_text"], text)
            self.assertEqual(
                data["content_classifier"]["masked"],
                [{"type": ftype, "arg_path": "manuscript_text"}],
                text,
            )
            blob = json.dumps(data, sort_keys=True) + json.dumps(gw.ledger.entries[-1], sort_keys=True)
            self.assertNotIn(text, blob)
            self.assertEqual(gw.ledger.verify(), (True, 1))
            # Digest binds the scanned original, not the masked copy.
            self.assertEqual(
                data["content_classifier"]["input_digest"],
                hashlib.sha256(lokahi.canonical({"submission_id": "S1", "manuscript_text": text})).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
