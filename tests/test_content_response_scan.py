# -*- coding: utf-8 -*-
"""Tests for the Phase 1c pure response scanner/masker (T-359).

Standard library only, hermetic. Synthetic, documentation-shaped secret
values only -- never a real credential.

Core-only by design (see the Phase 1c note in tools/content_classifier.py):
the gateway has no response interception seam -- it is a decision filter
that never dispatches to or reads from a host tool server -- so there is
no wiring to test here: no forwarded-response or ledger assertions, only
the pure scan/mask contract a future relay hook would call.

Run: python tests/test_content_response_scan.py
"""
import json
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TOOLS = os.path.join(ROOT, "tools")
sys.path.insert(0, TOOLS)

import content_classifier  # noqa: E402

# Synthetic shapes only (same fixtures as test_content_classifier.py).
AWS_EXAMPLE = "AKIAIOSFODNN7EXAMPLE"
PRIVATE_KEY_TEXT = "-----BEGIN RSA PRIVATE KEY-----\nFAKEKEYBODY0000\n-----END RSA PRIVATE KEY-----"
JWT_EXAMPLE = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
GENERIC_VALUE = "sk-test-value-12345"
GENERIC_TEXT = f'config: api_key = "{GENERIC_VALUE}"'


def envelope(result):
    return {"jsonrpc": "2.0", "id": 7, "result": result}


def text_result(text):
    # The MCP result shape lokahi_ops.tool_result emits.
    return {"content": [{"type": "text", "text": text}], "structuredContent": {"ok": True}}


class TestScanResponseText(unittest.TestCase):
    def test_envelope_paths_keep_result_prefix(self):
        resp = envelope(
            {
                "content": [{"type": "text", "text": f"key {AWS_EXAMPLE} end"}],
                "structuredContent": {"session": JWT_EXAMPLE, "pem": PRIVATE_KEY_TEXT},
            }
        )
        findings = content_classifier.scan_response_text(resp)
        self.assertEqual(
            findings,
            [
                {"type": "AWS_ACCESS_KEY_ID", "response_path": "result.content[0].text", "score_milli": 1000},
                {"type": "PRIVATE_KEY_BLOCK", "response_path": "result.structuredContent.pem", "score_milli": 1000},
                {"type": "JWT", "response_path": "result.structuredContent.session", "score_milli": 1000},
            ],
        )
        for finding in findings:
            self.assertEqual(set(finding), {"type", "response_path", "score_milli"})
            self.assertIs(type(finding["score_milli"]), int)

    def test_bare_result_dict_is_rooted_at_result(self):
        findings = content_classifier.scan_response_text(text_result(PRIVATE_KEY_TEXT))
        self.assertEqual(
            findings,
            [{"type": "PRIVATE_KEY_BLOCK", "response_path": "result.content[0].text", "score_milli": 1000}],
        )

    def test_result_fragment_and_bare_text(self):
        self.assertEqual(
            content_classifier.scan_response_text({"result": text_result(AWS_EXAMPLE)}),
            [{"type": "AWS_ACCESS_KEY_ID", "response_path": "result.content[0].text", "score_milli": 1000}],
        )
        self.assertEqual(
            content_classifier.scan_response_text(AWS_EXAMPLE),
            [{"type": "AWS_ACCESS_KEY_ID", "response_path": "result", "score_milli": 1000}],
        )

    def test_nested_lists_and_structured_content_paths(self):
        resp = text_result("clean")
        resp["structuredContent"] = {"items": ["clean", GENERIC_TEXT, {"body": JWT_EXAMPLE}]}
        paths = {(f["type"], f["response_path"]) for f in content_classifier.scan_response_text(resp)}
        self.assertIn(("GENERIC_SECRET_ASSIGNMENT", "result.structuredContent.items[1]"), paths)
        self.assertIn(("JWT", "result.structuredContent.items[2].body"), paths)

    def test_clean_text_and_result_have_no_findings(self):
        self.assertEqual(content_classifier.scan_response_text("story"), [])
        self.assertEqual(content_classifier.scan_response_text(text_result("story")), [])
        self.assertEqual(content_classifier.scan_response_text(envelope(text_result("story"))), [])
        self.assertEqual(content_classifier.scan_response_text({"content": [], "n": 7, "x": None}), [])

    def test_non_string_leaves_and_keys_are_not_scanned(self):
        # Mirror of the 1a scope limits: string values only.
        resp = {"content": [{"type": "text", "text": "clean"}], "n": 42, "flag": True, "none": None, "blob": AWS_EXAMPLE.encode()}
        self.assertEqual(content_classifier.scan_response_text(resp), [])
        self.assertEqual(content_classifier.scan_response_text({AWS_EXAMPLE: "clean"}), [])

    def test_findings_sorted_and_one_per_type_per_path(self):
        text = f"{JWT_EXAMPLE} then {AWS_EXAMPLE} then {JWT_EXAMPLE} again"
        findings = content_classifier.scan_response_text(text_result(text))
        self.assertEqual(
            [(f["response_path"], f["type"]) for f in findings],
            [("result.content[0].text", "AWS_ACCESS_KEY_ID"), ("result.content[0].text", "JWT")],
        )

    def test_no_matched_secret_text_in_findings(self):
        resp = envelope({"content": [{"type": "text", "text": f"{GENERIC_TEXT} {AWS_EXAMPLE} {JWT_EXAMPLE}"}]})
        blob = json.dumps(content_classifier.scan_response_text(resp), sort_keys=True)
        for secret in (GENERIC_VALUE, AWS_EXAMPLE, JWT_EXAMPLE, "FAKEKEYBODY"):
            self.assertNotIn(secret, blob)


class TestMaskResponseText(unittest.TestCase):
    def test_span_replacement_nested_and_rescan_clean(self):
        resp = envelope(
            {
                "content": [
                    {"type": "text", "text": f"aws {AWS_EXAMPLE} and again {AWS_EXAMPLE} end"},
                    {"type": "text", "text": f"token {JWT_EXAMPLE} tail"},
                ],
                "structuredContent": {"pem": PRIVATE_KEY_TEXT, "n": 7, "flag": True, "none": None},
            }
        )
        findings = content_classifier.scan_response_text(resp)
        masked, record = content_classifier.mask_response_text(resp, findings)
        result = masked["result"]
        self.assertEqual(
            result["content"][0]["text"],
            "aws [REDACTED:AWS_ACCESS_KEY_ID] and again [REDACTED:AWS_ACCESS_KEY_ID] end",
        )
        self.assertEqual(result["content"][1]["text"], "token [REDACTED:JWT] tail")
        # Span-only: the PEM header is replaced, the unmatched body lines stay.
        self.assertEqual(
            result["structuredContent"]["pem"],
            "[REDACTED:PRIVATE_KEY_BLOCK]\nFAKEKEYBODY0000\n-----END RSA PRIVATE KEY-----",
        )
        # Non-string leaves untouched; envelope framing/id preserved.
        self.assertEqual(result["structuredContent"]["n"], 7)
        self.assertIs(result["structuredContent"]["flag"], True)
        self.assertIsNone(result["structuredContent"]["none"])
        self.assertEqual(masked["jsonrpc"], "2.0")
        self.assertEqual(masked["id"], 7)
        self.assertEqual(
            record,
            [
                {"type": "AWS_ACCESS_KEY_ID", "response_path": "result.content[0].text"},
                {"type": "JWT", "response_path": "result.content[1].text"},
                {"type": "PRIVATE_KEY_BLOCK", "response_path": "result.structuredContent.pem"},
            ],
        )
        remaining = {f["type"] for f in content_classifier.scan_response_text(masked)}
        self.assertFalse(remaining & content_classifier.MASKABLE_TYPES, remaining)
        # No secret values in the record either.
        blob = json.dumps(record, sort_keys=True)
        for secret in (AWS_EXAMPLE, JWT_EXAMPLE):
            self.assertNotIn(secret, blob)

    def test_generic_assignment_reported_but_never_masked(self):
        resp = text_result(GENERIC_TEXT)
        findings = content_classifier.scan_response_text(resp)
        self.assertEqual(
            findings,
            [{"type": "GENERIC_SECRET_ASSIGNMENT", "response_path": "result.content[0].text", "score_milli": 1000}],
        )
        masked, record = content_classifier.mask_response_text(resp, findings)
        self.assertEqual(masked, resp)
        self.assertEqual(record, [])
        self.assertIn(
            "GENERIC_SECRET_ASSIGNMENT",
            [f["type"] for f in content_classifier.scan_response_text(masked)],
        )

    def test_bare_text_mask_and_extracted_leaf_mask(self):
        findings = content_classifier.scan_response_text(f"auth {JWT_EXAMPLE} end")
        masked, record = content_classifier.mask_response_text(f"auth {JWT_EXAMPLE} end", findings)
        self.assertEqual(masked, "auth [REDACTED:JWT] end")
        self.assertEqual(record, [{"type": "JWT", "response_path": "result"}])
        # Caller passes only the leaf text extracted from a nested result:
        # the type still applies, the record keeps the nested path.
        nested = content_classifier.scan_response_text(text_result(JWT_EXAMPLE))
        masked_leaf, leaf_record = content_classifier.mask_response_text(JWT_EXAMPLE, nested)
        self.assertEqual(masked_leaf, "[REDACTED:JWT]")
        self.assertEqual(leaf_record, [{"type": "JWT", "response_path": "result.content[0].text"}])

    def test_input_never_mutated_and_result_is_a_copy(self):
        resp = envelope({"content": [{"type": "text", "text": AWS_EXAMPLE}], "structuredContent": {"items": [JWT_EXAMPLE]}})
        snapshot = json.loads(json.dumps(resp))
        masked, _ = content_classifier.mask_response_text(resp, content_classifier.scan_response_text(resp))
        self.assertEqual(resp, snapshot)
        self.assertIsNot(masked, resp)
        self.assertIsNot(masked["result"]["content"], resp["result"]["content"])
        masked["result"]["content"].append({"type": "text", "text": "mutated"})
        self.assertEqual(resp, snapshot)

    def test_tuple_leaves_rebuilt_and_non_strings_untouched(self):
        resp = {"content": ({"type": "text", "text": AWS_EXAMPLE},), "blob": AWS_EXAMPLE.encode(), "n": 3}
        findings = content_classifier.scan_response_text(resp)
        self.assertEqual([f["response_path"] for f in findings], ["result.content[0].text"])
        masked, record = content_classifier.mask_response_text(resp, findings)
        self.assertIsInstance(masked["content"], tuple)
        self.assertEqual(masked["content"][0]["text"], "[REDACTED:AWS_ACCESS_KEY_ID]")
        self.assertEqual(masked["blob"], AWS_EXAMPLE.encode())
        self.assertEqual(masked["n"], 3)
        self.assertEqual(len(record), 1)

    def test_mask_cap_mirrors_the_scanner_record_cap(self):
        resp = {"structuredContent": {f"k{i:02d}": AWS_EXAMPLE for i in range(25)}}
        findings = content_classifier.scan_response_text(resp)
        self.assertEqual(len(findings), 25)
        masked, record = content_classifier.mask_response_text(resp, findings)
        self.assertEqual(len(record), content_classifier.MAX_FINDINGS)
        still = [p for p, v in masked["structuredContent"].items() if v == AWS_EXAMPLE]
        self.assertEqual(len(still), 25 - content_classifier.MAX_FINDINGS)

    def test_malformed_findings_are_skipped(self):
        resp = text_result(AWS_EXAMPLE)
        for bad in (None, [], ["nope"], [{"type": "NOPE", "response_path": "result.content[0].text"}], [{"type": "AWS_ACCESS_KEY_ID"}]):
            masked, record = content_classifier.mask_response_text(resp, bad)
            self.assertEqual(masked, resp, bad)
            self.assertEqual(record, [], bad)

    def test_clean_mask_is_equal_copy_with_empty_record(self):
        resp = envelope(text_result("story"))
        masked, record = content_classifier.mask_response_text(resp, content_classifier.scan_response_text(resp))
        self.assertEqual(masked, resp)
        self.assertIsNot(masked, resp)
        self.assertEqual(record, [])
        masked_text, text_record = content_classifier.mask_response_text("story", [])
        self.assertEqual(masked_text, "story")
        self.assertEqual(text_record, [])


class TestSamePatternTable(unittest.TestCase):
    def test_response_scan_reuses_the_one_pattern_table(self):
        # Single source of truth, pinned by identity (not a retyped copy) --
        # the same pin test_content_masking.py applies to mask_arguments.
        for ftype in content_classifier.MASKABLE_TYPES:
            self.assertIs(
                content_classifier._PATTERN_BY_NAME[ftype],
                next(p.regex for p in content_classifier.PATTERNS if p.name == ftype),
            )
        self.assertTrue(content_classifier.MASKABLE_TYPES <= {p.name for p in content_classifier.PATTERNS})
        findings = content_classifier.scan_response_text(text_result(f"{AWS_EXAMPLE} {JWT_EXAMPLE} {GENERIC_TEXT}"))
        self.assertTrue({f["type"] for f in findings} <= {p.name for p in content_classifier.PATTERNS})


if __name__ == "__main__":
    unittest.main(verbosity=2)
