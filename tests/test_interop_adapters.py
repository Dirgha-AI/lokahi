# -*- coding: utf-8 -*-
"""Kubernetes admission and Envoy ext_authz adapters (G-37)."""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Manifest, Signer  # noqa: E402
from lokahi_interop import (  # noqa: E402
    ARGUMENTS_ANNOTATION,
    SUBJECT_ANNOTATION,
    TOOL_ANNOTATION,
    InteropError,
    admission_review,
    ext_authz_check,
)
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"interop-test-manifest-key-000000"


def _gateway():
    manifest = Manifest(
        node="interop-node",
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="interop-steward",
        tools={"read_meter": {"class": "read", "stores_in": ["IN-DL"],
                              "args": {"meter_id": "meter_id"}}},
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return LokahiMCPGateway(manifest, Signer(KEY), approvers={},
                            approval_store=ApprovalStore())


def _review(annotations, uid="req-1"):
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": uid,
            "object": {"metadata": {"name": "pod-a", "annotations": annotations}},
        },
    }


def _check(headers, principal=None):
    return {
        "attributes": {
            "source": {"principal": principal} if principal else {},
            "request": {"http": {"method": "POST", "path": "/x", "headers": headers}},
        }
    }


class TestKubernetesAdmission(unittest.TestCase):
    def setUp(self):
        self.gateway = _gateway()

    def test_allowed_admission_returns_allowed_and_audit_annotations(self):
        response = admission_review(_review({
            TOOL_ANNOTATION: "read_meter",
            ARGUMENTS_ANNOTATION: '{"meter_id": "M-1"}',
            SUBJECT_ANNOTATION: "agent:k8s",
        }), self.gateway)
        body = response["response"]
        self.assertEqual(response["kind"], "AdmissionReview")
        self.assertEqual(body["uid"], "req-1")
        self.assertTrue(body["allowed"])
        self.assertEqual(body["status"]["code"], 200)
        self.assertEqual(body["auditAnnotations"]["lokahi.tool"], "read_meter")
        self.assertIn("lokahi.verdict", body["auditAnnotations"])

    def test_missing_or_malformed_annotations_fail_closed(self):
        cases = [
            {},
            {TOOL_ANNOTATION: "read_meter", ARGUMENTS_ANNOTATION: "not-json"},
            {TOOL_ANNOTATION: "read_meter", ARGUMENTS_ANNOTATION: "[1,2]"},
            {TOOL_ANNOTATION: ""},
        ]
        for annotations in cases:
            with self.subTest(annotations=annotations):
                body = admission_review(_review(annotations), self.gateway)["response"]
                self.assertFalse(body["allowed"])
                self.assertEqual(body["status"]["code"], 403)
                self.assertEqual(body["auditAnnotations"]["lokahi.verdict"], "refused")

    def test_denied_tool_is_refused(self):
        body = admission_review(_review({
            TOOL_ANNOTATION: "unlisted_tool",
            ARGUMENTS_ANNOTATION: "{}",
        }), self.gateway)["response"]
        self.assertFalse(body["allowed"])
        self.assertEqual(body["status"]["code"], 403)

    def test_malformed_admission_envelope_raises(self):
        for review in (None, {}, {"request": {}}, {"request": {"uid": ""}}):
            with self.subTest(review=review):
                with self.assertRaises(InteropError):
                    admission_review(review, self.gateway)


class TestEnvoyExtAuthz(unittest.TestCase):
    def setUp(self):
        self.gateway = _gateway()

    def test_allowed_check_returns_200_and_verdict_headers(self):
        result = ext_authz_check(_check({
            "X-Lokahi-Tool": "read_meter",
            "x-lokahi-arguments": '{"meter_id": "M-1"}',
        }, principal="agent:envoy"), self.gateway)
        self.assertTrue(result["ok"])
        self.assertTrue(result["allowed"])
        self.assertEqual(result["status"], 200)
        headers = {h["key"]: h["value"] for h in result["headers"]}
        self.assertIn("x-lokahi-verdict", headers)
        self.assertIn("x-lokahi-reason", headers)

    def test_missing_tool_or_bad_arguments_are_refused_403(self):
        for headers in ({}, {"x-lokahi-tool": "read_meter", "x-lokahi-arguments": "{bad"}):
            with self.subTest(headers=headers):
                result = ext_authz_check(_check(headers), self.gateway)
                self.assertFalse(result["allowed"])
                self.assertEqual(result["status"], 403)
                self.assertIn("x-lokahi-reason", {h["key"] for h in result["headers"]})

    def test_denied_tool_returns_403_with_reason(self):
        result = ext_authz_check(_check({
            "x-lokahi-tool": "unlisted_tool",
            "x-lokahi-arguments": "{}",
        }), self.gateway)
        self.assertTrue(result["ok"])
        self.assertFalse(result["allowed"])
        self.assertEqual(result["status"], 403)
        self.assertIn("refused (", result["body"])


if __name__ == "__main__":
    unittest.main()
