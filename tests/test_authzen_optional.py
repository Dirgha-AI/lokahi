# -*- coding: utf-8 -*-
"""AuthZEN optional-surface tests: properties/context evaluation, PDP
metadata discovery, batch Access Evaluations, and unknown-field tolerance.

Covers the spec-parity gaps in ``competitive/authzen/GAPS.md`` rows 1-4:
subject/resource ``properties`` and request ``context`` reach the policy as
evaluation attributes (never as tool arguments), the discovery document
advertises only implemented endpoints, batch entries inherit top-level
defaults whole-object and fail closed per entry, and unknown fields are
ignored rather than rejected. Existing single-evaluation behaviour is
locked by ``test_authzen.py`` and re-checked here where it intersects.
"""
from __future__ import annotations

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

import lokahi_authzen as authzen  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_http import HttpTransportError, ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"authzen-optional-test-manifest-key0"
TOKEN = "authzen-optional-test-bearer"


def _manifest() -> Manifest:
    manifest = Manifest(
        node="authzen-optional-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="authzen-optional-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            },
            "cut_valve": {
                "class": "irreversible",
                "stores_in": ["IN-DL"],
                "args": {"valve_id": "valve_id"},
            },
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(
        _manifest(),
        Signer(KEY),
        approvers={},
        approval_store=ApprovalStore(),
    )


def _payload(
    *,
    subject_id: str = "agent:authzen-test",
    tool: str = "read_meter",
    arguments: dict | None = None,
    subject_properties: dict | None = None,
    resource_properties: dict | None = None,
    context: dict | None = None,
) -> dict:
    subject: dict = {"type": "workload", "id": subject_id}
    if subject_properties is not None:
        subject["properties"] = subject_properties
    resource: dict = {"type": "tool", "id": tool}
    if resource_properties is not None:
        resource["properties"] = resource_properties
    return {
        "subject": subject,
        "action": {"name": tool, "properties": arguments or {}},
        "resource": resource,
        "context": {"source": "authzen-optional-test"} if context is None else context,
    }


def _compliant_receipt() -> dict:
    return {
        "verdict": "compliant",
        "reasons": [],
        "action_digest": "test-digest",
        "ledger_seq": 1,
        "ledger_hash": "test-hash",
        "_meta": {"approval_status": "not_requested"},
    }


class _RecordingGateway:
    """Stub gateway recording the intercept message; always compliant."""

    def __init__(self):
        self.messages: list[dict] = []

    def intercept(self, message, now=None, consumer=None):
        self.messages.append(message)
        return {"allowed": True, "lokahi_receipt": _compliant_receipt()}


class _FixturePolicyGateway:
    """The Basic Properties certification fixture policy (rules 5-8),
    reading the evaluation attributes the adapter merges into the gateway
    message under ``params["_authzen"]``.

    This proves the fixture rules are *satisfiable* through the attribute
    channel: archived resources deny unless the subject role is admin, and
    delete permits only when the action property ``soft`` is true.
    """

    def __init__(self):
        self.messages: list[dict] = []

    def intercept(self, message, now=None, consumer=None):
        self.messages.append(message)
        params = message["params"]
        attributes = params.get("_authzen") or {}
        if params["name"] == "delete":
            allowed = attributes.get("soft") is True
        elif attributes.get("status") == "archived" and attributes.get("role") != "admin":
            allowed = False
        else:
            allowed = True
        if allowed:
            return {"allowed": True, "lokahi_receipt": _compliant_receipt()}
        receipt = dict(_compliant_receipt(), verdict="forbidden", reasons=["fixture_deny"])
        return {"allowed": False, "error": {"code": -32001, "message": "denied", "data": receipt}}


class TestPropertiesReachPolicy(unittest.TestCase):
    def test_attributes_merged_with_precedence_arguments_unchanged(self):
        request = authzen.parse_request(_payload(
            arguments={"department": "Ops", "meter_id": "M-1"},
            subject_properties={"department": "Sales", "role": "viewer"},
            resource_properties={"status": "archived", "department": "Eng"},
            context={"time": "2025-06-27T18:03-07:00"},
        ))
        decide = request.decide_request()
        # Tool arguments stay exactly action.properties: no argument smuggling.
        self.assertEqual(decide.arguments, {"department": "Ops", "meter_id": "M-1"})
        # Merged attributes: resource over subject, explicit action fields
        # over both, request context available under `context`.
        self.assertEqual(decide.attributes["department"], "Ops")
        self.assertEqual(decide.attributes["status"], "archived")
        self.assertEqual(decide.attributes["role"], "viewer")
        self.assertEqual(decide.attributes["context"], {"time": "2025-06-27T18:03-07:00"})

        gateway = _RecordingGateway()
        authzen.evaluate(gateway, request)
        params = gateway.messages[0]["params"]
        self.assertEqual(params["arguments"], {"department": "Ops", "meter_id": "M-1"})
        self.assertEqual(params["_authzen"]["status"], "archived")
        self.assertEqual(params["_authzen"]["role"], "viewer")
        self.assertEqual(params["_authzen"]["context"]["time"], "2025-06-27T18:03-07:00")

    def test_fixture_rules_5_to_8_are_satisfiable(self):
        gateway = _FixturePolicyGateway()
        cases = [
            # Rule 5: alice write on archived resource -> deny.
            (_payload(tool="write", resource_properties={"status": "archived"}), False),
            # Rule 6: admin subject overrides the archived constraint -> permit.
            (_payload(
                tool="write",
                subject_id="bob",
                subject_properties={"role": "admin"},
                resource_properties={"status": "archived"},
            ), True),
            # Rule 7: delete with soft=true -> permit.
            (_payload(tool="delete", arguments={"soft": True}), True),
            # Rule 8: delete with soft=false -> deny.
            (_payload(tool="delete", arguments={"soft": False}), False),
        ]
        for payload, expected in cases:
            with self.subTest(payload=payload):
                request = authzen.parse_request(payload)
                result = authzen.evaluate(gateway, request)
                self.assertEqual(authzen.decision_response(result, request)["decision"], expected)
        # The policy really decided from the merged attributes, per entry.
        seen = [m["params"]["_authzen"] for m in gateway.messages]
        self.assertEqual(seen[0]["status"], "archived")
        self.assertEqual(seen[1]["role"], "admin")
        self.assertIs(seen[2]["soft"], True)
        self.assertIs(seen[3]["soft"], False)

    def test_unknown_fields_ignored_by_parser(self):
        payload = _payload(arguments={"meter_id": "M-1"})
        payload["foo"] = "bar"
        payload["futureField"] = {"nested": True}
        payload["subject"]["future"] = 1
        payload["action"]["bogus"] = True
        payload["resource"]["unknown_key"] = ["x"]
        request = authzen.parse_request(payload)
        self.assertEqual(request.subject_id, "agent:authzen-test")
        # Required-attribute validation stays strict despite the tolerance.
        bad = _payload()
        bad["subject"] = {"type": "workload", "future": 1}
        with self.assertRaises(authzen.AuthZENError):
            authzen.parse_request(bad)


class TestDiscoveryDocument(unittest.TestCase):
    def test_document_shape_and_no_search_advertised(self):
        document = authzen.discovery_document("https://pdp.example.com/")
        self.assertEqual(document["policy_decision_point"], "https://pdp.example.com")
        self.assertEqual(
            document["access_evaluation_endpoint"],
            "https://pdp.example.com" + authzen.AUTHZEN_PATH,
        )
        self.assertEqual(
            document["access_evaluations_endpoint"],
            "https://pdp.example.com" + authzen.AUTHZEN_BATCH_PATH,
        )
        self.assertEqual(document["spec_version"], "1.0")
        self.assertFalse(any(key.startswith("search_") for key in document))

    def test_document_rejects_query_and_empty_base(self):
        for base in ("", "https://pdp.example.com/?x=1", "https://pdp.example.com/#frag"):
            with self.subTest(base=base):
                with self.assertRaises(authzen.AuthZENError):
                    authzen.discovery_document(base)

    def test_handler_refuses_bad_authzen_base_url(self):
        with self.assertRaises(HttpTransportError):
            make_handler(_gateway(), authzen_base_url="https://pdp.example.com/?q=1")


class TestBatchParsing(unittest.TestCase):
    def test_defaults_inherited_whole_object_no_subfield_merge(self):
        entries = authzen.batch_entries({
            "subject": {"type": "user", "id": "alice", "properties": {"role": "admin"}},
            "action": {"name": "write"},
            "resource": {"type": "record", "id": "record-1", "properties": {"status": "active"}},
            "evaluations": [
                {},
                {"resource": {"type": "record", "id": "record-2", "properties": {"status": "archived"}}},
            ],
        })
        self.assertIsNotNone(entries)
        self.assertEqual(len(entries), 2)
        for entry in entries:
            self.assertIsNone(entry.error)
        # Empty entry inherits every default whole-object.
        self.assertEqual(entries[0].request.resource_id, "record-1")
        self.assertEqual(entries[0].request.subject_properties, {"role": "admin"})
        # A supplied resource replaces the default wholesale.
        self.assertEqual(entries[1].request.resource_id, "record-2")
        self.assertEqual(entries[1].request.resource_properties, {"status": "archived"})

    def test_incomplete_entry_after_defaults_is_whole_request_error(self):
        with self.assertRaises(authzen.AuthZENError):
            authzen.batch_entries({
                "subject": {"type": "user", "id": "alice"},
                "action": {"name": "read"},
                "resource": {"type": "record", "id": "record-1"},
                "evaluations": [{}, {"resource": {"type": "record"}}],
            })

    def test_unsupported_semantic_is_whole_request_error(self):
        for semantic in ("deny_on_first_deny", "permit_on_first_permit", "first_applicable", 42):
            with self.subTest(semantic=semantic):
                with self.assertRaises(authzen.AuthZENError):
                    authzen.batch_entries({
                        "options": {"evaluations_semantic": semantic},
                        "evaluations": [{"resource": {"type": "record", "id": "record-1"}}],
                    })

    def test_malformed_optional_subobject_is_per_entry_error(self):
        entries = authzen.batch_entries({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "read"},
            "evaluations": [
                {"resource": {"type": "record", "id": "record-1"}},
                {"resource": {"type": "record", "id": "record-2", "properties": []}},
                "not-an-object",
            ],
        })
        self.assertIsNotNone(entries)
        self.assertIsNone(entries[0].error)
        self.assertIsNotNone(entries[0].request)
        self.assertIsNone(entries[1].request)
        self.assertTrue(entries[1].error)
        self.assertIsNone(entries[2].request)
        self.assertTrue(entries[2].error)

    def test_absent_or_empty_evaluations_means_single(self):
        base = {
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "read"},
            "resource": {"type": "record", "id": "record-1"},
        }
        self.assertIsNone(authzen.batch_entries(base))
        self.assertIsNone(authzen.batch_entries({**base, "evaluations": []}))

    def test_explicit_execute_all_accepted(self):
        entries = authzen.batch_entries({
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "read"},
            "options": {"evaluations_semantic": "execute_all", "another_option": "value"},
            "evaluations": [{"resource": {"type": "record", "id": "record-1"}}],
        })
        self.assertIsNotNone(entries)
        self.assertEqual(len(entries), 1)


class TestOptionalSurfaceLiveHTTP(unittest.TestCase):
    def setUp(self):
        self.port = self._free_port()
        self.gateway = _gateway()
        handler = make_handler(self.gateway, bearer_tokens=[TOKEN], principal_binding="pep")
        self.server = ThreadingHTTPServer(("127.0.0.1", self.port), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        time.sleep(0.05)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    @staticmethod
    def _free_port() -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _request(self, method, path, payload=None, *, token=TOKEN, port=None, request_id=None):
        url = f"http://127.0.0.1:{port or self.port}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        headers = {}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        if request_id is not None:
            headers["X-Request-ID"] = request_id
        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode("utf-8")), dict(response.headers)
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)

    def _post(self, payload, *, path=authzen.AUTHZEN_PATH, **kwargs):
        return self._request("POST", path, payload, **kwargs)

    def test_discovery_document_from_host_header(self):
        status, body, headers = self._request(
            "GET", authzen.DISCOVERY_PATH, token=None,
        )
        self.assertEqual(status, 200)
        self.assertIn("application/json", headers.get("Content-Type", ""))
        base = f"http://127.0.0.1:{self.port}"
        self.assertEqual(body["policy_decision_point"], base)
        self.assertEqual(body["access_evaluation_endpoint"], base + authzen.AUTHZEN_PATH)
        self.assertEqual(body["access_evaluations_endpoint"], base + authzen.AUTHZEN_BATCH_PATH)
        self.assertEqual(body["spec_version"], "1.0")
        self.assertFalse(any(key.startswith("search_") for key in body))

    def test_discovery_document_with_configured_base_url(self):
        handler = make_handler(
            _gateway(), bearer_tokens=[TOKEN],
            principal_binding="pep",
            authzen_base_url="https://pdp.example.com/",
        )
        port = self._free_port()
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, body, _ = self._request("GET", authzen.DISCOVERY_PATH, token=None, port=port)
            self.assertEqual(status, 200)
            self.assertEqual(body["policy_decision_point"], "https://pdp.example.com")
            self.assertEqual(
                body["access_evaluation_endpoint"],
                "https://pdp.example.com" + authzen.AUTHZEN_PATH,
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_batch_mixed_allow_deny_malformed(self):
        payload = {
            "subject": {"type": "workload", "id": "agent:authzen-test"},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
            "evaluations": [
                {"resource": {"type": "tool", "id": "record-1"}},
                {
                    "action": {"name": "not_in_manifest", "properties": {}},
                    "resource": {"type": "tool", "id": "record-2"},
                },
                {"resource": {"type": "tool", "id": "record-3", "properties": []}},
            ],
        }
        status, body, headers = self._post(
            payload, path=authzen.AUTHZEN_BATCH_PATH, request_id="batch-1",
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("X-Request-ID"), "batch-1")
        evaluations = body["evaluations"]
        self.assertEqual([e["decision"] for e in evaluations], [True, False, False])
        self.assertEqual(evaluations[0]["context"]["consumer"], "agent:authzen-test")
        # Malformed entry failed closed per entry: error context, REFUSED
        # outcome (permission not established), batch itself unaffected.
        self.assertTrue(evaluations[2]["context"]["error"])
        self.assertEqual(evaluations[2]["context"]["outcome"], "REFUSED")

    def test_batch_defaults_inheritance(self):
        payload = {
            "subject": {"type": "workload", "id": "agent:authzen-test"},
            "context": {"time": "2025-06-27T18:03-07:00"},
            "evaluations": [
                {
                    "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
                    "resource": {"type": "tool", "id": "record-1"},
                },
                {
                    "action": {"name": "read_meter", "properties": {"meter_id": "M-2"}},
                    "resource": {"type": "tool", "id": "record-2"},
                    "context": {"time": "2025-06-27T19:00-07:00"},
                },
            ],
        }
        status, body, _ = self._post(payload, path=authzen.AUTHZEN_BATCH_PATH)
        self.assertEqual(status, 200)
        self.assertEqual([e["decision"] for e in body["evaluations"]], [True, True])

    def test_batch_incomplete_entry_is_400_for_whole_request(self):
        payload = {
            "subject": {"type": "workload", "id": "agent:authzen-test"},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-1"}},
            "resource": {"type": "tool", "id": "record-1"},
            "options": {"evaluations_semantic": "execute_all"},
            "evaluations": [{}, {"resource": {"type": "tool"}}],
        }
        status, body, _ = self._post(payload, path=authzen.AUTHZEN_BATCH_PATH)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_request")

    def test_batch_unknown_semantic_is_400(self):
        payload = _payload(arguments={"meter_id": "M-1"})
        payload["options"] = {"evaluations_semantic": "deny_on_first_deny"}
        payload["evaluations"] = [{"resource": {"type": "tool", "id": "record-1"}}]
        status, body, _ = self._post(payload, path=authzen.AUTHZEN_BATCH_PATH)
        self.assertEqual(status, 400)
        self.assertEqual(body["error"], "invalid_request")

    def test_batch_backwards_compatible_single_evaluation(self):
        for extra in ({}, {"evaluations": []}):
            with self.subTest(extra=extra):
                payload = {**_payload(arguments={"meter_id": "M-1"}), **extra}
                status, body, _ = self._post(payload, path=authzen.AUTHZEN_BATCH_PATH)
                self.assertEqual(status, 200)
                self.assertTrue(body["decision"])
                self.assertNotIn("evaluations", body)

    def test_unknown_fields_ignored_live(self):
        payload = _payload(arguments={"meter_id": "M-1"})
        payload["foo"] = "bar"
        payload["futureField"] = {"nested": True}
        payload["subject"]["future"] = 1
        payload["action"]["bogus"] = True
        payload["resource"]["unknown_key"] = ["x"]
        status, body, _ = self._post(payload)
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])

    def test_single_evaluation_unchanged_with_properties_present(self):
        # Properties/context must not leak into tool arguments: with the
        # real manifest gateway this call still allows on meter_id alone,
        # exactly as before the attribute channel existed.
        payload = _payload(
            arguments={"meter_id": "M-1"},
            subject_properties={"role": "viewer", "department": "Sales"},
            resource_properties={"status": "archived", "synthetic": True},
            context={"time": "2025-06-27T18:03-07:00"},
        )
        status, body, _ = self._post(payload)
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        self.assertEqual(body["context"]["resource_id"], "read_meter")


if __name__ == "__main__":
    unittest.main()
