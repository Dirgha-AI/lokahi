# -*- coding: utf-8 -*-
"""AuthZEN evaluation console tests (T-246, UI L5).

Covers the renderer (``lokahi_authzen_console.render_authzen_console_html``),
the generated ``lokahi-authzen.html`` artefact, the ``GET /authzen-console``
route on the existing ``lokahi_http`` handler (same auth as ``/decisions``),
and the browser round-trip: compose the payload the form composes, POST it
to ``/access/v1/evaluation``, and read back decision / outcome / XACML.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_authzen as authzen  # noqa: E402
import lokahi_authzen_console as console  # noqa: E402
from lokahi import Manifest, Signer  # noqa: E402
from lokahi_authzen_console import (  # noqa: E402
    AUTHZEN_CONSOLE_PATH,
    render_authzen_console_html,
)
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"authzen-console-test-manifest-key-00"
TOKEN = "authzen-console-test-bearer"

_FORM_FIELDS = (
    "subject-type", "subject-id", "subject-properties",
    "action-name", "action-properties",
    "resource-type", "resource-id", "resource-properties",
    "context", "bearer-token", "request-id",
)

_RESULT_IDS = (
    "result-summary", "result-http-status", "result-decision",
    "result-outcome", "result-outcome-explanation", "result-xacml-decision",
    "result-xacml-status", "result-consumer", "result-resource",
    "result-approval-status", "result-policy-version", "result-ledger-seq",
    "result-ledger-hash", "result-action-digest", "determining-policies",
    "result-reasons", "result-raw", "request-preview",
)


def _manifest() -> Manifest:
    manifest = Manifest(
        node="authzen-console-node",
        informational=["meter_id", "valve_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="authzen-console-steward",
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


def _payload(*, subject_id="agent:authzen-console", tool="read_meter", arguments=None):
    """The exact JSON the console form composes for these field values."""
    return {
        "subject": {"type": "workload", "id": subject_id, "properties": {}},
        "action": {"name": tool, "properties": arguments or {}},
        "resource": {"type": "tool", "id": tool, "properties": {}},
        "context": {"source": "authzen-console"},
    }


def _serve(**handler_kwargs):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    handler_kwargs.setdefault("bearer_tokens", [TOKEN])
    handler_kwargs.setdefault("principal_binding", "pep")
    handler = make_handler(_gateway(), **handler_kwargs)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.05)
    return server, thread, port


def _stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def _request(port, method, path, body=None, token=None, content_type=None):
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if content_type is not None:
        req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers.get_content_type(), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get_content_type(), exc.read().decode("utf-8")


def _evaluate(port, payload, token=TOKEN):
    status, _ctype, body = _request(
        port, "POST", authzen.AUTHZEN_PATH,
        body=json.dumps(payload), token=token, content_type="application/json",
    )
    return status, json.loads(body)


# -- renderer ---------------------------------------------------------------


def test_console_html_has_form_result_panel_and_endpoint():
    page = render_authzen_console_html()
    assert page.startswith("<!doctype html>")
    assert "<title>Lokahi AuthZEN console</title>" in page
    assert f'id="authzen-form"' in page
    assert f'action="{authzen.AUTHZEN_PATH}"' in page
    assert authzen.AUTHZEN_PATH in page  # POST target named in the copy
    assert "fetch(EVALUATION_PATH" in page or "fetch(" in page
    for field in _FORM_FIELDS:
        assert f'id="{field}"' in page, field
        assert f'for="{field}"' in page, field
    for label in ("subject.type", "subject.id", "subject.properties",
                  "action.name", "action.properties",
                  "resource.type", "resource.id", "resource.properties",
                  "context (JSON object)"):
        assert label in page, label
    for element_id in _RESULT_IDS:
        assert f'id="{element_id}"' in page, element_id
    for text in ("Determining policies", "context.xacml.determining_policies",
                 "context.outcome", "AuthZEN decision", "Outcome",
                 "XACML decision", "Policy ID", "Policy version",
                 "Policy issuer", "Policy digest"):
        assert text in page, text


def test_console_html_is_self_contained_and_text_only():
    page = render_authzen_console_html()
    lowered = page.lower()
    assert "<link" not in lowered
    assert 'src="' not in lowered and "src='" not in lowered
    assert "@import" not in lowered
    assert "http://" not in lowered and "https://" not in lowered
    # Response data is rendered with textContent only, never innerHTML.
    assert "innerHTML" not in page
    assert "textContent" in page
    # The token field is a password kept out of the URL/preview payload.
    assert 'type="password"' in page
    assert "never placed in the URL" in page


def test_console_html_escapes_title_and_evaluation_path():
    page = render_authzen_console_html(
        title="<script>alert(1)</script>",
        evaluation_path='/x/"><script>alert(2)</script>',
    )
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script>alert(2)</script>" not in page
    assert '"><script>alert(2)</script>' not in page
    # The path survives only as a unicode-escaped JS string literal.
    assert "\\u003cscript\\u003ealert(2)" in page


def test_console_html_is_deterministic():
    assert render_authzen_console_html() == render_authzen_console_html()
    assert console.AUTHZEN_CONSOLE_PATH == "/authzen-console"


def test_static_html_file_matches_renderer():
    path = os.path.join(ROOT, "lokahi-authzen.html")
    with open(path, encoding="utf-8") as handle:
        on_disk = handle.read()
    assert on_disk == render_authzen_console_html()


# -- live HTTP surface ------------------------------------------------------


def test_console_route_requires_the_handler_auth():
    server, thread, port = _serve()
    try:
        status, _ctype, _body = _request(port, "GET", AUTHZEN_CONSOLE_PATH)
        assert status == 401
        status, _ctype, _body = _request(port, "GET", AUTHZEN_CONSOLE_PATH, token="wrong")
        assert status == 401
    finally:
        _stop(server, thread)


def test_console_page_renders_over_http():
    server, thread, port = _serve()
    try:
        status, ctype, body = _request(port, "GET", AUTHZEN_CONSOLE_PATH, token=TOKEN)
        assert status == 200
        assert ctype == "text/html"
        assert 'id="authzen-form"' in body
        assert f'action="{authzen.AUTHZEN_PATH}"' in body
        assert "determining-policies" in body
    finally:
        _stop(server, thread)


def test_console_route_can_be_disabled():
    server, thread, port = _serve(authzen_console_enabled=False)
    try:
        status, _ctype, _body = _request(port, "GET", AUTHZEN_CONSOLE_PATH, token=TOKEN)
        assert status == 404
        # The evaluation endpoint itself is unaffected by the UI toggle.
        status, body = _evaluate(port, _payload(arguments={"meter_id": "M-1"}))
        assert status == 200
        assert body["decision"] is True
    finally:
        _stop(server, thread)


def test_evaluation_round_trip_allow_carries_outcome_and_xacml():
    server, thread, port = _serve()
    try:
        # The browser loads the console, then POSTs what the form composes.
        status, _ctype, _page = _request(port, "GET", AUTHZEN_CONSOLE_PATH, token=TOKEN)
        assert status == 200

        status, body = _evaluate(port, _payload(arguments={"meter_id": "M-1"}))
        assert status == 200
        assert body["decision"] is True
        context = body["context"]
        assert context["outcome"] == "ALLOW"
        assert context["consumer"] == "agent:authzen-console"
        xacml = context["xacml"]
        assert xacml["decision"] == "Permit"
        assert xacml["lokahi_outcome"] == "ALLOW"
        assert "policy_version" in xacml
        policies = xacml["determining_policies"]
        assert policies, xacml
        for policy in policies:
            assert set(policy) == {
                "policy_id", "policy_version", "policy_issuer", "policy_digest",
            }
            assert policy["policy_id"]
    finally:
        _stop(server, thread)


def test_evaluation_round_trip_deny_and_refused_stay_distinct():
    server, thread, port = _serve()
    try:
        # A rule said no: FORBIDDEN / Deny, still HTTP 200, boolean false.
        status, body = _evaluate(
            port, _payload(tool="not_in_manifest", arguments={})
        )
        assert status == 200
        assert body["decision"] is False
        assert body["context"]["outcome"] == "FORBIDDEN"
        assert body["context"]["xacml"]["decision"] == "Deny"
        assert body["context"]["xacml"]["determining_policies"]

        # Permission could not be established (pending approval):
        # REFUSED / Indeterminate, never reported as a policy denial.
        status, body = _evaluate(
            port, _payload(tool="cut_valve", arguments={"valve_id": "V-1"})
        )
        assert status == 200
        assert body["decision"] is False
        assert body["context"]["outcome"] == "REFUSED"
        assert body["context"]["xacml"]["decision"] == "Indeterminate"
    finally:
        _stop(server, thread)
