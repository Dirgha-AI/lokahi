# -*- coding: utf-8 -*-
"""Lokahi UI L3 receipt viewer/verifier: submit a bundle, get four answers.

Covers the pure verifier (``lokahi_receipt_viewer``) and the live
``GET``/``POST /receipts/verify`` surface on ``lokahi_http``:

* valid SCITT/DAK bundle -> chain valid, signature valid, verdict shown;
* 1-byte tampered payload -> tampering detected, overall not verified;
* bad signature -> signature invalid (and *not* reported as tampering);
* malformed bundle -> clean refusal, no traceback, HTTP 400;
* every bundle-derived value is HTML-escaped;
* the route follows the existing bearer-auth convention and can be disabled.
"""
import base64
import copy
import json
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import lokahi_dak as dak  # noqa: E402
import lokahi_scitt as scitt  # noqa: E402
from lokahi import COMPLIANT, Action, Decision, Ledger, Manifest, Signer  # noqa: E402
from lokahi_evidence import build_evidence  # noqa: E402
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402
from lokahi_receipt_viewer import (  # noqa: E402
    RECEIPT_VIEWER_PATH,
    render_receipt_result_html,
    render_receipt_viewer_form_html,
    verify_receipt_bundle,
)
import lokahi_receipt_viewer as viewer  # noqa: E402

TOKEN = "receipt-viewer-token"
BASE_NOW = 1_700_000_000.0
HMAC_KEY = b"scitt-test-hmac-key-012345"
HMAC_KID = "dak-test-1"
HS_KID = "scitt-test-hmac-1"
KEYS = {HMAC_KID: HMAC_KEY, HS_KID: HMAC_KEY}
MANIFEST_KEY = b"evidence-test-key-0123456789"


def _issuer(now=BASE_NOW, count=2):
    pack = dak.load_pack(os.path.join(ROOT, "policies", "dak-coding-agent-mcp.json"))
    issuer = dak.ReceiptIssuer(
        hmac_key=HMAC_KEY, key_id=HMAC_KID, checkpoint_every=1, ttl_seconds=3600
    )
    evaluator = dak.DAKEvaluator(pack, issuer=issuer)
    for i in range(count):
        evaluator.evaluate_tool_call(
            "read_file", {"path": f"file-{i}.txt"},
            principal_kind="agent", residency="allowed",
            provenance="capability_token", now=now, nonce=f"viewer-nonce-{i}",
        )
    return issuer


def _scitt_bundle(now=BASE_NOW):
    issuer = _issuer(now=now)
    statements = scitt.wrap_receipts(
        issuer.receipts, issuer.checkpoints, signer=Signer(HMAC_KEY), key_id=HS_KID
    )
    bundle = {
        "statements": statements,
        "receipts": issuer.receipts,
        "checkpoints": issuer.checkpoints,
    }
    return bundle, issuer


def _b64url_decode(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _tamper_one_byte(bundle):
    """Flip exactly one byte inside the first statement's payload."""
    tampered = copy.deepcopy(bundle)
    raw = bytearray(_b64url_decode(tampered["statements"][0]["payload"]))
    raw[len(raw) // 2] ^= 0x01
    tampered["statements"][0]["payload"] = _b64url_encode(bytes(raw))
    return tampered


def _bad_signature(bundle):
    bad = copy.deepcopy(bundle)
    first = bad["statements"][0]["signature"][0]
    bad["statements"][0]["signature"] = ("A" if first != "A" else "B") + bad["statements"][0]["signature"][1:]
    return bad


def _check(result, name):
    for entry in result["checks"]:
        if entry["check"] == name:
            return entry
    raise AssertionError(f"check {name!r} not in {[c['check'] for c in result['checks']]}")


# -- pure verifier: valid bundles ---------------------------------------------

def test_valid_scitt_bundle_chain_signature_and_verdict():
    bundle, issuer = _scitt_bundle()
    result = verify_receipt_bundle(bundle, keys=KEYS, now=BASE_NOW)
    assert result["malformed"] is False
    assert result["ok"] is True, result
    assert result["chain_valid"] is True
    assert result["signature_valid"] is True
    assert result["tamper_detected"] is False
    assert result["verdict"] == "ALLOW"
    assert result["receipt_id"] == issuer.receipts[-1]["receipt_id"]
    assert result["receipt_ids"] == [r["receipt_id"] for r in issuer.receipts]
    assert "verdict ALLOW" in result["summary"]


def test_valid_dak_chain_bundle_verifies():
    issuer = _issuer()
    bundle = {"receipts": issuer.receipts, "checkpoints": issuer.checkpoints}
    result = verify_receipt_bundle(bundle, keys={HMAC_KID: HMAC_KEY}, now=BASE_NOW)
    assert result["ok"] is True, result
    assert result["chain_valid"] is True
    assert result["signature_valid"] is True
    assert result["tamper_detected"] is False
    assert result["verdict"] == "ALLOW"


def test_scitt_bundle_without_separate_receipts_still_chains():
    bundle, _issuer_obj = _scitt_bundle()
    slim = {"statements": bundle["statements"]}
    result = verify_receipt_bundle(slim, keys=KEYS, now=BASE_NOW)
    assert result["ok"] is True, result
    assert result["chain_valid"] is True
    assert result["verdict"] == "ALLOW"


def test_summary_names_failed_checks_beside_valid_signature():
    # Nit: ``signature valid`` speaks only for the signature. When a
    # non-signature check failed the summary must name it, so a valid
    # signature is never read as an overall-valid bundle.
    result = viewer._finish(
        viewer._base_result("dak"),
        [
            {"check": "receipt signatures", "passed": True, "detail": ""},
            {"check": "policy digest", "passed": False, "detail": "mismatch"},
        ],
        chain_valid=True,
        signature_valid=True,
        tamper_detected=False,
        raw_verdict="compliant",
        receipt_ids=["r-1"],
        require_checkpoint=True,
    )
    assert result["signature_valid"] is True
    assert result["ok"] is False
    assert "signature valid" in result["summary"]
    assert "failed checks: policy digest" in result["summary"]


def test_no_keys_fails_closed_on_signature():
    bundle, _issuer_obj = _scitt_bundle()
    result = verify_receipt_bundle(bundle, now=BASE_NOW)
    assert result["ok"] is False
    assert result["signature_valid"] is False


def test_valid_evidence_pack_verifies():
    manifest = Manifest(
        node="viewer-node",
        informational=["data_reading"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="steward-1",
    )
    manifest.sign(Signer(MANIFEST_KEY))
    ledger = Ledger()
    ledger.append(
        Decision(COMPLIANT, []),
        Action(requester="svc-a", tool="read_meter", features=[], jurisdiction="IN-DL"),
        manifest, ts=int(BASE_NOW),
    )
    bundle = build_evidence(ledger.entries, 0, manifest)
    result = verify_receipt_bundle(bundle, manifest_key=MANIFEST_KEY.decode())
    assert result["ok"] is True, result
    assert result["chain_valid"] is True
    assert result["signature_valid"] is True
    assert result["verdict"] == "ALLOW"


# -- pure verifier: tamper, bad signature, malformed --------------------------

def test_one_byte_payload_tamper_detected():
    bundle, _issuer_obj = _scitt_bundle()
    result = verify_receipt_bundle(_tamper_one_byte(bundle), keys=KEYS, now=BASE_NOW)
    assert result["malformed"] is False
    assert result["ok"] is False
    assert result["tamper_detected"] is True
    assert _check(result, "payload digest")["passed"] is False


def test_tampered_dak_receipt_detected():
    issuer = _issuer()
    bundle = {"receipts": issuer.receipts, "checkpoints": issuer.checkpoints}
    tampered = copy.deepcopy(bundle)
    tampered["receipts"][0]["tool_name"] = "evil_tool"
    result = verify_receipt_bundle(tampered, keys={HMAC_KID: HMAC_KEY}, now=BASE_NOW)
    assert result["ok"] is False
    assert result["tamper_detected"] is True
    assert result["chain_valid"] is False
    assert _check(result, "receipt hashes")["passed"] is False


def test_bad_signature_is_signature_invalid_not_tamper():
    bundle, _issuer_obj = _scitt_bundle()
    result = verify_receipt_bundle(_bad_signature(bundle), keys=KEYS, now=BASE_NOW)
    assert result["ok"] is False
    assert result["signature_valid"] is False
    assert result["tamper_detected"] is False
    assert result["chain_valid"] is True
    assert _check(result, "signature")["passed"] is False
    assert _check(result, "payload digest")["passed"] is True


def test_malformed_bundles_are_clean_refusals():
    for garbage in (None, "not json", 42, ["a", "list"], {}, {"foo": 1},
                    {"receipts": "nope"}, {"statements": []}, {"receipts": []}):
        result = verify_receipt_bundle(garbage, keys=KEYS, now=BASE_NOW)
        assert result["malformed"] is True, garbage
        assert result["ok"] is False
        assert result["chain_valid"] is False
        assert result["signature_valid"] is False
        page = render_receipt_result_html(result)
        assert "Malformed bundle" in page
        assert "Traceback" not in page


def test_wrapped_bundle_is_unwrapped():
    bundle, _issuer_obj = _scitt_bundle()
    result = verify_receipt_bundle({"bundle": bundle}, keys=KEYS, now=BASE_NOW)
    assert result["ok"] is True, result


# -- rendering -----------------------------------------------------------------

def test_result_html_shows_four_answers_as_text():
    bundle, issuer = _scitt_bundle()
    result = verify_receipt_bundle(bundle, keys=KEYS, now=BASE_NOW)
    page = render_receipt_result_html(result)
    assert "Receipt verified" in page
    for label in ("Chain valid", "Signature valid", "Tampering", "Verdict"):
        assert label in page, label
    assert issuer.receipts[-1]["receipt_id"] in page
    assert ">ALLOW</span>" in page
    assert "PASS" in page


def test_result_html_not_applicable_verdict_has_own_label_and_explanation():
    # T-249: any verdict styling shows NOT_APPLICABLE as its own labelled
    # state -- verdict-not_applicable class plus "no rule matched" --
    # not as ALLOW, FORBIDDEN/DENY or REFUSED.
    result = {
        "ok": False, "malformed": False, "format": "dak-receipt-chain",
        "chain_valid": True, "signature_valid": True, "tamper_detected": False,
        "verdict": "NOT_APPLICABLE", "raw_verdict": "EFFECT_NO_MATCH",
        "receipt_id": "r-na", "receipt_ids": ["r-na"],
        "checks": [], "errors": [], "summary": "verdict NOT_APPLICABLE",
    }
    page = render_receipt_result_html(result)
    assert ">NOT_APPLICABLE</span>" in page
    assert "verdict-not_applicable" in page
    assert "no rule matched" in page
    assert ">ALLOW</span>" not in page
    assert ">FORBIDDEN</span>" not in page
    assert ">REFUSED</span>" not in page


def test_result_html_escapes_bundle_derived_values():
    result = {
        "ok": False, "malformed": False, "format": "<script>alert(1)</script>",
        "chain_valid": False, "signature_valid": False, "tamper_detected": True,
        "verdict": "UNMEASURABLE", "raw_verdict": "<img src=x onerror=alert(2)>",
        "receipt_id": "<script>alert(3)</script>",
        "receipt_ids": ["<script>alert(3)</script>"],
        "checks": [{"check": "<b>check</b>", "passed": False,
                    "detail": "<script>alert(4)</script>"}],
        "errors": ["<script>alert(5)</script>"],
        "summary": "chain invalid",
    }
    page = render_receipt_result_html(result)
    for raw in ("<script>alert(1)</script>", "<img src=x onerror=alert(2)>",
                "<script>alert(3)</script>", "<b>check</b>",
                "<script>alert(4)</script>", "<script>alert(5)</script>"):
        assert raw not in page, raw
    assert "&lt;script&gt;alert(3)&lt;/script&gt;" in page


def test_form_html_has_bundle_textarea():
    page = render_receipt_viewer_form_html()
    assert f'action="{RECEIPT_VIEWER_PATH}"' in page
    assert 'name="bundle"' in page
    assert "never taken from the bundle" in page


# -- live HTTP surface -----------------------------------------------------------

class _StubGateway:
    pass


def _serve(**handler_kwargs):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    handler_kwargs.setdefault("bearer_tokens", [TOKEN])
    handler_kwargs.setdefault("receipt_viewer_keys", KEYS)
    handler = make_handler(_StubGateway(), **handler_kwargs)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.05)
    return server, thread, port


def _request(port, method, path, body=None, token=None, accept=None, content_type=None):
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    if accept is not None:
        req.add_header("Accept", accept)
    if content_type is not None:
        req.add_header("Content-Type", content_type)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers.get_content_type(), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get_content_type(), exc.read().decode("utf-8")


def _stop(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=2.0)


def test_http_requires_auth_for_form_and_post():
    server, thread, port = _serve()
    try:
        status, _ctype, _body = _request(port, "GET", RECEIPT_VIEWER_PATH)
        assert status == 401
        status, _ctype, _body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body="{}", content_type="application/json"
        )
        assert status == 401
    finally:
        _stop(server, thread)


def test_http_form_page_renders():
    server, thread, port = _serve()
    try:
        status, ctype, body = _request(port, "GET", RECEIPT_VIEWER_PATH, token=TOKEN)
        assert status == 200
        assert ctype == "text/html"
        assert 'name="bundle"' in body
    finally:
        _stop(server, thread)


def test_http_post_json_valid_bundle():
    bundle, issuer = _scitt_bundle(now=time.time())
    server, thread, port = _serve()
    try:
        status, ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body=json.dumps(bundle),
            token=TOKEN, accept="application/json", content_type="application/json",
        )
        assert status == 200
        assert ctype == "application/json"
        result = json.loads(body)
        assert result["ok"] is True, result
        assert result["chain_valid"] is True
        assert result["signature_valid"] is True
        assert result["tamper_detected"] is False
        assert result["verdict"] == "ALLOW"
        assert result["receipt_id"] == issuer.receipts[-1]["receipt_id"]
    finally:
        _stop(server, thread)


def test_http_post_wrapped_bundle_html_result():
    bundle, _issuer_obj = _scitt_bundle(now=time.time())
    server, thread, port = _serve()
    try:
        status, ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH,
            body=json.dumps({"bundle": bundle}),
            token=TOKEN, content_type="application/json",
        )
        assert status == 200
        assert ctype == "text/html"
        assert "Receipt verified" in body
        assert "Chain valid" in body and "Signature valid" in body
        assert ">ALLOW</span>" in body
    finally:
        _stop(server, thread)


def test_http_post_form_encoded_bundle():
    bundle, _issuer_obj = _scitt_bundle(now=time.time())
    server, thread, port = _serve()
    try:
        form = urllib.parse.urlencode({"bundle": json.dumps(bundle), "format": "json"})
        status, ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body=form, token=TOKEN,
            content_type="application/x-www-form-urlencoded",
        )
        assert status == 200
        assert ctype == "application/json"
        assert json.loads(body)["ok"] is True
    finally:
        _stop(server, thread)


def test_http_get_with_bundle_query_json():
    bundle, _issuer_obj = _scitt_bundle(now=time.time())
    server, thread, port = _serve()
    try:
        query = urllib.parse.urlencode({"bundle": json.dumps(bundle), "format": "json"})
        status, ctype, body = _request(
            port, "GET", f"{RECEIPT_VIEWER_PATH}?{query}", token=TOKEN
        )
        assert status == 200
        assert ctype == "application/json"
        result = json.loads(body)
        assert result["ok"] is True, result
        assert result["verdict"] == "ALLOW"
    finally:
        _stop(server, thread)


def test_http_tampered_and_bad_signature_results():
    bundle, _issuer_obj = _scitt_bundle(now=time.time())
    server, thread, port = _serve()
    try:
        status, _ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH,
            body=json.dumps(_tamper_one_byte(bundle)),
            token=TOKEN, accept="application/json", content_type="application/json",
        )
        assert status == 200
        result = json.loads(body)
        assert result["ok"] is False
        assert result["tamper_detected"] is True

        status, _ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH,
            body=json.dumps(_bad_signature(bundle)),
            token=TOKEN, accept="application/json", content_type="application/json",
        )
        assert status == 200
        result = json.loads(body)
        assert result["ok"] is False
        assert result["signature_valid"] is False
        assert result["tamper_detected"] is False
    finally:
        _stop(server, thread)


def test_http_malformed_bundles_refused_cleanly():
    server, thread, port = _serve()
    try:
        # Not JSON at all.
        status, _ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body="{not json",
            token=TOKEN, accept="application/json", content_type="application/json",
        )
        assert status == 400
        assert "Traceback" not in body
        assert json.loads(body)["error"] == "malformed_bundle"

        # JSON, but not a recognisable bundle.
        status, _ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body=json.dumps({"foo": 1}),
            token=TOKEN, accept="application/json", content_type="application/json",
        )
        assert status == 400
        assert "Traceback" not in body
        assert json.loads(body)["error"] == "malformed_bundle"

        # HTML mode: refusal page, still no traceback.
        status, ctype, body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body="{not json",
            token=TOKEN, content_type="application/json",
        )
        assert status == 400
        assert ctype == "text/html"
        assert "Malformed bundle" in body
        assert "Traceback" not in body

        # GET with garbage in the query.
        query = urllib.parse.urlencode({"bundle": "{oops", "format": "json"})
        status, _ctype, body = _request(
            port, "GET", f"{RECEIPT_VIEWER_PATH}?{query}", token=TOKEN
        )
        assert status == 400
        assert "Traceback" not in body
    finally:
        _stop(server, thread)


def test_http_viewer_can_be_disabled():
    server, thread, port = _serve(receipt_viewer_enabled=False)
    try:
        status, _ctype, _body = _request(port, "GET", RECEIPT_VIEWER_PATH, token=TOKEN)
        assert status == 404
        status, _ctype, _body = _request(
            port, "POST", RECEIPT_VIEWER_PATH, body="{}",
            token=TOKEN, content_type="application/json",
        )
        assert status == 404
    finally:
        _stop(server, thread)
