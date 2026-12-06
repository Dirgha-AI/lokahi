# -*- coding: utf-8 -*-
"""Lokahi UI L0 decision log: four verdicts, receipt state, four questions.

Covers the pure renderer (``lokahi_decision_log_ui``) and the live
``GET /decisions`` surface on the existing ``lokahi_http`` handler:

* every verdict renders as a text label from the four-verdict vocabulary
  (ALLOW / CLAMPED / FORBIDDEN / UNMEASURABLE), never colour alone;
* unknown or pending engine verdicts fail closed to UNMEASURABLE;
* receipt state per row is missing / recorded / verified and is derived --
  a verified claim with no receipt id is ``missing``, a tampered ledger
  chain demotes ``verified`` to ``recorded``;
* one row answers time, principal, action, resource, and carries verdict,
  policy version and receipt id.
"""
import os
import socket
import sys
import threading
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import COMPLIANT, FORBIDDEN, Action, Decision, Ledger, Manifest  # noqa: E402
from lokahi_decision_log_ui import (  # noqa: E402
    DECISIONS_PATH,
    normalize_row,
    normalize_verdict,
    receipt_state_for,
    render_decision_log_html,
    rows_from_ledger,
)
from lokahi_http import ThreadingHTTPServer, make_handler  # noqa: E402

TOKEN = "decision-log-token"

ENTRY = {
    "ts": 1735689600,  # 2025-01-01T00:00:00Z
    "principal": "svc-meter-reader",
    "action": "read_meter",
    "resource": "meter-42",
}


def _entry(**overrides):
    entry = dict(ENTRY)
    entry.update(overrides)
    return entry


class _StubGateway:
    def __init__(self, ledger):
        self.ledger = ledger


def _manifest():
    return Manifest(
        node="ui-node",
        informational=["data_reading"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={},
        expires="2030-01-01T00:00:00Z",
        steward="steward-1",
    )


def _ledger_with_three_rows():
    manifest = _manifest()
    ledger = Ledger()
    ledger.append(
        Decision(COMPLIANT, []),
        Action(requester="svc-a", tool="read_meter", features=[], jurisdiction="IN-DL"),
        manifest, ts=1735689600,
    )
    ledger.append_event(
        "CLAMPED", ["window_clamped"], node="ui-node", ts=1735689660,
        extra={"tool": "pay_invoice", "requester": "svc-b",
               "resource": "acct-9", "policy_version": "2026-12-01"},
    )
    ledger.append(
        Decision(FORBIDDEN, ["tool_not_in_manifest:cut_valve"]),
        Action(requester="svc-c", tool="cut_valve", features=[], jurisdiction="IN-DL"),
        manifest, ts=1735689720,
    )
    return ledger


def _get(port, path, token=None):
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}")
    if token is not None:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.headers.get_content_type(), resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get_content_type(), exc.read().decode("utf-8")


def _serve(gateway):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    handler = make_handler(gateway, bearer_tokens=[TOKEN])
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    time.sleep(0.05)
    return server, thread, port


# -- verdict vocabulary ----------------------------------------------------

def test_four_verdicts_render_as_text_labels():
    html = render_decision_log_html([
        _entry(verdict="ALLOW", receipt_id="r-allow"),
        _entry(verdict="CLAMPED", receipt_id="r-clamped"),
        _entry(verdict="FORBIDDEN", receipt_id="r-forbidden"),
        _entry(verdict="UNMEASURABLE", receipt_id="r-unmeasurable"),
    ])
    for label in ("ALLOW", "CLAMPED", "FORBIDDEN", "UNMEASURABLE"):
        assert f">{label}</span>" in html, label
        assert f"verdict-{label.lower()}" in html, label


def test_engine_verdicts_map_onto_ui_vocabulary():
    assert normalize_verdict("compliant") == "ALLOW"
    assert normalize_verdict("Compliant") == "ALLOW"
    assert normalize_verdict("forbidden") == "FORBIDDEN"
    # T-164: a bare REFUSE carries no deny reason, so it is REFUSED (could
    # not establish permission), not FORBIDDEN...
    assert normalize_verdict("REFUSE") == "REFUSED"
    # ...while the same word with a concrete deny reason is FORBIDDEN, and
    # a forbidden verdict with a could-not-establish reason is REFUSED.
    assert normalize_verdict("REFUSE", ["tool_on_pack_deny_list"]) == "FORBIDDEN"
    assert normalize_verdict("forbidden", ["unsigned_manifest"]) == "REFUSED"
    assert normalize_verdict("CLAMPED") == "CLAMPED"


def test_unknown_and_pending_verdicts_fail_closed():
    # T-164: recognised pending/could-not-establish verdicts are REFUSED;
    # only unreadable rows (unknown word, missing, malformed) are
    # UNMEASURABLE. Both stay fail-closed -- never ALLOW.
    for raw in ("escalate", "pending"):
        assert normalize_verdict(raw) == "REFUSED", raw
    for raw in ("something_new", "", None, 42, {"x": 1}):
        assert normalize_verdict(raw) == "UNMEASURABLE", raw
    html = render_decision_log_html([_entry(verdict="escalate", receipt_id="r-1")])
    assert ">REFUSED</span>" in html
    assert ">ALLOW</span>" not in html


# -- receipt state ---------------------------------------------------------

def test_receipt_state_missing_without_identifier():
    assert receipt_state_for(_entry(verdict="ALLOW")) == "missing"
    # A verdict of verified with nothing to verify must not survive.
    row = normalize_row(_entry(verdict="ALLOW", receipt_state="verified",
                               receipt_verified=True))
    assert row["receipt_state"] == "missing"
    assert row["receipt_id"] == ""


def test_receipt_state_recorded_with_identifier_unverified():
    assert receipt_state_for(_entry(verdict="ALLOW", hash="abc123")) == "recorded"
    row = normalize_row(_entry(verdict="ALLOW", receipt_id="r-1"), chain_verified=False)
    assert row["receipt_state"] == "recorded"
    html = render_decision_log_html([row])
    assert ">recorded</td>" in html.replace("\n", "")


def test_receipt_state_verified_when_chain_verified():
    row = normalize_row(_entry(verdict="ALLOW", hash="abc123"), chain_verified=True)
    assert row["receipt_state"] == "verified"
    # Re-normalising a verified row keeps it verified (renderer is idempotent).
    assert normalize_row(row)["receipt_state"] == "verified"
    html = render_decision_log_html([row])
    assert ">verified</td>" in html.replace("\n", "")


def test_receipt_id_sources():
    assert normalize_row(_entry(verdict="ALLOW", receipt_id="r-9"))["receipt_id"] == "r-9"
    assert normalize_row(_entry(verdict="ALLOW", hash="h-9"))["receipt_id"] == "h-9"
    assert normalize_row(
        _entry(verdict="ALLOW", receipt={"receipt_id": "r-nested"})
    )["receipt_id"] == "r-nested"


# -- the four questions on one row -----------------------------------------

def test_row_answers_four_questions_plus_verdict_policy_and_receipt():
    row = normalize_row(_entry(
        verdict="CLAMPED", policy_version="2026-12-01",
        receipt_id="rcpt-42", reasons=["window_clamped"],
    ))
    assert row["time"] == "2025-01-01T00:00:00Z"
    assert row["principal"] == "svc-meter-reader"
    assert row["action"] == "read_meter"
    assert row["resource"] == "meter-42"
    assert row["verdict"] == "CLAMPED"
    assert row["policy_version"] == "2026-12-01"
    assert row["receipt_id"] == "rcpt-42"

    html = render_decision_log_html([row])
    for header in ("Time", "Principal", "Action", "Resource",
                   "Verdict", "Policy version", "Receipt ID", "Receipt state"):
        assert f'<th scope="col">{header}</th>' in html, header
    for value in ("2025-01-01T00:00:00Z", "svc-meter-reader", "read_meter",
                  "meter-42", "CLAMPED", "2026-12-01", "rcpt-42", "window_clamped"):
        assert value in html, value


def test_ledger_entry_shape_maps_requester_tool_and_node():
    row = rows_from_ledger(_ledger_with_three_rows())[0]
    assert row["time"] == "2025-01-01T00:00:00Z"
    assert row["principal"] == "svc-a"
    assert row["action"] == "read_meter"
    assert row["resource"] == "ui-node"
    assert row["verdict"] == "ALLOW"
    assert row["receipt_id"]  # ledger hash
    assert row["receipt_state"] == "verified"  # intact chain


def test_tampered_ledger_demotes_verified_to_recorded():
    ledger = _ledger_with_three_rows()
    rows = rows_from_ledger(ledger)
    assert [r["receipt_state"] for r in rows] == ["verified"] * 3
    ledger.entries[1]["verdict"] = "compliant"  # tamper after sealing
    rows = rows_from_ledger(ledger)
    assert rows[0]["receipt_state"] == "verified"
    assert rows[1]["receipt_state"] == "recorded"
    assert rows[2]["receipt_state"] == "recorded"


def test_html_is_escaped():
    html = render_decision_log_html([
        _entry(principal="<script>alert(1)</script>", verdict="ALLOW", receipt_id="r-1")
    ])
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script>alert(1)</script>" not in html


def test_empty_log_still_renders_headers():
    html = render_decision_log_html([])
    assert "No decisions recorded." in html
    assert '<th scope="col">Verdict</th>' in html
    assert "UNMEASURABLE 0" in html


def test_malformed_row_renders_unmeasurable_unknowns():
    row = normalize_row("not-a-dict")
    assert row["verdict"] == "UNMEASURABLE"
    assert row["principal"] == "unknown"
    assert row["receipt_state"] == "missing"
    html = render_decision_log_html([row])
    assert ">UNMEASURABLE</span>" in html


# -- live HTTP surface -----------------------------------------------------

def test_decisions_route_requires_auth_and_renders_ledger():
    server, thread, port = _serve(_StubGateway(_ledger_with_three_rows()))
    try:
        status, _ctype, _body = _get(port, DECISIONS_PATH)
        assert status == 401

        status, ctype, body = _get(port, DECISIONS_PATH, token=TOKEN)
        assert status == 200
        assert ctype == "text/html"
        for label in (">ALLOW</span>", ">CLAMPED</span>", ">FORBIDDEN</span>"):
            assert label in body, label
        for value in ("svc-a", "read_meter", "ui-node", "svc-b", "acct-9",
                      "2026-12-01", "tool_not_in_manifest:cut_valve"):
            assert value in body, value
        assert ">verified</td>" in body.replace("\n", "")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_decisions_route_can_be_disabled():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    handler = make_handler(_StubGateway(Ledger()), decision_log_enabled=False)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        status, _ctype, _body = _get(port, DECISIONS_PATH)
        assert status == 404
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)
