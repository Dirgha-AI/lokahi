# -*- coding: utf-8 -*-
"""AuthZEN evaluation console (Lokahi UI L5): compose, evaluate, read.

A developer tool and a conformance demonstration in one page: the operator
composes an OpenID AuthZEN Authorization API 1.0 Access Evaluation request
(``subject`` / ``action`` / ``resource`` / ``context``), the console POSTs it
to the PDP endpoint (``POST /access/v1/evaluation``, see
``lokahi_authzen.AUTHZEN_PATH``) and renders the decision it returns --
the AuthZEN ``decision`` boolean, the Lokahi ``context.outcome``
(ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE), the determining policies
and the full XACML view (``context.xacml``, T-250) -- never colour alone.

The page is self-contained (inline CSS and JavaScript, no CDN, no external
resources) and pure stdlib on the server side: this module only renders
HTML, and every value interpolated into the page is HTML-escaped while the
JavaScript writes response data with ``textContent`` only (no
``innerHTML``), so a response cannot inject markup into the console.

Authentication is unchanged: ``lokahi_http`` gates this page with the same
``_auth_consumer`` check as ``/decisions`` and ``/receipts/verify`` (static
bearer allowlist or OAuth verifier), and the evaluation endpoint keeps its
own authentication. The optional bearer-token field below is sent only as
the ``Authorization`` header of this console's own evaluation request, is
kept in page memory only (never stored), and is never placed in the URL.
"""
from __future__ import annotations

import html
import json
from typing import Any

import lokahi_authzen

__all__ = [
    "AUTHZEN_CONSOLE_PATH",
    "render_authzen_console_html",
]

AUTHZEN_CONSOLE_PATH = "/authzen-console"

# Mirrors the decision-log / receipt-viewer house style: system-ui, bordered
# tables, verdicts as text labels with a plain-text explanation alongside.
_STYLE = (
    "body{font-family:system-ui;max-width:72rem;margin:3rem auto;padding:0 1rem}"
    "table{border-collapse:collapse;width:100%;margin:1rem 0}"
    "th,td{border:1px solid #999;padding:.4rem .6rem;text-align:left;vertical-align:top}"
    "fieldset{border:1px solid #999;margin:0 0 1rem;padding:1rem}"
    "legend{font-weight:700;padding:0 .4rem}"
    ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(16rem,1fr));gap:1rem}"
    ".field label{display:block;font-weight:600;margin-bottom:.3rem}"
    ".field input,.field textarea{width:100%;box-sizing:border-box;padding:.4rem}"
    ".field textarea{min-height:6rem;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    "input.mono,textarea.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}"
    "pre{border:1px solid #999;padding:.8rem;overflow:auto;white-space:pre-wrap;word-break:break-word}"
    "code{word-break:break-all}"
    ".help{color:#555}"
    ".explanation{display:block;font-weight:400;color:#555}"
    ".decision{font-weight:700}"
    ".decision-true{color:#146c2e}"
    ".decision-false{color:#a11}"
    ".outcome-allow{color:#146c2e;font-weight:700}"
    ".outcome-forbidden{color:#a11;font-weight:700}"
    ".outcome-refused{color:#93370d;font-weight:700}"
    ".outcome-not_applicable{color:#555;font-weight:700}"
    "button{font:inherit;padding:.45rem 1rem}"
)

# The evaluation path reaches the script as a JSON string literal whose
# markup-significant characters are unicode-escaped, so a hostile or odd
# configured path can never break out of the <script> element. Response
# data is only ever assigned via textContent below -- no innerHTML anywhere.
_SCRIPT = """
"use strict";
var EVALUATION_PATH = __AUTHZEN_EVALUATION_PATH_JSON__;
var OUTCOME_EXPLANATIONS = {
  "ALLOW": "permitted",
  "FORBIDDEN": "a rule said no",
  "REFUSED": "permission could not be established",
  "NOT_APPLICABLE": "no rule matched"
};
function $(id) { return document.getElementById(id); }
function isEmpty(value) { return value === undefined || value === null || value === ""; }
function show(id, value) {
  var el = $(id);
  if (el) { el.textContent = isEmpty(value) ? "\\u2014" : String(value); }
}
function replaceChildren(el, children) {
  while (el.firstChild) { el.removeChild(el.firstChild); }
  for (var i = 0; i < children.length; i++) { el.appendChild(children[i]); }
}
function parseObjectField(id, label, errors, fields) {
  var raw = $(id).value.trim();
  if (!raw) { return {}; }
  var parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    errors.push(label + " is not valid JSON (" + err.message + ")");
    fields.push(id);
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    errors.push(label + " must be a JSON object");
    fields.push(id);
    return null;
  }
  return parsed;
}
function requiredText(id, label, errors, fields) {
  var value = $(id).value.trim();
  if (!value) {
    errors.push(label + " is required");
    fields.push(id);
  }
  return value;
}
function compose(errors, fields) {
  return {
    subject: {
      type: requiredText("subject-type", "subject.type", errors, fields),
      id: requiredText("subject-id", "subject.id", errors, fields),
      properties: parseObjectField("subject-properties", "subject.properties", errors, fields)
    },
    action: {
      name: requiredText("action-name", "action.name", errors, fields),
      properties: parseObjectField("action-properties", "action.properties", errors, fields)
    },
    resource: {
      type: requiredText("resource-type", "resource.type", errors, fields),
      id: requiredText("resource-id", "resource.id", errors, fields),
      properties: parseObjectField("resource-properties", "resource.properties", errors, fields)
    },
    context: parseObjectField("context", "context", errors, fields)
  };
}
function updatePreview() {
  var errors = [];
  var fields = [];
  var payload = compose(errors, fields);
  var preview = $("request-preview");
  if (errors.length) {
    preview.textContent = "Cannot compose request JSON:\\n- " + errors.join("\\n- ");
  } else {
    preview.textContent = JSON.stringify(payload, null, 2);
  }
}
function listItems(values) {
  var items = [];
  for (var i = 0; i < values.length; i++) {
    var li = document.createElement("li");
    li.textContent = values[i];
    items.push(li);
  }
  return items;
}
function renderReasons(values) {
  var ul = $("result-reasons");
  if (!values.length) { values = ["No reasons returned."]; }
  replaceChildren(ul, listItems(values));
}
function renderDeterminingPolicies(policies, xacmlDecision) {
  var tbody = $("determining-policies");
  if (!policies.length) {
    var emptyRow = document.createElement("tr");
    var emptyCell = document.createElement("td");
    emptyCell.setAttribute("colspan", "4");
    emptyCell.textContent = xacmlDecision === "NotApplicable"
      ? "None \\u2014 no rule matched."
      : "None returned.";
    emptyRow.appendChild(emptyCell);
    replaceChildren(tbody, [emptyRow]);
    return;
  }
  var rows = [];
  for (var i = 0; i < policies.length; i++) {
    var policy = policies[i] || {};
    var row = document.createElement("tr");
    var keys = ["policy_id", "policy_version", "policy_issuer", "policy_digest"];
    for (var k = 0; k < keys.length; k++) {
      var cell = document.createElement("td");
      cell.textContent = isEmpty(policy[keys[k]]) ? "\\u2014" : String(policy[keys[k]]);
      row.appendChild(cell);
    }
    rows.push(row);
  }
  replaceChildren(tbody, rows);
}
function renderResult(status, body, failure) {
  var context = {};
  var xacml = {};
  if (body && typeof body === "object") {
    if (body.context && typeof body.context === "object") { context = body.context; }
    if (context.xacml && typeof context.xacml === "object") { xacml = context.xacml; }
  }
  var outcome = !isEmpty(context.outcome) ? String(context.outcome)
    : (!isEmpty(xacml.lokahi_outcome) ? String(xacml.lokahi_outcome) : "");
  var summary = $("result-summary");
  var decisionEl = $("result-decision");

  if (failure) {
    summary.textContent = failure;
    decisionEl.textContent = "decision: \\u2014 (no decision returned)";
    decisionEl.className = "decision";
  } else if (body && typeof body.decision === "boolean") {
    summary.textContent = "decision: " + body.decision
      + (outcome ? " \\u00b7 outcome: " + outcome : "")
      + (status ? " \\u00b7 HTTP " + status : "");
    decisionEl.textContent = "decision: " + body.decision;
    decisionEl.className = "decision " + (body.decision ? "decision-true" : "decision-false");
  } else {
    summary.textContent = "No AuthZEN decision returned"
      + (status ? " (HTTP " + status + ")" : "");
    decisionEl.textContent = "decision: \\u2014 (no decision returned)";
    decisionEl.className = "decision";
  }

  var outcomeEl = $("result-outcome");
  outcomeEl.textContent = outcome || "\\u2014";
  outcomeEl.className = outcome
    ? "outcome outcome-" + outcome.toLowerCase()
    : "outcome";
  var explanation = OUTCOME_EXPLANATIONS[outcome] || "";
  $("result-outcome-explanation").textContent = explanation ? "\\u2014 " + explanation : "";

  show("result-http-status", status ? String(status) : "");
  show("result-xacml-decision", xacml.decision);
  var statusObj = (xacml.status && typeof xacml.status === "object") ? xacml.status : {};
  var statusText = !isEmpty(statusObj.code) ? String(statusObj.code) : "";
  if (!isEmpty(statusObj.message)) {
    statusText += (statusText ? " \\u2014 " : "") + String(statusObj.message);
  }
  show("result-xacml-status", statusText);
  show("result-consumer", context.consumer);
  var resource = "";
  if (!isEmpty(context.resource_type)) { resource = String(context.resource_type); }
  if (!isEmpty(context.resource_id)) {
    resource += (resource ? ": " : "") + String(context.resource_id);
  }
  show("result-resource", resource);
  show("result-approval-status", context.approval_status);
  show("result-policy-version", xacml.policy_version);
  show("result-ledger-seq", context.ledger_seq);
  show("result-ledger-hash", context.ledger_hash);
  show("result-action-digest", context.action_digest);

  var policies = Array.isArray(xacml.determining_policies) ? xacml.determining_policies : [];
  renderDeterminingPolicies(policies, xacml.decision);

  var reasons = [];
  if (Array.isArray(context.reasons)) {
    for (var r = 0; r < context.reasons.length; r++) {
      if (!isEmpty(context.reasons[r])) { reasons.push(String(context.reasons[r])); }
    }
  }
  if (!isEmpty(context.error)) { reasons.push("error: " + String(context.error)); }
  if (body && !isEmpty(body.error)) {
    reasons.push("error: " + String(body.error)
      + (!isEmpty(body.detail) ? " (" + String(body.detail) + ")" : ""));
  }
  if (failure) { reasons.push(failure); }
  renderReasons(reasons);

  var raw = $("result-raw");
  if (body !== null && body !== undefined) {
    raw.textContent = JSON.stringify(body, null, 2);
  } else if (failure) {
    raw.textContent = failure;
  } else {
    raw.textContent = "No response body.";
  }
}
function onSubmit(event) {
  event.preventDefault();
  var errors = [];
  var fields = [];
  var payload = compose(errors, fields);
  if (errors.length) {
    renderResult(null, null, "Request not sent \\u2014 fix the form: " + errors.join("; "));
    if (fields.length) { $(fields[0]).focus(); }
    return;
  }
  var submit = $("send");
  submit.disabled = true;
  submit.textContent = "Sending\\u2026";
  $("result-summary").textContent = "Sending evaluation request\\u2026";

  var headers = { "Content-Type": "application/json", "Accept": "application/json" };
  var token = $("bearer-token").value.trim();
  if (token) { headers["Authorization"] = "Bearer " + token; }
  var requestId = $("request-id").value.trim();
  if (requestId) { headers["X-Request-ID"] = requestId; }

  fetch(EVALUATION_PATH, {
    method: "POST",
    headers: headers,
    body: JSON.stringify(payload)
  }).then(function (response) {
    return response.text().then(function (text) {
      var parsed = null;
      try { parsed = JSON.parse(text); } catch (err) { parsed = null; }
      if (parsed === null) {
        renderResult(response.status, { error: "non_json_response" }, null);
        $("result-raw").textContent = text || "Empty response body.";
        var reasons = ["error: non_json_response"];
        renderReasons(reasons);
      } else {
        renderResult(response.status, parsed, null);
      }
    });
  }).catch(function (err) {
    renderResult(null, null, "Evaluation request failed: " + err.message);
  }).then(function () {
    submit.disabled = false;
    submit.textContent = "Evaluate access";
  });
}
$("authzen-form").addEventListener("submit", onSubmit);
$("authzen-form").addEventListener("input", updatePreview);
updatePreview();
"""


def _js_string(value: Any) -> str:
    """JSON string literal safe to embed inside a ``<script>`` element."""
    encoded = json.dumps(str(value))
    return (
        encoded.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def render_authzen_console_html(
    *,
    title: str = "Lokahi AuthZEN console",
    evaluation_path: str = lokahi_authzen.AUTHZEN_PATH,
) -> str:
    """Full evaluation-console page. All interpolated values are escaped."""
    safe_title = html.escape(title)
    safe_path_attr = html.escape(evaluation_path, quote=True)
    script = _SCRIPT.replace(
        "__AUTHZEN_EVALUATION_PATH_JSON__", _js_string(evaluation_path)
    )
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        f"<title>{safe_title}</title>"
        f"<style>{_STYLE}</style></head><body>"
        f"<h1>{safe_title}</h1>"
        "<p>Compose an OpenID <b>AuthZEN Authorization API 1.0</b> Access "
        "Evaluation request, send it to the Lokahi PDP at "
        f"<code>POST {html.escape(evaluation_path)}</code>, and read the "
        "decision it returns: the AuthZEN <code>decision</code> boolean, "
        "the Lokahi <code>context.outcome</code>, the determining policies "
        "and the XACML view in <code>context.xacml</code>. A <code>false</code> "
        "decision is not an error &mdash; it is one of three findings "
        "(<code>FORBIDDEN</code>, <code>REFUSED</code> or "
        "<code>NOT_APPLICABLE</code>), and the outcome below says which.</p>"
        "<p class=\"help\">This page and the evaluation endpoint use the "
        "same authentication as the rest of the handler (bearer allowlist "
        "or OAuth). If the server requires it, paste the credential below: "
        "it is sent only as the <code>Authorization</code> header of this "
        "console&rsquo;s own request, kept in memory for this page, and "
        "never placed in the URL.</p>"

        "<section aria-labelledby=\"compose-heading\">"
        "<h2 id=\"compose-heading\">1 &middot; Compose request</h2>"
        f"<form id=\"authzen-form\" method=\"post\" action=\"{safe_path_attr}\">"

        "<fieldset><legend>subject</legend><div class=\"grid\">"
        "<div class=\"field\"><label for=\"subject-type\">subject.type</label>"
        "<input class=\"mono\" id=\"subject-type\" name=\"subject.type\" "
        "type=\"text\" value=\"user\" autocomplete=\"off\" required></div>"
        "<div class=\"field\"><label for=\"subject-id\">subject.id</label>"
        "<input class=\"mono\" id=\"subject-id\" name=\"subject.id\" "
        "type=\"text\" placeholder=\"agent:example\" autocomplete=\"off\" required></div>"
        "<div class=\"field\"><label for=\"subject-properties\">"
        "subject.properties (JSON object)</label>"
        "<textarea class=\"mono\" id=\"subject-properties\" "
        "name=\"subject.properties\" autocomplete=\"off\">{}</textarea></div>"
        "</div>"
        "<p class=\"help\"><b>subject.type is a field, not a prefix.</b> "
        "AuthZEN carries the subject type so a PDP can resolve the subject "
        "from its own directory without depending on a private convention "
        "buried inside the id string.</p>"
        "</fieldset>"

        "<fieldset><legend>action</legend><div class=\"grid\">"
        "<div class=\"field\"><label for=\"action-name\">action.name</label>"
        "<input class=\"mono\" id=\"action-name\" name=\"action.name\" "
        "type=\"text\" placeholder=\"read_meter\" autocomplete=\"off\" required></div>"
        "<div class=\"field\"><label for=\"action-properties\">"
        "action.properties (JSON object &mdash; the tool arguments)</label>"
        "<textarea class=\"mono\" id=\"action-properties\" "
        "name=\"action.properties\" autocomplete=\"off\">{}</textarea></div>"
        "</div></fieldset>"

        "<fieldset><legend>resource</legend><div class=\"grid\">"
        "<div class=\"field\"><label for=\"resource-type\">resource.type</label>"
        "<input class=\"mono\" id=\"resource-type\" name=\"resource.type\" "
        "type=\"text\" value=\"tool\" autocomplete=\"off\" required></div>"
        "<div class=\"field\"><label for=\"resource-id\">resource.id</label>"
        "<input class=\"mono\" id=\"resource-id\" name=\"resource.id\" "
        "type=\"text\" placeholder=\"read_meter\" autocomplete=\"off\" required></div>"
        "<div class=\"field\"><label for=\"resource-properties\">"
        "resource.properties (JSON object)</label>"
        "<textarea class=\"mono\" id=\"resource-properties\" "
        "name=\"resource.properties\" autocomplete=\"off\">{}</textarea></div>"
        "</div></fieldset>"

        "<fieldset><legend>context</legend><div class=\"grid\">"
        "<div class=\"field\"><label for=\"context\">context (JSON object)</label>"
        "<textarea class=\"mono\" id=\"context\" name=\"context\" "
        "autocomplete=\"off\">{\n  \"source\": \"authzen-console\"\n}</textarea></div>"
        "<div class=\"field\"><label for=\"bearer-token\">"
        "Bearer token (optional, memory only)</label>"
        "<input class=\"mono\" id=\"bearer-token\" name=\"bearer-token\" "
        "type=\"password\" placeholder=\"only if this server requires auth\" "
        "autocomplete=\"off\"></div>"
        "<div class=\"field\"><label for=\"request-id\">"
        "X-Request-ID (optional)</label>"
        "<input class=\"mono\" id=\"request-id\" name=\"request-id\" "
        "type=\"text\" placeholder=\"correlation id\" autocomplete=\"off\"></div>"
        "</div></fieldset>"

        f"<p><button type=\"submit\" id=\"send\">Evaluate access</button> "
        f"<span class=\"help\">POSTs the composed JSON to "
        f"<code>{html.escape(evaluation_path)}</code> &mdash; the same "
        "payload a client posts; nothing is added by the console.</span></p>"
        "</form>"

        "<h3>Composed request JSON</h3>"
        "<pre id=\"request-preview\">The composed request JSON appears "
        "here when JavaScript runs.</pre>"
        "</section>"

        "<section aria-labelledby=\"result-heading\">"
        "<h2 id=\"result-heading\">2 &middot; Response</h2>"
        "<p aria-live=\"polite\"><strong id=\"result-summary\">"
        "No evaluation yet &mdash; compose a request above and send it."
        "</strong></p>"
        "<table><caption>Response summary: AuthZEN decision, Lokahi "
        "outcome and the XACML view of the same decision</caption><tbody>"
        "<tr><th scope=\"row\">HTTP status</th>"
        "<td id=\"result-http-status\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">AuthZEN decision</th>"
        "<td><span id=\"result-decision\" class=\"decision\">&mdash;</span></td></tr>"
        "<tr><th scope=\"row\">Outcome</th>"
        "<td><span id=\"result-outcome\" class=\"outcome\">&mdash;</span>"
        "<small id=\"result-outcome-explanation\" class=\"explanation\"></small></td></tr>"
        "<tr><th scope=\"row\">XACML decision</th>"
        "<td id=\"result-xacml-decision\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">XACML status</th>"
        "<td id=\"result-xacml-status\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">Consumer (subject.id)</th>"
        "<td id=\"result-consumer\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">Resource</th>"
        "<td id=\"result-resource\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">Approval status</th>"
        "<td id=\"result-approval-status\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">Policy version</th>"
        "<td id=\"result-policy-version\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">Ledger seq</th>"
        "<td id=\"result-ledger-seq\">&mdash;</td></tr>"
        "<tr><th scope=\"row\">Ledger hash</th>"
        "<td><code id=\"result-ledger-hash\">&mdash;</code></td></tr>"
        "<tr><th scope=\"row\">Action digest</th>"
        "<td><code id=\"result-action-digest\">&mdash;</code></td></tr>"
        "</tbody></table>"

        "<h3>Determining policies</h3>"
        "<table><caption>context.xacml.determining_policies</caption><thead><tr>"
        "<th scope=\"col\">Policy ID</th><th scope=\"col\">Policy version</th>"
        "<th scope=\"col\">Policy issuer</th><th scope=\"col\">Policy digest</th>"
        "</tr></thead><tbody id=\"determining-policies\">"
        "<tr><td colspan=\"4\">No evaluation yet.</td></tr>"
        "</tbody></table>"

        "<h3>Reasons</h3>"
        "<ul id=\"result-reasons\"><li>No evaluation yet.</li></ul>"

        "<h3>Raw response JSON</h3>"
        "<pre id=\"result-raw\">No evaluation yet.</pre>"
        "<p class=\"help\">AuthZEN gives a client one bit. Lokahi is "
        "four-valued, so a <code>false</code> alone hides the difference "
        "between a rule refusing (<code>FORBIDDEN</code>), permission not "
        "being established (<code>REFUSED</code>) and nothing matching "
        "(<code>NOT_APPLICABLE</code>). Read <code>context.outcome</code> "
        "and <code>context.xacml</code> &mdash; the console shows which.</p>"
        "</section>"

        "<noscript><p><strong>JavaScript is required to evaluate from "
        "this console.</strong> Without it, POST an AuthZEN Access "
        f"Evaluation JSON body to <code>{html.escape(evaluation_path)}</code> "
        "with an <code>application/json</code> content type and the same "
        "credentials this page required.</p></noscript>"

        f"<script>{script}</script>"
        "</body></html>\n"
    )
