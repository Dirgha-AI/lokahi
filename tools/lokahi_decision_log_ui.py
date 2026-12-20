# -*- coding: utf-8 -*-
"""Decision log surface (Lokahi UI L0): one row per decision, four questions.

The row answers, in plain text (never colour alone):

* **When?** Time -- ``time``
* **Who?** Principal -- ``principal``
* **What?** Action -- ``action``
* **On what?** Resource -- ``resource``

plus the verdict, the policy version and the receipt id/state.

Verdicts use the UI vocabulary ``ALLOW`` / ``CLAMPED`` / ``FORBIDDEN`` /
``REFUSED`` / ``NOT_APPLICABLE`` / ``UNMEASURABLE``. Engine verdicts map onto
it fail-closed: anything this module does not recognise, and missing values
or malformed rows, render as ``UNMEASURABLE``, never as ``ALLOW``.

Outcome vocabulary (T-164): ``REFUSED`` and ``NOT_APPLICABLE`` join the
display set -- and every row also carries the core ``outcome`` -- following
XACML 3.0's Permit / Deny / Indeterminate / NotApplicable with Indeterminate
("could not determine") as the prior art for REFUSED. ``FORBIDDEN`` means a
policy said no; ``REFUSED`` means permission could not be established
(engine ``escalate``, a ``refuse`` whose reasons are unknown/unmeasurable
facts, an unsigned manifest) and the gate failed closed -- it is never
reported as ``FORBIDDEN``. ``NOT_APPLICABLE`` means no rule matched
(passthrough; Cerbos ``EFFECT_NO_MATCH``): XACML's fourth decision value,
rendered with its own label, class and the explanation "no rule matched" --
distinct from ``FORBIDDEN`` (a rule said no) and ``REFUSED`` (permission
could not be established). ``UNMEASURABLE`` keeps its narrower UI meaning:
the row carried no readable verdict at all. The older four labels are
unchanged for the rows they always described.

Receipt state is derived, not decorated:

* ``missing``  -- no receipt id or hash anywhere on the row. A row that
  *claims* to be verified but carries no identifier is downgraded to
  ``missing``: there is nothing to verify.
* ``verified`` -- an identifier is present and verification passed (ledger
  chain check by :func:`rows_from_ledger`, or an explicit upstream
  ``receipt_verified`` flag on the entry).
* ``recorded`` -- an identifier is present but verification did not pass
  (or was not run). A tampered chain therefore demotes rows to ``recorded``
  instead of letting them keep a ``verified`` label they no longer earn.

Pure stdlib, no I/O: the HTTP layer in ``lokahi_http`` supplies ledger
entries and this module renders them.
"""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping, Optional

from lokahi import OUTCOME_FORBIDDEN as _CORE_FORBIDDEN
from lokahi import OUTCOME_NOT_APPLICABLE as _CORE_NOT_APPLICABLE
from lokahi import OUTCOME_REFUSED as _CORE_REFUSED
from lokahi import outcome_for_verdict

DECISIONS_PATH = "/decisions"

VERDICT_ALLOW = "ALLOW"
VERDICT_CLAMPED = "CLAMPED"
VERDICT_FORBIDDEN = "FORBIDDEN"
VERDICT_REFUSED = "REFUSED"
VERDICT_NOT_APPLICABLE = "NOT_APPLICABLE"
VERDICT_UNMEASURABLE = "UNMEASURABLE"
VERDICTS = (
    VERDICT_ALLOW, VERDICT_CLAMPED, VERDICT_FORBIDDEN,
    VERDICT_REFUSED, VERDICT_NOT_APPLICABLE, VERDICT_UNMEASURABLE,
)

# One short, plain-text explanation per verdict, rendered next to the label
# (never colour alone). NOT_APPLICABLE's "no rule matched" is deliberately
# distinct from FORBIDDEN's "a rule said no" and REFUSED's "permission could
# not be established": denied because nothing matched is not denied by a rule.
VERDICT_EXPLANATIONS = {
    VERDICT_ALLOW: "permitted",
    VERDICT_CLAMPED: "permitted at a reduced bound",
    VERDICT_FORBIDDEN: "a rule said no",
    VERDICT_REFUSED: "permission could not be established",
    VERDICT_NOT_APPLICABLE: "no rule matched",
    VERDICT_UNMEASURABLE: "no readable verdict",
}


def verdict_explanation(verdict: Any) -> str:
    """The short explanation for a UI verdict label; ``""`` when unknown."""
    if not isinstance(verdict, str):
        return ""
    return VERDICT_EXPLANATIONS.get(verdict.strip().upper(), "")


RECEIPT_RECORDED = "recorded"
RECEIPT_VERIFIED = "verified"
RECEIPT_MISSING = "missing"
RECEIPT_STATES = (RECEIPT_RECORDED, RECEIPT_VERIFIED, RECEIPT_MISSING)

_ALLOW_WORDS = {"allow", "allowed", "compliant", "permit", "permitted", "pass"}
_CLAMPED_WORDS = {"clamped", "clamp", "clamped_allowed", "compliant_clamped"}
_FORBIDDEN_WORDS = {
    "forbidden", "forbid", "deny", "denied",
    "block", "blocked", "reject", "rejected",
}
# Recognised could-not-establish words. ``unmeasurable`` is deliberately not
# here: it is this UI's own label for a row with no readable verdict, and
# re-normalising such a row must stay UNMEASURABLE (idempotence).
_REFUSED_WORDS = {
    "escalate", "escalated", "pending", "indeterminate", "unknown", "error",
    "refuse", "refused",
}
# Mirrors lokahi._NOT_APPLICABLE_WORDS / lokahi_xacml._NOT_APPLICABLE_WORDS,
# including Cerbos's EFFECT_NO_MATCH, so classifier, UI and XACML agree.
_NOT_APPLICABLE_WORDS = frozenset({
    "passthrough", "pass_through", "not_applicable", "notapplicable",
    "no_policy_matched", "na", "effect_no_match", "no_match", "no_rule_matched",
})
_RECOGNISED_WORDS = (
    _ALLOW_WORDS | _CLAMPED_WORDS | _FORBIDDEN_WORDS | _REFUSED_WORDS
    | _NOT_APPLICABLE_WORDS
)

# Nested containers searched (in this order) after the top-level object.
_CONTAINERS = ("extra", "receipt", "policy", "subject", "sequence", "decision_detail")


def normalize_verdict(value: Any, reasons: Any = ()) -> str:
    """Map any engine/source verdict onto the UI verdicts, fail-closed.

    Reason-aware (T-164): pass the row's reasons when known so a
    deny-shaped verdict whose reasons say permission could not be
    established (unsigned manifest, unknown fact, unmeasurable amount)
    renders ``REFUSED``, not ``FORBIDDEN`` -- and a ``REFUSE`` carrying a
    concrete deny reason (deny-list hit, cap exceeded) still renders
    ``FORBIDDEN``. Unrecognised words and unreadable rows stay
    ``UNMEASURABLE``; recognised could-not-establish verdicts (escalate,
    pending, indeterminate, unknown, error, bare refuse) are ``REFUSED``.
    Never renders a could-not-establish verdict as ``ALLOW``.
    """
    if not isinstance(value, str):
        return VERDICT_UNMEASURABLE
    word = value.strip().lower().replace("-", "_").replace(" ", "_")
    if not word:
        return VERDICT_UNMEASURABLE
    if word in _CLAMPED_WORDS:
        return VERDICT_CLAMPED
    if word in _ALLOW_WORDS:
        return VERDICT_ALLOW
    if word == "unmeasurable":
        return VERDICT_UNMEASURABLE
    # Core classification (single source with the engine/XACML): passthrough
    # family -> NOT_APPLICABLE; explicit denial -> FORBIDDEN; could-not-
    # establish -> REFUSED, but only for recognised verdict words -- for
    # garbage the row simply has no readable verdict (UNMEASURABLE).
    outcome = outcome_for_verdict(value, reasons)
    if outcome == _CORE_NOT_APPLICABLE:
        return VERDICT_NOT_APPLICABLE
    if outcome == _CORE_FORBIDDEN:
        return VERDICT_FORBIDDEN
    if word in _RECOGNISED_WORDS:
        return VERDICT_REFUSED
    return VERDICT_UNMEASURABLE


def _get(entry: Mapping[str, Any], container: Optional[str], key: str) -> Any:
    if container is None:
        return entry.get(key)
    nested = entry.get(container)
    if isinstance(nested, Mapping):
        return nested.get(key)
    return None


def _first(entry: Mapping[str, Any], specs: Iterable[tuple[Optional[str], str]]) -> Any:
    """First non-empty value across (container, key) specs, top level first."""
    spec_list = list(specs)
    for container, key in spec_list:
        value = _get(entry, container, key)
        if value is not None and value != "":
            return value
    return None


def _text(value: Any) -> str:
    """Human-readable text for a cell value; ``""`` when absent."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, Mapping):
        inner = _first(value, [(None, k) for k in
                                ("id", "name", "value", "principal", "resource", "tool")])
        return _text(inner) if inner is not None else "unknown"
    if isinstance(value, (list, tuple, set)):
        parts = [p for p in (_text(v) for v in value) if p]
        return ", ".join(parts)
    return str(value).strip()


def _field(entry: Mapping[str, Any], keys: Iterable[str]) -> str:
    """Text of the first present field: top level, then nested containers."""
    top = _first(entry, [(None, k) for k in keys])
    if top is not None:
        return _text(top)
    for container in _CONTAINERS:
        nested = _first(entry, [(container, k) for k in keys])
        if nested is not None:
            return _text(nested)
    return ""


def _format_time(value: Any) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, bool):
        return _text(value)
    if isinstance(value, (int, float)):
        return _epoch_text(float(value), fallback=_text(value))
    if isinstance(value, str):
        text = value.strip()
        # Long pure-numeric strings are epoch seconds; short ones ("2026")
        # and ISO strings pass through untouched.
        digits = text.replace(".", "", 1)
        if digits.isdigit() and len(digits) >= 9:
            return _epoch_text(float(text), fallback=text)
        return text
    return _text(value)


def _epoch_text(epoch: float, *, fallback: str) -> str:
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return fallback


def _source_verdict(entry: Mapping[str, Any]) -> Any:
    """The row's own verdict first; nested fallbacks only when it is absent."""
    for spec in (
        (None, "verdict"),
        (None, "decision"),
        ("decision_detail", "decision"),
        ("extra", "verdict"),
        ("sequence", "verdict"),
        ("dak_decision", "decision"),
    ):
        value = _get(entry, spec[0], spec[1])
        if value is not None and value != "":
            return value
    # Cerbos-style result: {"effect": "EFFECT_NO_MATCH"}. Only a no-match
    # word is accepted from ``effect`` -- a rule's allow/deny effect field
    # is not a decision verdict and must not be promoted into one.
    effect = _get(entry, None, "effect")
    if isinstance(effect, str) and (
        effect.strip().lower().replace("-", "_").replace(" ", "_")
        in _NOT_APPLICABLE_WORDS
    ):
        return effect
    return None


def receipt_id_for(entry: Any) -> str:
    """Explicit receipt id, else ledger/receipt hash, else ``""``."""
    if not isinstance(entry, Mapping):
        return ""
    value = _first(entry, [
        (None, "receipt_id"), (None, "receiptId"),
        ("receipt", "receipt_id"), ("receipt", "id"), ("receipt", "hash"),
        (None, "ledger_hash"), (None, "receipt_hash"), (None, "hash"),
        ("extra", "receipt_id"), ("extra", "ledger_hash"), ("extra", "hash"),
        (None, "id"),
    ])
    return _text(value)


def receipt_state_for(entry: Any, *, chain_verified: Optional[bool] = None) -> str:
    """``missing`` | ``recorded`` | ``verified`` for one row (see module doc)."""
    if not isinstance(entry, Mapping) or not receipt_id_for(entry):
        return RECEIPT_MISSING
    if chain_verified is not None:
        return RECEIPT_VERIFIED if chain_verified else RECEIPT_RECORDED
    verified_flag = _first(entry, [
        (None, "receipt_verified"), ("receipt", "verified"), (None, "verified"),
    ])
    if verified_flag is True:
        return RECEIPT_VERIFIED
    stated = _field(entry, ("receipt_state", "receipt_status", "state")).lower()
    if stated == RECEIPT_VERIFIED:
        return RECEIPT_VERIFIED
    return RECEIPT_RECORDED


def _resource_fallback(entry: Mapping[str, Any]) -> str:
    """Last resort for the resource: an ``*_id`` argument, else the node."""
    arguments = entry.get("arguments")
    if isinstance(arguments, Mapping):
        for key in ("resource", "resource_id", "target"):
            if _text(arguments.get(key)):
                return _text(arguments.get(key))
        for key, value in arguments.items():
            if str(key).endswith("_id") and _text(value):
                return _text(value)
    return _text(entry.get("node"))


def normalize_row(
    entry: Any,
    *,
    chain_verified: Optional[bool] = None,
    default_policy_version: str = "",
) -> dict[str, Any]:
    """Normalise one raw decision entry into the display row shape.

    Idempotent: normalising an already-normalised row returns the same row,
    so :func:`render_decision_log_html` can accept either shape. Non-mapping
    or malformed entries degrade to an all-``unknown`` UNMEASURABLE row
    rather than raising -- the log must render what it has, honestly.
    """
    if not isinstance(entry, Mapping):
        return {
            "time": "unknown", "principal": "unknown", "action": "unknown",
            "resource": "unknown", "verdict": VERDICT_UNMEASURABLE,
            "outcome": _CORE_REFUSED,
            "policy_version": _text(default_policy_version) or "unknown",
            "receipt_id": "", "receipt_state": RECEIPT_MISSING, "reasons": [],
            "rule_id": "", "trace_digest": "",
        }
    reasons_raw = _first(entry, [(None, "reasons"), ("extra", "reasons")])
    if isinstance(reasons_raw, (list, tuple)):
        reasons = [_text(r) for r in reasons_raw if _text(r)]
    elif _text(reasons_raw):
        reasons = [_text(reasons_raw)]
    else:
        reason = _field(entry, ("reason",))
        reasons = [reason] if reason else []
    policy_version = _field(
        entry, ("policy_version", "policyVersion", "manifest_version", "version")
    ) or _text(default_policy_version)
    # A bare top-level "version" only counts when no policy-specific key did;
    # _field already implements that order.
    resource = _field(entry, (
        "resource", "resource_id", "resourceId", "target", "object", "destination",
    )) or _resource_fallback(entry)
    source_verdict = _source_verdict(entry)
    rule_id = _field(entry, ("rule_id", "trace_rule_id")) or ""
    trace_digest = _field(entry, (
        "trace_digest", "explain_trace_digest", "trace_id",
    )) or ""
    return {
        "time": _format_time(_first(entry, [(None, k) for k in (
            "time", "ts", "timestamp", "decided_at", "created_at", "occurred_at",
        )])) or "unknown",
        "principal": _field(entry, (
            "principal", "requester", "consumer", "actor", "subject_id", "operator",
            "declared_by",
        )) or "unknown",
        "action": _field(entry, (
            "action", "tool", "tool_name", "name", "method", "operation",
        )) or "unknown",
        "resource": resource or "unknown",
        "verdict": normalize_verdict(source_verdict, reasons),
        # T-164 core outcome (ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE),
        # additive next to the display verdict. Idempotent: a normalised
        # row's own verdict re-classifies to the same outcome.
        "outcome": outcome_for_verdict(source_verdict, reasons),
        "policy_version": policy_version or "unknown",
        "receipt_id": receipt_id_for(entry),
        "receipt_state": receipt_state_for(entry, chain_verified=chain_verified),
        "reasons": reasons,
        "rule_id": rule_id,
        "trace_digest": trace_digest,
    }


def rows_from_entries(
    entries: Iterable[Any],
    *,
    chain_verified: Any = None,
    default_policy_version: str = "",
) -> list[dict[str, Any]]:
    """Normalise entries; ``chain_verified`` is a bool or per-row bool list."""
    flags = chain_verified if isinstance(chain_verified, (list, tuple)) else None
    rows = []
    for index, entry in enumerate(list(entries)):
        flag: Optional[bool]
        if isinstance(chain_verified, bool):
            flag = chain_verified
        elif flags is not None and index < len(flags) and isinstance(flags[index], bool):
            flag = flags[index]
        else:
            flag = None
        rows.append(normalize_row(
            entry, chain_verified=flag, default_policy_version=default_policy_version,
        ))
    return rows


def rows_from_ledger(ledger: Any, *, default_policy_version: str = "") -> list[dict[str, Any]]:
    """Rows from a Lokahi ``Ledger``-shaped object, chain-checked once.

    Entries before the first bad index keep ``verified``; that entry and
    everything after it demote to ``recorded``. If the chain cannot be
    checked at all, nothing claims ``verified`` from the chain.
    """
    entries = getattr(ledger, "entries", None)
    if entries is None:
        return []
    snapshot = [dict(e) if isinstance(e, Mapping) else e for e in list(entries)]
    flags: list[Optional[bool]] = [None] * len(snapshot)
    verify = getattr(ledger, "verify", None)
    if callable(verify):
        try:
            ok, bad_index = verify()
            flags = [bool(ok) or i < int(bad_index) for i in range(len(snapshot))]
        except Exception:  # noqa: BLE001 - unverifiable means not verified, never a crash
            flags = [None] * len(snapshot)
    return rows_from_entries(
        snapshot, chain_verified=flags, default_policy_version=default_policy_version,
    )


_HEADERS = (
    "Time", "Principal", "Action", "Resource",
    "Verdict", "Policy version", "Receipt ID", "Receipt state",
)

_STYLE = (
    "body{font-family:system-ui;max-width:72rem;margin:3rem auto;padding:0 1rem}"
    "table{border-collapse:collapse;width:100%}"
    "th,td{border:1px solid #999;padding:.4rem .6rem;text-align:left;vertical-align:top}"
    ".verdict{font-weight:700}"
    ".verdict-allow{color:#146c2e}.verdict-clamped{color:#7a5200}"
    ".verdict-forbidden{color:#a11}.verdict-refused{color:#93370d}"
    ".verdict-not_applicable{color:#555}.verdict-unmeasurable{color:#555}"
    ".verdict-explanation{display:block;font-weight:400;color:#555}"
    ".reasons{display:block;font-weight:400;color:#555}"
    "code{word-break:break-all}"
)


def render_decision_log_html(
    rows: Iterable[Any],
    *,
    title: str = "Lokahi decision log",
    default_policy_version: str = "",
) -> str:
    """Full HTML page for the decision log. Verdicts are text labels, always."""
    normalized = [
        normalize_row(row, default_policy_version=default_policy_version) for row in rows
    ]
    counts = {verdict: 0 for verdict in VERDICTS}
    for row in normalized:
        counts[row["verdict"]] += 1
    summary = " · ".join(f"{verdict} {counts[verdict]}" for verdict in VERDICTS)
    if normalized:
        body_rows = []
        for row in normalized:
            reasons = ""
            if row["reasons"]:
                reasons = (
                    f'<small class="reasons">{html.escape("; ".join(row["reasons"]))}</small>'
                )
            receipt_id = html.escape(row["receipt_id"]) if row["receipt_id"] else "missing"
            # Plain-text explanation next to the label, per row: a
            # NOT_APPLICABLE row says "no rule matched" and never borrows
            # FORBIDDEN's or REFUSED's words.
            explanation_text = verdict_explanation(row["verdict"])
            explanation = (
                f'<small class="verdict-explanation">{html.escape(explanation_text)}</small>'
                if explanation_text else ""
            )
            rule_html = ""
            if row.get("rule_id"):
                rule_html = (
                    f'<small class="rule-id">{html.escape(str(row["rule_id"]))}</small>'
                )
            trace_html = ""
            if row.get("trace_digest"):
                trace_html = (
                    f'<small class="trace-digest">trace {html.escape(str(row["trace_digest"]))}</small>'
                )
            body_rows.append(
                "<tr>"
                f"<td>{html.escape(row['time'])}</td>"
                f"<td>{html.escape(row['principal'])}</td>"
                f"<td>{html.escape(row['action'])}</td>"
                f"<td>{html.escape(row['resource'])}</td>"
                f'<td><span class="verdict verdict-{row["verdict"].lower()}">'
                f"{html.escape(row['verdict'])}</span>{explanation}{reasons}{rule_html}</td>"
                f"<td>{html.escape(row['policy_version'])}</td>"
                f"<td><code>{receipt_id}</code>{trace_html}</td>"
                f"<td>{html.escape(row['receipt_state'])}</td>"
                "</tr>"
            )
        rows_html = "\n".join(body_rows)
    else:
        rows_html = '<tr><td colspan="8">No decisions recorded.</td></tr>'
    headers = "".join(f'<th scope="col">{html.escape(h)}</th>' for h in _HEADERS)
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title>"
        f"<style>{_STYLE}</style></head><body>"
        f"<h1>{html.escape(title)}</h1>"
        f"<p>{html.escape(summary)}</p>"
        "<table>"
        f"<caption>{html.escape(title)}: when, who, what, on what; "
        "verdict, policy version and receipt per decision.</caption>"
        f"<thead><tr>{headers}</tr></thead>"
        f"<tbody>\n{rows_html}\n</tbody></table>"
        "</body></html>\n"
    )
