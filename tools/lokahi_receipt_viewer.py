# -*- coding: utf-8 -*-
"""Receipt viewer/verifier surface (Lokahi UI L3): submit a bundle, get a verdict.

A user submits a receipt bundle and gets back four plain-text answers --
never colour alone:

* **Chain valid?** -- linkage, receipt hashes and checkpoint anchors pass.
* **Signature valid?** -- every signature check passes under the keys the
  *server* was configured with. Keys inside the bundle are never trusted:
  verifying with attacker-supplied keys would prove nothing, so the viewer
  fails closed (``signature_valid=False``) when no trusted key is configured.
* **Tampering detected?** -- an integrity check (payload digest, receipt
  hash, prev-hash linkage, subject binding, field consistency, ...) failed.
  A bad signature alone is not reported as tampering.
* **Verdict** -- the decision carried by the head receipt, normalised onto
  the UI vocabulary (see ``lokahi_decision_log_ui``), including
  ``NOT_APPLICABLE`` -- no rule matched -- as its own labelled state.

Accepted bundles (JSON objects):

* SCITT: ``{"statements": [...], ...}`` or one Signed Statement envelope,
  optionally with ``"receipts"`` / ``"checkpoints"`` for full-chain checks
  (``lokahi_scitt``). Receipts/checkpoints are also recovered from the
  statements themselves when not supplied separately.
* DAK chain: ``{"receipts": [...], "checkpoints": [...]}`` or a single
  ``{"receipt": {...}}`` (``lokahi_dak.verify_receipt_chain``).
* Evidence pack: ``lokahi_evidence.EVIDENCE_FORMAT`` /
  ``RANGE_FORMAT`` bundles (``lokahi_evidence.verify_evidence`` /
  ``verify_range_evidence``); the manifest/pack keys are server-configured.

``{"bundle": <any of the above>}`` wrappers are unwrapped once.

Verification never raises: structurally unusable input yields a
``malformed=True`` result (the HTTP layer maps that to a clean 400 refusal),
and verification failures yield ``ok=False`` with per-check detail. All
bundle-derived values are HTML-escaped by the renderer.

Pure stdlib plus the existing Lokahi verifier modules; no I/O. The HTTP
routes live in ``lokahi_http`` (``GET``/``POST /receipts/verify``).
"""
from __future__ import annotations

import html
from typing import Any, Iterable, Mapping, Optional

import lokahi_dak as dak
import lokahi_decision_log_ui as decision_log
import lokahi_evidence as evidence
import lokahi_scitt as scitt

RECEIPT_VIEWER_PATH = "/receipts/verify"

_FORMAT_SCITT = "scitt-signed-statement"
_FORMAT_DAK = "dak-receipt-chain"
_FORMAT_UNKNOWN = "unknown"

# SCITT check names that indicate content was changed after sealing.
_SCITT_TAMPER_CHECKS = frozenset({
    "payload digest", "receipt hash", "subject binding",
    "policy digest", "in-toto statement shape",
})
# DAK check names that indicate content was changed after sealing.
_DAK_TAMPER_CHECKS = frozenset({
    "receipt hashes", "prev-hash linkage", "chain sequence",
})
# Evidence check names that indicate content was changed after sealing.
_EVIDENCE_TAMPER_CHECKS = frozenset({
    "decision hash", "chain link", "field consistency",
    "policy digest", "range completeness",
})


def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (Mapping, list, tuple, set)):
        return ""
    return str(value).strip()


def _check_map(checks: Iterable[Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    by_name: dict[str, Mapping[str, Any]] = {}
    for entry in checks:
        name = str(entry.get("check", ""))
        if name and name not in by_name:
            by_name[name] = entry
    return by_name


def _all_passed(checks: Iterable[Mapping[str, Any]], names: Iterable[str]) -> bool:
    by_name = _check_map(checks)
    return all(name in by_name and bool(by_name[name].get("passed")) for name in names)


def _any_failed(checks: Iterable[Mapping[str, Any]], names: Iterable[str]) -> bool:
    wanted = set(names)
    return any(
        str(c.get("check", "")) in wanted and not c.get("passed") for c in checks
    )


def _relaxed_checkpoint_failure(check: Mapping[str, Any]) -> bool:
    """A *missing* checkpoint anchor the caller explicitly did not require."""
    if not str(check.get("check", "")).startswith("checkpoint anchor"):
        return False
    return "missing checkpoint anchor" in str(check.get("detail", ""))


def _finish(
    result: dict[str, Any],
    checks: Iterable[Mapping[str, Any]],
    *,
    chain_valid: bool,
    signature_valid: bool,
    tamper_detected: bool,
    raw_verdict: Any,
    receipt_ids: Iterable[Any],
    require_checkpoint: bool,
) -> dict[str, Any]:
    normalised_checks = [
        {
            "check": str(c.get("check", "")),
            "passed": bool(c.get("passed")),
            "detail": str(c.get("detail", "")),
        }
        for c in checks
    ]
    result["checks"] = normalised_checks
    result["chain_valid"] = bool(chain_valid)
    result["signature_valid"] = bool(signature_valid)
    result["tamper_detected"] = bool(tamper_detected)
    result["raw_verdict"] = _text(raw_verdict)
    result["verdict"] = decision_log.normalize_verdict(raw_verdict)
    ids = [_text(r) for r in receipt_ids if _text(r)]
    result["receipt_ids"] = ids
    result["receipt_id"] = ids[-1] if ids else ""
    hard_failures = [
        c for c in normalised_checks
        if not c["passed"]
        and not (not require_checkpoint and _relaxed_checkpoint_failure(c))
    ]
    result["ok"] = bool(
        normalised_checks
        and not hard_failures
        and result["chain_valid"]
        and result["signature_valid"]
        and not result["tamper_detected"]
    )
    summary_parts = [
        "chain valid" if result["chain_valid"] else "chain invalid",
        "signature valid" if result["signature_valid"] else "signature invalid",
        "tampering detected" if result["tamper_detected"] else "no tampering detected",
        f"verdict {result['verdict']}",
    ]
    if hard_failures:
        # ``signature valid`` above speaks only for the signature: name the
        # checks that actually failed so a valid signature is never read
        # as an overall-valid bundle (``ok`` is False here).
        failed = ", ".join(c["check"] for c in hard_failures)
        summary_parts.append(f"failed checks: {failed}")
    result["summary"] = " · ".join(summary_parts)
    return result


def malformed_result(message: str, *, bundle_format: str = _FORMAT_UNKNOWN) -> dict[str, Any]:
    """Result for a bundle that cannot even be handed to a verifier."""
    detail = str(message) if str(message) else "unrecognised bundle"
    result = _base_result(bundle_format)
    result["malformed"] = True
    result["errors"] = [detail]
    result["checks"] = [{"check": "bundle structure", "passed": False, "detail": detail}]
    result["summary"] = f"malformed bundle: {detail}"
    return result


def _base_result(bundle_format: str) -> dict[str, Any]:
    return {
        "ok": False,
        "malformed": False,
        "format": bundle_format,
        "chain_valid": False,
        "signature_valid": False,
        "tamper_detected": False,
        "verdict": decision_log.VERDICT_UNMEASURABLE,
        "raw_verdict": "",
        "receipt_id": "",
        "receipt_ids": [],
        "checks": [],
        "errors": [],
        "summary": "",
    }


def _head_receipt(receipts: Iterable[Any]) -> Optional[Mapping[str, Any]]:
    """Receipt with the highest integer seq, else the last mapping."""
    mappings = [r for r in receipts if isinstance(r, Mapping)]
    if not mappings:
        return None
    seqs = [r.get("seq") for r in mappings]
    if all(isinstance(s, int) and not isinstance(s, bool) for s in seqs):
        return mappings[max(range(len(mappings)), key=lambda i: seqs[i])]
    return mappings[-1]


def _verify_scitt_bundle(
    bundle: Mapping[str, Any],
    *,
    keys: Optional[Mapping[str, Any]],
    hmac_key: Any,
    now: Optional[float],
    expected_policy_digest: Optional[str],
    require_checkpoint: bool,
) -> dict[str, Any]:
    statements = bundle.get("statements")
    if statements is None and bundle.get("format") == scitt.ENVELOPE_FORMAT:
        statements = [bundle]
    if not isinstance(statements, (list, tuple)) or not statements:
        return malformed_result("SCITT bundle carries no statements list")

    supplied_receipts = bundle.get("receipts")
    supplied_checkpoints = bundle.get("checkpoints")
    extracted_receipts: list[dict[str, Any]] = []
    extracted_checkpoints: list[dict[str, Any]] = []
    seen_checkpoints: set[tuple[Any, Any]] = set()
    for statement in statements:
        if not isinstance(statement, Mapping):
            continue
        try:
            payload = scitt.statement_payload(statement)
        except Exception:  # noqa: BLE001 - undecodable payload: checks below fail honestly
            continue
        predicate = payload.get("predicate") if isinstance(payload.get("predicate"), Mapping) else {}
        receipt = predicate.get("receipt") if isinstance(predicate.get("receipt"), Mapping) else None
        if receipt is not None:
            extracted_receipts.append(dict(receipt))
        checkpoint = predicate.get("checkpoint") if isinstance(predicate.get("checkpoint"), Mapping) else None
        if checkpoint is not None:
            marker = (checkpoint.get("seq"), checkpoint.get("head_hash"))
            if marker not in seen_checkpoints:
                seen_checkpoints.add(marker)
                extracted_checkpoints.append(dict(checkpoint))

    if isinstance(supplied_receipts, (list, tuple)) and supplied_receipts:
        receipt_chain: Optional[list] = list(supplied_receipts)
        chain_source = receipt_chain
    elif extracted_receipts:
        receipt_chain = sorted(
            extracted_receipts,
            key=lambda r: r.get("seq") if isinstance(r.get("seq"), int) else -1,
        )
        chain_source = receipt_chain
    else:
        receipt_chain = None
        chain_source = []
    if isinstance(supplied_checkpoints, (list, tuple)) and supplied_checkpoints:
        chain_checkpoints: tuple = tuple(supplied_checkpoints)
    else:
        chain_checkpoints = tuple(extracted_checkpoints)

    raw_checks: list[dict[str, Any]] = []
    for statement in statements:
        report = scitt.verify_statement(
            statement,
            keys=keys,
            hmac_key=hmac_key,
            now=now,
            expected_policy_digest=expected_policy_digest,
            require_checkpoint=require_checkpoint,
            receipt_chain=receipt_chain,
            receipt_checkpoints=chain_checkpoints,
        )
        raw_checks.extend(report.checks)

    signature_checks = [c for c in raw_checks if c.get("check") == "signature"]
    signature_valid = bool(signature_checks) and all(c.get("passed") for c in signature_checks)
    required_chain = {"receipt hash", "subject binding"}
    if require_checkpoint:
        required_chain.add("checkpoint anchor")
    if receipt_chain is not None:
        required_chain.add("receipt chain")
    present_chain = [c for c in raw_checks if c.get("check") in required_chain]
    chain_valid = bool(present_chain) and all(c.get("passed") for c in present_chain)
    tamper_detected = _any_failed(raw_checks, _SCITT_TAMPER_CHECKS)

    head = _head_receipt(chain_source)
    raw_verdict = head.get("decision") if head is not None else None
    if not _text(raw_verdict):
        for receipt in extracted_receipts:
            if _text(receipt.get("decision")):
                raw_verdict = receipt.get("decision")
    return _finish(
        _base_result(_FORMAT_SCITT),
        raw_checks,
        chain_valid=chain_valid,
        signature_valid=signature_valid,
        tamper_detected=tamper_detected,
        raw_verdict=raw_verdict,
        receipt_ids=[r.get("receipt_id") for r in chain_source if isinstance(r, Mapping)],
        require_checkpoint=require_checkpoint,
    )


def _verify_dak_bundle(
    bundle: Mapping[str, Any],
    *,
    keys: Optional[Mapping[str, Any]],
    hmac_key: Any,
    now: Optional[float],
    expected_policy_digest: Optional[str],
    require_checkpoint: bool,
) -> dict[str, Any]:
    receipts = bundle.get("receipts")
    if receipts is None and isinstance(bundle.get("receipt"), Mapping):
        receipts = [bundle["receipt"]]
    if not isinstance(receipts, (list, tuple)) or not receipts:
        return malformed_result("DAK bundle carries no receipts list")
    receipts = list(receipts)
    checkpoints = bundle.get("checkpoints") or ()

    report = dak.verify_receipt_chain(
        receipts,
        checkpoints,
        keys=keys,
        hmac_key=hmac_key,
        now=now,
        expected_policy_digest=expected_policy_digest,
    )
    checks = report.checks
    by_name = _check_map(checks)

    anchor = by_name.get("checkpoint anchors")
    anchor_detail = str(anchor.get("detail", "")) if anchor is not None else ""
    checkpoint_sig_ok = bool(
        anchor is not None
        and (
            anchor.get("passed")
            or ("bad signature" not in anchor_detail and "unverifiable key" not in anchor_detail)
        )
    )
    receipt_sig = by_name.get("receipt signatures")
    signature_valid = bool(
        receipt_sig is not None and receipt_sig.get("passed") and checkpoint_sig_ok
    )

    chain_names = ["chain sequence", "prev-hash linkage", "receipt hashes"]
    if require_checkpoint or checkpoints:
        chain_names.append("checkpoint anchors")
    chain_valid = _all_passed(checks, chain_names)
    tamper_detected = _any_failed(checks, _DAK_TAMPER_CHECKS) or (
        "hash mismatch" in anchor_detail or "head_hash mismatch" in anchor_detail
    )

    head = _head_receipt(receipts)
    return _finish(
        _base_result(_FORMAT_DAK),
        checks,
        chain_valid=chain_valid,
        signature_valid=signature_valid,
        tamper_detected=tamper_detected,
        raw_verdict=head.get("decision") if head is not None else None,
        receipt_ids=[r.get("receipt_id") for r in receipts if isinstance(r, Mapping)],
        require_checkpoint=require_checkpoint,
    )


def _verify_evidence_bundle(
    bundle: Mapping[str, Any],
    *,
    manifest_key: Optional[str],
    pack_key: Optional[str],
    validators: Optional[Mapping[str, Any]],
    now: Optional[float],
    require_checkpoint: bool,
) -> dict[str, Any]:
    bundle_format = str(bundle.get("format", _FORMAT_UNKNOWN))
    is_range = bundle_format == evidence.RANGE_FORMAT
    if is_range:
        report = evidence.verify_range_evidence(
            dict(bundle), manifest_key=manifest_key,
            validators=dict(validators) if validators else None, pack_key=pack_key,
        )
        entries = bundle.get("entries") if isinstance(bundle.get("entries"), list) else []
    else:
        report = evidence.verify_evidence(
            dict(bundle), manifest_key=manifest_key,
            validators=dict(validators) if validators else None, pack_key=pack_key,
        )
        decision = bundle.get("decision") if isinstance(bundle.get("decision"), Mapping) else {}
        entries = [decision] if decision else []
    checks = report.checks
    by_name = _check_map(checks)

    signature_checks = [
        by_name[name] for name in ("manifest signature", "approval signatures", "pack signature")
        if name in by_name
    ]
    signature_valid = bool(signature_checks) and all(c.get("passed") for c in signature_checks)
    if is_range:
        chain_valid = _all_passed(checks, ["range completeness", "decision hash", "chain link"])
    else:
        chain_valid = _all_passed(checks, ["decision hash", "chain link", "field consistency"])
    tamper_detected = _any_failed(checks, _EVIDENCE_TAMPER_CHECKS)

    head = entries[-1] if entries and isinstance(entries[-1], Mapping) else {}
    raw_verdict = head.get("verdict") or head.get("decision")
    receipt_ids = [
        decision_log.receipt_id_for(e) or _text(e.get("hash"))
        for e in entries if isinstance(e, Mapping)
    ]
    return _finish(
        _base_result(bundle_format),
        checks,
        chain_valid=chain_valid,
        signature_valid=signature_valid,
        tamper_detected=tamper_detected,
        raw_verdict=raw_verdict,
        receipt_ids=receipt_ids,
        require_checkpoint=require_checkpoint,
    )


def verify_receipt_bundle(
    bundle: Any,
    *,
    keys: Optional[Mapping[str, Any]] = None,
    hmac_key: Any = None,
    now: Optional[float] = None,
    expected_policy_digest: Optional[str] = None,
    require_checkpoint: bool = True,
    manifest_key: Optional[str] = None,
    pack_key: Optional[str] = None,
    validators: Optional[Mapping[str, Any]] = None,
) -> dict[str, Any]:
    """Verify a submitted receipt bundle. Never raises; see module docstring.

    ``keys`` / ``hmac_key`` are the *trusted* server-configured keyring for
    SCITT/DAK verification (kid -> verifier, HMAC bytes/str, or Ed25519
    public-key hex, as accepted by ``lokahi_scitt``/``lokahi_dak``).
    ``manifest_key`` / ``pack_key`` / ``validators`` configure evidence-pack
    verification. With no usable keys, signatures fail closed.
    """
    try:
        return _verify_receipt_bundle_inner(
            bundle,
            keys=keys,
            hmac_key=hmac_key,
            now=now,
            expected_policy_digest=expected_policy_digest,
            require_checkpoint=require_checkpoint,
            manifest_key=manifest_key,
            pack_key=pack_key,
            validators=validators,
        )
    except Exception as exc:  # noqa: BLE001 - a viewer must never traceback on user input
        return malformed_result(f"unverifiable bundle: {type(exc).__name__}: {exc}")


def _verify_receipt_bundle_inner(
    bundle: Any,
    *,
    keys: Optional[Mapping[str, Any]],
    hmac_key: Any,
    now: Optional[float],
    expected_policy_digest: Optional[str],
    require_checkpoint: bool,
    manifest_key: Optional[str],
    pack_key: Optional[str],
    validators: Optional[Mapping[str, Any]],
) -> dict[str, Any]:
    if isinstance(bundle, Mapping) and "bundle" in bundle and not _looks_like_bundle(bundle):
        bundle = bundle.get("bundle")
    if bundle is None:
        return malformed_result("empty bundle")
    if isinstance(bundle, str):
        return malformed_result("bundle must be a JSON object, not a string "
                                "(HTTP callers: pass the parsed JSON or a "
                                "{\"bundle\": ...} wrapper)")
    if not isinstance(bundle, Mapping):
        return malformed_result(f"bundle must be a JSON object, got {type(bundle).__name__}")

    bundle_format = bundle.get("format")
    if bundle_format in (evidence.EVIDENCE_FORMAT, evidence.RANGE_FORMAT):
        return _verify_evidence_bundle(
            bundle, manifest_key=manifest_key, pack_key=pack_key,
            validators=validators, now=now, require_checkpoint=require_checkpoint,
        )
    if "statements" in bundle or bundle_format == scitt.ENVELOPE_FORMAT:
        return _verify_scitt_bundle(
            bundle, keys=keys, hmac_key=hmac_key, now=now,
            expected_policy_digest=expected_policy_digest,
            require_checkpoint=require_checkpoint,
        )
    if "receipts" in bundle or isinstance(bundle.get("receipt"), Mapping):
        return _verify_dak_bundle(
            bundle, keys=keys, hmac_key=hmac_key, now=now,
            expected_policy_digest=expected_policy_digest,
            require_checkpoint=require_checkpoint,
        )
    return malformed_result(
        "unrecognised bundle: expected SCITT statements, DAK receipts, "
        "or a lokahi-evidence pack"
    )


def _looks_like_bundle(bundle: Mapping[str, Any]) -> bool:
    return any(
        key in bundle
        for key in ("statements", "receipts", "receipt", "format", "decision", "entries")
    )


# ---------------------------------------------------------------------------
# Rendering (all bundle-derived values HTML-escaped; verdicts are text labels)
# ---------------------------------------------------------------------------

_STYLE = (
    "body{font-family:system-ui;max-width:56rem;margin:3rem auto;padding:0 1rem}"
    "table{border-collapse:collapse;width:100%;margin-bottom:1.5rem}"
    "th,td{border:1px solid #999;padding:.4rem .6rem;text-align:left;vertical-align:top}"
    ".passed{color:#146c2e;font-weight:700}.failed{color:#a11;font-weight:700}"
    ".verdict{font-weight:700}"
    ".verdict-allow{color:#146c2e}.verdict-clamped{color:#7a5200}"
    ".verdict-forbidden{color:#a11}.verdict-refused{color:#93370d}"
    ".verdict-not_applicable{color:#555}.verdict-unmeasurable{color:#555}"
    ".verdict-explanation{display:block;font-weight:400;color:#555}"
    "code{word-break:break-all}"
    "textarea{width:100%;min-height:10rem}"
)

_STATE_WORDS = {True: "valid", False: "invalid"}


def render_receipt_result_html(
    result: Mapping[str, Any],
    *,
    title: str = "Lokahi receipt verification",
) -> str:
    """Full HTML page for one verification result. Never raises on odd input."""
    if not isinstance(result, Mapping):
        result = malformed_result("no result to render")
    malformed = bool(result.get("malformed"))
    ok = bool(result.get("ok")) and not malformed
    headline = (
        "Malformed bundle" if malformed
        else "Receipt verified" if ok
        else "Receipt NOT verified"
    )
    verdict = _text(result.get("verdict")) or decision_log.VERDICT_UNMEASURABLE
    raw_verdict = _text(result.get("raw_verdict"))
    receipt_ids = result.get("receipt_ids") if isinstance(result.get("receipt_ids"), (list, tuple)) else []
    receipt_id_text = ""
    if receipt_ids:
        receipt_id_text = ", ".join(_text(r) for r in receipt_ids if _text(r))
    if not receipt_id_text:
        receipt_id_text = _text(result.get("receipt_id"))

    def _state_row(label: str, value: Any) -> str:
        passed = bool(value)
        word = _STATE_WORDS[passed]
        cls = "passed" if passed else "failed"
        mark = "PASS" if passed else "FAIL"
        return (
            f"<tr><th scope=\"row\">{html.escape(label)}</th>"
            f"<td><span class=\"{cls}\">{mark}</span> {html.escape(word)}</td></tr>"
        )

    tamper = bool(result.get("tamper_detected"))
    tamper_word = "detected" if tamper else "not detected"
    tamper_mark = "FAIL" if tamper else "PASS"
    tamper_cls = "failed" if tamper else "passed"
    verdict_detail = f" ({html.escape(raw_verdict)})" if raw_verdict and raw_verdict != verdict else ""
    # Own labelled state per verdict (text label + class, never colour
    # alone): a NOT_APPLICABLE verdict carries class verdict-not_applicable
    # and the explanation "no rule matched", distinct from FORBIDDEN/REFUSED.
    normalised_verdict = decision_log.normalize_verdict(verdict)
    verdict_explanation_text = decision_log.verdict_explanation(normalised_verdict)
    verdict_explanation = (
        f'<small class="verdict-explanation">{html.escape(verdict_explanation_text)}</small>'
        if verdict_explanation_text else ""
    )
    summary_rows = "".join((
        "<tr><th scope=\"row\">Format</th>"
        f"<td><code>{html.escape(_text(result.get('format')) or 'unknown')}</code></td></tr>",
        "<tr><th scope=\"row\">Receipt ID</th>"
        f"<td><code>{html.escape(receipt_id_text) if receipt_id_text else 'unknown'}</code></td></tr>",
        _state_row("Chain valid", result.get("chain_valid")),
        _state_row("Signature valid", result.get("signature_valid")),
        f"<tr><th scope=\"row\">Tampering</th>"
        f"<td><span class=\"{tamper_cls}\">{tamper_mark}</span> {html.escape(tamper_word)}</td></tr>",
        "<tr><th scope=\"row\">Verdict</th>"
        f"<td><span class=\"verdict verdict-{normalised_verdict.lower()}\">"
        f"{html.escape(verdict)}</span>{verdict_explanation}{verdict_detail}</td></tr>",
    ))

    checks = result.get("checks") if isinstance(result.get("checks"), (list, tuple)) else []
    if checks:
        check_rows = []
        for entry in checks:
            if not isinstance(entry, Mapping):
                continue
            passed = bool(entry.get("passed"))
            mark = "PASS" if passed else "FAIL"
            cls = "passed" if passed else "failed"
            check_rows.append(
                "<tr>"
                f"<td>{html.escape(_text(entry.get('check')))}</td>"
                f"<td><span class=\"{cls}\">{mark}</span></td>"
                f"<td>{html.escape(_text(entry.get('detail')))}</td>"
                "</tr>"
            )
        checks_html = "".join(check_rows) or '<tr><td colspan="3">No checks recorded.</td></tr>'
    else:
        checks_html = '<tr><td colspan="3">No checks recorded.</td></tr>'

    errors = result.get("errors") if isinstance(result.get("errors"), (list, tuple)) else []
    errors_html = ""
    error_texts = [_text(e) for e in errors if _text(e)]
    if error_texts:
        items = "".join(f"<li>{html.escape(t)}</li>" for t in error_texts)
        errors_html = f"<h2>Errors</h2><ul>{items}</ul>"

    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title>"
        f"<style>{_STYLE}</style></head><body>"
        f"<h1>{html.escape(title)}</h1>"
        f"<p><strong>{html.escape(headline)}</strong> — "
        f"{html.escape(_text(result.get('summary')))}</p>"
        f"<table><caption>{html.escape(title)}: summary</caption>"
        f"<tbody>{summary_rows}</tbody></table>"
        "<h2>Checks</h2>"
        "<table><caption>Individual verification checks</caption><thead><tr>"
        '<th scope="col">Check</th><th scope="col">Result</th><th scope="col">Detail</th>'
        f"</tr></thead><tbody>{checks_html}</tbody></table>"
        f"{errors_html}"
        "</body></html>\n"
    )


def render_receipt_viewer_form_html(
    *,
    title: str = "Verify a Lokahi receipt",
    action: str = RECEIPT_VIEWER_PATH,
) -> str:
    """Submission form page: paste a bundle JSON, verify via GET or POST."""
    safe_action = html.escape(action, quote=True)
    return (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title>"
        f"<style>{_STYLE}</style></head><body>"
        f"<h1>{html.escape(title)}</h1>"
        "<p>Paste a receipt bundle JSON (SCITT statements, a DAK receipt "
        "chain with checkpoints, or a Lokahi evidence pack). Signing keys "
        "are configured on the server and are never taken from the bundle.</p>"
        f"<form method=\"get\" action=\"{safe_action}\">"
        "<p><label for=\"bundle\">Receipt bundle JSON</label><br>"
        "<textarea id=\"bundle\" name=\"bundle\" required "
        "placeholder='{\"statements\": [...]}'></textarea></p>"
        "<p><label for=\"format\">Response format</label> "
        "<select id=\"format\" name=\"format\">"
        "<option value=\"html\" selected>HTML</option>"
        "<option value=\"json\">JSON</option>"
        "</select> "
        "<button type=\"submit\">Verify receipt</button></p>"
        "</form>"
        "<p>Or POST JSON to <code>" + html.escape(action) + "</code>: the "
        "bundle itself, or <code>{\"bundle\": {...}, \"format\": \"json\"}</code> "
        "for a JSON result. Form-encoded posts with a <code>bundle</code> "
        "field holding the JSON text are also accepted.</p>"
        "</body></html>\n"
    )
