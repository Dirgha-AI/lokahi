# -*- coding: utf-8 -*-
"""Kubernetes admission and Envoy ext_authz adapters over ``lokahi_ops.decide``.

Both adapters are thin transports: they translate a request envelope into a
``lokahi_ops.DecideRequest`` and call the same operation layer as the Python
API, MCP stdio, MCP Streamable HTTP and the CLIs. There is no second policy
path. They fail closed: an envelope that does not name a tool, carries
malformed arguments, or cannot be parsed is refused with a named reason.

* **Kubernetes ValidatingAdmissionWebhook** — ``admission_review(review,
  gateway)`` accepts an ``admission.k8s.io/v1`` ``AdmissionReview`` whose
  object annotations name the tool (``lokahi.dirgha.ai/tool``), JSON arguments
  (``lokahi.dirgha.ai/arguments``) and optionally the subject
  (``lokahi.dirgha.ai/subject``), returning the matching AdmissionReview
  response with ``allowed`` and an ``auditAnnotations`` record.
* **Envoy ext_authz HTTP** — ``ext_authz_check(check, gateway)`` accepts the
  HTTP ext_authz check body, reads the ``x-lokahi-tool`` and
  ``x-lokahi-arguments`` headers, and returns ``{"ok", "allowed", "status",
  "headers", "body"}`` with ``x-lokahi-verdict`` / ``x-lokahi-reason``.

Standard library only; no Kubernetes or Envoy package is imported.
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Optional

import lokahi_ops

TOOL_ANNOTATION = "lokahi.dirgha.ai/tool"
ARGUMENTS_ANNOTATION = "lokahi.dirgha.ai/arguments"
SUBJECT_ANNOTATION = "lokahi.dirgha.ai/subject"

TOOL_HEADER = "x-lokahi-tool"
ARGUMENTS_HEADER = "x-lokahi-arguments"
SUBJECT_HEADER = "x-lokahi-subject"


class InteropError(ValueError):
    """The admission or ext_authz envelope is malformed."""


def _decision_summary(decision: Any) -> dict[str, Any]:
    return {
        "allowed": bool(getattr(decision, "allowed", False)),
        "verdict": getattr(decision, "verdict", "unknown"),
        "reasons": list(getattr(decision, "reasons", []) or []),
        "action_digest": getattr(decision, "action_digest", ""),
        "ledger_seq": getattr(decision, "ledger_seq", -1),
        "ledger_hash": getattr(decision, "ledger_hash", ""),
    }


def _refuse(reason: str) -> dict[str, Any]:
    return {"allowed": False, "verdict": "refused", "reasons": [reason],
            "action_digest": "", "ledger_seq": -1, "ledger_hash": ""}


def _parse_arguments(raw: Any, *, where: str) -> dict[str, Any]:
    if raw is None or raw == "":
        return {}
    if isinstance(raw, Mapping):
        return dict(raw)
    if not isinstance(raw, str):
        raise InteropError(f"{where} must be a JSON object string")
    try:
        parsed = json.loads(raw)
    except ValueError as exc:
        raise InteropError(f"{where} is not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise InteropError(f"{where} must decode to a JSON object")
    return parsed


def _decide(gateway: Any, *, tool: str, arguments: dict[str, Any],
            subject: Optional[str], request_id: Any) -> Any:
    return lokahi_ops.decide(
        gateway,
        lokahi_ops.DecideRequest(tool=tool, arguments=arguments,
                                 consumer=subject, request_id=request_id),
    )


def admission_review(review: Any, gateway: Any, *,
                     tool_annotation: str = TOOL_ANNOTATION,
                     arguments_annotation: str = ARGUMENTS_ANNOTATION,
                     subject_annotation: str = SUBJECT_ANNOTATION) -> dict[str, Any]:
    """Evaluate one Kubernetes AdmissionReview and return its response review."""
    if not isinstance(review, Mapping):
        raise InteropError("AdmissionReview must be a JSON object")
    request = review.get("request")
    if not isinstance(request, Mapping):
        raise InteropError("AdmissionReview.request must be a JSON object")
    uid = request.get("uid")
    if not isinstance(uid, str) or not uid:
        raise InteropError("AdmissionReview.request.uid must be a non-empty string")
    response: dict[str, Any] = {"uid": uid, "allowed": False}
    try:
        obj = request.get("object")
        if not isinstance(obj, Mapping):
            raise InteropError("admission request has no object")
        metadata = obj.get("metadata")
        annotations = metadata.get("annotations") if isinstance(metadata, Mapping) else None
        if not isinstance(annotations, Mapping):
            raise InteropError("missing metadata.annotations")
        tool = annotations.get(tool_annotation)
        if not isinstance(tool, str) or not tool.strip():
            raise InteropError(f"missing {tool_annotation} annotation")
        tool = tool.strip()
        arguments = _parse_arguments(annotations.get(arguments_annotation),
                                     where=f"annotation {arguments_annotation}")
        subject = annotations.get(subject_annotation)
        if subject is not None and not isinstance(subject, str):
            raise InteropError(f"annotation {subject_annotation} must be a string")
    except InteropError as exc:
        summary = _refuse(str(exc))
        response.update({
            "allowed": False,
            "status": {"code": 403, "message": f"lokahi: {exc}"},
            "auditAnnotations": {"lokahi.reason": str(exc), "lokahi.verdict": "refused"},
            "warnings": [f"lokahi: {exc}"],
        })
        return {"apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
                "kind": "AdmissionReview", "response": response}
    summary = _decision_summary(_decide(
        gateway, tool=tool, arguments=arguments, subject=subject, request_id=uid,
    ))
    reason = ",".join(summary["reasons"]) or summary["verdict"]
    response.update({
        "allowed": summary["allowed"],
        "status": {"code": 200 if summary["allowed"] else 403,
                   "message": "lokahi: allowed" if summary["allowed"]
                              else f"lokahi: refused ({reason})"},
        "auditAnnotations": {
            "lokahi.tool": tool,
            "lokahi.verdict": str(summary["verdict"]),
            "lokahi.reason": reason,
            "lokahi.action_digest": str(summary["action_digest"]),
            "lokahi.ledger_seq": str(summary["ledger_seq"]),
        },
    })
    return {"apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
            "kind": "AdmissionReview", "response": response}


def _header(headers: Any, name: str) -> Optional[str]:
    if not isinstance(headers, Mapping):
        return None
    wanted = name.lower()
    for key, value in headers.items():
        if isinstance(key, str) and key.lower() == wanted:
            return value if isinstance(value, str) else None
    return None


def ext_authz_check(check: Any, gateway: Any, *,
                    tool_header: str = TOOL_HEADER,
                    arguments_header: str = ARGUMENTS_HEADER,
                    subject_header: str = SUBJECT_HEADER) -> dict[str, Any]:
    """Evaluate one Envoy ext_authz HTTP check request body."""
    attributes = check.get("attributes") if isinstance(check, Mapping) else None
    request = attributes.get("request") if isinstance(attributes, Mapping) else None
    http = request.get("http") if isinstance(request, Mapping) else None
    headers = http.get("headers") if isinstance(http, Mapping) else None
    try:
        tool = _header(headers, tool_header)
        if not tool or not tool.strip():
            raise InteropError(f"missing {tool_header} header")
        tool = tool.strip()
        arguments = _parse_arguments(_header(headers, arguments_header),
                                     where=f"header {arguments_header}")
        subject = _header(headers, subject_header)
        source = attributes.get("source") if isinstance(attributes, Mapping) else None
        principal = source.get("principal") if isinstance(source, Mapping) else None
        if subject is None and isinstance(principal, str) and principal:
            subject = principal
        request_id = http.get("id") if isinstance(http, Mapping) else None
    except InteropError as exc:
        return {
            "ok": False,
            "allowed": False,
            "status": 403,
            "headers": [{"key": "x-lokahi-reason", "value": str(exc)},
                        {"key": "x-lokahi-verdict", "value": "refused"}],
            "body": f"lokahi: {exc}",
        }
    summary = _decision_summary(_decide(
        gateway, tool=tool, arguments=arguments, subject=subject,
        request_id=request_id if request_id is not None else 1,
    ))
    reason = ",".join(summary["reasons"]) or summary["verdict"]
    return {
        "ok": True,
        "allowed": summary["allowed"],
        "status": 200 if summary["allowed"] else 403,
        "headers": [
            {"key": "x-lokahi-verdict", "value": str(summary["verdict"])},
            {"key": "x-lokahi-reason", "value": reason},
            {"key": "x-lokahi-action-digest", "value": str(summary["action_digest"])},
        ],
        "body": "" if summary["allowed"] else f"lokahi: refused ({reason})",
    }
