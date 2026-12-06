# -*- coding: utf-8 -*-
"""OpenID AuthZEN Authorization API 1.0 adapter for Lokahi.

This module is deliberately thin: AuthZEN is the public wire contract, while
``lokahi_ops.decide`` remains the only decision path. The adapter validates the
AuthZEN information model, maps it to a Lokahi tool call, and renders a
fail-closed AuthZEN Decision.

Supported endpoint: ``POST /access/v1/evaluation``.
Not implemented here: batch evaluations, search APIs, PDP metadata discovery or
the draft COAZ-MCP/approval/obligation profiles.

Trust model (explicit, T-177 review F1): the caller is a trusted PEP. Bearer or
OAuth authentication proves the *PEP's* credentials; ``subject.id`` is the
principal the PEP asserts and is always the ACL principal evaluated - it is
never replaced by the transport credential's client id. With a static shared
bearer token, any token holder can assert any subject, so token distribution
is the trust boundary. Every decision context echoes ``consumer`` (the
evaluated principal) so a substitution can never be silent.

Outcome vocabulary (T-164): AuthZEN's top-level ``decision`` is a boolean and
cannot say *why* access failed. The context therefore also carries
``outcome`` -- ALLOW, FORBIDDEN (a policy said no), REFUSED (permission could
not be established; fail closed) or NOT_APPLICABLE (no rule matched) --
mirroring the embedded XACML view's ``lokahi_outcome`` (XACML 3.0's
Indeterminate is the prior art for REFUSED: a first-class "could not
determine" that this gate acts on as a refusal). The boolean stays
fail-closed: ``true`` only for an established ALLOW, ``false`` for
FORBIDDEN, REFUSED and NOT_APPLICABLE alike -- a passthrough
(NOT_APPLICABLE) result is never rendered as ``true``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Optional

import lokahi_ops
import lokahi_xacml

AUTHZEN_PATH = "/access/v1/evaluation"
AUTHZEN_SPEC = "https://openid.net/specs/authorization-api-1_0.html"
MAX_REQUEST_ID_CHARS = 128


class AuthZENError(ValueError):
    """The AuthZEN request is malformed or cannot be mapped safely."""


@dataclass(frozen=True)
class AuthZENRequest:
    subject_type: str
    subject_id: str
    subject_properties: Mapping[str, Any]
    action_name: str
    action_properties: Mapping[str, Any]
    resource_type: str
    resource_id: str
    resource_properties: Mapping[str, Any]
    context: Mapping[str, Any]

    def decide_request(self) -> lokahi_ops.DecideRequest:
        """Map to the existing transport-neutral operation contract.

        ``action.properties`` is the exact tool-arguments object. Resource and
        context data are correlation metadata, not policy input; silently
        merging them into tool arguments would let a PEP change the meaning of
        a call without going through the manifest's argument schema.
        """
        return lokahi_ops.DecideRequest(
            tool=self.action_name,
            arguments=dict(self.action_properties),
            consumer=self.subject_id,
        )


def _object(value: Any, name: str, *, required: bool = True) -> Mapping[str, Any]:
    if value is None and not required:
        return {}
    if not isinstance(value, Mapping):
        raise AuthZENError(f"{name} must be an object")
    return value


def _entity(value: Any, name: str) -> tuple[str, str, Mapping[str, Any]]:
    obj = _object(value, name)
    unknown = sorted(set(obj) - {"type", "id", "properties"})
    if unknown:
        raise AuthZENError(f"{name} has unsupported fields: {', '.join(unknown)}")
    entity_type = obj.get("type")
    entity_id = obj.get("id")
    if not isinstance(entity_type, str) or not entity_type.strip():
        raise AuthZENError(f"{name}.type must be a non-empty string")
    if not isinstance(entity_id, str) or not entity_id.strip():
        raise AuthZENError(f"{name}.id must be a non-empty string")
    properties = _object(obj.get("properties"), f"{name}.properties", required=False)
    return entity_type.strip(), entity_id.strip(), properties


def parse_request(payload: Any) -> AuthZENRequest:
    """Validate an AuthZEN Access Evaluation request and freeze its values."""
    root = _object(payload, "request")
    subject_type, subject_id, subject_properties = _entity(root.get("subject"), "subject")

    action = _object(root.get("action"), "action")
    unknown_action = sorted(set(action) - {"name", "properties"})
    if unknown_action:
        raise AuthZENError(f"action has unsupported fields: {', '.join(unknown_action)}")
    action_name = action.get("name")
    if not isinstance(action_name, str) or not action_name.strip():
        raise AuthZENError("action.name must be a non-empty string")
    action_properties = _object(action.get("properties"), "action.properties", required=False)

    resource_type, resource_id, resource_properties = _entity(root.get("resource"), "resource")
    context = _object(root.get("context"), "context", required=False)

    return AuthZENRequest(
        subject_type=subject_type,
        subject_id=subject_id,
        subject_properties=dict(subject_properties),
        action_name=action_name.strip(),
        action_properties=dict(action_properties),
        resource_type=resource_type,
        resource_id=resource_id,
        resource_properties=dict(resource_properties),
        context=dict(context),
    )


def validate_request_id(value: Optional[str]) -> Optional[str]:
    """Return a safe correlation id or reject header injection/oversized values."""
    if value is None:
        return None
    if not value.strip():
        raise AuthZENError("X-Request-ID must be a non-empty string")
    if len(value) > MAX_REQUEST_ID_CHARS:
        raise AuthZENError("X-Request-ID is too long")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise AuthZENError("X-Request-ID must contain visible ASCII characters only")
    return value


def evaluate(
    gateway: Any,
    request: AuthZENRequest,
    *,
    now: Optional[float] = None,
) -> lokahi_ops.DecideResult:
    """Call the one existing operation layer; never re-implement policy.

    The evaluated principal is always ``request.subject_id`` (see the module
    trust model). There is deliberately no ``consumer`` override parameter:
    transport credentials authenticate the PEP, they do not re-name the subject.
    """
    decide_request = request.decide_request()
    if now is not None:
        decide_request = lokahi_ops.DecideRequest(
            tool=decide_request.tool,
            arguments=decide_request.arguments,
            request_id=decide_request.request_id,
            now=now,
            consumer=decide_request.consumer,
        )
    return lokahi_ops.decide(gateway, decide_request)


def decision_response(
    result: lokahi_ops.DecideResult,
    request: AuthZENRequest,
    *,
    request_id: Optional[str] = None,
    policy_version: Optional[str] = None,
    determining_policies: Any = None,
) -> dict[str, Any]:
    """Render an AuthZEN Decision, failing closed on every non-compliant path.

    T-250: the canonical XACML-shaped view of the same decision rides in
    ``context.xacml`` (AuthZEN context is the free-form extension point, so
    the top-level ``decision`` boolean and every existing context key keep
    their exact meaning for current consumers).

    T-164: ``context.outcome`` carries the same separation in Lokahi's own
    words (taken from the embedded XACML ``lokahi_outcome`` so the two can
    never disagree): FORBIDDEN/REFUSED/NOT_APPLICABLE all render the boolean
    ``false``, but stay distinguishable to a PEP that reads the context --
    in particular a REFUSED is never reported as FORBIDDEN, and a
    NOT_APPLICABLE (passthrough) is never an ALLOW.
    """
    allowed = bool(result.allowed and result.verdict in {lokahi_ops.COMPLIANT, "allow"})
    xacml = lokahi_xacml.decision_to_xacml(
        result, policy_version=policy_version,
        determining_policies=determining_policies,
    )
    context: dict[str, Any] = {
        "consumer": request.subject_id,
        "reasons": list(result.reasons),
        "action_digest": result.action_digest,
        "ledger_seq": result.ledger_seq,
        "ledger_hash": result.ledger_hash,
        "approval_status": result.approval_status,
        "outcome": xacml["lokahi_outcome"],
        "resource_type": request.resource_type,
        "resource_id": request.resource_id,
        "context_keys": sorted(request.context),
    }
    if request_id is not None:
        context["request_id"] = request_id
    context["xacml"] = xacml
    return {"decision": allowed, "context": context}


def error_response(error: str, *, request_id: Optional[str] = None) -> dict[str, Any]:
    """A fail-closed AuthZEN-shaped error for transport/gateway failures.

    A transport/gateway failure established no permission, so the outcome is
    REFUSED (XACML Indeterminate) -- never FORBIDDEN: no policy said no.
    """
    xacml = lokahi_xacml.decision_to_xacml({"error": error})
    context: dict[str, Any] = {"error": error, "outcome": xacml["lokahi_outcome"]}
    if request_id is not None:
        context["request_id"] = request_id
    context["xacml"] = xacml
    return {"decision": False, "context": context}
