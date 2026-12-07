# -*- coding: utf-8 -*-
"""OpenID AuthZEN Authorization API 1.0 adapter for Lokahi.

This module is deliberately thin: AuthZEN is the public wire contract, while
``lokahi_ops.decide`` remains the only decision path. The adapter validates the
AuthZEN information model, maps it to a Lokahi tool call, and renders a
fail-closed AuthZEN Decision.

Supported endpoints: ``POST /access/v1/evaluation`` (single Access
Evaluation), ``POST /access/v1/evaluations`` (batch Access Evaluations) and
``GET /.well-known/authzen-configuration`` (PDP metadata discovery, see
``discovery_document``). Not implemented here: search APIs or the draft
COAZ-MCP/approval/obligation profiles; discovery therefore advertises no
search endpoints (absence is the spec-sanctioned signal).

Properties and context (spec parity): subject/resource ``properties`` and the
request ``context`` are evaluation input. ``AuthZENRequest.decide_request``
merges them into ``DecideRequest.attributes`` with this precedence (later
wins): subject properties, then resource properties, then action properties
(the explicit fields -- the same object that becomes tool ``arguments``),
then the request ``context`` object stored under the ``context`` key. The
merged attributes travel to the policy layer as ``params["_authzen"]`` on the
gateway message (populated by ``lokahi_ops.decide``); they are never merged
into tool ``arguments``, so they cannot smuggle meaning past the manifest's
argument schema or alter what a compliant call executes. This is the channel
that makes the Basic Properties certification fixture rules 5-8 satisfiable:
a policy reading ``params["_authzen"]`` sees ``status``/``role``/``soft`` and
can decide on them.

Forward compatibility: receivers MUST ignore unknown fields (spec,
transport/JSON serialization). Parsing therefore ignores unrecognised keys
at the top level and inside subject/action/resource instead of rejecting
them; validation stays strict for *required* attributes (subject/resource
``type``/``id`` and action ``name`` must be non-empty strings, and
``properties``/``context`` must be objects when present).

Batch semantics: the top-level ``subject``/``action``/``resource``/``context``
keys are defaults; an entry inherits a default whole-object when it omits
the key and overrides it whole-object when it supplies one (entity-level
override, no sub-field merge). Only the ``execute_all`` semantic is
implemented (the spec default); any other ``options.evaluations_semantic``
value -- defined or not -- rejects the whole request with 400, as the
certification scenario requires for unsupported semantics. An entry that is
incomplete after defaults inheritance (a required attribute omitted) is a
whole-payload shape error (400); an entry that is complete but malformed in
an optional sub-object, or not an object at all, fails closed per entry as
``decision: false`` with error context, and a gateway failure on one entry
never fails the whole request.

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
AUTHZEN_BATCH_PATH = "/access/v1/evaluations"
DISCOVERY_PATH = "/.well-known/authzen-configuration"
AUTHZEN_SPEC = "https://openid.net/specs/authorization-api-1_0.html"
SPEC_VERSION = "1.0"
EXECUTE_ALL = "execute_all"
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

    def evaluation_attributes(self) -> dict[str, Any]:
        """The merged policy-input attributes for this request.

        Precedence (later wins): subject properties, resource properties,
        action properties (explicit fields), then the request ``context``
        object under the ``context`` key. See the module docstring.
        """
        attributes: dict[str, Any] = {}
        attributes.update(self.subject_properties)
        attributes.update(self.resource_properties)
        attributes.update(self.action_properties)
        attributes["context"] = dict(self.context)
        return attributes

    def decide_request(self) -> lokahi_ops.DecideRequest:
        """Map to the existing transport-neutral operation contract.

        ``action.properties`` is the exact tool-arguments object.
        Subject/resource properties and request context are evaluation
        input, not tool arguments: merging them into ``arguments`` would
        let a PEP change the meaning of a call without going through the
        manifest's argument schema (and the gateway rightly denies
        undeclared arguments). They travel instead in
        ``DecideRequest.attributes`` -- policy input the gateway message
        carries under ``params["_authzen"]`` -- with the precedence
        documented in ``evaluation_attributes``.
        """
        return lokahi_ops.DecideRequest(
            tool=self.action_name,
            arguments=dict(self.action_properties),
            consumer=self.subject_id,
            attributes=self.evaluation_attributes(),
        )


def _object(value: Any, name: str, *, required: bool = True) -> Mapping[str, Any]:
    if value is None and not required:
        return {}
    if not isinstance(value, Mapping):
        raise AuthZENError(f"{name} must be an object")
    return value


def _entity(value: Any, name: str) -> tuple[str, str, Mapping[str, Any]]:
    # Unknown fields are ignored, not rejected: the spec requires receivers
    # to MUST-ignore unrecognised fields for forward compatibility. Only
    # required-attribute validation below stays strict.
    obj = _object(value, name)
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

    # Unknown action fields are likewise ignored (forward compatibility).
    action = _object(root.get("action"), "action")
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


@dataclass(frozen=True)
class BatchEntry:
    """One parsed batch entry: a request, or a per-entry fail-closed error."""

    request: Optional[AuthZENRequest]
    error: Optional[str] = None


_ENTITY_KEYS = ("subject", "action", "resource", "context")


def _required_string(obj: Any, key: str) -> bool:
    return isinstance(obj, Mapping) and isinstance(obj.get(key), str) and bool(obj[key].strip())


def _entry_complete(resolved: Mapping[str, Any], index: int) -> None:
    """Raise AuthZENError when an entry is incomplete after defaults.

    A required attribute omitted after inheritance is a whole-payload shape
    error (HTTP 400), per the certification scenario C-3-4: the entry does
    not resolve to a complete subject/action/resource at all.
    """
    for name in ("subject", "resource"):
        entity = resolved.get(name)
        if not _required_string(entity, "type") or not _required_string(entity, "id"):
            raise AuthZENError(
                f"evaluations[{index}].{name} must be an object with non-empty "
                f"type and id (after top-level defaults)"
            )
    if not _required_string(resolved.get("action"), "name"):
        raise AuthZENError(
            f"evaluations[{index}].action must be an object with a non-empty "
            f"name (after top-level defaults)"
        )


def batch_entries(payload: Any) -> Optional[list[BatchEntry]]:
    """Parse an Access Evaluations (batch) request payload.

    Returns ``None`` when the payload carries no ``evaluations`` array (or an
    empty one): the caller then applies the backwards-compatible single
    Access Evaluation handling. Raises ``AuthZENError`` for whole-request
    shape errors -- payload not an object, ``evaluations`` not an array,
    ``options`` not an object, an unsupported ``evaluations_semantic``, or
    an entry incomplete after defaults inheritance. Entries that are
    complete but malformed in an optional sub-object (or not objects at
    all) come back as per-entry errors and fail closed there.
    """
    root = _object(payload, "request")
    options = root.get("options")
    if options is not None:
        if not isinstance(options, Mapping):
            raise AuthZENError("options must be an object")
        semantic = options.get("evaluations_semantic", EXECUTE_ALL)
        if semantic != EXECUTE_ALL:
            raise AuthZENError(f"unsupported evaluations_semantic: {semantic!r}")
    evaluations = root.get("evaluations")
    if evaluations is None or evaluations == []:
        return None
    if not isinstance(evaluations, list):
        raise AuthZENError("evaluations must be an array")

    entries: list[BatchEntry] = []
    for index, raw in enumerate(evaluations):
        if not isinstance(raw, Mapping):
            entries.append(BatchEntry(None, f"evaluations[{index}] must be an object"))
            continue
        # Entity-level defaults: inherit the top-level value whole-object
        # when the entry omits the key; the entry's own value replaces the
        # default wholesale when present. Unknown keys are ignored.
        resolved: dict[str, Any] = {}
        for key in _ENTITY_KEYS:
            if key in raw:
                resolved[key] = raw[key]
            elif key in root:
                resolved[key] = root[key]
        _entry_complete(resolved, index)
        try:
            entries.append(BatchEntry(parse_request(resolved)))
        except AuthZENError as exc:
            entries.append(BatchEntry(None, str(exc)))
    return entries


def discovery_document(base_url: str) -> dict[str, Any]:
    """The PDP metadata document served at ``/.well-known/authzen-configuration``.

    ``base_url`` is the Policy Decision Point identifier: the value a PEP
    used to derive the discovery URL, returned verbatim (minus a trailing
    slash) so the spec's identity check can pass. Only endpoints this PDP
    actually implements are advertised -- search endpoints are omitted
    because search is not implemented. ``spec_version`` is a Lokahi
    extension field naming the spec version implemented; PEPs ignore
    parameters they do not understand.
    """
    base = base_url.strip().rstrip("/") if isinstance(base_url, str) else ""
    if not base:
        raise AuthZENError("policy decision point base URL is required")
    if "?" in base or "#" in base:
        raise AuthZENError("policy decision point base URL must not contain a query or fragment")
    return {
        "policy_decision_point": base,
        "access_evaluation_endpoint": f"{base}{AUTHZEN_PATH}",
        "access_evaluations_endpoint": f"{base}{AUTHZEN_BATCH_PATH}",
        "spec_version": SPEC_VERSION,
    }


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
        from dataclasses import replace

        decide_request = replace(decide_request, now=now)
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
