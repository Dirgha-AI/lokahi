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

Relationship gate (optional, config-gated, off by default): when a
``RelationConfig`` is enabled, ``evaluate`` first consults the tuple graph
(``lokahi_relations``) for subject -> relation -> resource, merging any
ephemeral tuples the request carries in ``context["relation_tuples"]``
for that evaluation only. A relation denial is FORBIDDEN and never reaches
the gateway (so no compliant ledger entry is written for it); a relation
pass still has to survive the gateway decision -- the gate only narrows.

Trust model (SANC-306 / SW02, superseding T-177 F1): transport authentication
proves the caller's identity, and the evaluated principal is bound to it. Bound
mode (the result of ``principal_binding="auto"`` in every configuration)
requires the evaluated principal to equal the authenticated transport
principal -- the OAuth token's ``sub``, or a static token's configured
principal / fingerprint. A body ``subject.id`` that differs is refused 403
``principal_mismatch`` before the gateway is called; anonymous requests fail
closed because there is no authenticated principal to bind. An explicitly
configured trusted PEP (``trusted_pep_clients`` / ``trusted_pep_tokens``) may
still assert a subject. PEP mode (explicit ``principal_binding="pep"`` only)
evaluates the asserted subject as before. Every decision context echoes
``consumer`` (the evaluated principal) and, when a transport identity exists,
``pep`` (the authenticated caller) so an asserted subject is never silent.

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

from dataclasses import dataclass, replace as _dc_replace
from typing import Any, Mapping, Optional

import lokahi_ops
import lokahi_relations
import lokahi_xacml

AUTHZEN_PATH = "/access/v1/evaluation"
AUTHZEN_BATCH_PATH = "/access/v1/evaluations"
DISCOVERY_PATH = "/.well-known/authzen-configuration"
AUTHZEN_SPEC = "https://openid.net/specs/authorization-api-1_0.html"
SPEC_VERSION = "1.0"
EXECUTE_ALL = "execute_all"
MAX_REQUEST_ID_CHARS = 128
# Relationship (tuple-graph) gate: request-context keys that may carry
# ephemeral tuples for one evaluation only, and their bound.
RELATION_TUPLES_CONTEXT_KEYS = ("relation_tuples", "contextual_tuples", "tuples")
MAX_CONTEXTUAL_TUPLES = 1000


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
            log_context={
                "resource": self.resource_id,
                "context": dict(self.context),
            },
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


@dataclass(frozen=True)
class RelationConfig:
    """Config gate for the optional relationship (tuple-graph) check.

    Off by default: with ``enabled=False`` (or no config at all) AuthZEN
    evaluation behaves exactly as before. When enabled, ``model`` is a
    ``lokahi_relations`` authorization model (object or JSON dict) and
    ``tuples`` is a tuple store or iterable of tuples. ``relation`` pins
    the relation to check; when unset, ``context["relation"]`` wins, then
    the action name. The check is an AND gate: it can only turn an allow
    into a deny, never the reverse -- the gateway decision still applies.
    """

    enabled: bool = False
    model: Any = None
    tuples: Any = None
    relation: Optional[str] = None
    max_depth: int = lokahi_relations.DEFAULT_MAX_DEPTH
    include_expand: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise AuthZENError("relations.enabled must be a boolean")
        if self.relation is not None and (
            not isinstance(self.relation, str) or not self.relation.strip()
        ):
            raise AuthZENError("relations.relation must be a non-empty string or None")
        if isinstance(self.max_depth, bool) or not isinstance(self.max_depth, int) or self.max_depth < 0:
            raise AuthZENError("relations.max_depth must be a non-negative integer")
        if not isinstance(self.include_expand, bool):
            raise AuthZENError("relations.include_expand must be a boolean")


_RELATION_CONFIG_KEYS = {
    "enabled", "model", "tuples", "store", "relation", "max_depth", "include_expand",
}


def normalize_relation_config(value: Any) -> Optional[RelationConfig]:
    """Normalise a RelationConfig / mapping / attribute object, or None.

    Raises AuthZENError on a malformed config: at HTTP construction that
    refuses startup; inside ``evaluate`` it fails closed as a denial.
    """
    if value is None:
        return None
    if isinstance(value, RelationConfig):
        return value
    if isinstance(value, Mapping):
        unknown = set(value) - _RELATION_CONFIG_KEYS
        if unknown:
            raise AuthZENError(f"unknown relations config key(s): {sorted(unknown)}")
        tuples = value.get("tuples", value.get("store"))
        return RelationConfig(
            enabled=bool(value.get("enabled", False)),
            model=value.get("model"),
            tuples=tuples,
            relation=value.get("relation"),
            max_depth=value.get("max_depth", lokahi_relations.DEFAULT_MAX_DEPTH),
            include_expand=bool(value.get("include_expand", True)),
        )
    if hasattr(value, "model") or hasattr(value, "enabled"):
        return RelationConfig(
            enabled=bool(getattr(value, "enabled", False)),
            model=getattr(value, "model", None),
            tuples=getattr(value, "tuples", getattr(value, "store", None)),
            relation=getattr(value, "relation", None),
            max_depth=getattr(value, "max_depth", lokahi_relations.DEFAULT_MAX_DEPTH),
            include_expand=bool(getattr(value, "include_expand", True)),
        )
    raise AuthZENError("relations config must be a RelationConfig, an object, or None")


def _candidate_forms(entity_type: str, entity_id: str) -> list[str]:
    """Typed (``user:alice``) and bare (``alice``) spellings of one entity."""
    forms: list[str] = []
    typed = f"{entity_type}:{entity_id}" if entity_type else entity_id
    for candidate in (typed, entity_id):
        if candidate and candidate not in forms:
            forms.append(candidate)
    if entity_type and ":" in entity_id:
        prefix, _, suffix = entity_id.partition(":")
        if prefix == entity_type and suffix and suffix not in forms:
            forms.append(suffix)
    return forms


def _contextual_relation_tuples(request: AuthZENRequest) -> list[lokahi_relations.Tuple]:
    """Parse caller-supplied ephemeral tuples from the request context."""
    raw: Any = None
    for key in RELATION_TUPLES_CONTEXT_KEYS:
        if key in request.context:
            raw = request.context[key]
            break
    if raw is None:
        return []
    if not isinstance(raw, (list, tuple)):
        raise AuthZENError(f"context.{RELATION_TUPLES_CONTEXT_KEYS[0]} must be an array of tuples")
    if len(raw) > MAX_CONTEXTUAL_TUPLES:
        raise AuthZENError(
            f"context relation tuples exceed the bound of {MAX_CONTEXTUAL_TUPLES}"
        )
    return [lokahi_relations.parse_tuple(item) for item in raw]


def relation_check_for_request(request: AuthZENRequest, config_value: Any) -> dict[str, Any]:
    """Evaluate the relationship gate for one request; never raises.

    Returns an evidence dict (``enabled``/``applicable``/``allowed``/...).
    Every failure mode -- missing model, malformed contextual tuples, a
    malformed model, a depth blow-out -- is ``allowed: False``: the gate
    fails closed and can never widen a grant.

    The subject's typed and bare spellings, and the resource's, are all
    tried (``user:alice`` in a store answers an AuthZEN subject
    ``{type: user, id: alice}`` and vice versa); the spelling that matched
    is recorded in the evidence.
    """
    evidence: dict[str, Any] = {
        "enabled": False,
        "applicable": False,
        "allowed": True,
        "relation": None,
        "object": f"{request.resource_type}:{request.resource_id}",
        "user": request.subject_id,
        "contextual_tuple_count": 0,
        "reason": "relations_disabled",
    }
    try:
        config = normalize_relation_config(config_value)
    except AuthZENError as exc:
        evidence.update(
            enabled=True, applicable=True, allowed=False,
            reason=f"relation_config_invalid:{exc}",
        )
        return evidence
    if config is None or not config.enabled:
        return evidence
    evidence["enabled"] = True
    evidence["applicable"] = True
    relation = (
        config.relation
        or (request.context.get("relation") if isinstance(request.context.get("relation"), str) else None)
        or request.action_name
    )
    evidence["relation"] = relation
    if config.model is None:
        evidence.update(allowed=False, reason="relation_model_not_configured")
        return evidence
    try:
        contextual = _contextual_relation_tuples(request)
    except (AuthZENError, lokahi_relations.RelationError) as exc:
        evidence.update(allowed=False, reason=f"relation_context_invalid:{exc}")
        return evidence
    evidence["contextual_tuple_count"] = len(contextual)

    matched_user: Optional[str] = None
    matched_object: Optional[str] = None
    try:
        for obj in _candidate_forms(request.resource_type, request.resource_id):
            for user in _candidate_forms(request.subject_type, request.subject_id):
                if lokahi_relations.check(
                    config.model, config.tuples, user, relation, obj,
                    contextual_tuples=contextual, max_depth=config.max_depth,
                ):
                    matched_user, matched_object = user, obj
                    break
            if matched_user is not None:
                break
    except (lokahi_relations.RelationError, AuthZENError) as exc:
        evidence.update(allowed=False, reason=f"relation_error:{exc}")
        return evidence
    if matched_user is None:
        evidence.update(
            allowed=False,
            reason=f"relation_denied:{relation}:{evidence['object']}",
        )
        return evidence
    evidence.update(
        allowed=True,
        reason=f"relation_allowed:{relation}:{matched_object}",
        matched_user=matched_user,
        matched_object=matched_object,
    )
    if config.include_expand:
        try:
            evidence["expand"] = lokahi_relations.expand(
                config.model, config.tuples, matched_object, relation,
                contextual_tuples=contextual, max_depth=config.max_depth,
            )
        except (lokahi_relations.RelationError, AuthZENError):
            evidence["expand"] = None
    return evidence


def evaluate(
    gateway: Any,
    request: AuthZENRequest,
    *,
    now: Optional[float] = None,
    relations: Any = None,
    explain: Optional[str] = None,
) -> lokahi_ops.DecideResult:
    """Call the one existing operation layer; never re-implement policy.

    The evaluated principal is ``request.subject_id`` (see the module trust
    model). There is deliberately no ``consumer`` override parameter: the HTTP
    layer enforces principal binding before this function is called, so a PEP
    cannot re-name the subject unless it is explicitly configured as trusted.

    Relationship gate (optional, config-gated via ``relations``): when the
    config is enabled, the tuple-graph check runs *before* the gateway --
    a denial returns a FORBIDDEN result without touching the gateway, so
    no compliant ledger entry is ever written for a relation-denied call,
    and the gateway can only narrow (never widen) a relation pass.
    """
    relation_evidence: Optional[dict[str, Any]] = None
    config = None
    if relations is not None:
        try:
            config = normalize_relation_config(relations)
        except AuthZENError as exc:
            config = None
            relation_evidence = {
                "enabled": True,
                "applicable": True,
                "allowed": False,
                "relation": None,
                "object": f"{request.resource_type}:{request.resource_id}",
                "user": request.subject_id,
                "contextual_tuple_count": 0,
                "reason": f"relation_config_invalid:{exc}",
            }
    if relation_evidence is None and config is not None and config.enabled:
        relation_evidence = relation_check_for_request(request, config)
        if not relation_evidence["allowed"]:
            return lokahi_ops.DecideResult(
                allowed=False,
                verdict=lokahi_ops.FORBIDDEN,
                reasons=[str(relation_evidence["reason"])],
                action_digest="",
                ledger_seq=None,
                ledger_hash="",
                approval_status="refused",
                response={"relations": relation_evidence},
                outcome="FORBIDDEN",
            )

    decide_request = request.decide_request()
    if now is not None:
        decide_request = _dc_replace(decide_request, now=now)
    if explain is not None:
        decide_request = _dc_replace(decide_request, explain=explain)
    result = lokahi_ops.decide(gateway, decide_request)
    if relation_evidence is not None:
        response = dict(result.response or {})
        response["relations"] = relation_evidence
        result = _dc_replace(
            result,
            response=response,
            reasons=[*result.reasons, str(relation_evidence["reason"])],
        )
    return result


def decision_response(
    result: lokahi_ops.DecideResult,
    request: AuthZENRequest,
    *,
    request_id: Optional[str] = None,
    policy_version: Optional[str] = None,
    determining_policies: Any = None,
    relations_evidence: Any = None,
    pep: Optional[str] = None,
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
    # Relationship-gate evidence (see ``evaluate``): an explicit kwarg wins,
    # otherwise the evidence ``evaluate`` attached to the result response.
    # A denied relation gate forces the boolean false here too, so no
    # rendering path can present a relation-denied call as an allow.
    evidence = relations_evidence
    if evidence is None and isinstance(result.response, Mapping):
        evidence = result.response.get("relations")
    if isinstance(evidence, Mapping) and evidence.get("allowed") is False:
        allowed = False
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
        "rule_id": result.rule_id,
        "trace_digest": result.trace_digest,
    }
    if isinstance(result.trace, dict):
        context["trace"] = dict(result.trace)
    if request_id is not None:
        context["request_id"] = request_id
    if pep is not None:
        context["pep"] = pep
    if isinstance(evidence, Mapping):
        context["relations"] = dict(evidence)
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
