# -*- coding: utf-8 -*-
"""Streamable HTTP transport for the Lokahi gateway.

Implements the server side of the MCP Streamable HTTP shape:

* one endpoint (default ``/mcp``) accepting JSON-RPC over ``POST``
* responds with ``application/json`` by default, or a single-message
  ``text/event-stream`` when the client sends ``Accept: text/event-stream``
* stateless: no session identifier is issued or required, matching the
  2026-07-28 revision's removal of protocol-level sessions
* ``GET``/``DELETE`` on the endpoint return 405 (this server does not initiate
  streams and holds no session to delete)

Not yet implemented, and deliberately refused rather than faked:

* OAuth 2.1 resource-server behaviour (RFC 9728 protected-resource metadata,
  PKCE, RFC 8707 resource indicators). Until that lands (R1-02) callers present
  a bearer token from an allowlist.
* Batch requests and server-initiated notifications.
* TLS termination: run behind a reverse proxy, or configure the caller's proxy.

The gateway is not thread-safe internally, so decisions are serialized by a lock
while health and metrics endpoints stay responsive. Horizontal scaling is an R2
item; this server is for a single node.
"""
from __future__ import annotations

import copy
import base64
import hashlib
import hmac
import json
import os
import ssl
import threading
import time
import types
from collections.abc import Mapping
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _LokahiHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a burst-safe listen backlog (WP-A3)."""

    request_queue_size = 128
from typing import Any, Optional
from urllib.parse import unquote, urlparse

import lokahi_authzen
import lokahi_authzen_console
import lokahi_bundle
import lokahi_dak
import lokahi_decision_log
import lokahi_decision_log_ui
import lokahi_discovery
import lokahi_spiffe
import lokahi_ops
import lokahi_planner
import lokahi_policy_bundles
import lokahi_policy_repository
import lokahi_principal
import lokahi_receipt_viewer
import lokahi_schema
import lokahi_xacml

DEFAULT_PATH = "/mcp"
AUTHZEN_PATH = lokahi_authzen.AUTHZEN_PATH
AUTHZEN_BATCH_PATH = lokahi_authzen.AUTHZEN_BATCH_PATH
AUTHZEN_DISCOVERY_PATH = lokahi_authzen.DISCOVERY_PATH
PLANNER_PATH = lokahi_planner.PLAN_PATH
MANAGEMENT_STATUS_PATH = lokahi_discovery.MANAGEMENT_STATUS_PATH
MAX_BODY_BYTES = 1 * 1024 * 1024


class HttpTransportError(RuntimeError):
    """The transport was configured in a way that cannot be served safely."""


class _AdminPolicyInvalid(ValueError):
    """An admin-API candidate policy snapshot failed validation.

    Raised only before any mutation: the active revision stays in place and
    the admin route answers 422 with the current revision attached.
    ``schema_findings`` carries serialised ``lokahi_schema`` findings when
    the refusal came from the optional policy-schema gate.
    """

    def __init__(self, message: str, schema_findings=None) -> None:
        super().__init__(message)
        self.schema_findings = list(schema_findings or [])


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")


def make_handler(
    gateway,
    *,
    path: str = DEFAULT_PATH,
    bearer_tokens: Optional[list[str]] = None,
    oauth_verifier=None,
    principal_binding: str = "auto",
    basic_auth_users=None,
    client_cert_principals=None,
    spiffe_trust_domains=None,
    trusted_pep_clients=None,
    trusted_pep_tokens=None,
    trusted_pep_ips=None,
    bearer_principals=None,
    resource_metadata=None,
    approval_link_key: Optional[bytes] = None,
    decision_log_enabled: bool = True,
    dak_pack=None,
    dak_mode: str = "off",
    dak_evaluator=None,
    dak_fact_resolver=None,
    dak_hmac_key: Optional[bytes] = None,
    dak_signer=None,
    dak_key_id: str = "dak-hmac-v1",
    authzen_console_enabled: bool = True,
    receipt_viewer_enabled: bool = True,
    receipt_viewer_keys=None,
    receipt_viewer_hmac_key=None,
    receipt_viewer_manifest_key: Optional[str] = None,
    receipt_viewer_pack_key: Optional[str] = None,
    receipt_viewer_validators=None,
    tool_executor=None,
    bundle_path=None,
    bundle_trusted_keys=None,
    bundle_store_path=None,
    bundle_store_bundle_id=None,
    bundle_store_poll_interval=None,
    discovery_url=None,
    discovery_trusted_keys=None,
    discovery_poll_interval: float = 60.0,
    discovery_fetcher=None,
    decision_log_sink=None,
    decision_log_path=None,
    decision_log_max_bytes: int = 10 * 1024 * 1024,
    decision_log_max_files: int = 3,
    decision_log_mask_keys=None,
    decision_logger=None,
    planner_ir=None,
    planner_enabled: bool = True,
    policy_repository=None,
    policy_live_reload_interval: Optional[float] = None,
    policy_live_reload_scanner=None,
    policy_live_reload_clock=None,
    admin_enabled: bool = False,
    admin_bearer_tokens=None,
    admin_role_tokens=None,
    policy_schema=None,
    authzen_base_url: Optional[str] = None,
    authzen_relations=None,
):
    """Build a request handler class bound to one gateway.

    When `spiffe_trust_domains` is configured the handler reads the peer
    certificate's single ``spiffe://`` URI SAN and binds the full SPIFFE ID; the
    caller (build_server/serve enforce this) must present the handler only
    behind a TLS context that verifies client certificates against a trusted CA.

    `oauth_verifier`, when supplied, validates bearer JWTs (R1-02) and supplies
    the consumer identity for tool ACLs. `resource_metadata` is a
    `ResourceMetadata` used both for `/.well-known/oauth-protected-resource` and
    for the `WWW-Authenticate` challenge on 401.

    `bearer_tokens`, when set, is a static allowlist used only when no OAuth
    verifier is configured.

    Principal binding (SANC-306 / SW02): the AuthZEN and planner routes used to
    evaluate ``subject.id`` / ``principal`` from the request body while
    discarding the authenticated transport identity. ``principal_binding``
    selects the rule:

    * ``"auto"`` (default): always ``"bound"``. A request without an
      authenticated transport principal is refused rather than being treated
      as a trusted PEP merely because no credential source was configured.
    * ``"bound"``: the evaluated principal must equal the authenticated
      transport principal -- the OAuth token's ``sub``, or for a static token
      the ``bearer_principals[token]`` entry (default
      ``bearer:<sha256(token)[:16]>``). A body principal that differs is
      refused: HTTP 403 ``principal_mismatch`` on the single/planner routes,
      a per-entry ``decision: false`` with error ``principal_mismatch`` in a
      batch. No gateway call, ledger entry or decision log is made for it.
    * ``"pep"``: the caller is a trusted PEP and the body principal is
      evaluated as asserted (legacy behaviour); the response still echoes the
      authenticated ``pep`` identity.

    ``trusted_pep_clients`` (OAuth ``client_id`` values) and
    ``trusted_pep_tokens`` (static bearer tokens) are explicit allowlists of
    PEPs permitted to assert a body principal even in bound mode. Every
    authenticated decision response echoes ``context.pep`` so an asserted
    subject is never silent.

    ``trusted_pep_ips`` (socket peer addresses or CIDR networks) is the only
    way a request header can assert a principal: when the peer is inside the
    allowlist, ``x-dirgha-principal`` replaces the credential's principal;
    otherwise the header is ignored. The verified principal (see
    ``lokahi_principal``) reaches the gateway on the ``/mcp`` route as
    ``principal_id`` on the receipt and ``principal`` on the ledger entry.

    DAK hook (optional, off by default): supply `dak_pack` (a
    `lokahi_dak.PolicyPack`) or a prebuilt `dak_evaluator`. With a pack,
    `dak_mode="shadow"` (or the default `"off"` — configuring a pack means
    shadow unless enforce is asked for) decides and logs without ever
    changing a response; `dak_mode="enforce"` additionally replaces a
    compliant `tools/call` response with a DAK refusal whenever the kernel
    decision is not ALLOW. A prebuilt evaluator governs its own
    shadow/enforce mode. `dak_fact_resolver`, when supplied, is the
    instrumented-host extension point: it receives
    `(message, consumer, gateway_decision)` and may return measured fact
    overrides (`principal_kind`, `approval`, `residency`, `provenance`,
    `args_schema_valid`, `tenant_id`, `tool_class`) that replace the hook's
    conservative defaults; provenance accepted from anywhere else is `none`.
    Receipts are issued only when `dak_hmac_key` is supplied (with an
    optional Ed25519/HMAC `dak_signer`); otherwise evaluations are logged on
    the evaluator/stats only. With no DAK configuration the transport
    behaves exactly as before.

    Receipt viewer (optional, on by default): `GET`/`POST
    /receipts/verify` (see `lokahi_receipt_viewer`) verifies a submitted
    receipt bundle against the *server-configured* trusted keys
    (`receipt_viewer_keys` / `receipt_viewer_hmac_key` for SCITT/DAK
    bundles, `receipt_viewer_manifest_key` / `receipt_viewer_pack_key` /
    `receipt_viewer_validators` for evidence packs). Keys are never taken
    from the bundle. Set `receipt_viewer_enabled=False` to refuse the
    routes with 404.

    AuthZEN console (optional, on by default): `GET
    /authzen-console` (see `lokahi_authzen_console`) renders the
    evaluation console that composes an AuthZEN request in the browser
    and POSTs it to the evaluation endpoint above. It is gated by the
    same `_auth_consumer` check as the decision log and receipt viewer;
    set `authzen_console_enabled=False` to refuse the route with 404.

    Tool execution (optional, T-179): `tool_executor` (a
    ``lokahi_executor.ToolExecutor``) is bound onto the gateway, taking
    precedence over an executor the gateway was constructed with. Policy
    still decides first, unchanged; a compliant call then executes through
    that one interface — WASI or a sandboxed subprocess by capability —
    and a refused execution renders as a tool error, never a forward.

    Signed policy bundle (optional, config-gated): `bundle_path` (a
    directory or ``.tar.gz`` from ``lokahi_bundle.create_bundle``) is
    verified against `bundle_trusted_keys` and loaded at handler
    construction; any refusal raises `HttpTransportError` and no server
    starts. `bundle_trusted_keys` is required whenever `bundle_path` is
    set — a bundle is never loaded unverified. The loaded bundle is
    bound onto the gateway as `gateway.bundle`. When neither `dak_pack`
    nor `dak_evaluator` is configured, the first verified bundle policy
    (in path order) that is a DAK policy pack becomes the DAK pack under
    the usual `dak_mode` rules; a bundle policy that names DAK fields but
    does not validate as a pack refuses startup instead of being skipped.

    Discovery (optional, off by default): `discovery_url` (a `file://` or
    `http(s)://` control-plane URL serving a signed bundle tarball, see
    `lokahi_discovery`) plus `discovery_trusted_keys` -- required whenever
    the URL is set, or construction refuses. `discovery_poll_interval`
    (seconds) and `discovery_fetcher` (injectable fetch for tests; the
    default is the bounded stdlib fetcher) complete the configuration.
    A verified fetched bundle swaps `gateway.bundle` -- and, when the DAK
    pack came from a bundle rather than explicit configuration, the DAK
    evaluator -- only on success; failures keep the last good bundle and
    are recorded in the status surface. `GET /management/status` serves
    that surface behind the same `_auth_consumer` check as the decision
    log and receipt viewer, and answers 404 while discovery is not
    configured. The poll thread is started by `build_server` (single-
    flight, inside `DiscoveryClient`) and stopped by `server_close`;
    a handler built by `make_handler` alone exposes the client as
    `Handler.discovery_client` for the caller to start/stop. When
    `bundle_path` is also configured, its verified bundle seeds the
    client's active slot.

    Decision-log streaming (optional, off by default): supply exactly one
    of `decision_logger` (a prebuilt `lokahi_decision_log.DecisionLogger`),
    `decision_log_sink` (anything with ``write(line: str)``), or
    `decision_log_path` (a `RotatingFileSink` file, bounded by
    `decision_log_max_bytes`/`decision_log_max_files`). More than one
    source -- or `decision_log_mask_keys` with no source, or mask keys
    alongside a prebuilt logger, which owns its own config -- refuses
    construction. When configured, every PDP decision (``tools/call`` on
    this endpoint and AuthZEN evaluations; non-decision passthrough
    protocol messages are not recorded) is emitted as one masked NDJSON
    line (see `lokahi_decision_log`), with `decision_log_mask_keys` adding
    operator key patterns on top of the credential defaults. Logging is
    fail-open: a sink/transport failure is counted on the logger's stats
    and never changes a verdict or a response. The logger is reachable as
    `Handler.decision_logger` (and `server.decision_logger` via
    `build_server`); it is ``None`` while streaming is not configured.

    Query planning (optional, off unless configured): supply
    `planner_ir` (canonical Lokahi rule IR, see
    `lokahi_policy_frontends`) to serve `POST /access/v1/plan-resources`
    (see `lokahi_planner`): an AuthZEN-shaped plan query -- subject,
    action name, resource type, optional context -- answered with a
    filter plan document (``kind``/``filter``/``residual``) equivalent to
    per-resource evaluation, or a ``requires_evaluation`` residual the
    caller must resolve by evaluating each resource. The route is behind
    the same PEP authentication as the AuthZEN evaluation route, is
    never decision-logged (a plan is not a decision), and answers 404
    unless both `planner_ir` is supplied and `planner_enabled` is true.
    A non-object `planner_ir` refuses construction.

    AuthZEN discovery (on by default): ``GET
    /.well-known/authzen-configuration`` serves the PDP metadata document
    (``lokahi_authzen.discovery_document``) unauthenticated, like the OAuth
    protected-resource metadata. ``authzen_base_url`` pins the Policy
    Decision Point identifier it advertises (e.g. the public ``https://``
    URL behind a TLS-terminating proxy; it must carry no query or fragment,
    or construction refuses). Without it, the identifier is derived from
    the request ``Host`` header -- correct for direct deployments, wrong
    behind a proxy that rewrites the scheme, which is exactly when the
    explicit URL should be configured. The document advertises the single
    and batch evaluation endpoints only; search endpoints are absent
    because search is not implemented.

    AuthZEN relationship gate (optional, off by default):
    ``authzen_relations`` is a ``lokahi_authzen.RelationConfig`` (or an
    equivalent mapping with ``enabled``/``model``/``tuples``/``relation``).
    While enabled, every AuthZEN evaluation must first pass the
    tuple-graph check in ``lokahi_relations`` for subject -> relation ->
    resource, merging any tuples the request carries in
    ``context["relation_tuples"]`` for that evaluation only; a relation
    denial is FORBIDDEN and never reaches the gateway. Enabling it
    without a model refuses construction. The config is reachable as
    ``Handler.authzen_relations`` (and mirrored on the ``build_server``
    return as ``server.authzen_relations`` /
    ``server.authzen_relations_active``).

    Policy repository (optional, off by default): supply
    `policy_repository` (a `lokahi_policy_repository.PolicyRepository`)
    as the static policy source instead of `bundle_path` -- configuring
    both refuses construction, as they are alternative sources. When
    neither DAK pack nor evaluator is configured explicitly, the first
    repository policy (in id order) that is a DAK pack becomes the DAK
    pack under the usual `dak_mode` rules, exactly as a bundle pack does.
    `policy_live_reload_interval` (seconds; requires a repository)
    starts a `PolicyLiveReloadWatcher` that reloads the repository on
    source change -- only clean reloads swap the active revision, and a
    clean reload re-derives the DAK evaluator from the new snapshot
    (validate-first under the decision lock; a refusal keeps the last
    good evaluator). `policy_live_reload_scanner` / `_clock` are the
    watcher's injectable test seams. `GET /management/status` gains a
    `policy_repository` block (current revision + watcher status) when
    discovery is configured. `build_server` starts the watcher and
    stops it on `server_close()`; `make_handler` alone exposes
    `Handler.policy_live_reload_watcher` for the caller to start/stop.

    Admin API (optional, off by default): `admin_enabled=True` requires a
    `policy_repository` and a non-empty `admin_bearer_tokens` allowlist
    (full admin) or `admin_role_tokens` mapping token to `viewer` (read),
    `operator` (read + PUT/reload) or `admin` (also DELETE)
    (a separate Bearer allowlist, pattern-matched to `bearer_tokens` but
    never satisfied by a consumer token or an OAuth consumer), or
    construction refuses. While enabled it serves `GET /admin/policies`,
    `GET`/`PUT`/`DELETE /admin/policies/<id>`, `GET /admin/revision`,
    `POST /admin/reload`, and `GET /admin/audit`; while disabled every
    `/admin/*` route answers 404. Mutations run validate-first under the
    decision lock: the candidate snapshot must parse (every pack-shaped
    document a valid DAK pack) and smoke-evaluate before the repository
    is mutated and the DAK evaluator swapped, so a refused mutation
    (400/422) leaves the active revision untouched. Every applied
    mutation returns the new revision and appends an in-memory audit
    record (who/what/when/revision), reachable at `GET /admin/audit`
    and as `Handler.admin_audit`. The PDP decision path is unchanged:
    decisions keep reading the active evaluator under `decision_lock`.

    Policy schema (optional, config-gated): `policy_schema` (a
    `lokahi_schema` schema document, or a path to one) adds a
    schema-validation gate to the Admin API ``PUT`` path only. A PUT
    document that is rule IR or a DAK pack and fails schema validation
    with error-severity findings is refused 422 with the findings
    attached (``findings``) and the active revision untouched;
    warning-only findings are attached to the success body as
    ``schema_findings``. Generic JSON documents are not schema-checked
    (they are not policies with attributes to check). An invalid
    schema document refuses construction. With no `policy_schema`
    configured the admin API behaves exactly as before.
    """
    tokens = set(bearer_tokens or [])
    if principal_binding not in ("auto", "bound", "pep"):
        raise HttpTransportError(
            "principal_binding must be one of 'auto', 'bound' or 'pep'"
        )
    if basic_auth_users is None:
        basic_users: dict[str, str] = {}
    elif isinstance(basic_auth_users, Mapping):
        basic_users = {}
        for username, password in basic_auth_users.items():
            if (not isinstance(username, str) or not username
                    or ":" in username or any(ch.isspace() for ch in username)):
                raise HttpTransportError(
                    "basic_auth_users keys must be non-empty usernames without ':' or whitespace"
                )
            if not isinstance(password, str) or not password:
                raise HttpTransportError(
                    "basic_auth_users values must be non-empty password strings"
                )
            basic_users[username] = password
    else:
        raise HttpTransportError("basic_auth_users must be a mapping of username to password")
    if client_cert_principals is None:
        cert_principals: dict[str, str] = {}
    elif isinstance(client_cert_principals, Mapping):
        cert_principals = {}
        for fingerprint, principal in client_cert_principals.items():
            if not isinstance(fingerprint, str) or not fingerprint:
                raise HttpTransportError(
                    "client_cert_principals keys must be non-empty certificate fingerprints"
                )
            if not isinstance(principal, str) or not principal:
                raise HttpTransportError(
                    "client_cert_principals values must be non-empty principal strings"
                )
            cert_principals[fingerprint.lower().replace(":", "")] = principal
    else:
        raise HttpTransportError("client_cert_principals must be a mapping of fingerprint to principal")
    if spiffe_trust_domains is None:
        spiffe_domains: tuple[str, ...] = ()
    else:
        try:
            spiffe_domains = lokahi_spiffe.validate_trust_domains(spiffe_trust_domains)
        except lokahi_spiffe.SpiffeError as exc:
            raise HttpTransportError(f"spiffe_trust_domains refused: {exc}") from exc
        if not spiffe_domains:
            raise HttpTransportError("spiffe_trust_domains must name at least one trust domain")
    effective_binding = "bound" if principal_binding == "auto" else principal_binding

    def _principal_string_set(value, name: str) -> set[str]:
        if value is None:
            return set()
        if isinstance(value, (str, bytes)):
            raise HttpTransportError(f"{name} must be an iterable of non-empty strings")
        try:
            items = list(value)
        except TypeError as exc:
            raise HttpTransportError(
                f"{name} must be an iterable of non-empty strings"
            ) from exc
        if any(not isinstance(item, str) or not item for item in items):
            raise HttpTransportError(f"{name} entries must be non-empty strings")
        return set(items)

    trusted_pep_client_set = _principal_string_set(trusted_pep_clients, "trusted_pep_clients")
    trusted_pep_token_set = _principal_string_set(trusted_pep_tokens, "trusted_pep_tokens")
    try:
        trusted_pep_networks = lokahi_principal.parse_trusted_pep_ips(trusted_pep_ips)
    except lokahi_principal.PrincipalError as exc:
        raise HttpTransportError(str(exc)) from exc
    if bearer_principals is None:
        bearer_principal_map: dict[str, str] = {}
    elif isinstance(bearer_principals, Mapping):
        bearer_principal_map = {}
        for token_key, principal_value in bearer_principals.items():
            if not isinstance(token_key, str) or not token_key:
                raise HttpTransportError(
                    "bearer_principals keys must be non-empty token strings"
                )
            if not isinstance(principal_value, str) or not principal_value:
                raise HttpTransportError(
                    "bearer_principals values must be non-empty principal strings"
                )
            bearer_principal_map[token_key] = principal_value
    else:
        raise HttpTransportError(
            "bearer_principals must be a mapping of token to principal"
        )
    # AuthZEN discovery base URL (optional): pinned PDP identifier for the
    # metadata document; invalid values refuse construction.
    authzen_base = None
    if authzen_base_url is not None:
        if not isinstance(authzen_base_url, str):
            raise HttpTransportError("authzen_base_url must be a string URL or None")
        _candidate = authzen_base_url.strip().rstrip("/")
        if not _candidate or "?" in _candidate or "#" in _candidate:
            raise HttpTransportError(
                "authzen_base_url must be a non-empty base URL with no query or fragment"
            )
        authzen_base = _candidate
    # AuthZEN relationship gate (optional, off by default): a
    # lokahi_authzen.RelationConfig (or equivalent mapping) enables the
    # tuple-graph check on AuthZEN evaluations. An enabled config with no
    # model refuses construction rather than denying every request at
    # runtime; a malformed config refuses construction too.
    try:
        relations_config = lokahi_authzen.normalize_relation_config(authzen_relations)
    except lokahi_authzen.AuthZENError as exc:
        raise HttpTransportError(f"invalid authzen_relations config: {exc}") from exc
    if relations_config is not None and relations_config.enabled and relations_config.model is None:
        raise HttpTransportError(
            "authzen_relations is enabled but carries no authorization model; "
            "refusing to serve a relationship gate that cannot be evaluated"
        )
    # Query planning (optional): active only with IR configured in.
    if planner_ir is not None and not isinstance(planner_ir, Mapping):
        raise HttpTransportError(
            "planner_ir must be a lokahi-rule-ir mapping (see "
            "lokahi_policy_frontends) or None"
        )
    planner_active = planner_enabled and planner_ir is not None
    # Admin API (optional): a separate bearer allowlist, never empty-string
    # tokens, and enabling the API without a repository or an admin token
    # refuses construction rather than serving unauthenticated routes.
    if isinstance(admin_bearer_tokens, (str, bytes)):
        admin_token_list = [admin_bearer_tokens]
    elif admin_bearer_tokens is None:
        admin_token_list = []
    else:
        try:
            admin_token_list = list(admin_bearer_tokens)
        except TypeError as exc:
            raise HttpTransportError(
                "admin_bearer_tokens must be a token string or iterable of token strings"
            ) from exc
    if any(not isinstance(tok, str) or not tok for tok in admin_token_list):
        raise HttpTransportError("admin_bearer_tokens entries must be non-empty strings")
    admin_tokens = set(admin_token_list)
    if admin_role_tokens is None:
        admin_role_token_map: dict[str, str] = {}
    elif isinstance(admin_role_tokens, Mapping):
        admin_role_token_map = {}
        for role_token, role in admin_role_tokens.items():
            if not isinstance(role_token, str) or not role_token:
                raise HttpTransportError("admin_role_tokens keys must be non-empty token strings")
            if role not in ("viewer", "operator", "admin"):
                raise HttpTransportError(
                    "admin_role_tokens roles must be one of 'viewer', 'operator' or 'admin'"
                )
            admin_role_token_map[role_token] = role
    else:
        raise HttpTransportError(
            "admin_role_tokens must be a mapping of token to role"
        )
    admin_token_roles: dict[str, str] = {tok: "admin" for tok in admin_tokens}
    admin_token_roles.update(admin_role_token_map)
    if admin_enabled and policy_repository is None:
        raise HttpTransportError(
            "admin_enabled requires policy_repository; the admin API has no "
            "policy source to manage without one"
        )
    if admin_enabled and not admin_token_roles:
        raise HttpTransportError(
            "admin_bearer_tokens is required when admin_enabled is set; "
            "refusing to serve an unauthenticated admin API"
        )
    decision_lock = threading.Lock()
    started_at = time.time()
    stats = {"requests": 0, "decisions": 0, "refusals": 0, "errors": 0,
             "auth_failures": 0, "principal_mismatches": 0}
    stats_lock = threading.Lock()

    def bump(key: str) -> None:
        with stats_lock:
            stats[key] = stats.get(key, 0) + 1

    # -- tool execution wiring (T-179; inactive unless configured) -------
    if tool_executor is not None:
        if not callable(getattr(tool_executor, "execute", None)):
            raise HttpTransportError(
                "tool_executor must provide execute(tool, args)"
            )
        try:
            gateway.tool_executor = tool_executor  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - an unbindable executor must not silently not-execute
            raise HttpTransportError(
                f"tool_executor cannot be bound to the gateway: {exc}"
            ) from exc

    def _dak_pack_from_policies(policies, *, source_label: str):
        """First policy (in id order) that is a DAK pack, or None.

        A policy naming DAK pack fields but not validating as a pack is a
        refusal (HttpTransportError), never a skip -- at startup that stops
        the server, and during discovery/live-reload it aborts the swap.
        """
        for policy_path in sorted(policies):
            payload = policies[policy_path]
            if not isinstance(payload, dict):
                continue
            looks_like_pack = bool(payload.keys() & {"pack_id", "tool_class_map"})
            try:
                return lokahi_dak.PolicyPack.from_dict(payload)
            except (ValueError, TypeError) as exc:
                if looks_like_pack:
                    raise HttpTransportError(
                        f"{source_label} policy {policy_path} names DAK pack fields but "
                        f"does not validate as a pack: {exc}"
                    ) from exc
                continue
        return None

    def _bundle_dak_pack(loaded):
        return _dak_pack_from_policies(loaded.policies, source_label="bundle")

    def _stored_bundle_view(verified):
        """Expose a verified store bundle with the ``load_bundle`` attributes.

        A payload that carries a ``policies`` mapping uses it directly; a
        ``rules`` list or ``manifest`` mapping is exposed as one policy
        document named ``bundle.json`` so the same parser sees it; any other
        payload yields an empty ``policies`` mapping.
        """
        payload = verified.get("payload") if isinstance(verified, Mapping) else None
        policies = {}
        if isinstance(payload, Mapping):
            if isinstance(payload.get("policies"), Mapping):
                policies = dict(payload["policies"])
            elif isinstance(payload.get("rules"), list):
                policies = {"bundle.json": {"rules": list(payload["rules"])}}
            elif isinstance(payload.get("manifest"), Mapping):
                policies = {"bundle.json": {"manifest": dict(payload["manifest"])}}
        data = payload.get("data") if isinstance(payload, Mapping) else None
        return types.SimpleNamespace(
            document=verified,
            payload=payload,
            policies=policies,
            data=dict(data) if isinstance(data, Mapping) else {},
            files={},
        )

    def _evaluator_for_pack(pack):
        """A DAK evaluator for `pack` under the configured mode/issuer."""
        issuer = None
        if dak_hmac_key is not None or dak_signer is not None:
            if dak_hmac_key is None:
                raise HttpTransportError(
                    "dak_hmac_key is required when a dak_signer is configured "
                    "(receipts commit redacted args under a keyed HMAC)"
                )
            issuer = lokahi_dak.ReceiptIssuer(
                hmac_key=dak_hmac_key, signer=dak_signer, key_id=dak_key_id
            )
        return lokahi_dak.DAKEvaluator(pack, shadow=dak_mode != "enforce", issuer=issuer)

    # Whether DAK was configured explicitly (vs adopted from a bundle or a
    # policy repository); captured before the blocks below may adopt a
    # pack. Discovery swaps may only replace a bundle-derived evaluator,
    # and a configured repository manages its own evaluator via live reload.
    dak_externally_configured = dak_pack is not None or dak_evaluator is not None
    dak_repository_managed = False
    policy_live_reload_watcher = None

    # -- signed policy bundle wiring (inactive unless configured) -------
    if bundle_path is not None and bundle_store_path is not None:
        raise HttpTransportError(
            "bundle_path and bundle_store_path are alternative policy bundle "
            "sources; configure exactly one"
        )
    bundle_obj = None
    if bundle_path is not None:
        if not bundle_trusted_keys:
            raise HttpTransportError(
                "bundle_trusted_keys is required when bundle_path is configured; "
                "refusing to load a policy bundle unverified"
            )
        try:
            bundle_obj = lokahi_bundle.load_bundle(bundle_path, bundle_trusted_keys)
        except lokahi_bundle.BundleError as exc:
            raise HttpTransportError(f"policy bundle refused: {exc}") from exc
        try:
            gateway.bundle = bundle_obj  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - an unbindable bundle must not silently drop
            raise HttpTransportError(
                f"verified policy bundle cannot be bound to the gateway: {exc}"
            ) from exc
        if dak_pack is None and dak_evaluator is None:
            adopted_pack = _bundle_dak_pack(bundle_obj)
            if adopted_pack is not None:
                dak_pack = adopted_pack

    bundle_store = None
    bundle_store_id = None
    bundle_store_watcher = None
    if bundle_path is not None and bundle_store_path is not None:
        raise HttpTransportError(
            "bundle_path and bundle_store_path are alternative policy bundle "
            "sources; configure exactly one"
        )
    if policy_repository is not None and (
        bundle_path is not None or bundle_store_path is not None
    ):
        raise HttpTransportError(
            "policy_repository and bundle_path/bundle_store_path are alternative "
            "policy sources; configure exactly one"
        )

    def _apply_verified_bundle(loaded) -> None:
        """Swap ``gateway.bundle`` (and a bundle-derived DAK evaluator) live."""
        nonlocal dak_active, dak_enforce, dak_pack_obj
        view = _stored_bundle_view(loaded)
        new_pack = None
        built_evaluator = None
        manage_dak = not dak_externally_configured and not dak_repository_managed
        if manage_dak:
            new_pack = _bundle_dak_pack(view)
            if new_pack is not None:
                built_evaluator = _evaluator_for_pack(new_pack)
                if dak_mode == "enforce" and built_evaluator is None:
                    raise HttpTransportError(
                        "bundle store hot-swap refused: bundle DAK pack produced no evaluator"
                    )
            elif dak_mode == "enforce" and dak_pack_obj is not None:
                raise HttpTransportError(
                    "bundle store hot-swap refused: bundle yielded no DAK pack "
                    "while dak_mode='enforce'"
                )
        with decision_lock:
            gateway.bundle = view  # type: ignore[attr-defined]
            if manage_dak:
                dak_active = built_evaluator
                dak_pack_obj = new_pack
                dak_enforce = (
                    dak_mode == "enforce" and built_evaluator is not None
                    and new_pack is not None
                )

    if bundle_store_path is not None:
        if not bundle_trusted_keys:
            raise HttpTransportError(
                "bundle_trusted_keys is required when bundle_store_path is configured; "
                "refusing to load a policy bundle unverified"
            )
        try:
            bundle_store = lokahi_policy_bundles.PolicyBundleStore(bundle_store_path)
        except lokahi_policy_bundles.BundleStoreError as exc:
            raise HttpTransportError(f"policy bundle store refused: {exc}") from exc
        if bundle_store_bundle_id is None:
            try:
                bundle_ids = sorted(bundle_store.status().get("bundles", {}))
            except lokahi_policy_bundles.BundleStoreError as exc:
                raise HttpTransportError(f"policy bundle store refused: {exc}") from exc
            if len(bundle_ids) != 1:
                raise HttpTransportError(
                    "bundle_store_bundle_id is required unless the store holds "
                    "exactly one bundle"
                )
            bundle_store_id = bundle_ids[0]
        else:
            bundle_store_id = bundle_store_bundle_id
        try:
            bundle_obj = bundle_store.active(bundle_store_id, trusted_keys=bundle_trusted_keys)
        except lokahi_policy_bundles.PolicyBundleError as exc:
            raise HttpTransportError(
                f"policy bundle store has no loadable active bundle: {exc}"
            ) from exc
        active_version = bundle_obj.get("version")
        if not isinstance(active_version, int):
            raise HttpTransportError(
                "policy bundle store returned a bundle without an integer version"
            )
        store_view = _stored_bundle_view(bundle_obj)
        try:
            bundle_store_watcher = lokahi_policy_bundles.BundleStoreWatcher(
                bundle_store,
                bundle_store_id,
                bundle_trusted_keys,
                poll_interval=(
                    bundle_store_poll_interval
                    if bundle_store_poll_interval is not None
                    else 1.0
                ),
                on_change=_apply_verified_bundle,
            )
        except lokahi_policy_bundles.BundleStoreError as exc:
            raise HttpTransportError(
                f"bundle store watcher refused: {exc}"
            ) from exc
        bundle_store_watcher.seed(active_version)
        try:
            gateway.bundle = store_view  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - an unbindable bundle must not silently drop
            raise HttpTransportError(
                f"verified policy bundle cannot be bound to the gateway: {exc}"
            ) from exc
        if dak_pack is None and dak_evaluator is None:
            adopted_pack = _bundle_dak_pack(store_view)
            if adopted_pack is not None:
                dak_pack = adopted_pack

    # -- policy repository wiring (inactive unless configured) ----------
    # The repository is an alternative static policy source to
    # `bundle_path`: exactly one source may be configured. Live reload is
    # validate-first-then-mutate under decision_lock, like discovery's
    # apply hook, so a refused adoption keeps the last good evaluator.
    if policy_live_reload_interval is not None and policy_repository is None:
        raise HttpTransportError(
            "policy_live_reload_interval requires policy_repository; "
            "live reload has no policy source to watch without one"
        )
    if policy_repository is not None:
        if bundle_path is not None or bundle_store_path is not None:
            raise HttpTransportError(
                "policy_repository and bundle_path/bundle_store_path are alternative "
                "policy sources; configure exactly one"
            )
        if not isinstance(policy_repository, lokahi_policy_repository.PolicyRepository):
            raise HttpTransportError(
                "policy_repository must be a "
                "lokahi_policy_repository.PolicyRepository"
            )
        try:
            gateway.policy_repository = policy_repository  # type: ignore[attr-defined]
        except Exception as exc:  # noqa: BLE001 - an unbindable repository must not silently drop
            raise HttpTransportError(
                f"policy repository cannot be bound to the gateway: {exc}"
            ) from exc
        dak_repository_managed = True
        if dak_pack is None and dak_evaluator is None:
            adopted_pack = _dak_pack_from_policies(
                policy_repository.snapshot(), source_label="policy repository"
            )
            if adopted_pack is not None:
                dak_pack = adopted_pack
        if policy_live_reload_interval is not None:

            def _apply_repository_reload(_report) -> None:
                nonlocal dak_active, dak_enforce, dak_pack_obj
                new_pack = None
                built_evaluator = None
                if not dak_externally_configured:
                    new_pack = _dak_pack_from_policies(
                        policy_repository.snapshot(),
                        source_label="policy repository",
                    )
                    if new_pack is not None:
                        built_evaluator = _evaluator_for_pack(new_pack)
                with decision_lock:
                    dak_active = built_evaluator
                    dak_pack_obj = new_pack
                    dak_enforce = dak_mode == "enforce" and built_evaluator is not None

            try:
                policy_live_reload_watcher = (
                    lokahi_policy_repository.PolicyLiveReloadWatcher(
                        policy_repository,
                        poll_interval=policy_live_reload_interval,
                        scanner=policy_live_reload_scanner,
                        clock=policy_live_reload_clock,
                        on_reload=_apply_repository_reload,
                    )
                )
            except lokahi_policy_repository.RepositoryError as exc:
                raise HttpTransportError(
                    f"policy live-reload configuration refused: {exc}"
                ) from exc

    # -- DAK hook wiring (inactive unless configured) -------------------
    if dak_mode not in ("off", "shadow", "enforce"):
        raise HttpTransportError(f"invalid dak_mode: {dak_mode!r}")
    dak_active = dak_evaluator
    dak_enforce = False
    if dak_active is None and dak_pack is not None:
        dak_enforce = dak_mode == "enforce"
        dak_issuer = None
        if dak_hmac_key is not None or dak_signer is not None:
            if dak_hmac_key is None:
                raise HttpTransportError(
                    "dak_hmac_key is required when a dak_signer is configured "
                    "(receipts commit redacted args under a keyed HMAC)"
                )
            dak_issuer = lokahi_dak.ReceiptIssuer(
                hmac_key=dak_hmac_key, signer=dak_signer, key_id=dak_key_id
            )
        dak_active = lokahi_dak.DAKEvaluator(
            dak_pack, shadow=not dak_enforce, issuer=dak_issuer
        )
    elif dak_active is not None:
        dak_enforce = not dak_active.shadow
    dak_pack_obj = getattr(dak_active, "pack", None) or dak_pack
    if dak_fact_resolver is not None and not callable(dak_fact_resolver):
        raise HttpTransportError("dak_fact_resolver must be callable")

    # -- admin API wiring (inactive unless configured) -------------------
    # Active only with admin_enabled + a (validated above) repository + at
    # least one admin bearer token. Validation is validate-first: a
    # candidate snapshot must parse (every pack-shaped document strictly,
    # via the same PolicyPack loader the startup/live-reload adoption uses)
    # and smoke-evaluate before any repository mutation, and the evaluator
    # swap happens under decision_lock alongside the mutation, so PDP
    # decisions never observe a half-swapped revision.
    admin_active = bool(
        admin_enabled and policy_repository is not None and admin_token_roles
    )
    admin_audit: list[dict] = []
    admin_audit_lock = threading.Lock()

    # -- optional policy-schema gate (PUT path only; off by default) -----
    # Normalised once at construction: a mapping is deep-copied, a path is
    # loaded, and an invalid schema document refuses construction (bad
    # config must fail fast, never silently disable the gate). The gate
    # itself runs inside the PUT handler, under decision_lock, before any
    # repository mutation.
    policy_schema_doc = None
    policy_schema_active = False
    if policy_schema is not None:
        if isinstance(policy_schema, (str, os.PathLike)):
            try:
                policy_schema_doc = lokahi_schema.load_schema(policy_schema)
            except lokahi_schema.SchemaError as exc:
                raise HttpTransportError(
                    f"policy_schema cannot be loaded: {exc}"
                ) from exc
        elif isinstance(policy_schema, Mapping):
            policy_schema_doc = copy.deepcopy(dict(policy_schema))
        else:
            raise HttpTransportError(
                "policy_schema must be a lokahi_schema schema mapping or a "
                "path to a schema JSON file"
            )
        _schema_errors = [
            f for f in lokahi_schema.validate_schema(policy_schema_doc)
            if f.severity == "error"
        ]
        if _schema_errors:
            raise HttpTransportError(
                "policy_schema is invalid: "
                + "; ".join(f.message for f in _schema_errors)
            )
        policy_schema_active = True

    def _admin_schema_findings(document):
        """Schema findings for one PUT document ([] when not configured).

        Only policy-shaped documents are checked: rule IR via
        ``validate_policy`` and DAK packs via ``validate_pack``. Generic
        JSON repository documents carry no attribute references and are
        skipped, exactly as the pack loader skips them.
        """
        if not policy_schema_active:
            return []
        kind = lokahi_schema.document_kind(document)
        if kind == "ir":
            return lokahi_schema.validate_policy(document, policy_schema_doc)
        if kind == "pack":
            return lokahi_schema.validate_pack(document, policy_schema_doc)
        return []

    def _validate_admin_candidate(candidate):
        """(pack, evaluator) for a candidate snapshot, or _AdminPolicyInvalid.

        Generic JSON documents are valid repository policies (the loader
        adopts only the first DAK pack), but any document naming DAK pack
        fields must parse as a pack -- a malformed pack-shaped document is
        refused wherever it sits in id order, not just when it would be the
        adopted one. The adopted pack is then smoke-evaluated on a throwaway
        shadow evaluator with no issuer (no receipt nonces consumed, no log
        side effects on the live evaluator).
        """
        if not isinstance(candidate, Mapping):
            raise _AdminPolicyInvalid("policy snapshot must be an object")
        for policy_id in sorted(candidate):
            document = candidate[policy_id]
            if not isinstance(document, Mapping):
                raise _AdminPolicyInvalid(
                    f"policy {policy_id!r} must be a JSON object"
                )
            if document.keys() & {"pack_id", "tool_class_map"}:
                try:
                    lokahi_dak.PolicyPack.from_dict(document)
                except (ValueError, TypeError) as exc:
                    raise _AdminPolicyInvalid(
                        f"policy {policy_id!r} is not a valid DAK policy pack: {exc}"
                    ) from exc
        try:
            pack = _dak_pack_from_policies(candidate, source_label="policy repository")
        except HttpTransportError as exc:
            raise _AdminPolicyInvalid(str(exc)) from exc
        evaluator = None
        if pack is not None:
            try:
                evaluator = _evaluator_for_pack(pack)
            except Exception as exc:  # noqa: BLE001 - construction refusal is a validation refusal
                raise _AdminPolicyInvalid(
                    f"policy pack failed evaluator construction: {exc}"
                ) from exc
            try:
                smoke_tool = sorted(pack.tool_class_map)[0] if pack.tool_class_map else "admin-smoke"
                smoke = lokahi_dak.DAKEvaluator(pack, shadow=True)
                outcome = smoke.evaluate(
                    lokahi_dak.Facts(
                        tool_name=smoke_tool,
                        tool_class=pack.tool_class_for(smoke_tool) or "read",
                        principal_kind="agent",
                        approval="missing",
                        residency="allowed",
                        provenance="none",
                        args_schema_valid="yes",
                        tenant_id="default",
                    ),
                    args={},
                    now=time.time(),
                )
                if outcome is None or getattr(outcome, "decision", None) is None:
                    raise _AdminPolicyInvalid("policy pack smoke evaluation returned no decision")
            except _AdminPolicyInvalid:
                raise
            except Exception as exc:  # noqa: BLE001 - any smoke failure refuses the swap
                raise _AdminPolicyInvalid(
                    f"policy pack failed smoke evaluation: {exc}"
                ) from exc
        return pack, evaluator

    def _admin_swap_evaluator(pack, evaluator) -> None:
        """Swap the active DAK evaluator. Caller holds decision_lock."""
        nonlocal dak_active, dak_enforce, dak_pack_obj
        if dak_externally_configured:
            return
        dak_active = evaluator
        dak_pack_obj = pack
        dak_enforce = dak_mode == "enforce" and evaluator is not None

    def _record_admin_audit(who: str, action: str, policy_id, revision: int, changed: bool = True,
                            role=None) -> None:
        """Append one applied-mutation record. Caller holds decision_lock."""
        now = time.time()
        with admin_audit_lock:
            admin_audit.append({
                "seq": len(admin_audit) + 1,
                "who": who,
                "role": role,
                "action": action,
                "policy_id": policy_id,
                "revision": revision,
                "changed": changed,
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                "timestamp": now,
            })

    # -- discovery wiring (inactive unless configured) -------------------
    # The poll thread itself is single-flight (DiscoveryClient.check_once);
    # build_server starts it and stops it on server_close. The apply hook
    # runs before the client commits a candidate: it validates and builds
    # everything first, then mutates gateway/dak state under decision_lock,
    # so a refusal mid-hook leaves the old bundle and evaluator in place.
    discovery_client = None
    if discovery_url is not None:
        if not discovery_trusted_keys:
            raise HttpTransportError(
                "discovery_trusted_keys is required when discovery_url is configured; "
                "refusing to poll for unverified policy bundles"
            )

        def _apply_discovery_bundle(loaded) -> None:
            nonlocal dak_active, dak_enforce, dak_pack_obj
            new_pack = None
            built_evaluator = None
            # A configured policy repository manages the DAK evaluator
            # (live reload), so a discovery bundle swap binds
            # `gateway.bundle` only and never replaces that evaluator.
            if not dak_externally_configured and not dak_repository_managed:
                new_pack = _bundle_dak_pack(loaded)
                if new_pack is not None:
                    built_evaluator = _evaluator_for_pack(new_pack)
            with decision_lock:
                gateway.bundle = loaded  # type: ignore[attr-defined]
                if not dak_externally_configured and not dak_repository_managed:
                    dak_active = built_evaluator
                    dak_pack_obj = new_pack
                    dak_enforce = dak_mode == "enforce" and built_evaluator is not None

        try:
            discovery_client = lokahi_discovery.DiscoveryClient(
                discovery_url,
                discovery_trusted_keys,
                poll_interval=discovery_poll_interval,
                fetcher=discovery_fetcher,
                initial_bundle=bundle_obj,
                apply_bundle=_apply_discovery_bundle,
            )
        except lokahi_discovery.DiscoveryError as exc:
            raise HttpTransportError(f"discovery configuration refused: {exc}") from exc

    # -- decision-log streaming wiring (inactive unless configured) -----
    # Presence of exactly one source turns streaming on (the house pattern
    # for bundle/discovery); with none, decision_stream_logger stays None
    # and no per-request logging work happens beyond the None check.
    decision_stream_logger = None
    _stream_sources = sum(
        source is not None
        for source in (decision_logger, decision_log_sink, decision_log_path)
    )
    if _stream_sources > 1:
        raise HttpTransportError(
            "decision log streaming: configure exactly one of "
            "decision_logger, decision_log_sink, decision_log_path"
        )
    if decision_logger is not None and decision_log_mask_keys is not None:
        raise HttpTransportError(
            "decision_log_mask_keys cannot be combined with a prebuilt "
            "decision_logger; the logger carries its own masking config"
        )
    if decision_log_mask_keys is not None and _stream_sources == 0:
        raise HttpTransportError(
            "decision_log_mask_keys requires a configured decision log "
            "sink (decision_log_sink, decision_log_path, or decision_logger)"
        )
    if decision_logger is not None:
        if not callable(getattr(decision_logger, "emit", None)):
            raise HttpTransportError(
                "decision_logger must provide emit(entry)"
            )
        decision_stream_logger = decision_logger
    elif decision_log_sink is not None or decision_log_path is not None:
        stream_sink = decision_log_sink
        try:
            if decision_log_path is not None:
                stream_sink = lokahi_decision_log.RotatingFileSink(
                    decision_log_path,
                    max_bytes=decision_log_max_bytes,
                    max_files=decision_log_max_files,
                )
            decision_stream_logger = lokahi_decision_log.DecisionLogger(
                stream_sink, mask_keys=decision_log_mask_keys
            )
        except lokahi_decision_log.DecisionLogError as exc:
            raise HttpTransportError(
                f"decision log streaming configuration refused: {exc}"
            ) from exc

    # L1: attach the configured logger to the gateway's ledger on_append hook
    # so every decision (tools/call, AuthZEN, fail-secure, relay) is emitted
    # once at the ledger choke point instead of per-transport.
    if decision_stream_logger is not None:
        _ledger = getattr(gateway, "ledger", None)
        _existing_logger = getattr(gateway, "decision_logger", None)
        if _existing_logger is None and _ledger is not None:
            try:
                import lokahi_decision_log_handoff as _dlh
            except ImportError:
                import lokahi_decision_log_handoff as _dlh
            _handoff = _dlh.DecisionLogHandoff(decision_stream_logger, _ledger)

            def _on_append(entry, _handoff=_handoff):
                details = getattr(getattr(gateway, "_log_context_tls", None), "value", None)
                _handoff.emit_entry(entry, details=details if isinstance(details, dict) else None)

            _previous = getattr(_ledger, "on_append", None)
            if _previous is not None and _previous is not _on_append:
                def _combined(entry, _a=_previous, _b=_on_append):
                    try:
                        _a(entry)
                    finally:
                        _b(entry)
                _ledger.on_append = _combined
            else:
                _ledger.on_append = _on_append
            gateway.decision_logger = decision_stream_logger
        elif _existing_logger is not None and _existing_logger is not decision_stream_logger:
            raise HttpTransportError(
                "gateway already has a different decision_logger configured"
            )

    def _explain_query(path_value: str):
        from urllib.parse import parse_qs, urlparse
        values = parse_qs(urlparse(path_value).query).get("explain")
        if not values:
            return None
        value = values[0].strip().lower()
        if value not in ("none", "notes", "fails", "full"):
            raise ValueError("explain must be one of none, notes, fails, full")
        return value

    def _dak_evaluate(message, consumer, decision):
        """Evaluate DAK for a tools/call; None when inactive or not a tool call."""
        if dak_active is None or dak_pack_obj is None:
            return None
        if not isinstance(message, dict) or message.get("method") != "tools/call":
            return None
        params = message.get("params") if isinstance(message.get("params"), dict) else {}
        tool_name = params.get("name") if isinstance(params.get("name"), str) else None
        arguments = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
        facts = lokahi_dak.facts_from_gateway_decision(
            tool_name=tool_name,
            pack=dak_pack_obj,
            gateway_allowed=bool(decision.allowed),
            approval_status=decision.approval_status,
            consumer=consumer,
        )
        if dak_fact_resolver is not None:
            try:
                overrides = dak_fact_resolver(message, consumer, decision) or {}
            except Exception:  # noqa: BLE001 - enforce fails closed (500); shadow never breaks traffic
                if dak_enforce:
                    raise
                bump("errors")
                overrides = {}
            if isinstance(overrides, dict):
                allowed = {
                    "tool_class", "principal_kind", "approval", "residency",
                    "provenance", "args_schema_valid", "tenant_id",
                }
                applied = {k: str(v) for k, v in overrides.items() if k in allowed}
                if applied:
                    from dataclasses import replace as _dc_replace

                    facts = _dc_replace(facts, **applied)
        return dak_active.evaluate(facts, args=arguments, now=time.time())

    def _policy_version() -> str:
        """The version string of the policy deciding now (pack, else manifest)."""
        if dak_pack_obj is not None:
            version = str(getattr(dak_pack_obj, "version", "") or "")
            if version:
                return version
        manifest = getattr(gateway, "manifest", None)
        return str(getattr(manifest, "policy_version", "") or "")

    data_api_ir = planner_ir if planner_active else None

    def _opa_data_decision(input_doc: dict) -> dict:
        """Evaluate the configured IR for one OPA-style ``input`` document."""
        from lokahi_policy_frontends import evaluate_request

        details = evaluate_request(data_api_ir, {"input": input_doc})
        verdict = details["verdict"]
        allow = verdict == "ALLOW"
        if allow:
            deny: list = []
        elif verdict == "INDETERMINATE":
            deny = ["INDETERMINATE"]
        else:
            deny = list(details["matched_refuse"]) or ["default"]
        if allow:
            outcome = "ALLOW"
        elif details["matched_refuse"]:
            outcome = "FORBIDDEN"
        else:
            outcome = "REFUSED"
        encoded = json.dumps(
            {"verdict": verdict, "input": input_doc},
            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        ).encode("utf-8")
        decision_id = "dec-" + hashlib.sha256(encoded).hexdigest()[:24]
        decision = {
            "allowed": allow,
            "verdict": verdict,
            "outcome": outcome,
            "reasons": list(deny),
            "decision_id": decision_id,
            "matched_allow": list(details["matched_allow"]),
            "matched_refuse": list(details["matched_refuse"]),
            "indeterminate": list(details["indeterminate"]),
            "policy_version": _policy_version() or None,
        }
        return {"allow": allow, "deny": deny, "decision": decision,
                "decision_id": decision_id}

    def _opa_status_body() -> dict:
        """Local status document for GET /v1/status (no discovery needed)."""
        with stats_lock:
            snapshot = dict(stats)
        body: dict = {
            "status": "ok",
            "uptime_s": int(time.time() - started_at),
            "policy_version": _policy_version() or None,
            "policy_ir_configured": data_api_ir is not None,
            "stats": snapshot,
        }
        if policy_repository is not None:
            repo_status = dict(policy_repository.status())
            repo_status["live_reload"] = (
                policy_live_reload_watcher.status()
                if policy_live_reload_watcher is not None
                else {"enabled": False}
            )
            body["bundles"] = repo_status
        if decision_stream_logger is not None:
            try:
                body["decision_log"] = decision_stream_logger.stats()
            except Exception:  # noqa: BLE001 - status must not fail on a logger quirk
                body["decision_log"] = {"available": False}
        return body

    def _stream_decision_log(entry) -> None:
        """Emit one decision to the streaming sink. Fail-open, always.

        ``entry`` may be the prepared mapping or a zero-argument factory
        producing it; the factory runs inside the try, so building the
        entry is fail-open too. The built-in logger already swallows sink
        failures; this wrapper also swallows a caller-supplied logger's,
        so logging can never change a verdict, a response, or propagate
        into the handler.
        """
        if decision_stream_logger is None:
            return
        try:
            prepared = entry() if callable(entry) else entry
            decision_stream_logger.emit(
                prepared, policy_version=_policy_version() or None
            )
        except Exception:  # noqa: BLE001 - logging must never break a decision
            bump("decision_log_failures")

    def _pdp_entry_from_decision(decision, *, tool=None, arguments=None,
                                 consumer=None, resource=None, context=None,
                                 extra=None) -> dict:
        """The ledger-shaped entry the decision logger consumes.

        Layered, most authoritative last: the receipt data, the semantic
        ``DecideResult`` dict, then the gateway's own ledger entry for
        this sequence (``ts``/``requester``/``tool``/``on_fail``/``hash``
        live only there), then the transport facts the ledger never sees
        (arguments, AuthZEN resource/context). ``extra`` applies last so
        an enforced DAK refusal can replace the gateway verdict while
        preserving it under ``gateway_decision``.
        """
        entry: dict = {}
        try:
            data = decision.data() or {}
        except Exception:  # noqa: BLE001 - a data-less result still logs
            data = {}
        if isinstance(data, dict):
            entry.update(data)
        try:
            entry.update(decision.to_dict())
        except Exception:  # noqa: BLE001 - see above
            pass
        try:
            seq = decision.ledger_seq
            entries = getattr(getattr(gateway, "ledger", None), "entries", None)
            if (
                isinstance(seq, int) and not isinstance(seq, bool)
                and entries is not None and 0 <= seq < len(entries)
                and isinstance(entries[seq], dict)
                and entries[seq].get("seq") == seq
            ):
                entry.update(dict(entries[seq]))
        except Exception:  # noqa: BLE001 - the ledger is best-effort enrichment here
            pass
        if tool and entry.get("tool") in (None, "", "unknown"):
            entry["tool"] = tool
        if consumer and not any(
            entry.get(key) for key in ("principal", "requester", "consumer")
        ):
            entry["principal"] = consumer
        if resource:
            entry["resource"] = resource
        if arguments is not None:
            entry["arguments"] = arguments
        if context is not None:
            entry["context"] = context
        if extra:
            entry.update(extra)
        if not any(entry.get(key) for key in ("ts", "timestamp", "time")):
            entry["ts"] = time.time()
        return entry

    def _dak_refusal_result(message, evaluation):
        detail = evaluation.decision
        # T-164: name the outcome, not a blanket FORBIDDEN -- a step-1
        # refusal (unknown fact) is REFUSED; only a policy that said no
        # (deny-list, residency, flood budget) is FORBIDDEN. The
        # dak_<decision>:<reason> suffix is unchanged for existing readers.
        text = f"LOKAHI_{detail.outcome}: dak_{detail.decision.lower()}:{detail.reason}"
        receipt = evaluation.receipt or {}
        xacml_determining = None
        pack_id = str(getattr(dak_pack_obj, "pack_id", "") or "")
        if pack_id:
            pack_version = str(getattr(dak_pack_obj, "version", "") or "")
            xacml_determining = [{
                "policy_id": pack_id,
                "policy_version": pack_version,
                "policy_issuer": "",
                "policy_digest": str(getattr(dak_pack_obj, "digest", "") or ""),
            }]
        return {
            "jsonrpc": "2.0",
            "id": message.get("id") if isinstance(message, dict) else None,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": True,
                "_meta": {
                    "lokahi": {
                        "dak_decision": detail.to_dict(),
                        # T-250: additive XACML view; dak_decision above is
                        # unchanged for existing consumers.
                        "xacml_response": lokahi_xacml.decision_to_xacml(
                            detail,
                            policy_version=_policy_version() or None,
                            determining_policies=xacml_determining,
                        ),
                        "enforcement_result": evaluation.enforcement_result,
                        "receipt_id": receipt.get("receipt_id"),
                        "receipt_hash": receipt.get("hash"),
                    }
                },
            },
        }

    def _decision_log_rows() -> list[dict]:
        """Ledger rows for GET /decisions, chain-checked (see the UI module)."""
        policy_version = _policy_version()
        ledger = getattr(gateway, "ledger", None)
        if ledger is None:
            return []
        return lokahi_decision_log_ui.rows_from_ledger(
            ledger, default_policy_version=policy_version
        )

    def _receipt_result(bundle) -> dict:
        """Verify one submitted receipt bundle with the configured keys."""
        return lokahi_receipt_viewer.verify_receipt_bundle(
            bundle,
            keys=receipt_viewer_keys,
            hmac_key=receipt_viewer_hmac_key,
            manifest_key=receipt_viewer_manifest_key,
            pack_key=receipt_viewer_pack_key,
            validators=receipt_viewer_validators,
        )

    class Handler(BaseHTTPRequestHandler):
        server_version = "Lokahi/1.1"
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        # -- helpers ---------------------------------------------------
        def _send(
            self,
            code: int,
            body: bytes,
            content_type: str = "application/json",
            extra_headers: Optional[dict] = None,
        ) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            for name, value in (extra_headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            try:
                self.wfile.write(body)
            except BrokenPipeError:  # client hung up
                pass

        def _json(self, code: int, obj: Any, extra_headers: Optional[dict] = None) -> None:
            self._send(code, _json_bytes(obj), extra_headers=extra_headers)

        def _handle_approve(self) -> None:
            import json as _json

            if approval_link_key is None:
                self._json(404, {"error": "approvals_not_configured"})
                return
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large"})
                return
            try:
                payload = _json.loads(self.rfile.read(length).decode("utf-8"))
                if not isinstance(payload, dict):
                    raise TypeError("body must be a JSON object")
                token = payload["token"]
                approval = payload["approval"]
            except (ValueError, KeyError, TypeError):
                self._json(400, {"error": "expected {token, approval}"})
                return
            if not isinstance(token, str) or not isinstance(approval, dict):
                self._json(400, {"error": "token must be a string and approval must be an object"})
                return

            try:
                from lokahi_notify import parse_link

                parsed = parse_link("", token, approval_link_key)
            except Exception as exc:  # noqa: BLE001
                self._json(400, {"error": "bad_link", "detail": str(exc)})
                return

            if approval.get("operator") != parsed["operator"]:
                self._json(400, {"error": "operator_mismatch"})
                return
            if approval.get("action_digest") != parsed["digest"]:
                self._json(400, {"error": "digest_mismatch"})
                return
            if approval.get("decision") not in ("yes", "no"):
                self._json(400, {"error": "decision_must_be_yes_or_no"})
                return

            try:
                from lokahi import Approval

                record = Approval.from_dict(approval)
            except (ValueError, TypeError) as exc:
                self._json(400, {"error": "malformed_approval", "detail": str(exc)})
                return

            authorize_approval = getattr(gateway, "authorize_approval", None)
            if callable(authorize_approval):
                allowed, reason = authorize_approval(record.operator)
                if not allowed:
                    bump("auth_failures")
                    self._json(403, {"error": "approval_forbidden", "reason": reason})
                    return
            else:
                acl = getattr(gateway, "tool_acl", None)
                if acl is not None and hasattr(acl, "may_approve"):
                    allowed, reason = acl.may_approve(record.operator)
                    if not allowed:
                        bump("auth_failures")
                        self._json(403, {"error": "approval_forbidden", "reason": reason})
                        return

            store = getattr(gateway, "approval_store", None)
            if store is None or not hasattr(store, "add"):
                self._json(501, {"error": "approval_store_unavailable"})
                return
            store.add(record)
            bump("decisions")
            self._json(200, {"accepted": True, "operator": record.operator,
                             "action_digest": record.action_digest,
                             "decision": record.decision})

        # -- receipt viewer (Lokahi UI L3) --------------------------------
        def _receipt_viewer_wants_json(self, fmt_hint: Optional[str]) -> bool:
            if fmt_hint == "json":
                return True
            if fmt_hint == "html":
                return False
            return "application/json" in self.headers.get("Accept", "")

        def _receipt_viewer_respond(self, result: dict, fmt_hint: Optional[str] = None) -> None:
            """Send a verification result as JSON or HTML; malformed -> 400."""
            status = 400 if result.get("malformed") else 200
            if self._receipt_viewer_wants_json(fmt_hint):
                body = dict(result)
                if result.get("malformed"):
                    body["error"] = "malformed_bundle"
                    body["detail"] = "; ".join(result.get("errors") or []) or "unrecognised bundle"
                self._json(status, body)
                return
            page = lokahi_receipt_viewer.render_receipt_result_html(result)
            self._send(status, page.encode("utf-8"), "text/html; charset=utf-8")

        def _handle_receipt_viewer_post(self) -> None:
            bump("requests")
            _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"},
                           extra_headers=auth_headers)
                return

            length_header = self.headers.get("Content-Length")
            if length_header is None:
                result = lokahi_receipt_viewer.malformed_result("length_required: send a bundle body")
                self._receipt_viewer_respond(result)
                return
            try:
                length = int(length_header)
            except ValueError:
                result = lokahi_receipt_viewer.malformed_result("bad_length: invalid Content-Length")
                self._receipt_viewer_respond(result)
                return
            if length <= 0:
                result = lokahi_receipt_viewer.malformed_result("empty_body: no bundle submitted")
                self._receipt_viewer_respond(result)
                return
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES})
                return

            raw = self.rfile.read(length)
            from urllib.parse import parse_qs, urlparse

            fmt_hint = (parse_qs(urlparse(self.path).query).get("format") or [None])[0]
            if fmt_hint not in ("html", "json"):
                fmt_hint = None
            bundle: Any = None
            parse_error: Optional[str] = None
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type == "application/x-www-form-urlencoded":
                try:
                    fields = parse_qs(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    fields = {}
                    parse_error = "form body is not valid UTF-8"
                if parse_error is None:
                    if fmt_hint is None:
                        field_hint = (fields.get("format") or [None])[0]
                        fmt_hint = field_hint if field_hint in ("html", "json") else None
                    bundle_text = (fields.get("bundle") or [None])[0]
                    if bundle_text is None:
                        parse_error = "form field 'bundle' (JSON text) is required"
                    else:
                        try:
                            bundle = json.loads(bundle_text)
                        except (ValueError, RecursionError):
                            parse_error = "bundle field is not valid JSON"
            else:
                try:
                    payload = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError, RecursionError):
                    parse_error = "request body is not valid JSON"
                else:
                    if isinstance(payload, dict) and "bundle" in payload and set(payload) <= {"bundle", "format"}:
                        if fmt_hint is None and payload.get("format") in ("html", "json"):
                            fmt_hint = payload["format"]
                        inner = payload.get("bundle")
                        if isinstance(inner, str):
                            try:
                                bundle = json.loads(inner)
                            except (ValueError, RecursionError):
                                parse_error = "wrapped bundle is not valid JSON"
                        else:
                            bundle = inner
                    else:
                        bundle = payload

            if parse_error is not None:
                result = lokahi_receipt_viewer.malformed_result(parse_error)
                self._receipt_viewer_respond(result, fmt_hint)
                return
            self._receipt_viewer_respond(_receipt_result(bundle), fmt_hint)

        def log_message(self, fmt: str, *args: Any) -> None:  # quieter default
            if os.environ.get("LOKAHI_HTTP_VERBOSE"):
                super().log_message(fmt, *args)

        def _authorized(self) -> bool:
            if not tokens and not basic_users and not cert_principals:
                return True
            header = self.headers.get("Authorization", "")
            if header.startswith("Bearer "):
                token = header[len("Bearer "):].strip()
                matched = False
                for known in tokens:
                    if hmac.compare_digest(token.encode("utf-8"), known.encode("utf-8")):
                        matched = True
                return matched
            if basic_users and header.startswith("Basic "):
                return self._basic_auth_identity() is not None
            if cert_principals:
                return self._client_cert_fingerprint() in cert_principals
            return False

        def _basic_auth_identity(self):
            """Return the username for valid Basic credentials, else None."""
            header = self.headers.get("Authorization", "")
            if not header.startswith("Basic "):
                return None
            try:
                decoded = base64.b64decode(header[len("Basic "):].strip(), validate=True).decode("utf-8")
            except Exception:  # noqa: BLE001 - malformed Basic header is a 401
                return None
            if ":" not in decoded:
                return None
            username, password = decoded.split(":", 1)
            expected = basic_users.get(username)
            if expected is None:
                return None
            if not hmac.compare_digest(password.encode("utf-8"), expected.encode("utf-8")):
                return None
            return username

        def _client_cert_fingerprint(self) -> Optional[str]:
            """Return the lower-case SHA-256 hex fingerprint of the peer cert."""
            try:
                der = self.connection.getpeercert(binary_form=True)
            except Exception:  # noqa: BLE001 - non-TLS connection has no peer cert
                der = None
            if not der:
                return None
            return hashlib.sha256(der).hexdigest()

        def _transport_identity(self):
            """Return (identity, extra_headers, error_body, error_status).

            ``identity`` describes the authenticated transport credential and
            never carries the credential itself: ``kind`` (oauth/bearer/none),
            ``principal`` (the authenticated evaluated principal: OAuth ``sub``,
            or a static token's configured principal / ``bearer:<fp>``),
            ``pep`` (the authenticated PEP identity: OAuth ``client_id`` or the
            static token fingerprint), ``consumer`` (the legacy /mcp consumer:
            OAuth ``client_id``, None for static tokens) and ``trusted`` (True
            when this caller may assert a body principal). When the OAuth
            verifier accepts more than one issuer, ``principal``, ``pep`` and
            ``consumer`` are qualified as ``<issuer>#<value>`` so two issuers
            that reuse a subject or client id cannot collide.
            """
            if oauth_verifier is not None:
                try:
                    claims = oauth_verifier.verify(self.headers.get("Authorization", ""))
                except Exception as exc:  # noqa: BLE001 - any failure is a 401
                    bump("auth_failures")
                    headers = {}
                    if resource_metadata is not None:
                        headers["WWW-Authenticate"] = resource_metadata.www_authenticate()
                    reason = getattr(exc, "reason", "unauthorized")
                    return None, headers, {"error": "unauthorized", "reason": reason}, 401
                multi_issuer = len(getattr(oauth_verifier, "issuers", []) or []) > 1
                issuer_prefix = f"{claims.issuer}#" if multi_issuer else ""
                pep = (
                    lokahi_principal.qualify(issuer_prefix, claims.client_id)
                    if claims.client_id is not None
                    else None
                )
                try:
                    resolved = lokahi_principal.from_oauth(
                        claims.subject,
                        claims.client_id,
                        issuer_prefix=issuer_prefix,
                        credential_fingerprint=pep,
                    )
                except lokahi_principal.PrincipalError:
                    bump("auth_failures")
                    return None, None, {"error": "unauthorized", "reason": "missing_subject"}, 401
                identity = {
                    "kind": resolved.kind,
                    "principal": resolved.id,
                    "pep": pep,
                    "consumer": pep,
                    "trusted": pep in trusted_pep_client_set,
                }
                return identity, None, None, None
            header = self.headers.get("Authorization", "")
            if tokens and (header.startswith("Bearer ")
                           or not (basic_users or cert_principals or spiffe_domains)):
                token = header[len("Bearer "):].strip() if header.startswith("Bearer ") else ""
                matched = False
                for known in tokens:
                    if hmac.compare_digest(token.encode("utf-8"), known.encode("utf-8")):
                        matched = True
                if not matched:
                    bump("auth_failures")
                    return None, None, {"error": "unauthorized"}, 401
                resolved = lokahi_principal.from_bearer(token, bearer_principal_map)
                identity = {
                    "kind": resolved.kind,
                    "principal": resolved.id,
                    "pep": resolved.credential_fingerprint,
                    "consumer": None,
                    "trusted": token in trusted_pep_token_set,
                }
                return identity, None, None, None
            if basic_users and (header.startswith("Basic ") or not (cert_principals or spiffe_domains)):
                username = self._basic_auth_identity()
                if username is None:
                    bump("auth_failures")
                    return None, {"WWW-Authenticate": 'Basic realm="lokahi"'}, {"error": "unauthorized"}, 401
                resolved = lokahi_principal.from_basic(username)
                identity = {
                    "kind": resolved.kind,
                    "principal": resolved.id,
                    "pep": resolved.credential_fingerprint,
                    "consumer": None,
                    "trusted": False,
                }
                return identity, None, None, None
            if spiffe_domains:
                try:
                    der = self.connection.getpeercert(binary_form=True)
                except Exception:  # noqa: BLE001 - non-TLS connection has no peer cert
                    der = None
                if not der:
                    bump("auth_failures")
                    return None, None, {"error": "unauthorized", "reason": "client_cert_required"}, 401
                fingerprint = hashlib.sha256(der).hexdigest()
                try:
                    resolved = lokahi_spiffe.spiffe_principal_from_der(
                        der, spiffe_domains, certificate_fingerprint=fingerprint
                    )
                except lokahi_spiffe.SpiffeError as exc:
                    bump("auth_failures")
                    return None, None, {"error": "unauthorized", "reason": exc.code}, 401
                resolved_principal = lokahi_principal.from_spiffe(
                    resolved["principal"], resolved["pep"]
                )
                identity = {
                    "kind": resolved_principal.kind,
                    "principal": resolved_principal.id,
                    "pep": resolved_principal.credential_fingerprint,
                    "consumer": None,
                    "trusted": False,
                }
                return identity, None, None, None
            if cert_principals:
                fingerprint = self._client_cert_fingerprint()
                if fingerprint is None:
                    bump("auth_failures")
                    return None, None, {"error": "unauthorized", "reason": "client_cert_required"}, 401
                principal = cert_principals.get(fingerprint)
                if principal is None:
                    bump("auth_failures")
                    return None, None, {"error": "unauthorized", "reason": "client_cert_untrusted"}, 401
                resolved_principal = lokahi_principal.from_client_cert(principal, fingerprint)
                identity = {
                    "kind": resolved_principal.kind,
                    "principal": resolved_principal.id,
                    "pep": resolved_principal.credential_fingerprint,
                    "consumer": None,
                    "trusted": False,
                }
                return identity, None, None, None
            identity = {
                "kind": "none",
                "principal": None,
                "pep": None,
                "consumer": None,
                "trusted": False,
            }
            return identity, None, None, None

        def _auth_identity(self):
            """Transport identity plus an allowlisted-peer header assertion.

            ``x-dirgha-principal`` is honoured only when the socket peer is
            inside ``trusted_pep_ips``; otherwise it is ignored and the
            principal is whatever the verified credential carries.
            """
            identity, headers, error, status = self._transport_identity()
            if status is not None or identity is None or identity.get("kind") == "none":
                return identity, headers, error, status
            try:
                peer_ip = self.client_address[0] if self.client_address else None
            except (AttributeError, IndexError, TypeError):
                peer_ip = None
            asserted = lokahi_principal.trusted_header_principal(
                self.headers,
                peer_ip=peer_ip,
                trusted_pep_ips=trusted_pep_networks,
            )
            if asserted is not None:
                identity = dict(identity)
                identity["principal"] = asserted
                identity["principal_source"] = "header"
            return identity, headers, error, status

        def _auth_consumer(self) -> tuple[Optional[str], Optional[dict], Optional[dict], Optional[int]]:
            """Return (consumer, extra_headers, error_body, error_status)."""
            identity, headers, error, status = self._auth_identity()
            if status is not None:
                return None, headers, error, status
            return identity["consumer"], None, None, None

        def _principal_binding_error(self, identity, asserted):
            """Refusal body when ``asserted`` is not bound to ``identity``.

            Only an explicit PEP mode bypasses binding. In bound mode an
            absent transport identity fails closed; it is never an implicitly
            trusted PEP. An authenticated, explicitly allowlisted PEP may
            assert a different principal. Returns None when allowed.
            """
            if effective_binding != "bound":
                return None
            if identity is None or identity["kind"] == "none":
                return {
                    "error": "principal_mismatch",
                    "detail": "request principal cannot be checked without an authenticated transport principal",
                    "authenticated": None,
                    "asserted": asserted,
                }
            if identity["trusted"]:
                return None
            if asserted == identity["principal"]:
                return None
            return {
                "error": "principal_mismatch",
                "detail": "request principal does not match the authenticated principal",
                "authenticated": identity["principal"],
                "asserted": asserted,
            }

        # -- admin API (optional, off by default; see make_handler) -----
        def _auth_admin(self) -> tuple[Optional[str], Optional[dict], Optional[dict], Optional[int]]:
            """Return (who, extra_headers, error_body, error_status).

            Separate admin bearer allowlist only: a consumer bearer token
            (or an OAuth consumer identity) never satisfies this check.
            `who` is a token fingerprint, never the token itself. The matched
            token's role (viewer/operator/admin) is stored on
            ``self._admin_role`` for the route-level permission check.
            """
            header = self.headers.get("Authorization", "")
            token = header[len("Bearer "):].strip() if header.startswith("Bearer ") else ""
            matched_role = None
            for known, role in admin_token_roles.items():
                if hmac.compare_digest(token.encode("utf-8"), known.encode("utf-8")):
                    matched_role = role
            if matched_role is None:
                bump("auth_failures")
                return None, {"WWW-Authenticate": "Bearer"}, {"error": "unauthorized"}, 401
            self._admin_role = matched_role
            who = "admin:" + hashlib.sha256(token.encode("utf-8")).hexdigest()[:12]
            return who, None, None, None

        def _admin_gate(self, required: str = "read") -> Optional[str]:
            """Send the disabled/auth/forbidden response when gated off; else the who.

            Roles are cumulative: viewer may read, operator may read and write
            (PUT + reload), admin may also delete.
            """
            if not admin_active:
                self._json(404, {"error": "admin_not_configured"})
                return None
            who, auth_headers, auth_error, auth_status = self._auth_admin()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"},
                           extra_headers=auth_headers)
                return None
            role = getattr(self, "_admin_role", "viewer")
            allowed = {
                "viewer": ("read",),
                "operator": ("read", "write"),
                "admin": ("read", "write", "delete"),
            }.get(role, ())
            if required not in allowed:
                bump("errors")
                self._json(403, {
                    "error": "forbidden",
                    "detail": f"admin role {role!r} cannot perform a {required!r} action",
                    "role": role,
                })
                return None
            self._admin_role_used = role
            return who

        def _admin_path(self) -> str:
            parsed = unquote(urlparse(self.path).path)
            if len(parsed) > 1:
                parsed = parsed.rstrip("/") or "/"
            return parsed

        def _admin_route(self) -> tuple[Optional[str], Optional[str]]:
            """(route, policy_id): policies/policy/revision/reload/audit/root."""
            admin_path = self._admin_path()
            if admin_path == "/admin/policies":
                return "policies", None
            if admin_path.startswith("/admin/policies/"):
                return "policy", admin_path[len("/admin/policies/"):]
            if admin_path == "/admin/revision":
                return "revision", None
            if admin_path == "/admin/reload":
                return "reload", None
            if admin_path == "/admin/audit":
                return "audit", None
            if admin_path == "/admin":
                return "root", None
            return None, None

        def _admin_repository_error(self, exc: Exception) -> tuple[int, dict]:
            """Map a repository refusal to (status, body) with the live revision."""
            revision = policy_repository.revision() if policy_repository is not None else 0
            if isinstance(exc, lokahi_policy_repository.InvalidPolicyIdError):
                return 400, {"error": "invalid_policy_id", "detail": str(exc), "revision": revision}
            if isinstance(exc, lokahi_policy_repository.PolicyNotFoundError):
                return 404, {"error": "policy_not_found", "detail": str(exc), "revision": revision}
            if isinstance(exc, lokahi_policy_repository.RepositoryReadOnlyError):
                return 409, {"error": "repository_read_only", "detail": str(exc), "revision": revision}
            if isinstance(exc, lokahi_policy_repository.BundleVerificationError):
                return 422, {"error": "policy_source_refused", "detail": str(exc), "revision": revision}
            if isinstance(exc, lokahi_policy_repository.PolicySourceError):
                bump("errors")
                return 500, {"error": "repository_error", "detail": str(exc), "revision": revision}
            if isinstance(exc, lokahi_policy_repository.RepositoryError):
                return 422, {"error": "invalid_policy", "detail": str(exc), "revision": revision}
            bump("errors")
            return 500, {"error": "repository_error", "detail": str(exc), "revision": revision}

        def _discard_admin_body(self) -> bool:
            """Consume a reload/delete body (usually empty). False if replied."""
            length_header = self.headers.get("Content-Length")
            if length_header is None:
                return True
            try:
                length = int(length_header)
            except ValueError:
                return True
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES})
                return False
            if length > 0:
                self.rfile.read(length)
            return True

        def _handle_admin_get(self) -> None:
            bump("requests")
            who = self._admin_gate()
            if who is None:
                return
            route, policy_id = self._admin_route()
            repo = policy_repository
            if route == "policies":
                revision = repo.revision()
                snapshot = repo.snapshot()
                self._json(200, {
                    "revision": revision,
                    "driver": repo.driver_name,
                    "policy_count": len(snapshot),
                    "policies": [
                        {"id": pid, "revision": revision, "policy": snapshot[pid]}
                        for pid in sorted(snapshot)
                    ],
                })
                return
            if route == "policy":
                try:
                    document = repo.get(policy_id or "")
                except lokahi_policy_repository.RepositoryError as exc:
                    status, body = self._admin_repository_error(exc)
                    self._json(status, body)
                    return
                self._json(200, {"id": policy_id, "revision": repo.revision(), "policy": document})
                return
            if route == "revision":
                body = dict(repo.status())
                body["policies"] = repo.list()
                self._json(200, body)
                return
            if route == "audit":
                with admin_audit_lock:
                    records = copy.deepcopy(admin_audit)
                self._json(200, {"audit": records, "count": len(records),
                                 "revision": repo.revision()})
                return
            if route == "reload":
                self._json(405, {"error": "method_not_allowed", "detail": "POST /admin/reload"})
                return
            if route == "root":
                self._json(404, {"error": "not_found"})
                return
            self._json(404, {"error": "not_found"})

        def _handle_admin_put(self, policy_id: str) -> None:
            bump("requests")
            who = self._admin_gate("write")
            if who is None:
                return
            repo = policy_repository
            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._json(411, {"error": "length_required", "revision": repo.revision()})
                return
            try:
                length = int(length_header)
            except ValueError:
                self._json(400, {"error": "bad_length", "revision": repo.revision()})
                return
            if length <= 0:
                self._json(400, {"error": "invalid_json", "revision": repo.revision()})
                return
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES})
                return
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                self._json(400, {"error": "invalid_json", "revision": repo.revision()})
                return
            _stack = [(payload, 0)]
            _too_deep = False
            while _stack:
                _node, _depth = _stack.pop()
                if _depth > 100:
                    _too_deep = True
                    break
                if isinstance(_node, dict):
                    _stack.extend((v, _depth + 1) for v in _node.values())
                elif isinstance(_node, list):
                    _stack.extend((v, _depth + 1) for v in _node)
            if _too_deep:
                self._json(400, {"error": "invalid_json", "revision": repo.revision()})
                return
            if not isinstance(payload, dict):
                self._json(400, {"error": "invalid_policy",
                                 "detail": "policy body must be a JSON object",
                                 "revision": repo.revision()})
                return

            status, body = 500, {"error": "repository_error", "revision": repo.revision()}
            with decision_lock:
                snapshot = repo.snapshot()
                existed = policy_id in snapshot
                candidate = copy.deepcopy(snapshot)
                candidate[policy_id] = payload
                try:
                    pack, evaluator = _validate_admin_candidate(candidate)
                except _AdminPolicyInvalid as exc:
                    status, body = 422, {"error": "invalid_policy", "detail": str(exc),
                                         "revision": repo.revision()}
                    if exc.schema_findings:
                        body["findings"] = exc.schema_findings
                else:
                    schema_findings = _admin_schema_findings(payload)
                    schema_errors = [
                        f for f in schema_findings if f.severity == "error"
                    ]
                    if schema_errors:
                        # Config-gated schema refusal: no mutation, the old
                        # revision stays active, findings ride along.
                        status, body = 422, {
                            "error": "invalid_policy",
                            "detail": "policy failed schema validation: "
                                      + "; ".join(f.message for f in schema_errors),
                            "findings": [f.to_dict() for f in schema_findings],
                            "revision": repo.revision(),
                        }
                    else:
                        try:
                            if existed:
                                revision = repo.update(policy_id, payload)
                            else:
                                try:
                                    revision = repo.add(policy_id, payload)
                                except lokahi_policy_repository.PolicyExistsError:
                                    existed = True
                                    revision = repo.update(policy_id, payload)
                        except (lokahi_policy_repository.RepositoryError, OSError) as exc:
                            status, body = self._admin_repository_error(exc)
                        else:
                            _admin_swap_evaluator(pack, evaluator)
                            _record_admin_audit(who, "put", policy_id, revision, True, role=self._admin_role_used)
                            status = 200 if existed else 201
                            body = {"id": policy_id, "revision": revision,
                                    "created": not existed, "policy": payload}
                            if schema_findings:
                                body["schema_findings"] = [
                                    f.to_dict() for f in schema_findings
                                ]
            self._json(status, body)

        def _handle_admin_delete(self, policy_id: str) -> None:
            bump("requests")
            who = self._admin_gate("delete")
            if who is None:
                return
            if not self._discard_admin_body():
                return
            repo = policy_repository
            status, body = 500, {"error": "repository_error", "revision": repo.revision()}
            with decision_lock:
                snapshot = repo.snapshot()
                if policy_id not in snapshot:
                    status, body = 404, {"error": "policy_not_found",
                                         "detail": f"no policy {policy_id!r}",
                                         "revision": repo.revision()}
                else:
                    candidate = copy.deepcopy(snapshot)
                    del candidate[policy_id]
                    try:
                        pack, evaluator = _validate_admin_candidate(candidate)
                    except _AdminPolicyInvalid as exc:
                        status, body = 422, {"error": "invalid_policy", "detail": str(exc),
                                             "revision": repo.revision()}
                        if exc.schema_findings:
                            body["findings"] = exc.schema_findings
                    else:
                        try:
                            revision = repo.delete(policy_id)
                        except (lokahi_policy_repository.RepositoryError, OSError) as exc:
                            status, body = self._admin_repository_error(exc)
                        else:
                            _admin_swap_evaluator(pack, evaluator)
                            _record_admin_audit(who, "delete", policy_id, revision, True, role=self._admin_role_used)
                            status, body = 200, {"id": policy_id, "revision": revision,
                                                  "deleted": True}
            self._json(status, body)

        def _handle_admin_post(self) -> None:
            bump("requests")
            who = self._admin_gate("write")
            if who is None:
                return
            route, _policy_id = self._admin_route()
            if route != "reload":
                if route is None or route == "root":
                    self._json(404, {"error": "not_found"})
                else:
                    self._json(405, {"error": "method_not_allowed"})
                return
            if not self._discard_admin_body():
                return
            repo = policy_repository
            status, body = 500, {"error": "repository_error", "revision": repo.revision()}
            with decision_lock:
                try:
                    candidate = repo.read_candidate()
                    pack, evaluator = _validate_admin_candidate(candidate)
                    report = repo.reload()
                except _AdminPolicyInvalid as exc:
                    status, body = 422, {"error": "invalid_policy", "detail": str(exc),
                                         "revision": repo.revision()}
                    if exc.schema_findings:
                        body["findings"] = exc.schema_findings
                except lokahi_policy_repository.RepositoryError as exc:
                    status, body = self._admin_repository_error(exc)
                else:
                    _admin_swap_evaluator(pack, evaluator)
                    _record_admin_audit(who, "reload", None, report.revision, report.changed, role=self._admin_role_used)
                    status, body = 200, {
                        "revision": report.revision,
                        "changed": report.changed,
                        "added": list(report.added),
                        "updated": list(report.updated),
                        "removed": list(report.removed),
                    }
            self._json(status, body)

        def _handle_admin_write_route(self, method: str) -> None:
            """PUT/DELETE dispatch: only the policy route is writable."""
            route, policy_id = self._admin_route()
            if route == "policy":
                if method == "PUT":
                    self._handle_admin_put(policy_id or "")
                else:
                    self._handle_admin_delete(policy_id or "")
                return
            bump("requests")
            if self._admin_gate() is None:
                return
            if route is None or route == "root":
                self._json(404, {"error": "not_found"})
                return
            self._json(405, {"error": "method_not_allowed"})

        # -- routes ----------------------------------------------------
        def do_GET(self) -> None:  # noqa: N802 - http.server API
            if self.path.split("?", 1)[0] == "/v1/health":
                ready = True
                if hasattr(gateway, "failsecure") and gateway.failsecure is not None:
                    ready = gateway.failsecure.has_privilege()
                self._json(200 if ready else 503, {
                    "status": "ok" if ready else "unavailable",
                    "ready": ready,
                    "uptime_s": int(time.time() - started_at),
                })
                return
            if self.path.split("?", 1)[0] == "/v1/status":
                _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
                if auth_status is not None:
                    self._json(auth_status, auth_error or {"error": "unauthorized"},
                               extra_headers=auth_headers)
                    return
                try:
                    body = _opa_status_body()
                except Exception:  # noqa: BLE001 - a broken status surface is a 500
                    bump("errors")
                    self._json(500, {"error": "status_unavailable"})
                    return
                self._json(200, body)
                return
            if (self.path.split("?", 1)[0] == "/v1/data"
                    or self.path.split("?", 1)[0].startswith("/v1/data/")):
                self._json(405, {"error": "method_not_allowed",
                                 "detail": "POST {\"input\": ...} to /v1/data/lokahi/allow"})
                return
            if self.path in ("/healthz", "/health"):
                self._json(200, {"status": "ok", "uptime_s": int(time.time() - started_at)})
                return
            if self.path in ("/readyz", "/ready"):
                ready = True
                if hasattr(gateway, "failsecure") and gateway.failsecure is not None:
                    ready = gateway.failsecure.has_privilege()
                body = {"ready": ready}
                self._json(200 if ready else 503, body)
                return
            if self.path == "/metrics":
                with stats_lock:
                    snapshot = dict(stats)
                lines = [f"lokahi_{k}_total {v}" for k, v in sorted(snapshot.items())]
                lines.append(f"lokahi_uptime_seconds {int(time.time() - started_at)}")
                self._send(200, ("\n".join(lines) + "\n").encode(), "text/plain; version=0.0.4")
                return
            if resource_metadata is not None and self.path in (
                "/.well-known/oauth-protected-resource",
                f"/.well-known/oauth-protected-resource{path}",
            ):
                self._json(200, resource_metadata.as_dict())
                return
            if self.path.split("?", 1)[0] == AUTHZEN_DISCOVERY_PATH:
                # PDP metadata discovery (AuthZEN): unauthenticated, like
                # the OAuth protected-resource document above. The
                # advertised identifier is the configured base URL when
                # set, else derived from Host (see make_handler).
                host = self.headers.get("Host", "").strip() or "127.0.0.1"
                base_url = authzen_base or f"http://{host}"
                try:
                    document = lokahi_authzen.discovery_document(base_url)
                except lokahi_authzen.AuthZENError:
                    bump("errors")
                    self._json(500, {"error": "discovery_unavailable"})
                    return
                self._json(200, document)
                return
            if self.path.startswith("/approve"):
                if approval_link_key is None:
                    self._json(404, {"error": "approvals_not_configured"})
                    return
                from urllib.parse import parse_qs, urlparse

                token = (parse_qs(urlparse(self.path).query).get("t") or [""])[0]
                try:
                    from lokahi_notify import parse_link

                    parsed = parse_link("", token, approval_link_key)
                except Exception as exc:  # noqa: BLE001
                    self._json(400, {"error": "bad_link", "detail": str(exc)})
                    return
                page = (
                    "<!doctype html><meta charset=utf-8>"
                    "<title>Lokahi approval</title>"
                    "<body style=\'font-family:system-ui;max-width:44rem;margin:3rem auto\'>"
                    "<h1>Approval requested</h1>"
                    f"<p><b>Operator:</b> {parsed['operator']}<br>"
                    f"<b>Action digest:</b> <code>{parsed['digest']}</code></p>"
                    "<p>This page authenticates the <i>request</i>. Approving requires your own key:</p>"
                    f"<pre>python tools/lokahi_approve.py --key-file your.key "
                    f"--operator {parsed['operator']} --node your-device "
                    f"--digest {parsed['digest']} --decision yes "
                    f"--approvals approvals.jsonl</pre>"
                    "<p>Or POST JSON to this path: "
                    "<code>{\"token\": \"...\", \"approval\": {...}}</code></p>"
                    "</body>"
                )
                self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
                return
            if decision_log_enabled and self.path.split("?", 1)[0] == lokahi_decision_log_ui.DECISIONS_PATH:
                _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
                if auth_status is not None:
                    self._json(auth_status, auth_error or {"error": "unauthorized"},
                               extra_headers=auth_headers)
                    return
                try:
                    page = lokahi_decision_log_ui.render_decision_log_html(_decision_log_rows())
                except Exception:  # noqa: BLE001 - a broken log renders an error, never a fake page
                    bump("errors")
                    self._json(500, {"error": "decision_log_unavailable"})
                    return
                self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
                return
            if authzen_console_enabled and self.path.split("?", 1)[0] == lokahi_authzen_console.AUTHZEN_CONSOLE_PATH:
                _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
                if auth_status is not None:
                    self._json(auth_status, auth_error or {"error": "unauthorized"},
                               extra_headers=auth_headers)
                    return
                try:
                    page = lokahi_authzen_console.render_authzen_console_html()
                except Exception:  # noqa: BLE001 - a broken page renders an error, never a fake page
                    bump("errors")
                    self._json(500, {"error": "authzen_console_unavailable"})
                    return
                self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
                return
            if self.path.split("?", 1)[0] == MANAGEMENT_STATUS_PATH:
                if discovery_client is None:
                    self._json(404, {"error": "discovery_not_configured"})
                    return
                _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
                if auth_status is not None:
                    self._json(auth_status, auth_error or {"error": "unauthorized"},
                               extra_headers=auth_headers)
                    return
                try:
                    body = lokahi_discovery.management_status(discovery_client)
                    if policy_repository is not None:
                        repo_status = dict(policy_repository.status())
                        repo_status["live_reload"] = (
                            policy_live_reload_watcher.status()
                            if policy_live_reload_watcher is not None
                            else {"enabled": False}
                        )
                        body["policy_repository"] = repo_status
                        body["policy_repository_revision"] = repo_status["revision"]
                except Exception:  # noqa: BLE001 - a broken status surface is a 500, never a fake status
                    bump("errors")
                    self._json(500, {"error": "management_status_unavailable"})
                    return
                self._json(200, body)
                return
            if receipt_viewer_enabled and self.path.split("?", 1)[0] == lokahi_receipt_viewer.RECEIPT_VIEWER_PATH:
                _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
                if auth_status is not None:
                    self._json(auth_status, auth_error or {"error": "unauthorized"},
                               extra_headers=auth_headers)
                    return
                from urllib.parse import parse_qs, urlparse

                query = parse_qs(urlparse(self.path).query)
                fmt_hint = (query.get("format") or [None])[0]
                if fmt_hint not in ("html", "json"):
                    fmt_hint = None
                bundle_text = (query.get("bundle") or [None])[0]
                if bundle_text is None:
                    bump("requests")
                    if self._receipt_viewer_wants_json(fmt_hint):
                        self._json(200, {
                            "path": lokahi_receipt_viewer.RECEIPT_VIEWER_PATH,
                            "usage": "GET ?bundle=<url-encoded JSON>&format=json, "
                                     "or POST a JSON bundle to this path",
                        })
                        return
                    page = lokahi_receipt_viewer.render_receipt_viewer_form_html()
                    self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
                    return
                bump("requests")
                try:
                    bundle = json.loads(bundle_text)
                except (ValueError, RecursionError):
                    result = lokahi_receipt_viewer.malformed_result("query bundle is not valid JSON")
                    self._receipt_viewer_respond(result, fmt_hint)
                    return
                self._receipt_viewer_respond(_receipt_result(bundle), fmt_hint)
                return
            admin_path = self._admin_path()
            if admin_path == "/admin" or admin_path.startswith("/admin/"):
                self._handle_admin_get()
                return
            if self.path == path:
                self._json(405, {"error": "method_not_allowed",
                                 "detail": "this server does not initiate streams"})
                return
            self._json(404, {"error": "not_found"})

        def do_PUT(self) -> None:  # noqa: N802
            admin_path = self._admin_path()
            if admin_path == "/admin" or admin_path.startswith("/admin/"):
                self._handle_admin_write_route("PUT")
                return
            self._json(404, {"error": "not_found"})

        def do_DELETE(self) -> None:  # noqa: N802
            admin_path = self._admin_path()
            if admin_path == "/admin" or admin_path.startswith("/admin/"):
                self._handle_admin_write_route("DELETE")
                return
            if self.path == path:
                self._json(405, {"error": "method_not_allowed",
                                 "detail": "stateless server; no session to delete"})
                return
            self._json(404, {"error": "not_found"})

        def _handle_authzen(self) -> None:
            """Serve AuthZEN Access Evaluation through the existing operation layer.

            Trust model (SANC-306 / SW02): transport authentication (static
            bearer or OAuth) authenticates the caller. In bound mode (the
            result of ``principal_binding="auto"`` in every configuration)
            the evaluated principal must equal the authenticated transport
            principal -- the OAuth token's ``sub``, or a static token's
            configured principal / fingerprint -- unless the caller is an
            explicitly configured trusted PEP. A body ``subject.id`` that
            differs is refused 403 ``principal_mismatch`` before the gateway,
            ledger or decision log is touched. An anonymous request has no
            transport principal to match and is refused too. PEP mode
            (explicit ``principal_binding="pep"`` only, never an automatic
            fallback) evaluates the body subject as asserted and echoes
            ``context.pep``.
            """
            bump("requests")
            identity, auth_headers, auth_error, auth_status = self._auth_identity()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"}, extra_headers=auth_headers)
                return

            try:
                request_id = lokahi_authzen.validate_request_id(self.headers.get("X-Request-ID"))
            except lokahi_authzen.AuthZENError as exc:
                self._json(400, {"error": "invalid_request", "detail": str(exc)})
                return
            # Post-auth errors echo the validated correlation id (T-177 F3).
            rid_headers = {"X-Request-ID": request_id} if request_id is not None else None

            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._json(415, {"error": "unsupported_media_type", "detail": "application/json required"},
                           extra_headers=rid_headers)
                return

            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._json(411, {"error": "length_required"}, extra_headers=rid_headers)
                return
            try:
                length = int(length_header)
            except ValueError:
                self._json(400, {"error": "bad_length"}, extra_headers=rid_headers)
                return
            if length <= 0:
                self._json(400, {"error": "empty_body"}, extra_headers=rid_headers)
                return
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES},
                           extra_headers=rid_headers)
                return

            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                self._json(400, {"error": "invalid_json"}, extra_headers=rid_headers)
                return

            # T-177 F4 merged-tree fix (38bf6bc server gate): some Python
            # builds parse 5000-deep JSON successfully, so RecursionError
            # never fires and rejection fell through to invalid_request.
            # Reject excessive nesting explicitly, as invalid_json.
            _stack = [(payload, 0)]
            _too_deep = False
            while _stack:
                _node, _d = _stack.pop()
                if _d > 100:
                    _too_deep = True
                    break
                if isinstance(_node, dict):
                    _stack.extend((v, _d + 1) for v in _node.values())
                elif isinstance(_node, list):
                    _stack.extend((v, _d + 1) for v in _node)
            if _too_deep:
                self._json(400, {"error": "invalid_json"}, extra_headers=rid_headers)
                return

            try:
                request = lokahi_authzen.parse_request(payload)
            except lokahi_authzen.AuthZENError as exc:
                self._json(400, {"error": "invalid_request", "detail": str(exc)},
                           extra_headers=rid_headers)
                return

            mismatch = self._principal_binding_error(identity, request.subject_id)
            if mismatch is not None:
                bump("principal_mismatches")
                self._json(403, mismatch, extra_headers=rid_headers)
                return

            try:
                explain_q = _explain_query(self.path)
            except ValueError as exc:
                self._json(400, {"error": "invalid_explain", "detail": str(exc)},
                           extra_headers=rid_headers)
                return
            try:
                with decision_lock:
                    result = lokahi_authzen.evaluate(
                        gateway, request, relations=relations_config,
                        explain=explain_q,
                    )
                response = lokahi_authzen.decision_response(
                    result, request, request_id=request_id,
                    policy_version=_policy_version() or None,
                    pep=identity["pep"] if identity is not None else None,
                )
            except Exception:  # noqa: BLE001 - AuthZEN errors fail closed
                bump("errors")
                headers = {"X-Request-ID": request_id} if request_id is not None else None
                self._json(
                    500,
                    lokahi_authzen.error_response("gateway_failure", request_id=request_id),
                    extra_headers=headers,
                )
                return

            if response["decision"]:
                bump("decisions")
            else:
                bump("refusals")
            headers = {"X-Request-ID": request_id} if request_id is not None else None
            self._json(200, response, extra_headers=headers)

        def _handle_authzen_batch(self) -> None:
            """Serve AuthZEN Access Evaluations (batch) through the same layer.

            Trust model, transport guards and fail-closed rendering match
            ``_handle_authzen``. Whole-payload shape errors (including an
            entry left incomplete after top-level defaults inheritance and
            an unsupported ``evaluations_semantic``) are HTTP 400; every
            other per-entry failure -- malformed optional sub-objects, a
            non-object entry, a gateway exception -- is a per-entry
            ``decision: false`` with error context, never a whole-request
            500. A payload without an ``evaluations`` array (or with an
            empty one) keeps the backwards-compatible single-evaluation
            response, per the spec.
            """
            bump("requests")
            identity, auth_headers, auth_error, auth_status = self._auth_identity()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"}, extra_headers=auth_headers)
                return

            try:
                request_id = lokahi_authzen.validate_request_id(self.headers.get("X-Request-ID"))
            except lokahi_authzen.AuthZENError as exc:
                self._json(400, {"error": "invalid_request", "detail": str(exc)})
                return
            rid_headers = {"X-Request-ID": request_id} if request_id is not None else None

            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._json(415, {"error": "unsupported_media_type", "detail": "application/json required"},
                           extra_headers=rid_headers)
                return

            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._json(411, {"error": "length_required"}, extra_headers=rid_headers)
                return
            try:
                length = int(length_header)
            except ValueError:
                self._json(400, {"error": "bad_length"}, extra_headers=rid_headers)
                return
            if length <= 0:
                self._json(400, {"error": "empty_body"}, extra_headers=rid_headers)
                return
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES},
                           extra_headers=rid_headers)
                return

            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                self._json(400, {"error": "invalid_json"}, extra_headers=rid_headers)
                return

            # Same explicit nesting bound as _handle_authzen (T-177 F4).
            _stack = [(payload, 0)]
            _too_deep = False
            while _stack:
                _node, _d = _stack.pop()
                if _d > 100:
                    _too_deep = True
                    break
                if isinstance(_node, dict):
                    _stack.extend((v, _d + 1) for v in _node.values())
                elif isinstance(_node, list):
                    _stack.extend((v, _d + 1) for v in _node)
            if _too_deep:
                self._json(400, {"error": "invalid_json"}, extra_headers=rid_headers)
                return

            try:
                entries = lokahi_authzen.batch_entries(payload)
            except lokahi_authzen.AuthZENError as exc:
                self._json(400, {"error": "invalid_request", "detail": str(exc)},
                           extra_headers=rid_headers)
                return

            if entries is None:
                # Backwards-compatible single Access Evaluation: no (or an
                # empty) evaluations array, evaluated from the top level.
                try:
                    request = lokahi_authzen.parse_request(payload)
                except lokahi_authzen.AuthZENError as exc:
                    self._json(400, {"error": "invalid_request", "detail": str(exc)},
                               extra_headers=rid_headers)
                    return
                mismatch = self._principal_binding_error(identity, request.subject_id)
                if mismatch is not None:
                    bump("principal_mismatches")
                    self._json(403, mismatch, extra_headers=rid_headers)
                    return
                try:
                    explain_q = _explain_query(self.path)
                except ValueError as exc:
                    self._json(400, {"error": "invalid_explain", "detail": str(exc)},
                               extra_headers=rid_headers)
                    return
                try:
                    with decision_lock:
                        result = lokahi_authzen.evaluate(
                            gateway, request, relations=relations_config,
                            explain=explain_q,
                        )
                    response = lokahi_authzen.decision_response(
                        result, request, request_id=request_id,
                        policy_version=_policy_version() or None,
                        pep=identity["pep"] if identity is not None else None,
                    )
                except Exception:  # noqa: BLE001 - AuthZEN errors fail closed
                    bump("errors")
                    self._json(
                        500,
                        lokahi_authzen.error_response("gateway_failure", request_id=request_id),
                        extra_headers=rid_headers,
                    )
                    return
                if response["decision"]:
                    bump("decisions")
                else:
                    bump("refusals")
                self._json(200, response, extra_headers=rid_headers)
                return

            try:
                explain_q = _explain_query(self.path)
            except ValueError as exc:
                self._json(400, {"error": "invalid_explain", "detail": str(exc)},
                           extra_headers=rid_headers)
                return
            results: list[dict] = []
            pending_logs: list = []
            with decision_lock:
                for entry in entries:
                    if entry.request is None:
                        results.append(lokahi_authzen.error_response(
                            entry.error or "invalid_request", request_id=request_id,
                        ))
                        bump("refusals")
                        continue
                    entry_request = entry.request
                    mismatch = self._principal_binding_error(identity, entry_request.subject_id)
                    if mismatch is not None:
                        bump("principal_mismatches")
                        results.append(lokahi_authzen.error_response(
                            "principal_mismatch", request_id=request_id,
                        ))
                        bump("refusals")
                        continue
                    try:
                        entry_result = lokahi_authzen.evaluate(
                            gateway, entry_request, relations=relations_config,
                            explain=explain_q,
                        )
                        entry_response = lokahi_authzen.decision_response(
                            entry_result, entry_request, request_id=request_id,
                            policy_version=_policy_version() or None,
                            pep=identity["pep"] if identity is not None else None,
                        )
                    except Exception:  # noqa: BLE001 - one entry never fails the batch
                        bump("errors")
                        results.append(lokahi_authzen.error_response(
                            "gateway_failure", request_id=request_id,
                        ))
                        bump("refusals")
                        continue
                    results.append(entry_response)
                    if entry_response["decision"]:
                        bump("decisions")
                    else:
                        bump("refusals")
            # No top-level `decision`: the evaluations array carries the
            # answers, in request order (spec recommendation).
            self._json(200, {"evaluations": results}, extra_headers=rid_headers)

        def _handle_plan_resources(self) -> None:
            """Serve query planning over configured IR (lokahi_planner).

            AuthZEN-shaped request (subject / action.name / resource.type,
            optional context; a shortcut principal/action/resource_type
            shape is also accepted -- see lokahi_planner.parse_plan_request).
            The response is a plan document, not an AuthZEN decision: a
            ``requires_evaluation`` residual still answers 200 with its
            marker, so callers must branch on ``kind``. Fail-closed on
            every transport/planner error; never decision-logged (a plan
            is not a decision) and never touches the gateway.
            """
            bump("requests")
            identity, auth_headers, auth_error, auth_status = self._auth_identity()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"}, extra_headers=auth_headers)
                return

            try:
                request_id = lokahi_authzen.validate_request_id(self.headers.get("X-Request-ID"))
            except lokahi_authzen.AuthZENError as exc:
                self._json(400, {"error": "invalid_request", "detail": str(exc)})
                return
            rid_headers = {"X-Request-ID": request_id} if request_id is not None else None

            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._json(415, {"error": "unsupported_media_type", "detail": "application/json required"},
                           extra_headers=rid_headers)
                return

            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._json(411, {"error": "length_required"}, extra_headers=rid_headers)
                return
            try:
                length = int(length_header)
            except ValueError:
                self._json(400, {"error": "bad_length"}, extra_headers=rid_headers)
                return
            if length <= 0:
                self._json(400, {"error": "empty_body"}, extra_headers=rid_headers)
                return
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES},
                           extra_headers=rid_headers)
                return

            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                self._json(400, {"error": "invalid_json"}, extra_headers=rid_headers)
                return

            _stack = [(payload, 0)]
            _too_deep = False
            while _stack:
                _node, _d = _stack.pop()
                if _d > 100:
                    _too_deep = True
                    break
                if isinstance(_node, dict):
                    _stack.extend((v, _d + 1) for v in _node.values())
                elif isinstance(_node, list):
                    _stack.extend((v, _d + 1) for v in _node)
            if _too_deep:
                self._json(400, {"error": "invalid_json"}, extra_headers=rid_headers)
                return

            try:
                plan_request = lokahi_planner.parse_plan_request(payload)
            except lokahi_planner.PlannerError as exc:
                self._json(400, {"error": "invalid_request", "detail": str(exc)},
                           extra_headers=rid_headers)
                return

            asserted_principal = (
                plan_request.subject_id
                if plan_request.subject_id is not None
                else plan_request.principal
            )
            mismatch = self._principal_binding_error(identity, asserted_principal)
            if mismatch is not None:
                bump("principal_mismatches")
                self._json(403, mismatch, extra_headers=rid_headers)
                return

            try:
                plan = lokahi_planner.plan_resources(
                    planner_ir,
                    principal=plan_request.principal,
                    resource_type=plan_request.resource_type,
                    action=plan_request.action,
                    context=plan_request.context,
                )
                body = plan.to_json()
            except Exception:  # noqa: BLE001 - planning errors fail closed
                bump("errors")
                self._json(
                    500,
                    {
                        "kind": "requires_evaluation",
                        "filter": {
                            "op": "requires_evaluation",
                            "reason": "planner_failure",
                            "detail": "planner failed; fall back to per-resource evaluation",
                        },
                        "residual": {
                            "op": "requires_evaluation",
                            "reason": "planner_failure",
                            "detail": "planner failed; fall back to per-resource evaluation",
                        },
                        "requires_evaluation": True,
                        "decision": False,
                    },
                    extra_headers=rid_headers,
                )
                return

            if plan_request.subject_id is not None:
                body["context"] = {"consumer": plan_request.subject_id}
            if identity is not None and identity["pep"] is not None:
                body.setdefault("context", {})["pep"] = identity["pep"]
            if request_id is not None:
                body.setdefault("context", {})["request_id"] = request_id
            self._json(200, body, extra_headers=rid_headers)

        def _handle_opa_data(self) -> None:
            """OPA-compatible Data API: POST /v1/data/lokahi/{allow,deny,decision}.

            The request body is ``{"input": {...}}`` (OPA Data API shape);
            the configured rule IR evaluates it with ``evaluate_ir_explain``.
            Unknown paths under /v1/data return ``{}`` (OPA's undefined
            document response). Requires ``planner_ir`` to be configured.
            """
            bump("requests")
            _consumer, auth_headers, auth_error, auth_status = self._auth_consumer()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"},
                           extra_headers=auth_headers)
                return
            if data_api_ir is None:
                self._json(503, {
                    "error": "policy_not_configured",
                    "detail": "configure planner_ir to serve /v1/data",
                })
                return
            content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
            if content_type != "application/json":
                self._json(415, {"error": "unsupported_media_type",
                                 "detail": "application/json required"})
                return
            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._json(411, {"error": "length_required"})
                return
            try:
                length = int(length_header)
            except ValueError:
                self._json(400, {"error": "bad_length"})
                return
            if length <= 0:
                self._json(400, {"error": "empty_body"})
                return
            if length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES})
                return
            raw = self.rfile.read(length)
            try:
                payload = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError, RecursionError):
                self._json(400, {"error": "invalid_json"})
                return
            if not isinstance(payload, dict):
                self._json(400, {"error": "invalid_request",
                                 "detail": "body must be a JSON object"})
                return
            input_doc = payload.get("input", {})
            if not isinstance(input_doc, dict):
                self._json(400, {"error": "invalid_input",
                                 "detail": "input must be a JSON object"})
                return
            from urllib.parse import unquote, urlparse

            data_path = unquote(urlparse(self.path).path)
            if len(data_path) > 1:
                data_path = data_path.rstrip("/") or "/"
            try:
                evaluated = _opa_data_decision(input_doc)
            except Exception:  # noqa: BLE001 - evaluation errors fail closed
                bump("errors")
                self._json(500, {"error": "evaluation_failed"})
                return
            decision = evaluated["decision"]
            if data_path == "/v1/data":
                body = {"result": {"lokahi": {
                    "allow": evaluated["allow"], "deny": evaluated["deny"],
                    "decision": decision}}, "decision_id": evaluated["decision_id"]}
            elif data_path == "/v1/data/lokahi":
                body = {"result": {
                    "allow": evaluated["allow"], "deny": evaluated["deny"],
                    "decision": decision}, "decision_id": evaluated["decision_id"]}
            elif data_path == "/v1/data/lokahi/allow":
                body = {"result": evaluated["allow"],
                        "decision_id": evaluated["decision_id"]}
            elif data_path == "/v1/data/lokahi/deny":
                body = {"result": evaluated["deny"],
                        "decision_id": evaluated["decision_id"]}
            elif data_path == "/v1/data/lokahi/decision":
                body = {"result": decision, "decision_id": evaluated["decision_id"]}
            else:
                self._json(200, {})
                return
            if evaluated["allow"]:
                bump("decisions")
            else:
                bump("refusals")
            self._json(200, body)

        def do_POST(self) -> None:  # noqa: N802
            admin_path = self._admin_path()
            if admin_path == "/admin" or admin_path.startswith("/admin/"):
                self._handle_admin_post()
                return
            if self.path.startswith("/approve"):
                self._handle_approve()
                return
            if self.path == AUTHZEN_PATH:
                self._handle_authzen()
                return
            if self.path == AUTHZEN_BATCH_PATH:
                self._handle_authzen_batch()
                return
            if planner_active and self.path == PLANNER_PATH:
                self._handle_plan_resources()
                return
            if receipt_viewer_enabled and self.path.split("?", 1)[0] == lokahi_receipt_viewer.RECEIPT_VIEWER_PATH:
                self._handle_receipt_viewer_post()
                return
            if (self.path.split("?", 1)[0] == "/v1/data"
                    or self.path.split("?", 1)[0].startswith("/v1/data/")):
                self._handle_opa_data()
                return
            if self.path != path:
                self._json(404, {"error": "not_found"})
                return
            bump("requests")

            identity, auth_headers, auth_error, auth_status = self._auth_identity()
            if auth_status is not None:
                self._json(auth_status, auth_error or {"error": "unauthorized"}, extra_headers=auth_headers)
                return
            consumer = identity["consumer"]
            principal = identity["principal"]
            try:
                explain_q = _explain_query(self.path)
            except ValueError as exc:
                self._json(400, {"error": "invalid_explain", "detail": str(exc)})
                return

            length_header = self.headers.get("Content-Length")
            if length_header is None:
                self._json(411, {"error": "length_required"})
                return
            try:
                length = int(length_header)
            except ValueError:
                self._json(400, {"error": "bad_length"})
                return
            if length <= 0 or length > MAX_BODY_BYTES:
                self._json(413, {"error": "body_too_large", "limit": MAX_BODY_BYTES})
                return

            raw = self.rfile.read(length)
            try:
                message = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._json(400, {"jsonrpc": "2.0", "id": None,
                                 "error": {"code": -32700, "message": "parse error"}})
                return

            if isinstance(message, list):
                # Batch is deliberately unsupported rather than half-supported.
                self._json(400, {"error": "batch_not_supported",
                                 "detail": "send one JSON-RPC message per request"})
                return

            dak_blocked = False
            dak_evaluation = None
            try:
                with decision_lock:
                    decision = lokahi_ops.decide(
                        gateway,
                        lokahi_ops.DecideRequest.from_rpc(
                            message, consumer=consumer, principal=principal,
                            explain=explain_q if explain_q is not None else "none",
                        ),
                    )
                    # DAK hook: pre-response, tighten-only. Shadow logs a
                    # would-block and changes nothing; enforce replaces a
                    # compliant response with a refusal, never the reverse.
                    dak_evaluation = _dak_evaluate(message, consumer, decision)
                    if dak_evaluation is not None:
                        bump("dak_evaluations")
                        if dak_evaluation.would_block:
                            bump("dak_would_block")
                        if dak_enforce and dak_evaluation.would_block:
                            bump("dak_enforced_blocks")
                            dak_blocked = True
                            result = _dak_refusal_result(message, dak_evaluation)
                        else:
                            result = lokahi_ops.jsonrpc_response(decision)
                    else:
                        result = lokahi_ops.jsonrpc_response(decision)
            except Exception as exc:  # noqa: BLE001 - the gateway already handles its own errors
                bump("errors")
                self._json(500, {"error": "gateway_failure", "detail": type(exc).__name__})
                return

            if dak_blocked or not decision.allowed:
                bump("refusals")
            else:
                bump("decisions")

            retry_val = _temporal_retry_after(decision.reasons, gateway) if (not dak_blocked and not decision.allowed) else None
            retry_headers = {"Retry-After": str(retry_val)} if retry_val is not None else None
            accept = self.headers.get("Accept", "")
            if "text/event-stream" in accept:
                self._send(200, b"event: message\ndata: " + _json_bytes(result) + b"\n\n", "text/event-stream", extra_headers=retry_headers)
            else:
                self._send(200, _json_bytes(result), extra_headers=retry_headers)

    # Reachable for lifecycle management (build_server starts/stops it;
    # direct make_handler callers may start/stop it themselves).
    Handler.discovery_client = discovery_client  # type: ignore[attr-defined]
    # Policy repository + live-reload watcher (None while off by default).
    # build_server starts/stops the watcher; direct make_handler callers
    # may start/stop it themselves via Handler.policy_live_reload_watcher.
    Handler.policy_repository = policy_repository  # type: ignore[attr-defined]
    Handler.policy_live_reload_watcher = policy_live_reload_watcher  # type: ignore[attr-defined]
    Handler.bundle_store_watcher = bundle_store_watcher  # type: ignore[attr-defined]
    # Decision-log streaming logger (None while off by default). The caller
    # owns the sink's lifecycle; the built-in file sink holds no open
    # handle between writes, so there is nothing to stop on close.
    Handler.decision_logger = decision_stream_logger  # type: ignore[attr-defined]
    # Configured planner IR (None unless the plan route is active).
    Handler.planner_ir = planner_ir if planner_active else None  # type: ignore[attr-defined]
    Handler.data_api_ir = data_api_ir  # type: ignore[attr-defined]
    # Admin API state: whether the routes are active, and the live in-memory
    # audit list (applied mutations only; see GET /admin/audit).
    Handler.admin_enabled = admin_active  # type: ignore[attr-defined]
    Handler.admin_audit = admin_audit  # type: ignore[attr-defined]
    # Optional policy-schema gate for Admin PUT (None while off by default).
    Handler.policy_schema = policy_schema_doc  # type: ignore[attr-defined]
    Handler.policy_schema_active = policy_schema_active  # type: ignore[attr-defined]
    # AuthZEN relationship gate config (None while off by default).
    Handler.authzen_relations = relations_config  # type: ignore[attr-defined]
    Handler.authzen_relations_active = bool(
        relations_config is not None and relations_config.enabled
    )  # type: ignore[attr-defined]
    return Handler


def _temporal_retry_after(reasons: list[str], gateway: Any) -> Optional[int]:
    for r in reasons or ():
        if isinstance(r, str) and "cooldown_remaining=" in r:
            try:
                return max(1, int(r.split("cooldown_remaining=", 1)[1].split(":", 1)[0]))
            except ValueError:
                return 1
        if isinstance(r, str) and r.startswith(("sequence_calls_exceeded", "sequence_principal_calls_exceeded",
                                                "sequence_cap_exceeded", "sequence_principal_cap_exceeded",
                                                "sequence_concurrency_exceeded")):
            cfg = getattr(getattr(gateway, "temporal", None), "config", None)
            return max(1, int(getattr(cfg, "window_seconds", 60)))
    return None


def build_server(
    gateway,
    host: str = "127.0.0.1",
    port: int = 8787,
    *,
    path: str = DEFAULT_PATH,
    bearer_tokens: Optional[list[str]] = None,
    oauth_verifier=None,
    principal_binding: str = "auto",
    basic_auth_users=None,
    client_cert_principals=None,
    spiffe_trust_domains=None,
    tls_certfile: Optional[str] = None,
    tls_keyfile: Optional[str] = None,
    tls_client_ca: Optional[str] = None,
    tls_require_client_cert: bool = False,
    trusted_pep_clients=None,
    trusted_pep_tokens=None,
    trusted_pep_ips=None,
    bearer_principals=None,
    resource_metadata=None,
    approval_link_key: Optional[bytes] = None,
    decision_log_enabled: bool = True,
    dak_pack=None,
    dak_mode: str = "off",
    dak_evaluator=None,
    dak_fact_resolver=None,
    dak_hmac_key: Optional[bytes] = None,
    dak_signer=None,
    dak_key_id: str = "dak-hmac-v1",
    authzen_console_enabled: bool = True,
    receipt_viewer_enabled: bool = True,
    receipt_viewer_keys=None,
    receipt_viewer_hmac_key=None,
    receipt_viewer_manifest_key: Optional[str] = None,
    receipt_viewer_pack_key: Optional[str] = None,
    receipt_viewer_validators=None,
    tool_executor=None,
    bundle_path=None,
    bundle_trusted_keys=None,
    bundle_store_path=None,
    bundle_store_bundle_id=None,
    bundle_store_poll_interval=None,
    discovery_url=None,
    discovery_trusted_keys=None,
    discovery_poll_interval: float = 60.0,
    discovery_fetcher=None,
    decision_log_sink=None,
    decision_log_path=None,
    decision_log_max_bytes: int = 10 * 1024 * 1024,
    decision_log_max_files: int = 3,
    decision_log_mask_keys=None,
    decision_logger=None,
    planner_ir=None,
    planner_enabled: bool = True,
    policy_repository=None,
    policy_live_reload_interval: Optional[float] = None,
    policy_live_reload_scanner=None,
    policy_live_reload_clock=None,
    admin_enabled: bool = False,
    admin_bearer_tokens=None,
    admin_role_tokens=None,
    policy_schema=None,
    authzen_base_url: Optional[str] = None,
    authzen_relations=None,
) -> ThreadingHTTPServer:
    """Create (but do not start) a Streamable HTTP server for `gateway`.

    When discovery is configured, its poll thread starts here and is
    stopped by `server_close()`; the client is also `server.discovery_client`.
    When decision-log streaming is configured, `server.decision_logger`
    is the logger (``None`` while off by default). When policy live
    reload is configured, its watcher likewise starts here, stops on
    `server_close()`, and is `server.policy_live_reload_watcher`
    (``None`` while off by default). When the admin API is enabled,
    `server.admin_enabled` is True and `server.admin_audit` is the live
    in-memory audit list. `policy_schema` (see `make_handler`) gates
    Admin PUT mutations behind schema validation and is mirrored as
    `server.policy_schema_active`.
    """
    if not isinstance(port, int) or not (0 <= port < 65536):
        raise HttpTransportError(f"invalid port: {port!r}")
    if oauth_verifier is not None and host not in ("127.0.0.1", "localhost", "::1"):
        algorithms = getattr(oauth_verifier, "algorithms", []) or []
        hs256_configured = "HS256" in algorithms or bool(getattr(oauth_verifier, "hs256_secret", None))
        if hs256_configured and not getattr(oauth_verifier, "allow_hs256_insecure", False):
            raise HttpTransportError(
                "HS256 bearer tokens are refused on a non-loopback bind unless "
                "allow_hs256_insecure is set explicitly on the verifier"
            )
    handler = make_handler(
        gateway,
        path=path,
        bearer_tokens=bearer_tokens,
        oauth_verifier=oauth_verifier,
        principal_binding=principal_binding,
        basic_auth_users=basic_auth_users,
        client_cert_principals=client_cert_principals,
        spiffe_trust_domains=spiffe_trust_domains,
        trusted_pep_clients=trusted_pep_clients,
        trusted_pep_tokens=trusted_pep_tokens,
        trusted_pep_ips=trusted_pep_ips,
        bearer_principals=bearer_principals,
        resource_metadata=resource_metadata,
        approval_link_key=approval_link_key,
        decision_log_enabled=decision_log_enabled,
        dak_pack=dak_pack,
        dak_mode=dak_mode,
        dak_evaluator=dak_evaluator,
        dak_fact_resolver=dak_fact_resolver,
        dak_hmac_key=dak_hmac_key,
        dak_signer=dak_signer,
        dak_key_id=dak_key_id,
        authzen_console_enabled=authzen_console_enabled,
        receipt_viewer_enabled=receipt_viewer_enabled,
        receipt_viewer_keys=receipt_viewer_keys,
        receipt_viewer_hmac_key=receipt_viewer_hmac_key,
        receipt_viewer_manifest_key=receipt_viewer_manifest_key,
        receipt_viewer_pack_key=receipt_viewer_pack_key,
        receipt_viewer_validators=receipt_viewer_validators,
        tool_executor=tool_executor,
        bundle_path=bundle_path,
        bundle_trusted_keys=bundle_trusted_keys,
        bundle_store_path=bundle_store_path,
        bundle_store_bundle_id=bundle_store_bundle_id,
        bundle_store_poll_interval=bundle_store_poll_interval,
        discovery_url=discovery_url,
        discovery_trusted_keys=discovery_trusted_keys,
        discovery_poll_interval=discovery_poll_interval,
        discovery_fetcher=discovery_fetcher,
        decision_log_sink=decision_log_sink,
        decision_log_path=decision_log_path,
        decision_log_max_bytes=decision_log_max_bytes,
        decision_log_max_files=decision_log_max_files,
        decision_log_mask_keys=decision_log_mask_keys,
        decision_logger=decision_logger,
        planner_ir=planner_ir,
        planner_enabled=planner_enabled,
        policy_repository=policy_repository,
        policy_live_reload_interval=policy_live_reload_interval,
        policy_live_reload_scanner=policy_live_reload_scanner,
        policy_live_reload_clock=policy_live_reload_clock,
        admin_enabled=admin_enabled,
        admin_bearer_tokens=admin_bearer_tokens,
        admin_role_tokens=admin_role_tokens,
        policy_schema=policy_schema,
        authzen_base_url=authzen_base_url,
        authzen_relations=authzen_relations,
    )
    tls_configured = bool(tls_certfile or tls_keyfile)
    if bool(tls_certfile) != bool(tls_keyfile):
        raise HttpTransportError("tls_certfile and tls_keyfile must be configured together")
    if (tls_client_ca or tls_require_client_cert or client_cert_principals or spiffe_trust_domains) and not tls_configured:
        raise HttpTransportError(
            "tls_client_ca/client_cert_principals require tls_certfile and tls_keyfile"
        )
    if client_cert_principals and not tls_client_ca:
        raise HttpTransportError(
            "client_cert_principals requires tls_client_ca so client certificates are verified"
        )
    if spiffe_trust_domains and not (tls_client_ca and tls_require_client_cert):
        raise HttpTransportError(
            "spiffe_trust_domains requires tls_client_ca and tls_require_client_cert "
            "so an SVID is verified before its SPIFFE ID is trusted"
        )
    if tls_require_client_cert and not tls_client_ca:
        raise HttpTransportError("tls_require_client_cert requires tls_client_ca")
    ssl_context = None
    if tls_configured:
        try:
            ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_context.minimum_version = ssl.TLSVersion.TLSv1_2
            ssl_context.load_cert_chain(certfile=tls_certfile, keyfile=tls_keyfile)
            if tls_client_ca:
                ssl_context.load_verify_locations(cafile=tls_client_ca)
                ssl_context.verify_mode = (
                    ssl.CERT_REQUIRED if tls_require_client_cert else ssl.CERT_OPTIONAL
                )
        except (OSError, ssl.SSLError) as exc:
            raise HttpTransportError(f"TLS configuration refused: {exc}") from exc
    server = _LokahiHTTPServer((host, port), handler)
    server.daemon_threads = True
    if ssl_context is not None:
        try:
            server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        except (OSError, ssl.SSLError) as exc:
            server.server_close()
            raise HttpTransportError(f"TLS socket wrap refused: {exc}") from exc
    server.tls_enabled = ssl_context is not None  # type: ignore[attr-defined]
    client = getattr(handler, "discovery_client", None)
    server.discovery_client = client  # type: ignore[attr-defined]
    server.decision_logger = getattr(handler, "decision_logger", None)  # type: ignore[attr-defined]
    server.policy_repository = getattr(handler, "policy_repository", None)  # type: ignore[attr-defined]
    server.admin_enabled = getattr(handler, "admin_enabled", False)  # type: ignore[attr-defined]
    server.admin_audit = getattr(handler, "admin_audit", [])  # type: ignore[attr-defined]
    server.policy_schema_active = getattr(handler, "policy_schema_active", False)  # type: ignore[attr-defined]
    server.authzen_relations = getattr(handler, "authzen_relations", None)  # type: ignore[attr-defined]
    server.authzen_relations_active = getattr(handler, "authzen_relations_active", False)  # type: ignore[attr-defined]
    watcher = getattr(handler, "policy_live_reload_watcher", None)
    server.policy_live_reload_watcher = watcher  # type: ignore[attr-defined]
    bundle_watcher = getattr(handler, "bundle_store_watcher", None)
    server.bundle_store_watcher = bundle_watcher  # type: ignore[attr-defined]
    closables = []
    if client is not None:
        client.start()
        closables.append(client)
    if watcher is not None:
        watcher.start()
        closables.append(watcher)
    if bundle_watcher is not None:
        bundle_watcher.start()
        closables.append(bundle_watcher)
    if closables:
        _orig_close = server.server_close

        def _close_with_background(_orig=_orig_close, _closables=tuple(closables)) -> None:
            try:
                for _closable in _closables:
                    _closable.stop()
            finally:
                _orig()

        server.server_close = _close_with_background  # type: ignore[method-assign]
    return server


def serve(
    gateway,
    host: str,
    port: int,
    *,
    path: str = DEFAULT_PATH,
    bearer_tokens: Optional[list[str]] = None,
    oauth_verifier=None,
    principal_binding: str = "auto",
    basic_auth_users=None,
    client_cert_principals=None,
    spiffe_trust_domains=None,
    tls_certfile: Optional[str] = None,
    tls_keyfile: Optional[str] = None,
    tls_client_ca: Optional[str] = None,
    tls_require_client_cert: bool = False,
    trusted_pep_clients=None,
    trusted_pep_tokens=None,
    trusted_pep_ips=None,
    bearer_principals=None,
    resource_metadata=None,
    approval_link_key: Optional[bytes] = None,
    decision_log_enabled: bool = True,
    dak_pack=None,
    dak_mode: str = "off",
    dak_evaluator=None,
    dak_fact_resolver=None,
    dak_hmac_key: Optional[bytes] = None,
    dak_signer=None,
    dak_key_id: str = "dak-hmac-v1",
    authzen_console_enabled: bool = True,
    receipt_viewer_enabled: bool = True,
    receipt_viewer_keys=None,
    receipt_viewer_hmac_key=None,
    receipt_viewer_manifest_key: Optional[str] = None,
    receipt_viewer_pack_key: Optional[str] = None,
    receipt_viewer_validators=None,
    tool_executor=None,
    bundle_path=None,
    bundle_trusted_keys=None,
    bundle_store_path=None,
    bundle_store_bundle_id=None,
    bundle_store_poll_interval=None,
    discovery_url=None,
    discovery_trusted_keys=None,
    discovery_poll_interval: float = 60.0,
    discovery_fetcher=None,
    decision_log_sink=None,
    decision_log_path=None,
    decision_log_max_bytes: int = 10 * 1024 * 1024,
    decision_log_max_files: int = 3,
    decision_log_mask_keys=None,
    decision_logger=None,
    planner_ir=None,
    planner_enabled: bool = True,
    policy_repository=None,
    policy_live_reload_interval: Optional[float] = None,
    policy_live_reload_scanner=None,
    policy_live_reload_clock=None,
    admin_enabled: bool = False,
    admin_bearer_tokens=None,
    admin_role_tokens=None,
    policy_schema=None,
    authzen_base_url: Optional[str] = None,
    authzen_relations=None,
) -> None:
    """Run until interrupted. Discovery, when configured, polls for the
    life of the server and stops with it (via `build_server`'s close hook).
    """
    server = build_server(
        gateway,
        host,
        port,
        path=path,
        bearer_tokens=bearer_tokens,
        oauth_verifier=oauth_verifier,
        principal_binding=principal_binding,
        basic_auth_users=basic_auth_users,
        client_cert_principals=client_cert_principals,
        spiffe_trust_domains=spiffe_trust_domains,
        tls_certfile=tls_certfile,
        tls_keyfile=tls_keyfile,
        tls_client_ca=tls_client_ca,
        tls_require_client_cert=tls_require_client_cert,
        trusted_pep_clients=trusted_pep_clients,
        trusted_pep_tokens=trusted_pep_tokens,
        trusted_pep_ips=trusted_pep_ips,
        bearer_principals=bearer_principals,
        resource_metadata=resource_metadata,
        approval_link_key=approval_link_key,
        decision_log_enabled=decision_log_enabled,
        dak_pack=dak_pack,
        dak_mode=dak_mode,
        dak_evaluator=dak_evaluator,
        dak_fact_resolver=dak_fact_resolver,
        dak_hmac_key=dak_hmac_key,
        dak_signer=dak_signer,
        dak_key_id=dak_key_id,
        authzen_console_enabled=authzen_console_enabled,
        receipt_viewer_enabled=receipt_viewer_enabled,
        receipt_viewer_keys=receipt_viewer_keys,
        receipt_viewer_hmac_key=receipt_viewer_hmac_key,
        receipt_viewer_manifest_key=receipt_viewer_manifest_key,
        receipt_viewer_pack_key=receipt_viewer_pack_key,
        receipt_viewer_validators=receipt_viewer_validators,
        tool_executor=tool_executor,
        bundle_path=bundle_path,
        bundle_trusted_keys=bundle_trusted_keys,
        bundle_store_path=bundle_store_path,
        bundle_store_bundle_id=bundle_store_bundle_id,
        bundle_store_poll_interval=bundle_store_poll_interval,
        discovery_url=discovery_url,
        discovery_trusted_keys=discovery_trusted_keys,
        discovery_poll_interval=discovery_poll_interval,
        discovery_fetcher=discovery_fetcher,
        decision_log_sink=decision_log_sink,
        decision_log_path=decision_log_path,
        decision_log_max_bytes=decision_log_max_bytes,
        decision_log_max_files=decision_log_max_files,
        decision_log_mask_keys=decision_log_mask_keys,
        decision_logger=decision_logger,
        planner_ir=planner_ir,
        planner_enabled=planner_enabled,
        policy_repository=policy_repository,
        policy_live_reload_interval=policy_live_reload_interval,
        policy_live_reload_scanner=policy_live_reload_scanner,
        policy_live_reload_clock=policy_live_reload_clock,
        admin_enabled=admin_enabled,
        admin_bearer_tokens=admin_bearer_tokens,
        admin_role_tokens=admin_role_tokens,
        policy_schema=policy_schema,
        authzen_base_url=authzen_base_url,
        authzen_relations=authzen_relations,
    )
    try:
        print(f"lokahi: listening on http://{host}:{port}{path}", flush=True)
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def parse_listen(value: str) -> tuple[str, int]:
    """Parse ``HOST:PORT`` (IPv6 in brackets allowed)."""
    value = value.strip()
    if value.startswith("["):
        end = value.find("]")
        if end == -1 or not value[end + 1:].startswith(":"):
            raise HttpTransportError(f"invalid listen address: {value!r}")
        host, port_text = value[1:end], value[end + 2:]
    else:
        if ":" not in value:
            raise HttpTransportError("listen address must be HOST:PORT")
        host, port_text = value.rsplit(":", 1)
    try:
        port = int(port_text)
    except ValueError as exc:
        raise HttpTransportError(f"invalid port in {value!r}") from exc
    return host or "127.0.0.1", port
