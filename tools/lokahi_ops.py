# -*- coding: utf-8 -*-
"""Transport-agnostic operation layer.

Every Lokahi surface - the legacy JSON-RPC stdio proxy, the Streamable HTTP
gateway, the FastMCP server, and the CLIs - is a thin adapter over the six
functions in this module:

    decide      evaluate one tool call against the signed policy
    receipt     build an offline evidence bundle for one entry or a seq range
    verify      verify a receipt bundle (single or range) offline
    compile     validate and compile a manifest into an enforced tool policy
    ratify      count signed approvals for one action digest
    conformance run the published conformance suite

The functions have typed inputs and typed outputs and contain no transport
code. A surface may serialise the result however its protocol requires; it may
not re-implement the behaviour. That is the G1 duplication this module removes.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:  # pragma: no cover - typing only, avoids a runtime import cycle
    from mcp_stdio_proxy import LokahiMCPGateway


COMPLIANT = "compliant"
FORBIDDEN = "forbidden"
ESCALATE = "escalate"
PASSTHROUGH = "passthrough"


class OperationError(ValueError):
    """The operation input was malformed or named something that does not exist."""


# ---------------------------------------------------------------------------
# decide
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DecideRequest:
    """A semantic tool call, or a complete JSON-RPC message for passthrough.

    `tool`/`arguments` are the transport-neutral form. `message` exists so the
    legacy JSON-RPC surfaces keep their exact previous behaviour for methods
    other than `tools/call` without a second decision path.

    `attributes` carries evaluation attributes that policy may read but that
    are *not* tool arguments (the AuthZEN adapter merges subject/resource
    properties and request context here). ``decide`` forwards them to the
    gateway under a params key policy layers can read; they never enter
    `arguments`, so they cannot change what a compliant call executes.
    """

    tool: Optional[str] = None
    arguments: dict[str, Any] = field(default_factory=dict)
    request_id: Any = 1
    now: Optional[float] = None
    consumer: Optional[str] = None
    principal: Optional[str] = None
    message: Optional[dict[str, Any]] = None
    attributes: dict[str, Any] = field(default_factory=dict)
    explain: str = "none"
    # Transport-only enrichment for the decision log (never persisted to the
    # ledger and never used as policy input).
    log_context: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_rpc(cls, message: dict[str, Any], *, now: float | None = None,
                 consumer: str | None = None, principal: str | None = None,
                 explain: str = "none") -> "DecideRequest":
        params = message.get("params") if isinstance(message, dict) else None
        params = params if isinstance(params, dict) else {}
        raw_tool = params.get("name")
        return cls(
            tool=raw_tool if isinstance(raw_tool, str) and raw_tool else None,
            arguments=params.get("arguments", {}) if isinstance(params.get("arguments"), dict) else {},
            request_id=message.get("id") if isinstance(message, dict) else None,
            now=now,
            consumer=consumer,
            principal=principal,
            message=message,
            explain=explain,
        )


@dataclass(frozen=True)
class DecideResult:
    allowed: bool
    verdict: str
    reasons: list[str]
    action_digest: str
    ledger_seq: Optional[int]
    ledger_hash: str
    approval_status: str
    response: dict[str, Any]
    # T-164 outcome (ALLOW / FORBIDDEN / REFUSED / NOT_APPLICABLE): the
    # additive separation of "a policy said no" from "permission could not
    # be established" and from "no rule matched". ``verdict`` and ``allowed``
    # keep their exact legacy meanings (a passthrough result still carries
    # allowed=True with verdict PASSTHROUGH -- consumers that render a
    # permission answer, e.g. AuthZEN, must key on outcome/verdict, never on
    # ``allowed`` alone). Empty means "derive from verdict + reasons".
    outcome: str = ""
    # T-252: bounded clamp obligations (limit/consumed/remaining dicts) a
    # rule emitted on a Permit. Empty on every legacy path.
    obligations: tuple[dict[str, Any], ...] = ()
# L6: finite fail-closed taxonomy code for a non-permitting result. Empty
    # on an allow/passthrough and derived from reasons when the surface did
    # not already supply one.
    error_code: str = ""
    error_reason: str = ""
    # L2 explain trace fields (additive; empty when not requested/passthrough).
    rule_id: str = ""
    inputs: dict[str, Any] = field(default_factory=dict)
    trace: Optional[dict[str, Any]] = None
    trace_digest: str = ""
    # OPA-parity decision identifier: deterministic for a given decision
    # (same verdict/reasons/digest/ledger link -> same id), so a decision
    # log uploader can deduplicate and correlate retries. Additive.
    decision_id: str = ""

    def __post_init__(self) -> None:
        if not self.outcome:
            from lokahi import outcome_for_verdict

            object.__setattr__(
                self, "outcome", outcome_for_verdict(self.verdict, self.reasons)
            )
        if not self.decision_id:
            object.__setattr__(self, "decision_id", _decision_id(self))
        # Normalise obligation objects/dicts to plain dicts (the wire form),
        # validating the bounds the same way the engine does.
        from lokahi import normalize_obligations

        object.__setattr__(
            self,
            "obligations",
            tuple(o.to_dict() for o in normalize_obligations(self.obligations)),
        )
        if not self.allowed and self.verdict != PASSTHROUGH and not self.error_code:
            from lokahi_errors import classify_reasons

            code, human = classify_reasons(self.reasons)
            object.__setattr__(self, "error_code", code)
            if not self.error_reason:
                object.__setattr__(self, "error_reason", human)

    def to_dict(self) -> dict[str, Any]:
        """The semantic result, safe to serialise for a non-JSON-RPC surface."""
        return {
            "allowed": self.allowed,
            "verdict": self.verdict,
            "outcome": self.outcome,
            "reasons": list(self.reasons),
            "action_digest": self.action_digest,
            "ledger_seq": self.ledger_seq,
            "ledger_hash": self.ledger_hash,
            "approval_status": self.approval_status,
            "obligations": [dict(o) for o in self.obligations],
"error_code": self.error_code,
            "error_reason": self.error_reason,
            "rule_id": self.rule_id,
            "inputs": dict(self.inputs),
            "trace": dict(self.trace) if isinstance(self.trace, dict) else None,
            "trace_digest": self.trace_digest,
            "decision_id": self.decision_id,
        }

    def to_xacml_response(
        self,
        *,
        policy_version: Optional[str] = None,
        determining_policies: Any = None,
    ) -> dict[str, Any]:
        """The canonical XACML shape of this decision (see lokahi_xacml)."""
        from lokahi_xacml import decision_to_xacml

        return decision_to_xacml(
            self, policy_version=policy_version,
            determining_policies=determining_policies,
        )

    def data(self) -> dict[str, Any]:
        """The gateway's full decision record for this call."""
        response = self.response
        if response.get("passthrough"):
            return {}
        if response.get("allowed"):
            receipt = response.get("lokahi_receipt")
        else:
            receipt = (response.get("error") or {}).get("data")
        return receipt if isinstance(receipt, dict) else {}


def _decision_id(result: DecideResult) -> str:
    """Deterministic ``dec-<24 hex>`` id for one decision record."""
    payload = {
        "verdict": result.verdict,
        "outcome": result.outcome,
        "reasons": list(result.reasons),
        "action_digest": result.action_digest,
        "ledger_seq": result.ledger_seq,
        "ledger_hash": result.ledger_hash,
        "approval_status": result.approval_status,
        "rule_id": result.rule_id,
        "error_code": result.error_code,
        "trace_digest": result.trace_digest,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"),
                         ensure_ascii=False).encode("utf-8")
    return "dec-" + hashlib.sha256(encoded).hexdigest()[:24]


def refusal_text(result: DecideResult) -> str:
    """The one human-readable marker every surface puts in tool-result content."""
    detail = ",".join(result.reasons) if result.reasons else "no_reason"
    return f"LOKAHI_{result.verdict.upper()}: {detail}"


def tool_result(result: DecideResult) -> dict[str, Any]:
    """Render one decision as an MCP `tools/call` result.

    T-150: a refusal is a *tool-execution error* - `isError` true, the reason
    in `content`, and **no** `structuredContent` - never a JSON-RPC `error`
    object. A JSON-RPC error is how a model reads a policy refusal as a
    crashed server. A compliant call carries the receipt as
    `structuredContent`, which is where MCP clients look for success data.

    The full decision record (ledger link, digest, approval status) travels
    in `_meta.lokahi`, so a client can still act on an escalation without
    re-parsing the human-readable marker.
    """
    data = result.data()
    # T-252: a bounded clamp travels in _meta (and structuredContent on a
    # Permit) so a client can enforce the bound, copied -- never mutating
    # the gateway's receipt dict.
    if result.obligations and isinstance(data, dict):
        data = {**data, "obligations": [dict(o) for o in result.obligations]}
    if isinstance(data, dict) and result.rule_id and "rule_id" not in data:
        data = {**data, "rule_id": result.rule_id}
    if isinstance(data, dict) and isinstance(result.trace, dict) and "trace" not in data:
        data = {**data, "trace": dict(result.trace)}
    if isinstance(data, dict) and result.trace_digest and "trace_digest" not in data:
        data = {**data, "trace_digest": result.trace_digest}
    # T-179: a policy-compliant call whose execution was refused (no sandbox
    # on this host, unregistered tool, ...) is a tool-execution error. The
    # policy verdict in the receipt is unchanged; what failed is the run,
    # and MCP surfaces must not render "the tool ran" for a call that never
    # executed. Only present when a ToolExecutor is configured.
    execution = data.get("execution") if isinstance(data, dict) else None
    if isinstance(execution, dict) and execution.get("ok") is False:
        from lokahi_errors import classify_reasons

        reason = str(execution.get("reason") or "execution_refused")
        code, human = classify_reasons([reason])
        meta = {
            **data,
            "error_code": code,
            "error_reason": human,
            "reason": reason,
        } if isinstance(data, dict) else data
        return {
            "content": [{"type": "text", "text": f"LOKAHI_EXECUTION_REFUSED: {reason}"}],
            "isError": True,
            "_meta": {"lokahi": meta},
        }
    if result.allowed:
        digest = result.action_digest or ""
        return {
            "content": [{"type": "text", "text": f"LOKAHI_COMPLIANT: action_digest={digest}"}],
            "structuredContent": data,
            "_meta": {"lokahi": data},
        }
    return {
        "content": [{"type": "text", "text": refusal_text(result)}],
        "isError": True,
        "_meta": {"lokahi": data},
    }


def jsonrpc_response(result: DecideResult) -> dict[str, Any]:
    """Render a decision as the JSON-RPC envelope a stdio/HTTP surface writes.

    Only `tools/call` results are converted; other methods keep the legacy
    passthrough envelope, and a parse error remains a genuine JSON-RPC error
    (it is a protocol failure, not a policy answer).
    """
    if result.verdict == PASSTHROUGH:
        return result.response
    return {
        "jsonrpc": "2.0",
        "id": result.response.get("id"),
        "result": tool_result(result),
    }


def decide(gateway: "LokahiMCPGateway", request: DecideRequest) -> DecideResult:
    """Evaluate one call through the configured gateway.

    This is deliberately a wrapper, not a second implementation: all layers
    (fail-secure, WASM pre-flight, manifest rules, consent, decisions tier,
    ledger) stay in `LokahiMCPGateway.intercept`.
    """
    if request.message is not None:
        message = request.message
    elif request.tool is not None:
        params: dict[str, Any] = {"name": request.tool, "arguments": request.arguments}
        if request.attributes:
            # Policy-input channel for evaluation attributes (AuthZEN
            # properties/context). Deliberately outside `arguments`: the
            # gateway's argument schema still governs execution, and the
            # attribute values are not persisted to the ledger (entries are
            # built from the decision/action, not a params dump).
            params["_authzen"] = dict(request.attributes)
        message = {
            "jsonrpc": "2.0",
            "id": request.request_id,
            "method": "tools/call",
            "params": params,
        }
    else:
        raise OperationError("decide needs a tool name or a complete JSON-RPC message")

    log_ctx = request.log_context if isinstance(request.log_context, dict) else None
    tls = getattr(gateway, "_log_context_tls", None)
    previous_ctx = getattr(tls, "value", None) if tls is not None else None
    if tls is not None and log_ctx is not None:
        tls.value = log_ctx
    try:
        intercept = gateway.intercept
        supports_explain = False
        supports_principal = False
        try:
            import inspect
            sig = inspect.signature(intercept)
            supports_explain = (
                "explain" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
            supports_principal = (
                "principal" in sig.parameters
                or any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
            )
        except (TypeError, ValueError):
            supports_explain = False
            supports_principal = False
        kwargs: dict[str, Any] = {
            "now": request.now,
            "consumer": request.consumer,
        }
        if supports_explain:
            kwargs["explain"] = request.explain
        if supports_principal:
            kwargs["principal"] = request.principal
        response = intercept(message, **kwargs)
    finally:
        if tls is not None and log_ctx is not None:
            tls.value = previous_ctx

    if response.get("passthrough"):
        # No policy decision was made for this call. Legacy ``allowed=True``
        # is the transport's "forward untouched" flag, not a permission; the
        # outcome says so plainly (T-164) so no consumer can read a
        # NOT_APPLICABLE as an ALLOW.
        return DecideResult(
            allowed=True,
            verdict=PASSTHROUGH,
            reasons=[],
            action_digest="",
            ledger_seq=None,
            ledger_hash="",
            approval_status="not_requested",
            response=response,
            outcome="NOT_APPLICABLE",
        )

    if response.get("allowed"):
        data = response.get("lokahi_receipt") or {}
    else:
        data = (response.get("error") or {}).get("data") or {}

    verdict = str(data.get("verdict") or (COMPLIANT if response.get("allowed") else FORBIDDEN))
    meta = data.get("_meta") or {}
    return DecideResult(
        allowed=bool(response.get("allowed")),
        verdict=verdict,
        reasons=list(data.get("reasons") or []),
        action_digest=str(data.get("action_digest") or meta.get("action_digest") or ""),
        ledger_seq=data.get("ledger_seq"),
        ledger_hash=str(data.get("ledger_hash") or ""),
        approval_status=str(meta.get("approval_status") or "not_requested"),
        response=response,
        # Prefer the gateway's own outcome (T-164, in the receipt data);
        # __post_init__ derives it from verdict + reasons for older data.
        outcome=str(data.get("outcome") or ""),
        # T-252: carry a clamp obligation the gateway/ledger recorded.
        obligations=data.get("obligations") or meta.get("obligations") or (),
        # L6: carry the finite taxonomy code/reason when the gateway supplied one.
        error_code=str(data.get("error_code") or ""),
        error_reason=str(data.get("error_reason") or ""),
        rule_id=str(data.get("rule_id") or meta.get("rule_id") or ""),
        inputs=dict(data.get("inputs") or {}) if isinstance(data.get("inputs"), dict) else {},
        trace=dict(data["trace"]) if isinstance(data.get("trace"), dict) else None,
        trace_digest=str(data.get("trace_digest") or meta.get("trace_digest") or ""),
    )


# ---------------------------------------------------------------------------
# receipt
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReceiptRequest:
    entries: list[dict[str, Any]]
    seq: int
    manifest: dict[str, Any]
    approvals: list[dict[str, Any]] = field(default_factory=list)
    action_digest: Optional[str] = None
    pack_key: Optional[str] = None
    created_at: Optional[float] = None
    # Range export (T-314): when `to_seq` is set, build a range pack for
    # `from_seq` (default: `seq`) .. `to_seq` instead of a single-entry pack.
    from_seq: Optional[int] = None
    to_seq: Optional[int] = None


@dataclass(frozen=True)
class ReceiptResult:
    format: str
    seq: int
    bundle: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {"format": self.format, "seq": self.seq, "bundle": self.bundle}


def receipt(request: ReceiptRequest) -> ReceiptResult:
    """Build an offline evidence bundle for one ledger entry or a seq range."""
    from lokahi import Manifest, Signer
    from lokahi_evidence import EVIDENCE_FORMAT, RANGE_FORMAT, build_evidence, build_range_evidence

    manifest = Manifest.from_dict(request.manifest)
    pack_signer = Signer(request.pack_key.encode("utf-8")) if request.pack_key else None
    if request.to_seq is not None:
        from_seq = request.from_seq if request.from_seq is not None else request.seq
        bundle = build_range_evidence(
            request.entries,
            manifest,
            from_seq,
            request.to_seq,
            approvals=request.approvals,
            pack_signer=pack_signer,
            created_at=request.created_at,
        )
        return ReceiptResult(format=RANGE_FORMAT, seq=int(from_seq), bundle=bundle)
    bundle = build_evidence(
        request.entries,
        request.seq,
        manifest,
        approvals=request.approvals,
        action_digest=request.action_digest,
        pack_signer=pack_signer,
        created_at=request.created_at,
    )
    return ReceiptResult(format=EVIDENCE_FORMAT, seq=request.seq, bundle=bundle)


# ---------------------------------------------------------------------------
# verify
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VerifyRequest:
    bundle: dict[str, Any]
    manifest_key: Optional[str] = None
    validators: Optional[dict[str, str]] = None
    pack_key: Optional[str] = None


#: Checks that prove the record's internal integrity and its chain link.
_CHAIN_CHECKS = frozenset({"decision hash", "chain link", "field consistency"})
#: Checks that prove a signature over the record or its approvals.
_SIGNATURE_CHECKS = frozenset({"manifest signature", "approval signatures", "pack signature"})
#: A failed check here is evidence that the bundle was changed, not merely
#: that the caller did not supply a key.
_TAMPER_CHECKS = frozenset(
    {"decision hash", "chain link", "field consistency", "approval binding", "approval signatures", "pack signature"}
)


@dataclass(frozen=True)
class VerifyResult:
    ok: bool
    chain_valid: bool
    signature_valid: bool
    verdict: str
    tampered: bool
    checks: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "chain_valid": self.chain_valid,
            "signature_valid": self.signature_valid,
            "verdict": self.verdict,
            "tampered": self.tampered,
            "checks": list(self.checks),
        }


def verify(request: VerifyRequest) -> VerifyResult:
    """Verify a receipt bundle offline and expose the four headline answers.

    Dispatches on the bundle format: single-entry packs use the v1 checks,
    range packs (T-314) aggregate the same named checks across the range.
    """
    from lokahi_evidence import RANGE_FORMAT, verify_evidence, verify_range_evidence

    bundle_format = request.bundle.get("format") if isinstance(request.bundle, dict) else None
    verify_fn = verify_range_evidence if bundle_format == RANGE_FORMAT else verify_evidence
    report = verify_fn(
        request.bundle,
        manifest_key=request.manifest_key,
        validators=request.validators,
        pack_key=request.pack_key,
    )
    checks = list(report.checks)
    by_name = {c["check"]: bool(c["passed"]) for c in checks}

    chain_seen = [by_name[name] for name in _CHAIN_CHECKS if name in by_name]
    signature_seen = [by_name[name] for name in _SIGNATURE_CHECKS if name in by_name]
    tamper_seen = [by_name[name] for name in _TAMPER_CHECKS if name in by_name]

    decision = request.bundle.get("decision") if isinstance(request.bundle, dict) else None
    verdict = decision.get("verdict") if isinstance(decision, dict) else None
    if not verdict and bundle_format == RANGE_FORMAT and isinstance(request.bundle, dict):
        rng = request.bundle.get("range") or {}
        verdict = f"range {rng.get('from_seq')}..{rng.get('to_seq')}"

    return VerifyResult(
        ok=bool(report.ok),
        chain_valid=bool(chain_seen) and all(chain_seen),
        signature_valid=bool(signature_seen) and all(signature_seen),
        verdict=str(verdict) if verdict else "unknown",
        tampered=bool(tamper_seen) and not all(tamper_seen),
        checks=checks,
    )


# ---------------------------------------------------------------------------
# compile
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class CompileRequest:
    document: dict[str, Any]
    manifest_key: Optional[str] = None
    now: Optional[float] = None


@dataclass(frozen=True)
class CompileResult:
    ok: bool
    manifest: dict[str, Any]
    tools: dict[str, Any]
    tool_count: int
    policy_digest: str
    signed: bool
    signature_valid: Optional[bool]
    errors: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "manifest": self.manifest,
            "tools": self.tools,
            "tool_count": self.tool_count,
            "policy_digest": self.policy_digest,
            "signed": self.signed,
            "signature_valid": self.signature_valid,
            "errors": list(self.errors),
        }


def compile(request: CompileRequest) -> CompileResult:
    """Validate a manifest document and compile its enforced tool policy.

    The returned `tools` table is what the gateway will actually enforce: the
    normalised per-tool classes, argument mapping, stores/jurisdiction and
    physical flags. `policy_digest` binds that table so a caller can pin it.
    """
    from lokahi import Manifest, digest, validate_tool_policy

    errors: list[str] = []
    try:
        manifest = Manifest.from_dict(request.document)
    except (TypeError, ValueError) as exc:
        return CompileResult(False, {}, {}, 0, "", False, None, [str(exc)])

    document = manifest.to_dict()
    if manifest.signature:
        document["signature"] = manifest.signature

    if manifest.tools is None:
        errors.append("no_tool_policy")
        tools: dict[str, Any] = {}
    else:
        try:
            validate_tool_policy(manifest.tools)
            tools = manifest.tools
        except ValueError as exc:
            errors.append(f"invalid_tool_policy: {exc}")
            tools = manifest.tools

    signature_valid: Optional[bool] = None
    if request.manifest_key is not None:
        from lokahi_evidence import _load_manifest_verifier

        try:
            verifier = _load_manifest_verifier(request.manifest_key)
            signature_valid = bool(manifest.verify(verifier))
        except Exception as exc:  # noqa: BLE001 - an unreadable key is a failed check
            errors.append(f"manifest_key: {type(exc).__name__}: {exc}")
            signature_valid = False

    policy_digest = digest(1, {"tools": tools})
    return CompileResult(
        ok=not errors,
        manifest=document,
        tools=tools,
        tool_count=len(tools),
        policy_digest=policy_digest,
        signed=bool(manifest.signature),
        signature_valid=signature_valid,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# ratify
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RatifyRequest:
    approvals: list[dict[str, Any]]
    action_digest: str
    approvers: dict[str, str]
    required: int = 1
    now: Optional[float] = None


@dataclass(frozen=True)
class RatifyResult:
    ratified: bool
    accepted: list[str]
    rejected: list[dict[str, str]]
    yes: int
    no: int
    required: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "ratified": self.ratified,
            "accepted": list(self.accepted),
            "rejected": list(self.rejected),
            "yes": self.yes,
            "no": self.no,
            "required": self.required,
        }


def ratify(request: RatifyRequest) -> RatifyResult:
    """Count signed approvals for one action digest using the engine's rules.

    Signature checks, expiry, digest binding and nonce de-duplication are the
    same code the gateway uses (`accept_approvals`); this operation only parses
    transport-shaped records and reports accepted/rejected identities.
    """
    from lokahi import Approval, accept_approvals
    from lokahi_evidence import _load_manifest_verifier

    now = request.now if request.now is not None else time.time()
    keyed: dict[str, Any] = {}
    for operator, key in request.approvers.items():
        try:
            keyed[operator] = _load_manifest_verifier(key)
        except Exception as exc:  # noqa: BLE001 - a bad key rejects that approver
            keyed[operator] = None

    records: list[Any] = []
    rejected: list[dict[str, str]] = []
    for raw in request.approvals:
        try:
            approval = Approval.from_dict(raw)
        except (TypeError, ValueError) as exc:
            rejected.append({"operator": str(raw.get("operator", "?")), "reason": f"malformed: {exc}"})
            continue
        if keyed.get(approval.operator) is None:
            rejected.append({"operator": approval.operator, "reason": "no_verification_key"})
            continue
        records.append(approval)

    consents = accept_approvals(records, keyed, request.action_digest, now)
    accepted = [c.operator for c in consents]
    accepted_set = set(accepted)
    for approval in records:
        if approval.operator not in accepted_set:
            rejected.append({"operator": approval.operator, "reason": "not_accepted"})

    yes = sum(1 for c in consents if c.decision == "yes")
    no = sum(1 for c in consents if c.decision == "no")
    return RatifyResult(
        ratified=len(accepted) >= int(request.required),
        accepted=accepted,
        rejected=rejected,
        yes=yes,
        no=no,
        required=int(request.required),
    )


# ---------------------------------------------------------------------------
# conformance
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ConformanceRequest:
    pass


@dataclass(frozen=True)
class ConformanceResult:
    ok: bool
    passed: int
    total: int
    results: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "passed": self.passed,
            "total": self.total,
            "results": list(self.results),
        }


def conformance(request: ConformanceRequest | None = None) -> ConformanceResult:
    """Run the published in-process conformance suite."""
    from conformance import Suite, run_in_process

    suite = Suite()
    run_in_process(suite)
    results = [
        {"name": item.name, "passed": bool(item.passed), "detail": item.detail}
        for item in suite.results
    ]
    return ConformanceResult(
        ok=suite.passed == len(suite.results),
        passed=suite.passed,
        total=len(suite.results),
        results=results,
    )
