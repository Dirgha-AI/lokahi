# -*- coding: utf-8 -*-
"""Dry-run policy simulator: "what verdict would this tool call get?".

This module answers that question through the *same* gate code path a real
call takes, with no dispatch and no durable ledger writes:

* Gate: ``LokahiMCPGateway.intercept`` (``tools/mcp_stdio_proxy.py``) -- the
  call ``lokahi_ops.decide`` wraps and the stdio proxy loop drives. Layers
  that run for a builtin (factory-free) simulation, in order: fail-secure
  gate, kill-switch (empty, in-memory), tool ACL / pinning (none configured),
  manifest status (signature/expiry), agent-supplied control-metadata
  refusal, tool-policy whitelist, temporal sequence budget (only when the
  manifest declares one), Phase 1a/1b content classifier (mode from the
  pinned ``content_classifier_mode=`` or ``LOKAHI_CONTENT_CLASSIFIER``,
  defaulting to ``advisory``; masking is opt-in via ``LOKAHI_CONTENT_MASK``
  and is *not* forced off here -- it operates on a deep copy either way),
  the consent window (with an empty approval store, so irreversible or
  population-affecting tools escalate exactly as a fresh gateway's would),
  the 15-rule engine, threshold-consent merge (no framework configured),
  stricter-only content composition, then -- only when ``decisions=``
  enables it (see below) -- the experimental decisions tier, and the
  ledger append. Composition order is pinned: the content classifier
  composes BEFORE the learned tier (design doc section 8 Q5), and the
  gateway consults the tier only on a call that is still compliant
  after content composition, so a classifier-escalated or otherwise
  refused call never reaches the tier and the tier can never relax it;
  the tier itself is stricter-only (compliant -> escalate/forbidden).
  The decisions tier is off in the builtin path unless ``decisions=``
  is passed, in the same shape the gateway constructor accepts for
  ``experimental_decisions`` (``None``/``False``/``"off"``, ``True``/
  ``"experimental"`` for the bundled model, or a tier object with a
  ``review()`` method such as ``decisions.DecisionTier(model=...)``);
  the builtin path forwards it verbatim to gateway construction. A
  ``gateway_factory`` gateway cannot be retrofitted:
  ``simulate(..., decisions=..., gateway_factory=...)`` verifies the
  request against the factory gateway's ``decision_tier`` attribute
  when that attribute is detectable (identity for a tier object,
  enabled for ``True``/``"experimental"``, absent for explicit off
  values) and refuses a mismatch; a gateway exposing no
  ``decision_tier`` attribute cannot be verified here, so matching the
  factory to ``decisions=`` is then the caller's responsibility (the
  tier record in the result is still derived from the gateway's actual
  ``decisions`` receipt). A ``gateway_factory`` may enable layers of
  its own, subject to the in-memory-ledger guard below.
* Ledger: a fresh in-memory ``Ledger()`` with ``ledger_path=None``. The
  gateway appends the simulated decision to that throwaway chain and the
  chain is discarded on return. Nothing is persisted, and the deployment's
  real ledger file is never opened. A ``gateway_factory`` that returns a
  gateway with ``ledger_path`` set is refused before any call is evaluated.
* Dispatch: none. This gateway is a decision filter, not a forwarding
  proxy -- on a compliant verdict ``_record`` *returns* a
  ``forwarded_request`` to its host (``mcp_stdio_proxy.py``, the compliant
  branch of ``_record``); executing it is the host's job, outside the
  gateway. The simulator stops at that pre-dispatch boundary, drops the
  forwarded request, and never invokes the executor. The executor seam is
  therefore the ``RecordingExecutor`` tripwire below: ``simulate`` accepts
  an executor, never calls it, and reports its (empty) call log. If a
  future gateway gains a real dispatch callback, this is the point that
  must be rewired -- the tripwire will fail loudly instead of dispatching.

What a simulated ALLOW is not: consent. The gateway still computes the
call nonce and action digest a real round would bind approvals to
(``call_nonce`` / ``compute_action_digest``), and that digest is reported
for inspection, but no approval is recorded, no round is opened for real,
and a subsequent real call re-derives its own digest and approval window.
A simulate ALLOW does not grant consent for a real call -- nonce/digest
still bind real calls, and irreversible or population-affecting tools
still escalate until signed approvals for the exact digest exist.

``policy=`` is the tools table (``manifest["tools"]`` shape), or a JSON
file / document containing one (``{"tools": {...}}``), or a full manifest
document when ``manifest=`` is omitted. Lokahi has no separate policy file
format: the tools policy lives inside the signed manifest, so installing a
``policy=`` override changes the signed bytes and the gate will (honestly)
report ``unverifiable_manifest`` unless the result is re-signed -- pass a
freshly signed manifest to preview a candidate policy for real.

Library use::

    result = simulate("summarize_submission", {"submission_id": "S1"},
                      manifest=manifest_obj, signer=signer, now=1_800_000_000.0)
    result.verdict        # "compliant" | "escalate" | "forbidden" (gateway vocabulary)
    result.decisions_tier # {"enabled": bool, "verdict": str|None, "reasons": [...], ...}
                          # verdict/reasons are the tier's contribution in gateway
                          # vocabulary; decision/reason_code/source/model_version/
                          # rationale/lokahi_reasons mirror tier.review() verbatim
                          # (ALLOW/ESCALATE/REFUSE, DDM codes), None when stage was off
    result.dispatched     # always False

CLI (exit 0 = a verdict was computed, even a refusal; 2 = usage/input error)::

    python -m tools.policy_simulator --manifest M --tool T --args '<json>' \
        --key-file K [--policy P] [--now SECONDS] [--draft] \
        [--decisions-tier off|experimental]
    python tools/policy_simulator.py ...   # same entry point, script form

Without ``--key-file``/``LOKAHI_MANIFEST_KEY`` the CLI refuses (exit 2)
unless ``--draft`` is passed, mirroring ``lokahi_policy_dryrun``; a draft
run evaluates against an unsigned manifest and the gate's own
unsigned/unverifiable refusals are the verdict.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import Ledger, Manifest, Signer  # noqa: E402
import mcp_stdio_proxy  # noqa: E402

__all__ = ["RecordingExecutor", "SimulationDispatchError", "SimResult", "simulate", "main"]

DEFAULT_REQUESTER = "agent:mcp-client"
DEFAULT_OPERATOR = "org:local-operator"


class SimulationDispatchError(AssertionError):
    """Raised if anything ever tries to dispatch a simulated call."""


class RecordingExecutor:
    """Tripwire standing where a host's tool executor would stand.

    The gateway has no executor seam (it returns ``forwarded_request`` to
    its host instead of dispatching), so the simulator keeps the executor
    at the pre-dispatch boundary: it is accepted, recorded against, and
    never invoked. ``dispatch`` failing loudly means a regression that
    wired simulation to real execution cannot pass silently.
    """

    def __init__(self) -> None:
        self.calls: list[Any] = []

    def dispatch(self, request: Any) -> Any:
        self.calls.append(copy.deepcopy(request))
        raise SimulationDispatchError(
            "policy simulator attempted to dispatch a simulated call; "
            "simulation is verdict-only and must never execute tools"
        )

    __call__ = dispatch


class _NoVerifier:
    """Verifier that verifies nothing: the fail-closed stand-in for signer=None.

    The gateway refuses to construct without a verifier object, and
    ``manifest_status`` treats a non-verifying key as an unverifiable
    manifest. Passing no signer therefore yields the gate's honest
    forbidden verdicts instead of a simulated pass.
    """

    def verify(self, payload: bytes, signature: str) -> bool:
        return False


def _disabled_decisions_tier() -> dict[str, Any]:
    """The decisions-tier record when no tier was enabled or consulted."""
    return {
        "enabled": False,
        "verdict": None,
        "reasons": [],
        "decision": None,
        "reason_code": None,
        "source": None,
        "model_version": None,
        "rationale": None,
        "lokahi_reasons": [],
    }


def _normalise_decisions_tier(value: Any) -> dict[str, Any]:
    """Copy a decisions-tier record, filling any missing keys from the disabled shape."""
    record = _disabled_decisions_tier()
    if isinstance(value, dict):
        record.update(copy.deepcopy(value))
    return record


@dataclass(frozen=True)
class SimResult:
    """The verdict one synthetic call would have received. Never dispatched.

    ``decisions_tier`` is additive (ux15): ``enabled`` says whether the
    gateway had a decisions tier at all; ``verdict``/``reasons`` are the
    tier's contribution in gateway vocabulary (the combined verdict once
    the tier was consulted, and the ``decisions_tier:<DDM code>`` reasons
    it added, else ``None``/``[]``); ``decision``/``reason_code``/
    ``source``/``model_version``/``rationale``/``lokahi_reasons`` mirror
    the tier's real ``review()`` return verbatim (``ALLOW``/``ESCALATE``/
    ``REFUSE`` and DDM codes, unrenamed), ``None``/``[]`` when the tier
    was off or never consulted (any non-compliant pre-tier verdict).
    """

    verdict: str
    reasons: tuple[str, ...]
    allowed: bool
    tool: str
    content_classifier: Optional[dict[str, Any]] = None
    action_digest: str = ""
    approval_status: str = ""
    sequence_verdict: Optional[str] = None
    dispatched: bool = False
    executor_calls: tuple[Any, ...] = field(default_factory=tuple)
    decisions_tier: dict[str, Any] = field(default_factory=_disabled_decisions_tier)

    def __post_init__(self) -> None:
        object.__setattr__(self, "decisions_tier", _normalise_decisions_tier(self.decisions_tier))

    def to_dict(self) -> dict[str, Any]:
        """JSON-safe summary. The throwaway ledger link is deliberately absent."""
        return {
            "verdict": self.verdict,
            "reasons": list(self.reasons),
            "allowed": self.allowed,
            "tool": self.tool,
            "content_classifier": copy.deepcopy(self.content_classifier),
            "action_digest": self.action_digest,
            "approval_status": self.approval_status,
            "sequence_verdict": self.sequence_verdict,
            "dispatched": self.dispatched,
            "decisions_tier": _normalise_decisions_tier(self.decisions_tier),
        }


def _load_json_document(value: Any, label: str) -> dict[str, Any]:
    """A path is read (never written); a dict is deep-copied."""
    if isinstance(value, (str, os.PathLike)):
        with open(value, encoding="utf-8") as handle:
            document = json.load(handle)
    elif isinstance(value, dict):
        document = copy.deepcopy(value)
    else:
        raise TypeError(f"{label} must be a path or a JSON object, got {type(value).__name__}")
    if not isinstance(document, dict):
        raise ValueError(f"{label}: expected a JSON object")
    return document


def _coerce_manifest(manifest: Any, policy: Any) -> Manifest:
    """Build a fresh Manifest copy so caller objects are never mutated."""
    tools_table: Any = None
    policy_document: Optional[dict[str, Any]] = None
    if policy is not None:
        policy_document = _load_json_document(policy, "policy")
        if "node" in policy_document and "tools" in policy_document:
            if manifest is not None:
                raise ValueError("pass manifest= or a full-manifest policy=, not both")
            manifest = policy_document
            policy_document = None
        elif set(policy_document) == {"tools"}:
            tools_table = policy_document["tools"]
        else:
            tools_table = policy_document  # bare tools table: {tool: {class, args, ...}}
        if tools_table is not None and not isinstance(tools_table, dict):
            raise ValueError("policy: tools table must be a JSON object")

    if manifest is None:
        raise ValueError("simulate needs manifest= (or a full-manifest policy=)")
    if isinstance(manifest, Manifest):
        document = manifest.to_dict()
        if manifest.signature:
            document["signature"] = manifest.signature
        document = copy.deepcopy(document)
    else:
        document = _load_json_document(manifest, "manifest")

    built = Manifest.from_dict(document)
    if tools_table is not None:
        built.tools = copy.deepcopy(tools_table)
    return built


def _coerce_signer(signer: Any) -> Any:
    """Signer/key-bytes/key-text/verifier object; None means fail-closed."""
    if signer is None:
        return _NoVerifier()
    if isinstance(signer, Signer):
        return signer
    if isinstance(signer, bytes):
        return Signer(signer)
    if isinstance(signer, str):
        return Signer(signer.encode("utf-8"))
    if callable(getattr(signer, "verify", None)):
        return signer
    raise TypeError("signer must be a Signer/verifier, key bytes or key text")


_MISSING = object()  # sentinel: gateway exposes no decision_tier attribute at all


def _decisions_kind(decisions: Any) -> str:
    """Classify a ``decisions=`` value exactly as the gateway's ``_make_decision_tier`` does.

    Returns ``"off"``, ``"experimental"`` or ``"tier"``; anything else is a
    ``ValueError`` with the gateway's accepted shapes. ``None`` is the
    simulator's unspecified default and classifies as ``"off"`` here.
    """
    if decisions is None or decisions is False or (isinstance(decisions, str) and decisions == "off"):
        return "off"
    if decisions is True or (isinstance(decisions, str) and decisions == "experimental"):
        return "experimental"
    if callable(getattr(decisions, "review", None)):
        return "tier"
    raise ValueError(
        "decisions must be None/False/'off', True/'experimental', or a tier object "
        "with a review() method (the same shape the gateway accepts for "
        "experimental_decisions)"
    )


def _verify_factory_decisions(gateway: Any, decisions: Any) -> None:
    """Refuse a ``decisions=`` request a factory gateway cannot be shown to satisfy.

    A factory gateway cannot be retrofitted with a tier after construction,
    so a detectable mismatch is refused instead of silently simulating
    without the tier the caller asked for. When the gateway exposes no
    ``decision_tier`` attribute the mismatch (if any) is not detectable
    here and matching is the caller's responsibility (see module docstring);
    the shape of ``decisions`` itself is always validated.
    """
    kind = _decisions_kind(decisions)
    tier = getattr(gateway, "decision_tier", _MISSING)
    if tier is _MISSING:
        return
    if kind == "off":
        if tier is not None:
            raise ValueError(
                "decisions= requests no decisions tier, but the gateway_factory gateway "
                "has one enabled; simulate cannot retrofit it away -- build the factory "
                "gateway without experimental_decisions (or pass decisions=None)"
            )
    elif kind == "experimental":
        if tier is None:
            raise ValueError(
                "decisions=True/'experimental' requested, but the gateway_factory gateway "
                "was built without a decisions tier; simulate cannot retrofit one -- "
                "build the factory gateway with experimental_decisions=True"
            )
        # A non-None tier is detectable; that it is the bundled model rather
        # than a custom tier is not, and remains the caller's responsibility.
    elif tier is not decisions:
        raise ValueError(
            "decisions= tier object is not the gateway_factory gateway's decision_tier; "
            "simulate cannot retrofit a tier -- build the factory gateway with "
            "experimental_decisions=<the same tier object>"
        )


def _decisions_tier_record(gateway: Any, data: Any, verdict: str, reasons: tuple[str, ...]) -> dict[str, Any]:
    """Build the SimResult decisions-tier record from the gateway receipt.

    ``enabled`` comes from the gateway's ``decision_tier`` attribute when
    present (so an enabled-but-not-consulted tier still reports enabled),
    else from the receipt itself. ``verdict``/``reasons`` summarise the
    tier's contribution in gateway vocabulary; the remaining fields mirror
    the tier's ``review()`` return (the receipt's ``decisions`` object)
    verbatim. All are ``None``/``[]`` when no tier ran on this call.
    """
    review = data.get("decisions") if isinstance(data, dict) else None
    tier = getattr(gateway, "decision_tier", _MISSING)
    record = _disabled_decisions_tier()
    record["enabled"] = (tier is not None) if tier is not _MISSING else isinstance(review, dict)
    if isinstance(review, dict):
        record["verdict"] = verdict
        record["reasons"] = [r for r in reasons if r.startswith("decisions_tier:")]
        for key in ("decision", "reason_code", "source", "rationale"):
            value = review.get(key)
            record[key] = value if isinstance(value, str) else None
        version = review.get("model_version")
        record["model_version"] = version if isinstance(version, str) else (None if version is None else str(version))
        lokahi_reasons = review.get("lokahi_reasons")
        record["lokahi_reasons"] = (
            [str(r) for r in lokahi_reasons] if isinstance(lokahi_reasons, (list, tuple)) else []
        )
    return record


def simulate(
    tool_name: Any,
    arguments: Any,
    *,
    manifest: Any = None,
    signer: Any = None,
    policy: Any = None,
    now: Optional[float] = None,
    gateway_factory: Any = None,
    decisions: Any = None,
    executor: Any = None,
    consumer: Optional[str] = None,
    content_classifier_mode: Optional[str] = None,
    requester: Optional[str] = None,
    operator: Optional[str] = None,
    request_id: Any = 1,
) -> SimResult:
    """Evaluate one synthetic ``tools/call`` and return its verdict. Never dispatches.

    ``manifest`` accepts a ``Manifest``, a manifest document dict, or a path
    to one; ``signer`` accepts a verifier object, key bytes, or key text
    (``None`` evaluates fail-closed: unsigned/unverifiable verdicts).
    ``gateway_factory``, when given, is called with no arguments and must
    return a gateway whose ``ledger_path`` is ``None`` -- it owns every
    other setting (requester/operator, classifier mode, tiers), so those
    parameters must be left unset alongside it. The caller's ``arguments``
    are deep-copied before evaluation and are never mutated, including when
    content-classifier masking (opt-in via env) rewrites the evaluated copy.

    ``decisions`` is the experimental decisions tier, in exactly the shape
    the gateway constructor accepts for ``experimental_decisions``:
    ``None``/``False``/``"off"`` (off, the default), ``True``/
    ``"experimental"`` (the bundled model), or a tier object with a
    ``review()`` method such as ``decisions.DecisionTier(model=...)``.
    The builtin path forwards it verbatim to gateway construction and the
    gateway composes it stricter-only after the content classifier (the
    tier reviews only still-compliant calls). With a ``gateway_factory``
    the tier cannot be retrofitted: an explicit ``decisions=`` is verified
    against the factory gateway's ``decision_tier`` attribute when
    detectable and a mismatch is refused (see module docstring); a
    ``decisions=None`` alongside a factory simply reports whatever tier
    the factory gateway actually has. Either way the result's
    ``decisions_tier`` record reflects the gateway that actually ran.
    """
    tripwire = executor if executor is not None else RecordingExecutor()

    if gateway_factory is not None:
        conflicts = [
            name
            for name, value in (
                ("manifest", manifest),
                ("signer", signer),
                ("policy", policy),
                ("content_classifier_mode", content_classifier_mode),
                ("requester", requester),
                ("operator", operator),
            )
            if value is not None
        ]
        if conflicts:
            raise ValueError(
                f"gateway_factory owns gateway configuration; do not also pass {', '.join(conflicts)}"
            )
        gateway = gateway_factory()
        if getattr(gateway, "ledger_path", None) is not None:
            raise ValueError(
                "gateway_factory returned a gateway with ledger_path="
                f"{gateway.ledger_path!r}; the simulator requires an in-memory ledger "
                "(ledger_path=None) so a simulated decision can never touch a durable ledger"
            )
        if decisions is not None:
            _verify_factory_decisions(gateway, decisions)
    else:
        gateway = mcp_stdio_proxy.LokahiMCPGateway(
            _coerce_manifest(manifest, policy),
            _coerce_signer(signer),
            approvers={},
            approval_store=mcp_stdio_proxy.ApprovalStore(),
            default_requester=requester or DEFAULT_REQUESTER,
            default_operator=operator or DEFAULT_OPERATOR,
            ledger=Ledger(),
            ledger_path=None,
            content_classifier_mode=content_classifier_mode,
            experimental_decisions=decisions,
        )
        if gateway.ledger_path is not None:  # defence in depth; construction pins it above
            raise ValueError("internal error: simulator gateway unexpectedly has a ledger_path")

    message = {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": copy.deepcopy(arguments),
        },
    }
    # The pre-dispatch boundary: intercept() decides and returns. On a
    # compliant verdict the response carries forwarded_request for the
    # host; simulation drops it here and the tripwire executor is never
    # called. lokahi_ops.decide() is a thin wrapper over this same call.
    response = gateway.intercept(message, now=now, consumer=consumer)
    if response.get("passthrough"):  # pragma: no cover - method is always tools/call above
        raise ValueError("internal error: a tools/call simulation returned passthrough")

    if response.get("allowed"):
        data = response.get("lokahi_receipt") or {}
    else:
        data = (response.get("error") or {}).get("data") or {}
    meta = data.get("_meta") if isinstance(data.get("_meta"), dict) else {}
    content_record = data.get("content_classifier")
    sequence_verdict = data.get("sequence_verdict")
    recorded_calls = getattr(tripwire, "calls", None)
    verdict = str(data.get("verdict") or ("compliant" if response.get("allowed") else "forbidden"))
    reasons = tuple(str(r) for r in (data.get("reasons") or []))
    return SimResult(
        verdict=verdict,
        reasons=reasons,
        allowed=bool(response.get("allowed")),
        tool=tool_name if isinstance(tool_name, str) and tool_name else "unknown_tool",
        content_classifier=copy.deepcopy(content_record) if isinstance(content_record, dict) else None,
        action_digest=str(data.get("action_digest") or meta.get("action_digest") or ""),
        approval_status=str(meta.get("approval_status") or ""),
        sequence_verdict=sequence_verdict if isinstance(sequence_verdict, str) else None,
        dispatched=False,
        executor_calls=tuple(copy.deepcopy(recorded_calls)) if isinstance(recorded_calls, list) else (),
        decisions_tier=_decisions_tier_record(gateway, data, verdict, reasons),
    )


def main(argv: Any = None) -> int:
    # Help text on Windows cp1252 stdout historically crashed argparse;
    # UTF-8 with replacement is the agent-safe floor (proxy CLI precedent).
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass

    parser = argparse.ArgumentParser(
        prog="python -m tools.policy_simulator",
        description="Dry-run one tool call against a signed Lokahi manifest and print the verdict JSON. "
        "Verdict-only: nothing is dispatched and no ledger is written.",
    )
    parser.add_argument("--manifest", required=True, help="Signed Lokahi manifest JSON (tools policy inside)")
    parser.add_argument(
        "--policy",
        help="Optional tools-table JSON: a bare {tool: {class, args}} object or {\"tools\": {...}}. "
        "Overrides the manifest's tools on a copy (signed bytes change, so re-sign to verify).",
    )
    parser.add_argument("--tool", required=True, help="Tool name to evaluate")
    parser.add_argument("--args", default="{}", help="Tool arguments as a JSON object (default: {})")
    parser.add_argument("--key-file", help="Manifest verification key file (or set LOKAHI_MANIFEST_KEY)")
    parser.add_argument("--now", type=float, help="Epoch seconds for expiry/consent checks (default: wall clock)")
    parser.add_argument("--requester", default=None, help="Requester identity (default: agent:mcp-client)")
    parser.add_argument("--operator", default=None, help="Requester operator (default: org:local-operator)")
    parser.add_argument(
        "--content-classifier-mode",
        choices=["off", "advisory", "enforce"],
        default=None,
        help="Pin the content-classifier mode (default: LOKAHI_CONTENT_CLASSIFIER env, else advisory)",
    )
    parser.add_argument(
        "--decisions-tier",
        choices=["off", "experimental"],
        default=None,
        help="Experimental learned decisions tier, mirroring the proxy CLI's --decisions flag "
        "(default: off). 'experimental' enables the bundled model, composed stricter-only "
        "after the content classifier. Custom tier objects are library-only: "
        "simulate(decisions=<tier object>)",
    )
    parser.add_argument(
        "--draft",
        action="store_true",
        help="Allow running without a verification key (verdicts will be unsigned/unverifiable refusals)",
    )
    parsed = parser.parse_args(argv)

    try:
        arguments = json.loads(parsed.args)
    except ValueError as exc:
        print(f"lokahi policy simulator: --args is not valid JSON: {exc}", file=sys.stderr)
        return 2
    if not isinstance(arguments, dict):
        print("lokahi policy simulator: --args must be a JSON object", file=sys.stderr)
        return 2

    verifier: Any = None
    try:
        if parsed.key_file:
            verifier = mcp_stdio_proxy.load_manifest_verifier(parsed.key_file)
        elif os.environ.get("LOKAHI_MANIFEST_KEY"):
            verifier = mcp_stdio_proxy._verifier_from_text(os.environ["LOKAHI_MANIFEST_KEY"])
        elif not parsed.draft:
            print(
                "lokahi policy simulator: no --key-file or LOKAHI_MANIFEST_KEY; "
                "pass --draft to evaluate an unsigned manifest anyway",
                file=sys.stderr,
            )
            return 2
        result = simulate(
            parsed.tool,
            arguments,
            manifest=parsed.manifest,
            signer=verifier,
            policy=parsed.policy,
            now=parsed.now,
            content_classifier_mode=parsed.content_classifier_mode,
            decisions=parsed.decisions_tier,
            requester=parsed.requester,
            operator=parsed.operator,
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"lokahi policy simulator: cannot simulate: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(result.to_dict(), sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
