# -*- coding: utf-8 -*-
"""Lokahi — MCP JSON-RPC 2.0 cascading enforcement gateway.

Evaluates each `tools/call` request against a signed Lokahi manifest before it
reaches a tool server, and appends every decision to a hash-chained ledger.

Security model:
  * The agent's request is data, never control. A request carrying Lokahi
    control metadata (`_lokahi`: consents, timeouts, reversibility,
    jurisdiction, storage) is refused instead of trusted.
  * Facts come from the signed manifest's per-tool policy: which arguments a
    tool may take and which data feature each reveals, whether the tool is
    irreversible, and where it stores data. Unknown tools and arguments are
    denied.
  * Approvals arrive out of band as signed records bound to the exact call
    (tool name plus argument values). The gateway's clock decides when an
    approval window closes; an unanswered request is refused (Rule 14).
  * A manifest verification key is mandatory. Without one the CLI refuses to
    start and the library class refuses to construct.

By default this is a decision filter, not a forwarding proxy. When a
``tool_executor`` is configured (see ``lokahi_executor``), a call the policy
allows is executed through that one interface — WASI or a sandboxed
subprocess, selected by capability — and the outcome rides in the receipt;
execution never changes the policy verdict that was already ledgered.

Experimental (off by default): `--decisions experimental` (or
`experimental_decisions=True` in Python) adds a small learned model after
Lokahi's own decision. It only reviews calls Lokahi allowed and can only make
them stricter. See tools/decisions/ and docs/decisions/CHARTER.md.

Usage:
    python tools/mcp_stdio_proxy.py --self-test
    python tools/mcp_stdio_proxy.py --manifest manifest.json --key-file manifest.key \
        --approvers approvers.json --approvals approvals.jsonl --ledger .lokahi-ledger.jsonl \
        [--decisions experimental]
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import json
import math
import os
import re
import sys
import threading
import time
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import (  # noqa: E402
    COMPLIANT,
    ESCALATE,
    FORBIDDEN,
    Action,
    Approval,
    Consent,
    Decision,
    Ledger,
    Manifest,
    Signer,
    accept_approvals,
    canonical,
    compute_action_digest,
    evaluate,
    load_key,
    manifest_status,
    validate_tool_policy,
)
import content_classifier  # noqa: E402 - Phase 1a regex secret scan of tool arguments (T-359)
import ledger_signing  # noqa: E402 - opt-in Ed25519 ledger signing (LOKAHI_LEDGER_SIGN_KEY)
import lokahi_errors  # noqa: E402 - finite fail-closed error taxonomy (L6)
import lokahi_ops  # noqa: E402 - the transport-agnostic operation layer
from lokahi_temporal import (  # noqa: E402 - stateful sequence dimension
    CLAMPED as TEMPORAL_CLAMPED,
    FORBIDDEN as TEMPORAL_FORBIDDEN,
    TemporalLedger,
)
from lokahi_killswitch import KillSwitch  # noqa: E402 - per-agent/per-tool operator pause (T-315)

def _resolve_lokahi_version() -> str:
    """The one release version: package metadata, else ``pyproject.toml``.

    The banner used to hardcode an old release version while the package
    had moved on, so a user reporting the version from the first screen
    named the wrong release (onboarding audit L2).
    """
    try:
        return importlib.metadata.version("lokahi")
    except Exception:  # noqa: BLE001 - not installed: fall back to the source tree
        pass
    pyproject = os.path.join(os.path.dirname(HERE), "pyproject.toml")
    try:
        in_project = False
        with open(pyproject, encoding="utf-8") as handle:
            for line in handle:
                section = re.match(r"\[(.+)\]", line.strip())
                if section:
                    in_project = section.group(1).strip() == "project"
                elif in_project:
                    match = re.match(r'version\s*=\s*"([^"]+)"', line.strip())
                    if match:
                        return match.group(1)
    except OSError:
        pass
    module = sys.modules.get("lokahi")
    return str(getattr(module, "__version__", "unknown"))


LOKAHI_VERSION = _resolve_lokahi_version()
__version__ = LOKAHI_VERSION

# Engine verdicts that arise purely from its fixed three-vote quorum. When a
# manifest declares its own threshold, the consent framework owns the quorum
# count and these verdicts defer to it. Every other engine refusal is absolute.
_CONSENT_ONLY_REASONS = frozenset({"insufficient_disjoint_consent", "non_response"})


def merge_threshold_consent(
    decision: Decision, consent_result: Any, hold_mode: str = "pass"
) -> Decision:
    """Merge the normative engine's decision with the threshold-consent result.

    Invariants, in order:

    1. An engine refusal for any reason other than its own quorum count is
       absolute. Consent can never relax a manifest, feature, jurisdiction,
       residency, exception-cap, physical-envelope or conflict-of-interest
       refusal.
    2. Engine verdicts caused only by its fixed three-vote quorum defer to the
       manifest's threshold, because the framework owns the quorum count.
    3. A framework veto freezes anything the engine allowed or escalated.
    4. A framework escalation is stricter than engine compliance.

    `consent_result` may be None, in which case the engine decision is returned
    unchanged.
    """
    if consent_result is None:
        return decision

    if consent_result.vetoed:
        framework_verdict, framework_reasons = FORBIDDEN, [consent_result.reason]
    elif consent_result.consent_met:
        framework_verdict, framework_reasons = COMPLIANT, ["quorum_met"]
    else:
        framework_verdict, framework_reasons = ESCALATE, ["insufficient_disjoint_consent"]

    def as_framework(verdict: str, reasons: list[str]) -> Decision:
        return Decision(
            verdict,
            reasons,
            consent_result.quorum_required,
            consent_result.quorum_met,
            actuator_interlock="pass" if verdict == COMPLIANT else hold_mode,
            rule_id="G.threshold_consent",
            inputs=decision.inputs,
        )

    engine_is_consent_only = set(decision.reasons) <= _CONSENT_ONLY_REASONS

    # 1. Safety refusals are absolute.
    if decision.verdict == FORBIDDEN and not engine_is_consent_only:
        return decision

    # 2. Consent-only engine verdicts defer to the manifest threshold, except
    #    that a refusal already made cannot be reopened by a threshold which is
    #    merely not-yet-met. (Found by tests/test_properties.py.)
    if engine_is_consent_only:
        if decision.verdict == FORBIDDEN and framework_verdict == ESCALATE:
            return as_framework(FORBIDDEN, framework_reasons)
        return as_framework(framework_verdict, framework_reasons)

    # 3. A framework veto freezes an engine allow/escalation.
    if framework_verdict == FORBIDDEN:
        return as_framework(FORBIDDEN, framework_reasons)

    # 4. A framework escalation is stricter than engine compliance.
    if framework_verdict == ESCALATE and decision.verdict == COMPLIANT:
        return as_framework(ESCALATE, framework_reasons)

    # 5. The engine's verdict stands; report the manifest's quorum numbers.
    if decision.verdict == COMPLIANT:
        return Decision(
            COMPLIANT,
            decision.reasons,
            consent_result.quorum_required,
            consent_result.quorum_met,
            actuator_interlock="pass",
            rule_id=decision.rule_id or "R15.quorum",
            inputs=decision.inputs,
            steps=decision.steps,
        )
    return decision

# Layer 1: WASM deterministic pre-flight bridge.
try:  # noqa: E402
    from wasm_bridge import PreflightVerdict, WasmtimePreflight, WasmtimeUnavailable  # noqa: E402

    _WASM_BRIDGE_AVAILABLE = True
except ImportError:  # pragma: no cover
    WasmtimePreflight = None  # type: ignore
    PreflightVerdict = None  # type: ignore
    WasmtimeUnavailable = ImportError  # type: ignore
    _WASM_BRIDGE_AVAILABLE = False

# Layer 2: SLM semantic judge (imported lazily to avoid importing the decisions
# tier at module import time — see test_importing_the_gate_does_not_import_the_tier).
_SLM_JUDGE_AVAILABLE = None  # type: ignore[assignment]


def _import_slm_judge():
    """Import SLMJudge lazily, returning (SLMJudge, SLMJudgeUnavailable) or (None, None)."""
    global _SLM_JUDGE_AVAILABLE
    if _SLM_JUDGE_AVAILABLE is not None:
        return _SLM_JUDGE_AVAILABLE
    try:  # noqa: E402
        from decisions.slm_judge import SLMJudge, SLMUnavailable as SLMJudgeUnavailable

        _SLM_JUDGE_AVAILABLE = (SLMJudge, SLMJudgeUnavailable, True)
    except ImportError:  # pragma: no cover
        _SLM_JUDGE_AVAILABLE = (None, ImportError, False)
    return _SLM_JUDGE_AVAILABLE

# Layer 3: Multi-party threshold consent (imported lazily).
_CONSENT_FRAMEWORK_AVAILABLE = None  # type: ignore[assignment]


def _import_consent_framework():
    """Import ConsentFramework lazily."""
    global _CONSENT_FRAMEWORK_AVAILABLE
    if _CONSENT_FRAMEWORK_AVAILABLE is not None:
        return _CONSENT_FRAMEWORK_AVAILABLE
    try:  # noqa: E402
        from lokahi_consent import (
            ConsentFramework,
            Ed25519Signer,
            Ed25519Verifier,
            Threshold,
        )

        _CONSENT_FRAMEWORK_AVAILABLE = (
            ConsentFramework,
            Ed25519Verifier,
            Ed25519Signer,
            Threshold,
            True,
        )
    except ImportError:  # pragma: no cover
        _CONSENT_FRAMEWORK_AVAILABLE = (None, None, None, None, False)
    return _CONSENT_FRAMEWORK_AVAILABLE

# Layer 4: Fail-secure state & WebXR teleoperation (imported lazily).
_FAILSECURE_AVAILABLE = None  # type: ignore[assignment]


def _import_failsecure():
    """Import FailSecureManager and WebXRTeleopBroker lazily."""
    global _FAILSECURE_AVAILABLE
    if _FAILSECURE_AVAILABLE is not None:
        return _FAILSECURE_AVAILABLE
    try:  # noqa: E402
        from lokahi_failsecure import FailSecureManager  # noqa: E402
        from lokahi_webxr import WebXRTeleopBroker  # noqa: E402

        _FAILSECURE_AVAILABLE = (FailSecureManager, WebXRTeleopBroker, True)
    except ImportError:  # pragma: no cover
        _FAILSECURE_AVAILABLE = (None, None, False)
    return _FAILSECURE_AVAILABLE


# Per-consumer tool ACL, imported lazily.
_ACL_AVAILABLE = None  # type: ignore[assignment]


def _import_acl():
    global _ACL_AVAILABLE
    if _ACL_AVAILABLE is not None:
        return _ACL_AVAILABLE
    try:  # noqa: E402
        from lokahi_acl import ToolACL  # noqa: E402

        _ACL_AVAILABLE = (ToolACL, True)
    except ImportError:  # pragma: no cover
        _ACL_AVAILABLE = (None, False)
    return _ACL_AVAILABLE


# Tool pinning (rug-pull defence), imported lazily.
_TOOLPIN_AVAILABLE = None  # type: ignore[assignment]


def _import_toolpin():
    """Import the tool-pinning helpers lazily."""
    global _TOOLPIN_AVAILABLE
    if _TOOLPIN_AVAILABLE is not None:
        return _TOOLPIN_AVAILABLE
    try:  # noqa: E402
        from lokahi_toolpin import check_manifest, verify_pin_set  # noqa: E402

        _TOOLPIN_AVAILABLE = (check_manifest, verify_pin_set, True)
    except ImportError:  # pragma: no cover
        _TOOLPIN_AVAILABLE = (None, None, False)
    return _TOOLPIN_AVAILABLE

# JSON-RPC 2.0 Lokahi error codes
JSONRPC_ERR_FORBIDDEN = -32001
JSONRPC_ERR_ESCALATE = -32002
JSONRPC_ERR_PARSE = -32700

DEFAULT_APPROVAL_WINDOW_SECONDS = 900
CONTROL_METADATA_KEY = "_lokahi"

# One lock per process for ledger file appends. Cross-process safety is the
# deployment's responsibility: run a single gateway writer per ledger file
# (documented in docs/ARCHITECTURE.md).
_LEDGER_FILE_LOCK = threading.Lock()
# Set LOKAHI_LEDGER_FSYNC=0 to skip fsync on very high-volume deployments.
_LEDGER_FSYNC = os.environ.get("LOKAHI_LEDGER_FSYNC", "1") != "0"

# Opt-in Ed25519 ledger signing (tools/ledger_signing.py): set
# LOKAHI_LEDGER_SIGN_KEY — inline key text (PEM, ed25519:<seed>, or a bare
# hex seed; mirroring LOKAHI_MANIFEST_KEY) or a path to a key file holding
# one of those — and every entry this gateway seals carries a "signature"
# seated inside its entry hash: _record decisions, relay post-dispatch
# records, and kill-switch/fail-secure events all append through the same
# Ledger, whose _seal signs before hashing. Verify a signed ledger offline
# with `python -m tools.verify_ledger --key <public-key-file>`. Unset (the
# default) entries are unsigned and byte-identical to before. Set but
# unusable — cryptography extra missing, key file unreadable/invalid — is a
# startup GatewayConfigError, never a silent fall-back to unsigned entries.
# CUSTODY: the value is a private signing seed; anyone holding it can forge
# entries that verify against your public key. Keep the key file 0600 in an
# operator-only directory and prefer a file path over inline env text.


def append_ledger_line(path: str, entry: dict) -> None:
    """Append one ledger entry as a JSONL line, flock-serialized, flushed and fsynced."""
    line = json.dumps(entry, sort_keys=True) + "\n"
    with _LEDGER_FILE_LOCK:
        with open(path, "a", encoding="utf-8") as f:
            try:
                import fcntl
                fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            except (ImportError, OSError):
                pass
            f.write(line)
            f.flush()
            if _LEDGER_FSYNC:
                os.fsync(f.fileno())

PHYSICAL_PARAM_KEYS = {
    "contact_force_n",
    "damping_kd",
    "joint_torque_nm",
    "tendon_tension_n",
    "cartesian_velocity_ms",
    "max_decel_ms2",
    "waypoint_m",
}


class GatewayConfigError(ValueError):
    """The gateway was configured in a way that cannot be made safe.

    Carries a finite taxonomy ``code`` (``lokahi_errors.CODES``) so CLI
    refusals can name both the code and the human reason.
    """

    def __init__(self, message: str, code: str | None = None) -> None:
        super().__init__(message)
        resolved = code if code in lokahi_errors.ERRORS else lokahi_errors.code_for_reason(message)
        if resolved == lokahi_errors.POLICY_DENIED:
            resolved = lokahi_errors.INVALID_MANIFEST
        self.code = resolved


class ApprovalStore:
    """Signed approvals, read from a JSONL file the agent cannot write to.

    Approvals can also be added in memory (tests, embedding applications).
    Malformed lines are skipped; they never count as approval.
    """

    def __init__(self, path: str | None = None, approvals: list[Approval] | None = None) -> None:
        self.path = path
        self._memory: list[Approval] = list(approvals or [])

    def add(self, approval: Approval) -> None:
        self._memory.append(approval)

    def load(self) -> list[Approval]:
        items = list(self._memory)
        if self.path and os.path.exists(self.path):
            with open(self.path, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        items.append(Approval.from_dict(json.loads(line)))
                    except (ValueError, TypeError):
                        continue
        return items


def call_nonce(tool_name: str, arguments: dict) -> str:
    """Bind approvals to the exact call: the tool name plus its argument values."""
    return "args:" + hashlib.sha256(canonical({"tool": tool_name, "arguments": arguments})).hexdigest()


def _arguments_json_safe(
    value: Any,
    depth: int = 0,
    *,
    allow_nonfinite_key: Optional[str] = None,
    allow_nonfinite: bool = False,
) -> bool:
    """True when ``value`` is strict JSON: finite numbers, string keys, bounded depth.

    Python's json.loads accepts NaN/Infinity by default, but they are not JSON
    numbers: a non-finite argument cannot be canonicalised for the action
    digest, and letting it reach call_nonce raised inside the cascade (locking
    the fail-secure state). Refuse it as a malformed call instead.

    ``allow_nonfinite_key`` names one top-level argument whose non-finite
    numbers are left for the temporal sequence budget to refuse with its own
    ``sequence_amount_unmeasurable:<arg>`` reason (it runs before call_nonce).
    """
    if depth > 100:
        return False
    if value is None or isinstance(value, (str, bool, int)):
        return True
    if isinstance(value, float):
        return allow_nonfinite or math.isfinite(value)
    if isinstance(value, list):
        return all(
            _arguments_json_safe(
                item,
                depth + 1,
                allow_nonfinite_key=allow_nonfinite_key,
                allow_nonfinite=allow_nonfinite,
            )
            for item in value
        )
    if isinstance(value, dict):
        return all(
            isinstance(key, str)
            and _arguments_json_safe(
                item,
                depth + 1,
                allow_nonfinite_key=allow_nonfinite_key,
                allow_nonfinite=allow_nonfinite
                or (depth == 0 and key == allow_nonfinite_key),
            )
            for key, item in value.items()
        )
    return False


DECISIONS_MODES = ("off", "experimental")


def _make_decision_tier(option: Any, tier_model: Any = None) -> Any:
    """Turn `experimental_decisions=` into a tier, or None (the default: off).

    Accepted: None, False or "off" (off); True or "experimental" (bundled JSON
    model or SLM judge if provided); or an object with a `review()` method,
    such as `decisions.DecisionTier(model=...)`.
    """
    if option is None or option is False or option == "off":
        return None
    if option is True or option == "experimental":
        from decisions import DecisionTier  # imported only when the tier is on

        return DecisionTier(model=tier_model)
    if callable(getattr(option, "review", None)):
        return option
    raise GatewayConfigError(f"experimental_decisions must be one of {DECISIONS_MODES}, True/False, or a tier object")


class LokahiMCPGateway:
    """Cascading MCP JSON-RPC 2.0 enforcement gateway.

    Layers, in order: fail-secure gate -> WASM pre-flight -> manifest and 15
    rules -> threshold consent merge -> optional decisions tier. The Phase 1a
    content classifier (regex secrets in tool arguments) scans after temporal
    clamping and composes stricter-only after the consent merge; Phase 1b
    opt-in masking (enforce mode only) replaces masked spans in a copy of
    the arguments before the consent digest binds, never in place.
    """

    def __init__(
        self,
        manifest: Manifest,
        signer: Signer | None,
        approvers: dict[str, Signer] | None = None,
        approval_store: ApprovalStore | None = None,
        default_requester: str = "agent:mcp-client",
        default_operator: str = "org:local-operator",
        ledger_path: str | None = None,
        ledger: Ledger | None = None,
        approval_window_seconds: int | None = None,
        experimental_decisions: Any = None,
        content_classifier_mode: str | None = None,
        content_classifier_mask: Any = None,
        preflight: Optional[WasmtimePreflight] = None,
        require_preflight: bool = False,
        slm_judge: Optional[SLMJudge] = None,
        consent_framework: Any = None,
        failsecure_endpoint: Optional[str] = None,
        tool_pins: Optional[dict] = None,
        require_pins: bool = False,
        tool_acl: Any = None,
        telemetry: Any = None,
        notifier: Any = None,
        operator_roles: dict[str, str] | None = None,
        kill_switch: Any = None,
        tool_executor: Any = None,
        ledger_signer: Any = None,
        rearm_verifier: Any = None,
        decision_logger: Any = None,
        decision_log_sink: Any = None,
        decision_log_path: str | None = None,
        decision_log_mask_keys: Any = None,
        window_db: str | None = None,
        window_store: Any = None,
    ) -> None:
        if signer is None:
            raise GatewayConfigError(
                "a manifest verification key is required; refusing to start without one",
                code=lokahi_errors.SIGNATURE_INVALID,
            )
        # Tool execution (T-179): optional, and strictly downstream of the
        # policy decision. With no executor the gateway keeps its legacy
        # decide-and-forward shape; with one, an allowed call runs through
        # that single interface (lokahi_executor) and the forwarded request
        # is not handed downstream for a second, unsandboxed run.
        if tool_executor is not None and not callable(getattr(tool_executor, "execute", None)):
            raise GatewayConfigError(
                "tool_executor must provide execute(tool, args); refusing an "
                "executor that cannot be called uniformly"
            )
        self.tool_executor = tool_executor
        # Tool pinning: refuse calls to tools whose policy changed after review.
        _check_manifest, _verify_pins, _toolpin_available = _import_toolpin()
        self.tool_pins = tool_pins
        self._pin_events: list = []
        if tool_pins is not None:
            if not _toolpin_available:
                raise GatewayConfigError(
                    "tool pins were provided but lokahi_toolpin could not be imported"
                )
            try:
                self._pin_events = _check_manifest(tool_pins, manifest)
            except Exception as exc:  # noqa: BLE001 - an unreadable pin set must not open the gate
                self._pin_events = [type("_E", (), {"tool": "<pinset>", "kind": "unreadable", "detail": str(exc)})()]
        elif require_pins:
            raise GatewayConfigError("require_pins=True but no tool pin set was provided")
        self.tool_acl = tool_acl
        self.telemetry = telemetry
        self.notifier = notifier
        self.operator_roles = dict(operator_roles or {})
        if any(
            not isinstance(identity, str)
            or not identity
            or not isinstance(role, str)
            or role not in {"operator", "auditor", "steward"}
            for identity, role in self.operator_roles.items()
        ):
            raise GatewayConfigError(
                "operator_roles must map non-empty identities to operator, auditor, or steward"
            )
        if self.tool_acl is not None and hasattr(self.tool_acl, "configured_roles"):
            for identity, role in self.tool_acl.configured_roles().items():
                existing = self.operator_roles.get(identity)
                if existing is not None and existing != role:
                    raise GatewayConfigError(
                        f"conflicting role assignments for {identity!r}: {existing!r} and {role!r}"
                    )
                self.operator_roles[identity] = role
        # Layer 1: WASM deterministic pre-flight.
        if preflight is not None:
            self.preflight = preflight
        elif require_preflight and not _WASM_BRIDGE_AVAILABLE:
            raise GatewayConfigError(
                "require_preflight=True but WasmtimePreflight could not be imported; refusing to start"
            )
        else:
            self.preflight = None
        self.require_preflight = require_preflight
        # Layer 2: SLM semantic judge.
        _SLMJudge, _SLMJudgeUnavailable, _slm_available = _import_slm_judge()
        if slm_judge is not None:
            self.slm_judge = slm_judge
        elif _slm_available:
            self.slm_judge = None
        else:
            self.slm_judge = None
        # Layer 3: Multi-party threshold consent.
        _ConsentFramework, _Ed25519Verifier, _Ed25519Signer, _Threshold, _cf_available = _import_consent_framework()
        if consent_framework is not None:
            self.consent_framework = consent_framework
        elif _cf_available:
            self.consent_framework = None  # can be set later via set_consent_framework()
        else:
            self.consent_framework = None
        self._cf_available = _cf_available
        if self.consent_framework is not None:
            self.consent_framework.operator_roles.update(self.operator_roles)
        # Experimental learned decisions tier. Off unless the caller asks for it.
        tier_model = slm_judge if slm_judge is not None else None
        self.decision_tier = _make_decision_tier(experimental_decisions, tier_model=tier_model)
        # Phase 1a content classifier (T-359): regex secret scan of tool
        # arguments. Mode comes from `content_classifier_mode=` when the
        # caller pins one, else from LOKAHI_CONTENT_CLASSIFIER re-read per
        # call (operator-controlled env, never agent-supplied), defaulting
        # to advisory. An invalid mode is a startup config error, mirroring
        # `_make_decision_tier`; `off` leaves receipts byte-identical.
        if content_classifier_mode is not None:
            try:
                self._content_classifier_mode_override = content_classifier.normalize_mode(
                    content_classifier_mode
                )
            except ValueError as exc:
                raise GatewayConfigError(str(exc)) from exc
        else:
            self._content_classifier_mode_override = None
            try:
                self.content_classifier_mode = content_classifier.mode_from_env()
            except ValueError as exc:
                raise GatewayConfigError(str(exc)) from exc
        if self._content_classifier_mode_override is not None:
            self.content_classifier_mode = self._content_classifier_mode_override
        # Phase 1b masking toggle (T-359): `content_classifier_mask=` pins
        # it (bool, or an accepted spelling such as "on"), else
        # LOKAHI_CONTENT_MASK is re-read per call, defaulting to off
        # (opt-in). Mirrors the mode handling above: an invalid value is
        # a startup config error, a mid-run invalid change a refusal at
        # the seam. Masking itself applies only in enforce mode (below).
        if content_classifier_mask is not None:
            try:
                self._content_classifier_mask_override = content_classifier.normalize_mask(
                    content_classifier_mask
                )
            except ValueError as exc:
                raise GatewayConfigError(str(exc)) from exc
        else:
            self._content_classifier_mask_override = None
            try:
                self.content_classifier_mask = content_classifier.mask_from_env()
            except ValueError as exc:
                raise GatewayConfigError(str(exc)) from exc
        if self._content_classifier_mask_override is not None:
            self.content_classifier_mask = self._content_classifier_mask_override
        # Ledger is created here so fail-secure + WebXR can share it.
        # T-313: when a ledger already exists — a supplied Ledger object or
        # the JSONL file at `ledger_path` — it is rehydrated and
        # chain-verified instead of starting empty. Sequence budgets,
        # exception windows, replay protection and kill-switch pauses are
        # all derived from these entries, so starting over an empty ledger
        # would silently reset spend and unpause paused agents/tools. A
        # ledger that cannot be verified refuses startup rather than being
        # truncated to a friendlier length.
        self.ledger_path = ledger_path
        if ledger is not None and ledger_path is not None:
            raise GatewayConfigError(
                "pass ledger or ledger_path, not both; refusing to guess which history is authoritative"
            )
        if ledger is not None:
            try:
                chain_ok, bad = ledger.verify()
            except Exception as exc:  # noqa: BLE001 - a malformed ledger must not be trusted
                raise GatewayConfigError(f"supplied ledger cannot be verified: {exc}") from exc
            if not chain_ok:
                raise GatewayConfigError(
                    f"supplied ledger fails hash-chain verification at entry {bad}"
                )
            self.ledger = ledger
        elif ledger_path is not None and os.path.exists(ledger_path):
            try:
                self.ledger = Ledger.from_jsonl(ledger_path)
            except (OSError, ValueError) as exc:
                raise GatewayConfigError(
                    f"cannot rebuild ledger from {ledger_path!r}: {exc}; "
                    "refusing to start with reset budget state"
                ) from exc
        else:
            self.ledger = Ledger()
        # Write-ahead execution intent: when a durable ledger is configured,
        # the digest of a call about to be executed is persisted before the
        # executor runs and cleared only after the decision entry is appended.
        # A process killed between execution and ledger append leaves the
        # intent behind, so a restarted gateway refuses the retry instead of
        # executing the action twice (and no receipt claims it executed).
        self._execution_intent_path = f"{ledger_path}.intent" if ledger_path else None
        self._execution_intents: set[str] = set()
        self._execution_intent_lock = threading.Lock()
        self._execution_intent_unreadable = False
        if self._execution_intent_path and os.path.exists(self._execution_intent_path):
            try:
                with open(self._execution_intent_path, encoding="utf-8") as handle:
                    for line in handle:
                        item = line.strip()
                        if item:
                            self._execution_intents.add(item)
            except OSError:
                self._execution_intent_unreadable = True
        # L1 decision-log handoff: one configured logger emits exactly one
        # masked, hash-chained NDJSON line per sealed ledger entry. The
        # ledger on_append hook is the single choke point, so gateway,
        # AuthZEN, fail-secure and relay appends are all covered.
        self.decision_logger = None
        self.decision_log_handoff = None
        self.decision_log_failures = 0
        self._log_context_tls = threading.local()
        _sources = [
            name for name, value in (
                ("decision_logger", decision_logger),
                ("decision_log_sink", decision_log_sink),
                ("decision_log_path", decision_log_path),
            ) if value is not None
        ]
        if len(_sources) > 1:
            raise GatewayConfigError(
                "decision log: configure exactly one of decision_logger, "
                "decision_log_sink, decision_log_path"
            )
        if decision_log_mask_keys is not None and not _sources:
            raise GatewayConfigError(
                "decision_log_mask_keys requires a configured decision log sink"
            )
        if decision_log_mask_keys is not None and decision_logger is not None:
            raise GatewayConfigError(
                "decision_log_mask_keys cannot be combined with a prebuilt decision_logger"
            )
        if decision_logger is not None or decision_log_sink is not None or decision_log_path is not None:
            try:
                import lokahi_decision_log as _dl
                import lokahi_decision_log_handoff as _dlh
                if decision_logger is not None:
                    if not callable(getattr(decision_logger, "emit", None)):
                        raise GatewayConfigError("decision_logger must provide emit(entry)")
                    _resolved_logger = decision_logger
                else:
                    _sink = decision_log_sink
                    if decision_log_path is not None:
                        _sink = _dl.ChainedFileSink(decision_log_path)
                    _resolved_logger = _dl.DecisionLogger(
                        _sink, mask_keys=decision_log_mask_keys,
                    )
            except GatewayConfigError:
                raise
            except Exception as exc:  # noqa: BLE001
                raise GatewayConfigError(f"decision log configuration refused: {exc}") from exc
            self.decision_logger = _resolved_logger
            _handoff = _dlh.DecisionLogHandoff(_resolved_logger, self.ledger)

            def _on_append(entry: dict[str, Any], _handoff=_handoff) -> None:
                details = getattr(self._log_context_tls, "value", None)
                ok = _handoff.emit_entry(entry, details=details if isinstance(details, dict) else None)
                if not ok:
                    self.decision_log_failures += 1

            _previous = self.ledger.on_append
            if _previous is not None and _previous is not _on_append:
                def _combined(entry: dict[str, Any], _a=_previous, _b=_on_append) -> None:
                    try:
                        _a(entry)
                    finally:
                        _b(entry)
                self.ledger.on_append = _combined
            else:
                self.ledger.on_append = _on_append
            self.decision_log_handoff = _handoff
        # Opt-in Ed25519 ledger signing (see the LOKAHI_LEDGER_SIGN_KEY note
        # above): an explicit `ledger_signer=` pins the key (mirroring the
        # content-classifier overrides), else the env var is read once, at
        # startup. The signer is attached to the Ledger itself, so _record,
        # the relay's post-dispatch appends and kill-switch/fail-secure
        # events on this same ledger are all sealed signed — one chain, one
        # rule. Set-but-unusable (missing cryptography extra, unreadable or
        # invalid key) refuses startup here, before any entry is written;
        # it never degrades to silently unsigned entries.
        resolved_ledger_signer = ledger_signer
        if resolved_ledger_signer is None:
            _raw_sign_key = os.environ.get(ledger_signing.ENV_VAR)
            if _raw_sign_key is not None:
                try:
                    resolved_ledger_signer = ledger_signing.load_signer(_raw_sign_key)
                except (ImportError, OSError, ValueError) as exc:
                    raise GatewayConfigError(
                        f"{ledger_signing.ENV_VAR} is set but cannot be loaded ({exc}); "
                        "refusing to start with unsigned ledger entries"
                    ) from exc
        if resolved_ledger_signer is not None:
            _existing_signer = getattr(self.ledger, "signer", None)
            if _existing_signer is not None and _existing_signer is not resolved_ledger_signer:
                raise GatewayConfigError(
                    "supplied ledger already carries a different signing key; "
                    "refusing to guess which key seals new entries"
                )
            self.ledger.signer = resolved_ledger_signer
        self.ledger_signer = (
            resolved_ledger_signer
            if resolved_ledger_signer is not None
            else getattr(self.ledger, "signer", None)
        )
        # Layer 4: Fail-secure state & WebXR teleoperation (share the ledger).
        _FailSecureManager, _WebXRTeleopBroker, _fs_available = _import_failsecure()
        if _fs_available:
            # No rearm_verifier -> failsecure can lock but never re-arm
            # (fail-closed). Embedders that offer operator re-arm must pass a
            # public-only verifier for the operator's re-arm key.
            self.failsecure = _FailSecureManager(
                self.ledger, manifest.node, rearm_verifier=rearm_verifier
            )
            if failsecure_endpoint:
                self.webxr = _WebXRTeleopBroker(
                    endpoint=failsecure_endpoint,
                    ledger=self.ledger,
                    manifest_node=manifest.node,
                )
            else:
                self.webxr = None
        else:
            self.failsecure = None
            self.webxr = None
        self._fs_available = _fs_available
        # Kill switch (T-315): per-agent/per-tool operator pauses, rebuilt
        # from ledger events so a restart cannot unpause. An injected switch
        # must share this gateway's ledger or its state would silently
        # diverge from the audit chain.
        if kill_switch is not None:
            shared = getattr(kill_switch, "ledger", None)
            if shared is not None and shared is not self.ledger:
                raise GatewayConfigError(
                    "kill_switch must be built over the gateway's ledger; "
                    "refusing a switch whose pauses would not be in the audit chain"
                )
            self.kill_switch = kill_switch
        else:
            try:
                self.kill_switch = KillSwitch(self.ledger, manifest.node)
            except (ValueError, TypeError, AttributeError) as exc:
                raise GatewayConfigError(
                    f"cannot rebuild kill-switch state from the ledger: {exc}; refusing to start"
                ) from exc
        self.manifest = manifest
        self.signer = signer
        self._manifest_signature_verified = bool(manifest.verify(signer))
        self.approvers = dict(approvers or {})
        self.approval_store = approval_store if approval_store is not None else ApprovalStore()
        self.default_requester = default_requester
        self.default_operator = default_operator
        window = approval_window_seconds if approval_window_seconds is not None else manifest.approval_window_seconds
        self.approval_window_seconds = int(window) if window is not None else DEFAULT_APPROVAL_WINDOW_SECONDS
        self.pending: dict[str, float] = {}  # action digest -> when its approval window opened
        # L-05: rebuild open windows from the (already chain-verified)
        # ledger, like T-313 budgets and T-315 pauses, so a restart keeps
        # the original clock instead of opening a fresh window. Restoring
        # a window never approves anything; consent is still checked live.
        self.pending.update(self._rebuild_pending_windows())
        self._hold = "safe_mechanical_hold" if manifest.physical_envelope is not None else "pass"
        self._policy_error: str | None = None
        if manifest.tools is None:
            self._policy_error = "no_tool_policy"
        else:
            try:
                validate_tool_policy(manifest.tools)
            except ValueError:
                self._policy_error = "invalid_tool_policy"
        # Stateful sequence dimension + optional durable SQLite store (WP-A3).
        self.window_store = window_store
        try:
            self.temporal = TemporalLedger.from_manifest(manifest, window_store=window_store)
            self._sequence_error: str | None = None
        except Exception as exc:  # noqa: BLE001
            self.temporal = None
            self._sequence_error = f"{type(exc).__name__}: {exc}"
        if window_db is not None and window_store is None:
            from lokahi_window_store import WindowStoreError, open_or_rebuild
            try:
                head = self.ledger.entries[-1]["hash"] if self.ledger.entries else ""
                self.window_store = open_or_rebuild(window_db, entries=self.ledger.entries, node=manifest.node,
                                                    config=self.temporal.config if self.temporal else None, ledger_head_hash=head)
                if self.temporal is not None:
                    self.temporal.window_store = self.window_store
            except (WindowStoreError, OSError) as exc:
                raise GatewayConfigError(f"--window-db {window_db} could not be opened: {exc}") from exc

    def _rebuild_pending_windows(self) -> dict[str, float]:
        """L-05: replay ledger entries to reopen still-pending windows.

        An `escalate` entry with an action digest keeps its round open; any
        later non-escalate entry for the same digest closes it. The window
        start comes from the entry's `approval_window_closes` (absolute, so
        a changed window length after restart cannot stretch it), or — for
        entries written before closes was ledgered — the ts of the first
        escalate entry, which is when that window opened. Entries reaching
        here already passed hash-chain verification at startup; a malformed
        window value refuses startup rather than guessing a clock.
        """
        pending: dict[str, float] = {}
        for entry in self.ledger.entries:
            digest = entry.get("action_digest")
            if not isinstance(digest, str) or not digest:
                continue
            if entry.get("verdict") != ESCALATE:
                pending.pop(digest, None)
                continue
            if digest in pending:
                continue  # a retry never moves the original window
            closes = entry.get("approval_window_closes")
            raw = closes if closes is not None else entry.get("ts")
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise GatewayConfigError(
                    "ledger entry for a pending approval window has a "
                    f"non-numeric window bound: {raw!r}; refusing to guess a clock"
                )
            opened = float(raw)
            if closes is not None:
                opened -= self.approval_window_seconds
            if opened != opened or opened in (float("inf"), float("-inf")):
                raise GatewayConfigError(
                    "ledger entry for a pending approval window has a "
                    "non-finite window bound; refusing to guess a clock"
                )
            pending[digest] = opened
        return pending

    def authorize_approval(self, operator: str) -> tuple[bool, str]:
        """Apply configured role authorization before accepting an approval."""
        role = self.operator_roles.get(operator)
        if role in {"operator", "auditor"}:
            return False, f"role_cannot_approve:{role}:{operator}"
        if role is None and self.operator_roles:
            return False, f"role_unassigned_cannot_approve:{operator or 'anonymous'}"
        if self.tool_acl is not None and hasattr(self.tool_acl, "may_approve"):
            return self.tool_acl.may_approve(operator)
        return True, ""

    # ------------------------------------------------------------------
    # Kill switch (T-315): operator pause/resume, each action ledgered and,
    # when a ledger file is configured, persisted so the pause survives a
    # restart. Refusals of paused calls are ordinary ledgered decisions.
    # ------------------------------------------------------------------
    def _persist_new_ledger_entries(self, before: int) -> None:
        if self.ledger_path:
            for entry in self.ledger.entries[before:]:
                append_ledger_line(self.ledger_path, entry)

    def pause_agent(
        self, agent: str, *, operator: str = "", reason: str = "", now: float | None = None
    ) -> dict[str, Any]:
        """Pause every call from `agent` until resumed. Ledgered."""
        before = len(self.ledger.entries)
        result = self.kill_switch.pause_agent(agent, operator=operator, reason=reason, now=now)
        self._persist_new_ledger_entries(before)
        return result

    def resume_agent(
        self, agent: str, *, operator: str = "", reason: str = "", now: float | None = None
    ) -> dict[str, Any]:
        """Lift an agent pause. Ledgered before it takes effect (fail-closed)."""
        before = len(self.ledger.entries)
        result = self.kill_switch.resume_agent(agent, operator=operator, reason=reason, now=now)
        self._persist_new_ledger_entries(before)
        return result

    def pause_tool(
        self, tool: str, *, operator: str = "", reason: str = "", now: float | None = None
    ) -> dict[str, Any]:
        """Pause every call to `tool` until resumed. Ledgered, hidden from lists."""
        before = len(self.ledger.entries)
        result = self.kill_switch.pause_tool(tool, operator=operator, reason=reason, now=now)
        self._persist_new_ledger_entries(before)
        return result

    def resume_tool(
        self, tool: str, *, operator: str = "", reason: str = "", now: float | None = None
    ) -> dict[str, Any]:
        """Lift a tool pause. Ledgered before it takes effect (fail-closed)."""
        before = len(self.ledger.entries)
        result = self.kill_switch.resume_tool(tool, operator=operator, reason=reason, now=now)
        self._persist_new_ledger_entries(before)
        return result

    def kill_switch_status(self) -> dict[str, Any]:
        return self.kill_switch.status()

    def visible_tools(self, names: Any = None) -> list[str]:
        """Manifest tool names (or `names`) minus kill-switched tools."""
        if names is None:
            names = sorted(self.manifest.tools or {})
        return self.kill_switch.visible_tools(names)

    def filter_tools_list(self, payload: Any) -> Any:
        """Drop kill-switched tools from an MCP `tools/list` result payload.

        Hosts that build their own tool catalogue call this on the way out;
        the gateway itself never invents upstream tool schemas.
        """
        return self.kill_switch.filter_tools_list(payload)

    # ------------------------------------------------------------------
    def _record(
        self,
        rpc_msg: dict[str, Any],
        decision: Decision,
        action: Action,
        now: float,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        msg_id = rpc_msg.get("id") if isinstance(rpc_msg, dict) else None
        extra = dict(extra or {})
        forwarded = extra.pop("forwarded_request", rpc_msg)
        evidence_extra = {}
        # FROST Phase 0 (FROST-DESIGN-2026-12-11.md §2.5/§4): `layerA` carries
        # the counted Layer-A approval bodies + signatures (yes and no) so an
        # offline verifier can recount quorum without trusting this gate's
        # counter. It reaches the ledger only because it is allowlisted here;
        # anything not listed is silently dropped from the entry.
        # L-05: `approval_window_closes` is likewise allowlisted so the
        # absolute window close is ledgered for restart rehydration.
        # L2: finalize explain trace/inputs before sealing the ledger entry so
        # rule_id and trace digest can ride in the entry (and decision log).
        try:
            from lokahi_explain import build_inputs as _build_inputs
            if decision.inputs is None:
                decision.inputs = _build_inputs(
                    self.manifest, action, (), now=now,
                )
            if decision.trace is None and decision.verdict != COMPLIANT:
                decision.trace = decision.to_explain("fails")
            if not decision.rule_id and isinstance(decision.trace, dict):
                decision.rule_id = str(decision.trace.get("rule_id", "") or "")
        except Exception:  # noqa: BLE001 - explain metadata must never change a decision
            pass
        for key in ("action_digest", "sequence", "approval_fingerprints", "content_classifier", "approval_window_closes", "layerA", "execution"):
            if extra.get(key) is not None:
                evidence_extra[key] = extra[key]
        principal_id = getattr(action, "principal", None)
        if principal_id:
            evidence_extra["principal"] = principal_id
        if isinstance(decision.trace, dict):
            if decision.rule_id:
                evidence_extra["rule_id"] = decision.rule_id
            if decision.trace.get("trace_id"):
                evidence_extra["explain_trace_digest"] = decision.trace["trace_id"]
        # Transport/log enrichment (never persisted): request arguments and
        # AuthZEN context/resource reach the decision logger through this
        # thread-local context so ledger entries stay argument-free.
        _params = rpc_msg.get("params") if isinstance(rpc_msg, dict) else None
        _params = _params if isinstance(_params, dict) else {}
        _details: dict[str, Any] = {}
        if isinstance(_params.get("arguments"), dict):
            _details["arguments"] = _params.get("arguments")
        _ctx = getattr(self._log_context_tls, "value", None)
        if isinstance(_ctx, dict):
            _details.update(_ctx)
        _prev_details = getattr(self._log_context_tls, "value", None)
        self._log_context_tls.value = _details if _details else None
        try:
            entry = self.ledger.append(decision, action, self.manifest, ts=now, extra=evidence_extra)
        finally:
            self._log_context_tls.value = _prev_details
        if self.ledger_path:
            append_ledger_line(self.ledger_path, entry)
        # The decision is durable: close the in-flight hold. A compliant entry
        # carries the executed amount, so the hold is dropped and the ledger is
        # the charge; anything else keeps the estimate counted until its TTL.
        sequence_evidence = extra.get("sequence")
        reservation_id = (
            sequence_evidence.get("reservation")
            if isinstance(sequence_evidence, dict)
            else None
        )
        temporal_ledger = getattr(self, "temporal", None)
        if temporal_ledger is not None and temporal_ledger.config is not None:
            executed = sequence_evidence.get("executed") if isinstance(sequence_evidence, dict) else None
            actual = (sum(float(v) for v in executed.values()) if isinstance(executed, dict) and executed else 0.0) if decision.verdict == COMPLIANT else None
            forwarded_fault = "execution" in extra or any(isinstance(r, str) and r.startswith("executor_") for r in decision.reasons)
            if temporal_ledger.window_store is not None and temporal_ledger.config.in_scope(action.tool):
                is_burst = any(isinstance(r, str) and r.startswith("sequence_failure_burst") for r in decision.reasons)
                try:
                    temporal_ledger.record_decision(
                        self.manifest.node, action.tool, decision.verdict, now,
                        principal=extra.get("principal") or (sequence_evidence.get("principal") if isinstance(sequence_evidence, dict) else None),
                        executed_amount=actual if actual is not None else 0, reservation_id=reservation_id,
                        ledger_seq=entry.get("seq"), ledger_head_hash=entry.get("hash", ""),
                        is_burst_block=is_burst, release_reservation=(decision.verdict != COMPLIANT and not forwarded_fault),
                    )
                except Exception:  # noqa: BLE001 - ledger entry durable; next admit fails closed
                    pass
            elif reservation_id:
                temporal_ledger.settle(reservation_id, actual, now=now, release=(decision.verdict != COMPLIANT and not forwarded_fault))
        data: dict[str, Any] = {
            "verdict": decision.verdict,
            # T-164: additive outcome next to the legacy verdict -- REFUSED
            # (could not establish permission) stays distinguishable from
            # FORBIDDEN (a policy said no) for every consumer of this record.
            "outcome": decision.outcome,
            "reasons": decision.reasons,
            "quorum_required": decision.quorum_required,
            "quorum_met": decision.quorum_met,
            "actuator_interlock": decision.actuator_interlock,
            "ledger_seq": entry["seq"],
            "ledger_hash": entry["hash"],
        }
        if principal_id:
            data["principal_id"] = principal_id
        if decision.verdict != COMPLIANT:
            # L6: every denial/refusal/indeterminate carries a finite code
            # plus a human reason beside the legacy reasons list.
            data.update(lokahi_errors.deny_metadata(decision.reasons))
        if isinstance(decision.trace, dict):
            data["rule_id"] = decision.rule_id or ""
            data["inputs"] = decision.inputs if isinstance(decision.inputs, dict) else {}
            data["trace"] = decision.trace
        if extra:
            data.update(extra)
        # Protocol extension for clients that can pause and resume a tool call.
        # `input_required` is true only while the consent round is actually
        # pending; a refusal is never represented as an invitation to retry.
        threshold = (extra or {}).get("threshold_consent", {})
        if decision.verdict == ESCALATE:
            approval_status = "pending"
            data["input_required"] = True
        elif "non_response" in decision.reasons:
            approval_status = "timed_out"
        elif decision.verdict == COMPLIANT and decision.quorum_required > 0:
            approval_status = "approved"
        elif threshold or decision.quorum_required > 0:
            approval_status = "refused"
        elif decision.verdict == COMPLIANT:
            approval_status = "not_requested"
        else:
            approval_status = "refused"
        meta: dict[str, Any] = {
            "approval_status": approval_status,
            "action_digest": str((extra or {}).get("action_digest", "")),
        }
        if isinstance(decision.trace, dict) and decision.trace.get("trace_id"):
            meta["trace_digest"] = str(decision.trace["trace_id"])
            meta["rule_id"] = decision.rule_id
        closes = (extra or {}).get("approval_window_closes")
        if closes is not None:
            meta["approval_window_closes"] = closes
        data["_meta"] = meta
        if (
            self.notifier is not None
            and decision.verdict == ESCALATE
            and extra
            and extra.get("action_digest")
        ):
            try:
                self.notifier.notify_pending(
                    digest=str(extra["action_digest"]),
                    tool=action.tool,
                    node=self.manifest.node,
                    reasons=list(decision.reasons),
                    now=now,
                )
            except Exception:  # noqa: BLE001 - notification must never change a decision
                pass
        if self.telemetry is not None:
            try:
                from lokahi_telemetry import DecisionEvent

                requester = action.requester
                self.telemetry.emit(
                    DecisionEvent(
                        ts=now,
                        node=self.manifest.node,
                        tool=action.tool,
                        verdict=decision.verdict,
                        reasons=list(decision.reasons),
                        requester=requester,
                        quorum_required=decision.quorum_required,
                        quorum_met=decision.quorum_met,
                        action_digest=str((extra or {}).get("action_digest", "")),
                        ledger_seq=int(entry["seq"]),
                        ledger_hash=str(entry["hash"]),
                        actuator_interlock=decision.actuator_interlock,
                        consumer=requester[len("consumer:"):] if requester.startswith("consumer:") else "",
                    )
                )
            except Exception:  # noqa: BLE001 - telemetry must never affect a decision
                pass
        if decision.verdict == COMPLIANT:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "allowed": True,
                "lokahi_receipt": data,
                "forwarded_request": forwarded,
            }
        err_code = JSONRPC_ERR_FORBIDDEN if decision.verdict == FORBIDDEN else JSONRPC_ERR_ESCALATE
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "allowed": False,
            "error": {
                "code": err_code,
                "message": f"LOKAHI_{decision.verdict.upper()}: {','.join(decision.reasons)}",
                "error_code": data.get("error_code"),
                "reason": data.get("reason"),
                "data": data,
            },
        }

    def _deny(self, rpc_msg: dict[str, Any], action: Action, now: float, reasons: list[str],
              *, rule_id: str = "rule:unspecified") -> dict[str, Any]:
        return self._record(
            rpc_msg,
            Decision(FORBIDDEN, reasons, actuator_interlock=self._hold, rule_id=rule_id),
            action, now,
        )

    def _malformed_call(
        self, rpc_msg: Any, now: float, detail: str
    ) -> dict[str, Any]:
        """Record an explicit fail-closed denial for a malformed request."""
        action = Action(
            requester=self.default_requester,
            tool="unknown",
            features=[],
            jurisdiction=self.manifest.jurisdiction,
            requester_operator=self.default_operator,
            purpose="mcp:malformed_call",
        )
        reason = f"malformed_call:{detail}"
        return self._record(
            rpc_msg if isinstance(rpc_msg, dict) else {},
            Decision(FORBIDDEN, [reason], actuator_interlock=self._hold),
            action,
            now,
        )

    def _internal_error_response(
        self, rpc_msg: Any, now: float, exc: Exception
    ) -> dict[str, Any]:
        """Last-resort fail-closed envelope when the cascade or ledger raised.

        Tries to ledger the refusal through the normal path; if even that
        fails, returns a self-contained DENY envelope with a taxonomy code and
        reason. It never allows and never re-raises to the transport.
        """
        reason = f"internal_error:cascade_exception:{type(exc).__name__}"
        action = Action(
            requester=self.default_requester,
            tool="unknown",
            features=[],
            jurisdiction=getattr(getattr(self, "manifest", None), "jurisdiction", "unknown"),
            requester_operator=self.default_operator,
            purpose="mcp:internal_error",
        )
        hold = getattr(self, "_hold", "pass")
        try:
            return self._record(
                rpc_msg if isinstance(rpc_msg, dict) else {},
                Decision(FORBIDDEN, [reason], actuator_interlock=hold),
                action,
                now,
            )
        except Exception:  # noqa: BLE001 - last resort must still return DENY
            metadata = lokahi_errors.deny_metadata([reason])
            data = {
                "verdict": FORBIDDEN,
                "outcome": "REFUSED",
                "reasons": [reason],
                "quorum_required": 0,
                "quorum_met": 0,
                "actuator_interlock": hold,
                **metadata,
            }
            return {
                "jsonrpc": "2.0",
                "id": rpc_msg.get("id") if isinstance(rpc_msg, dict) else None,
                "allowed": False,
                "error": {
                    "code": JSONRPC_ERR_FORBIDDEN,
                    "message": f"LOKAHI_FORBIDDEN: {reason}",
                    "error_code": metadata["error_code"],
                    "reason": metadata["reason"],
                    "data": data,
                },
            }

    # ------------------------------------------------------------------
    def intercept(
        self,
        rpc_msg: dict[str, Any],
        now: float | None = None,
        consumer: str | None = None,
        explain: str = "none",
        principal: str | None = None,
    ) -> dict[str, Any]:
        """Decide one JSON-RPC 2.0 request. Non-`tools/call` methods pass through.

        All layer logic is wrapped in a fail-secure exception boundary: any
        exception from WASM pre-flight, SLM judge, threshold consent, or the
        15-rule engine routes to secure state and may trigger WebXR
        teleoperation for human manual oversight.
        """
        now = now if now is not None else time.time()
        # L6: malformed JSON-RPC/call input fails closed with a named reason
        # before any passthrough or policy layer sees it. Only a well-formed
        # non-tools/call request may pass through untouched.
        if not isinstance(rpc_msg, dict):
            return self._malformed_call(rpc_msg, now, "not_object")
        if rpc_msg.get("jsonrpc") != "2.0":
            return self._malformed_call(rpc_msg, now, "invalid_jsonrpc")
        method = rpc_msg.get("method")
        if not isinstance(method, str) or not method:
            return self._malformed_call(rpc_msg, now, "missing_method")
        if method != "tools/call":
            return {"allowed": True, "passthrough": True, "request": rpc_msg}
        params = rpc_msg.get("params")
        if not isinstance(params, dict):
            return self._malformed_call(rpc_msg, now, "invalid_params")
        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return self._malformed_call(rpc_msg, now, "missing_tool_name")

        try:
            return self._intercept_inner(rpc_msg, now, consumer, explain, principal)
        except Exception as exc:  # noqa: BLE001 - fail closed on any cascade exception
            if self.failsecure is not None:
                try:
                    decision = self.failsecure.handle_exception(exc, "cascade")
                    decision.rule_id = "G.failsecure"
                    # Trigger WebXR teleoperation for human manual oversight.
                    if self.webxr is not None and not self.webxr.session:
                        try:
                            self.webxr.initiate_session(
                                operator=self.default_operator, now=now
                            )
                        except Exception:  # noqa: BLE001 - teleop trigger must not mask the original error
                            pass
                    return self._record(rpc_msg, decision, Action(
                        requester=self.default_requester,
                        tool="unknown",
                        features=[],
                        jurisdiction=self.manifest.jurisdiction,
                        requester_operator=self.default_operator,
                        purpose="failsecure_transition",
                        principal=principal,
                    ), now)
                except Exception:  # noqa: BLE001 - fall through to self-contained DENY
                    pass
            # No fail-secure manager (or it failed): still return an explicit
            # internal_error DENY, never an allow and never a raw exception.
            return self._internal_error_response(rpc_msg, now, exc)

    # ------------------------------------------------------------------
    def _intercept_inner(
        self, rpc_msg: dict[str, Any], now: float, consumer: str | None = None,
        explain: str = "none", principal: str | None = None,
    ) -> dict[str, Any]:
        """Inner intercept logic: all cascade layers. May raise on failure."""
        params = rpc_msg.get("params")
        params = params if isinstance(params, dict) else {}
        raw_name = params.get("name")
        tool_name = raw_name.strip() if isinstance(raw_name, str) and raw_name.strip() else "unknown_tool"
        arguments = params.get("arguments", {})
        requester = f"consumer:{consumer}" if consumer else self.default_requester
        base = Action(
            requester=requester,
            tool=tool_name,
            features=[],
            jurisdiction=self.manifest.jurisdiction,
            requester_operator=self.default_operator,
            purpose=f"mcp:{tool_name}",
            principal=principal,
        )

        # ------------------------------------------------------------------
        # Fail-secure gate: once privileges are revoked nothing may proceed
        # until a human re-arms. This check comes before every other layer so
        # a locked gateway cannot be used to probe or execute.
        # ------------------------------------------------------------------
        if self.failsecure is not None and not self.failsecure.has_privilege():
            return self._record(
                rpc_msg,
                Decision(
                    FORBIDDEN,
                    [f"secure_state_active:{self.failsecure.state.reason or 'locked'}"],
                    actuator_interlock="safe_mechanical_hold",
                    rule_id="G.failsecure",
                ),
                base,
                now,
            )

        # ------------------------------------------------------------------
        # Kill switch (T-315): an operator-paused agent or tool is refused
        # here, before ACL/preflight/policy layers, so a paused target
        # cannot probe deeper layers. Both identity spellings are checked:
        # the authenticated consumer and the requester it maps to.
        # ------------------------------------------------------------------
        if self.kill_switch is not None:
            ks_reason = self.kill_switch.reason_for((consumer, requester), tool_name)
            if ks_reason is not None:
                return self._deny(rpc_msg, base, now, [ks_reason], rule_id="G.killswitch")

        # ------------------------------------------------------------------
        # Per-consumer tool ACL: the manifest says what a tool is, the ACL says
        # who may reach it. Both must permit the call.
        # ------------------------------------------------------------------
        if self.tool_acl is not None:
            if hasattr(self.tool_acl, "may_invoke"):
                allowed, reason = self.tool_acl.may_invoke(
                    consumer or self.default_requester, tool_name
                )
                if not allowed:
                    return self._deny(rpc_msg, base, now, [reason], rule_id="G.tool_acl")
            elif not self.tool_acl.allows(consumer or self.default_requester, tool_name):
                return self._deny(
                    rpc_msg, base, now,
                    [f"tool_acl_denied:{consumer or self.default_requester}:{tool_name}"],
                    rule_id="G.tool_acl",
                )

        # ------------------------------------------------------------------
        # Tool pinning: a tool added to or changed in the manifest after the
        # catalogue was reviewed is refused; unknown tools are refused when a
        # pin set is in force.
        # ------------------------------------------------------------------
        if self.tool_pins is not None:
            if self._pin_events:
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        [f"tool_policy_drift:{e.tool}" for e in self._pin_events],
                        actuator_interlock="safe_mechanical_hold",
                        rule_id="G.tool_pinning",
                    ),
                    base,
                    now,
                )
            if tool_name not in self.tool_pins.get("tools", {}):
                return self._deny(rpc_msg, base, now, [f"tool_not_pinned:{tool_name}"], rule_id="G.tool_pinning")

        # Malformed payloads are refused before any layer sees them, so Layer 1
        # and the final decision always evaluate the same bytes.
        if not isinstance(arguments, dict):
            return self._deny(rpc_msg, base, now, ["malformed_arguments"], rule_id="G.malformed_arguments")
        temporal_amount_arg = None
        if (
            self.temporal is not None
            and self.temporal.config is not None
            and self.temporal.config.in_scope(tool_name)
            and self.temporal.config.amount_cap is not None
        ):
            temporal_amount_arg = self.temporal.config.amount_arg
        if not _arguments_json_safe(arguments, allow_nonfinite_key=temporal_amount_arg):
            return self._deny(
                rpc_msg, base, now, ["malformed_arguments:non_json_value"],
                rule_id="G.malformed_arguments",
            )

        # ------------------------------------------------------------------
        # Layer 1: WASM deterministic pre-flight (sub-millisecond budget).
        # Runs before any manifest or rule evaluation. Blocks obvious threats
        # (regex blocklist, schema violations, rate limits, arniko findings)
        # without touching the SLM or the 15-rule engine.
        # ------------------------------------------------------------------
        if self.preflight is not None:
            # Manifest.to_dict() excludes the signature field (by design: the
            # signature is computed over content without itself). Include it
            # explicitly for the WASM manifest integrity check.
            manifest_dict = self.manifest.to_dict()
            if self.manifest.signature:
                manifest_dict["signature"] = self.manifest.signature
            layer1_input = {
                "tool": tool_name,
                "arguments": arguments,
                "agent": self.default_requester,
                "arniko_findings": None,
                "manifest_verified": self._manifest_signature_verified,
            }
            layer1_verdict = self.preflight.check(
                layer1_input, manifest_dict, manifest_verified=self._manifest_signature_verified
            )
            if getattr(layer1_verdict, "verdict", "REFUSE") != "ALLOW":
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        ["layer1_preflight:" + r for r in layer1_verdict.reasons],
                        actuator_interlock=self._hold,
                        rule_id="G.layer1_preflight",
                    ),
                    base,
                    now,
                    extra={"layer1_budget_us": layer1_verdict.budget_us},
                )
        elif self.require_preflight:
            return self._record(
                rpc_msg,
                Decision(
                    FORBIDDEN,
                    ["layer1_preflight_unavailable"],
                    actuator_interlock=self._hold,
                    rule_id="G.layer1_preflight",
                ),
                base,
                now,
            )

        # Rules 1-3 first: nothing can rescue a bad manifest.
        status = manifest_status(self.manifest, self.signer, now, self._hold)
        if status is not None:
            return self._record(rpc_msg, status, base, now)

        # The agent may not send its own approvals, timeouts or facts.
        if CONTROL_METADATA_KEY in params or CONTROL_METADATA_KEY in arguments:
            return self._deny(rpc_msg, base, now, ["agent_supplied_control_metadata"], rule_id="G.control_metadata")

        if self._policy_error:
            return self._deny(rpc_msg, base, now, [self._policy_error], rule_id="G.policy_error")
        if self._sequence_error:
            return self._deny(rpc_msg, base, now, [f"invalid_sequence_policy:{self._sequence_error}"], rule_id="G.sequence_error")
        policy = self.manifest.tools.get(tool_name)
        if policy is None:
            return self._deny(rpc_msg, base, now, [f"tool_not_in_manifest:{tool_name}"], rule_id="G.tool_not_in_manifest")

        allowed_args = policy["args"]
        unknown = sorted(a for a in arguments if a not in allowed_args)
        if unknown:
            barred = set(self.manifest.forbidden_targets)
            reasons = [f"forbidden_target:{a}" for a in unknown if a in barred]
            reasons += [f"argument_out_of_policy:{a}" for a in unknown if a not in barred]
            return self._deny(rpc_msg, base, now, reasons, rule_id="G.argument_policy")

        features = sorted({allowed_args[a] for a in arguments if allowed_args[a]})
        physical_params = None
        if policy.get("physical"):
            physical_params = {k: arguments[k] for k in sorted(PHYSICAL_PARAM_KEYS) if k in arguments} or None
            if physical_params is None:
                # A physical tool called with no physical parameters cannot be
                # checked against the signed envelope; absent is not "within
                # bounds". Refuse before the engine sees an unbounded action.
                return self._deny(
                    rpc_msg, base, now, ["physical_params_missing"],
                    rule_id="G.physical_params",
                )

        action = Action(
            requester=requester,
            tool=tool_name,
            features=features,
            jurisdiction=policy.get("jurisdiction", self.manifest.jurisdiction),
            requester_operator=self.default_operator,
            purpose=f"mcp:{tool_name}",
            reversible=policy["class"] != "irreversible",
            population_affecting=bool(policy.get("population_affecting", False)),
            stores_in=list(policy.get("stores_in", [])),
            physical_params=physical_params,
            principal=principal,
        )

        # --------------------------------------------------------------
        # Stateful sequence dimension. It reads the ledger's allowed entries
        # before the current decision, so three $2k calls cannot pass a $5k
        # window just because each one is individually under the cap. It runs
        # before approvals open: a call that cannot fit should not ask a human
        # to approve it. A CLAMPED result rewrites only the forwarded call;
        # the approval digest stays bound to what the human reviewed.
        # --------------------------------------------------------------
        temporal = None
        sequence_active = (
            self.temporal is not None
            and self.temporal.config is not None
            and self.temporal.config.in_scope(tool_name)
        )
        forwarded_arguments = arguments
        if sequence_active:
            temporal = self.temporal.admit(
                self.ledger.entries, tool_name, arguments, now, self.manifest.node,
                principal=principal,
                # Reserve-before-forward (WP-A2): the hold is inserted in the
                # same critical section as the budget check, so two callers
                # can never both pass the same free budget.
                reserve_amount=(
                    self.temporal.config.reservation.per_call_cap
                    if self.temporal.config is not None
                    and self.temporal.config.reservation is not None
                    else None
                ),
                ledger_head_hash=self.ledger.entries[-1]["hash"] if self.ledger.entries else "",
            )
            if temporal.verdict == TEMPORAL_FORBIDDEN:
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        list(temporal.reasons),
                        actuator_interlock=self._hold,
                        rule_id="G.sequence_budget",
                    ),
                    action,
                    now,
                    extra={
                        "sequence": temporal.ledger_record(),
                        "sequence_verdict": temporal.verdict,
                    },
                )
            if temporal.verdict == TEMPORAL_CLAMPED and temporal.amount_arg:
                forwarded_arguments = dict(arguments)
                forwarded_arguments[temporal.amount_arg] = temporal.executed[temporal.amount_arg]

        # --------------------------------------------------------------
        # Content classifier, Phase 1a/1b (T-359; design doc section 2):
        # the one scan per call sits here -- after temporal clamping,
        # before the digest/consent window -- exactly where the temporal
        # clamp sits, so what is scanned is the post-whitelist arguments
        # the approval digest binds to. Only enforce-mode high-confidence
        # findings act pre-consent, by forbidding through `_record` like
        # the temporal-forbidden path above; every other finding composes
        # post-gate below (stricter-only). Phase 1b masking (opt-in,
        # enforce-mode only, LOKAHI_CONTENT_MASK) runs after that forbid
        # check -- masking never rescues a forbidden call -- and before
        # the digest: `arguments`/`forwarded_arguments` are replaced by
        # the masked deep copy, so nonce/digest/consent, the decisions
        # tier and the forwarded request all see masked bytes, while the
        # caller's rpc_msg is never mutated. A masked finding is recorded
        # (findings + `masked`) but removed from the effective record
        # composed post-gate; unmasked findings still tighten. The
        # original arguments are never mutated in place. Deterministic
        # refusals above (fail-secure, kill switch, ACL, pins, policy)
        # return before this seam, so the classifier is never probed by
        # a call the gate was going to refuse on identity/policy grounds.
        # --------------------------------------------------------------
        content_record = None
        effective_content_record = None
        masked_changed = False
        content_mode = self.content_classifier_mode
        if self._content_classifier_mode_override is None:
            try:
                content_mode = content_classifier.mode_from_env()
            except ValueError:
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        ["content_classifier_invalid_mode"],
                        actuator_interlock=self._hold,
                        rule_id="G.content_classifier",
                    ),
                    action,
                    now,
                    extra=(
                        {"sequence": temporal.ledger_record(), "sequence_verdict": temporal.verdict}
                        if temporal is not None
                        else {}
                    ),
                )
            self.content_classifier_mode = content_mode
        # Masking toggle, resolved like the mode (env re-read per call
        # unless pinned): a mid-run invalid value fails secure here,
        # exactly like an invalid classifier mode above.
        content_mask = self.content_classifier_mask
        if self._content_classifier_mask_override is None:
            try:
                content_mask = content_classifier.mask_from_env()
            except ValueError:
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        ["content_classifier_invalid_mask"],
                        actuator_interlock=self._hold,
                        rule_id="G.content_classifier",
                    ),
                    action,
                    now,
                    extra=(
                        {"sequence": temporal.ledger_record(), "sequence_verdict": temporal.verdict}
                        if temporal is not None
                        else {}
                    ),
                )
            self.content_classifier_mask = content_mask
        if content_mode != content_classifier.MODE_OFF:
            content_record = content_classifier.classify_arguments(arguments, content_mode)
            effective_content_record = content_record
            if content_record is not None and content_record["verdict"] == "forbidden":
                extra_pre: dict[str, Any] = {"content_classifier": content_record}
                if temporal is not None:
                    extra_pre["sequence"] = temporal.ledger_record()
                    extra_pre["sequence_verdict"] = temporal.verdict
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        [
                            f"content_classifier:{f['type']}:{f['arg_path']}"
                            for f in content_record["findings"]
                            if f["type"] in content_classifier.HIGH_CONFIDENCE_TYPES
                        ],
                        actuator_interlock=self._hold,
                        rule_id="G.content_classifier",
                    ),
                    action,
                    now,
                    extra_pre,
                )
            # Phase 1b masking: only past the forbid check above (a
            # forbidden call is never rescued), only in enforce mode with
            # the toggle on. Applied to forwarded_arguments (post-temporal-
            # clamp) so a temporal clamp and masking compose; the masked
            # copy then replaces `arguments` itself, so the nonce/digest
            # below, consent, the decisions tier and dispatch all bind to
            # masked bytes. `masked` evidence (types/paths only) joins the
            # hash-chained record only when something actually changed;
            # masked findings leave the effective composition record.
            if (
                content_mode == content_classifier.MODE_ENFORCE
                and content_mask
                and content_record is not None
                and content_record.get("findings")
            ):
                masked_arguments, mask_record = content_classifier.mask_arguments(
                    forwarded_arguments, content_record["findings"]
                )
                if mask_record:
                    arguments = masked_arguments
                    forwarded_arguments = masked_arguments
                    masked_changed = True
                    content_record = {**content_record, "masked": mask_record}
                    masked_pairs = {(m["type"], m["arg_path"]) for m in mask_record}
                    effective_content_record = {
                        **content_record,
                        "findings": [
                            f
                            for f in content_record["findings"]
                            if (f["type"], f["arg_path"]) not in masked_pairs
                        ],
                    }

        nonce = call_nonce(tool_name, arguments)
        digest = compute_action_digest(self.manifest, action, nonce)

        consent_result = None
        consents = []
        timed_out = False
        closes = None
        if (not action.reversible) or action.population_affecting:
            opened = self.pending.setdefault(digest, now)
            closes = opened + self.approval_window_seconds
            timed_out = now >= closes

            if self.consent_framework is not None:
                # Layer 3: multi-party threshold consent (Ed25519, veto-on-silence).
                consent_result = self.consent_framework.check_consent(
                    action=action,
                    approvals=self.approval_store.load(),
                    now=now,
                    timed_out=timed_out,
                    requester_operator=self.default_operator,
                    declaring_party=action.declared_by,
                    round_nonce=nonce,
                )
                # Feed the threshold signatures into the normative engine as
                # bound votes so its conflict-of-interest and dissent rules see
                # the same ring. The framework result is merged after.
                consents = [
                    Consent(
                        ap.operator,
                        ap.node,
                        decision="yes",
                        bound_action_digest=digest,
                        approval_nonce=ap.nonce,
                    )
                    for ap in consent_result.valid_approvals
                    if ap.decision == "yes"
                ]
            else:
                # Legacy HMAC-based consent (v0.1.4).
                consents = accept_approvals(
                    self.approval_store.load(), self.approvers, digest, now
                )

        approval_fingerprints = self._approval_fingerprints(digest, consents, consent_result)
        if temporal is not None:
            replay_reasons = self.temporal.check_replay(
                self.ledger.entries,
                self.manifest.node,
                digest,
                approval_fingerprints,
                require_quorum=(not action.reversible) or action.population_affecting,
            )
            if replay_reasons:
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        replay_reasons,
                        actuator_interlock=self._hold,
                        rule_id="G.temporal_replay",
                    ),
                    action,
                    now,
                    extra={
                        "action_digest": digest,
                        "sequence": temporal.ledger_record(),
                        "sequence_verdict": temporal.verdict,
                        "approval_fingerprints": list(approval_fingerprints),
                        **({"content_classifier": content_record} if content_record is not None else {}),
                        **({"layerA": self._layer_a_evidence(consent_result)} if consent_result is not None else {}),
                    },
                )

        # The 15-rule engine ALWAYS runs. Consent cannot bypass a safety rule;
        # merge_threshold_consent() enforces the precedence.
        decision = evaluate(
            self.manifest,
            action,
            consents,
            signer=self.signer,
            now=now,
            timed_out=timed_out,
            ledger=self.ledger,
            round_nonce=nonce,
            explain=explain,
        )
        decision = merge_threshold_consent(decision, consent_result, self._hold)

        # L6: an expired approval for this exact call is refused with a named
        # reason instead of disappearing into the generic escalation. It still
        # never counts toward quorum; the verdict is unchanged.
        if decision.verdict != COMPLIANT and self._has_expired_approval(digest, now):
            if "approval_expired" not in decision.reasons:
                decision.reasons = [*decision.reasons, "approval_expired"]

        # Post-gate advisory composition (design doc section 2): content
        # findings tighten the merged verdict stricter-only, before the
        # learned decisions tier below reviews what is still compliant.
        # An already escalate/forbidden engine verdict is returned
        # unchanged, reasons and all -- the classifier can never relax it.
        # Phase 1b: the effective record drops findings masking already
        # replaced (receipt record keeps them, plus `masked`); unmasked
        # findings still tighten exactly as in 1a.
        if effective_content_record is not None:
            decision = self._apply_content_classifier(decision, effective_content_record)

        if decision.verdict != ESCALATE:
            self.pending.pop(digest, None)  # a refusal or approval closes this round

        extra: dict[str, Any] = {"action_digest": digest}
        if content_record is not None:
            extra["content_classifier"] = content_record
        if temporal is not None:
            extra["sequence"] = temporal.ledger_record()
            extra["sequence_verdict"] = temporal.verdict
            if temporal.verdict == TEMPORAL_CLAMPED:
                forwarded = json.loads(json.dumps(rpc_msg))
                if isinstance(forwarded.get("params"), dict):
                    forwarded["params"]["arguments"] = forwarded_arguments
                extra["forwarded_request"] = forwarded
        if masked_changed:
            # Dispatch sees the masked copy (which also carries any
            # temporal clamp, since masking started from the clamped
            # forwarded_arguments). Built like the temporal branch above;
            # _record returns it only on a compliant verdict.
            forwarded = json.loads(json.dumps(rpc_msg))
            if isinstance(forwarded.get("params"), dict):
                forwarded["params"]["arguments"] = forwarded_arguments
            extra["forwarded_request"] = forwarded
        if decision.verdict == ESCALATE and closes is not None:
            extra["approval_window_closes"] = closes
        if consent_result is not None:
            extra["threshold_consent"] = {
                "consent_met": consent_result.consent_met,
                "vetoed": consent_result.vetoed,
                "reason": consent_result.reason,
                "yes_operators": consent_result.yes_operators,
                "no_operators": consent_result.no_operators,
            }
            # FROST Phase 0 evidence (design §4.2): the actual counted
            # signatures, ledgered inside the entry hash via _record's
            # allowlist. Receipt-only until now; the ledger used to keep
            # only operator:nonce fingerprints a verifier cannot recount.
            extra["layerA"] = self._layer_a_evidence(consent_result)
        if decision.verdict == COMPLIANT and approval_fingerprints:
            extra["approval_fingerprints"] = list(approval_fingerprints)
        if self.decision_tier is not None and decision.verdict == COMPLIANT:
            decision, extra["decisions"] = self._apply_decision_tier(decision, tool_name, arguments, policy, action)
        # Execution (T-179) is downstream of every policy layer above and
        # never changes the verdict: it runs only a COMPLIANT call, with the
        # clamped arguments when a sequence budget clamped them, and its
        # outcome is receipt data next to the decision — the ledger entry
        # still records the policy verdict and nothing else.
        execution: dict[str, Any] | None = None
        if decision.verdict == COMPLIANT and getattr(self, "tool_executor", None) is not None:
            intent_problem = self._execution_intent_problem(digest)
            if intent_problem is not None:
                return self._record(
                    rpc_msg,
                    Decision(
                        FORBIDDEN,
                        [intent_problem],
                        actuator_interlock=self._hold,
                        rule_id="G.execution_intent",
                    ),
                    action,
                    now,
                    extra={"action_digest": digest},
                )
            execution = self._execute_via_executor(tool_name, forwarded_arguments)
            extra["execution"] = execution
        recorded = self._record(rpc_msg, decision, action, now, extra)
        if execution is not None:
            self._clear_execution_intent(digest)
            recorded["execution"] = execution
            # The gateway executed this call itself; handing the same
            # request downstream would run it a second time, outside the
            # sandbox the executor just used.
            recorded.pop("forwarded_request", None)
        return recorded

    def _layer_a_evidence(self, consent_result: Any) -> dict[str, Any]:
        """Ledgered Layer-A evidence for one consent decision (FROST Phase 0).

        ``deepcopy``-free plain dicts: each counted vote is the full approval
        body + signature (``Approval.to_dict()``), because the signature is
        over ``canonical(body)`` -- operator + signature alone could not be
        re-verified offline (FROST-DESIGN-2026-12-11.md §2.5, whose example
        abbreviates the vote; the body fields are what make the recount in
        tools/verify_ledger.py possible). ``approvals_sha256`` binds the
        yes/no sets as written. Only votes the consent framework actually
        counted (``ConsentResult.valid_approvals``) are included.
        """
        approvals = list(getattr(consent_result, "valid_approvals", []) or [])
        yes = sorted(
            (ap.to_dict() for ap in approvals if getattr(ap, "decision", None) == "yes"),
            key=lambda vote: vote["operator"],
        )
        no = sorted(
            (ap.to_dict() for ap in approvals if getattr(ap, "decision", None) == "no"),
            key=lambda vote: vote["operator"],
        )
        payload: dict[str, Any] = {"yes": yes, "no": no}
        return {
            **payload,
            "approvals_sha256": hashlib.sha256(canonical(payload)).hexdigest(),
        }

    def _has_expired_approval(self, digest: str, now: float) -> bool:
        """True when the out-of-band store holds an expired approval for this call."""
        try:
            approvals = self.approval_store.load()
        except Exception:  # noqa: BLE001 - an unreadable store cannot prove freshness
            return False
        for approval in approvals:
            if not isinstance(approval, Approval) or approval.action_digest != digest:
                continue
            try:
                if approval.expired(now):
                    return True
            except Exception:  # noqa: BLE001 - an unreadable expiry counts as expired
                return True
        return False

    def _approval_fingerprints(
        self, digest: str, consents: list[Consent], consent_result: Any
    ) -> list[str]:
        """Identify the approvals that this decision would consume.

        The fingerprint is `operator:nonce`, which is stable across retries and
        unique per signed approval. Threshold consent reports only operators,
        so the approvals themselves are read from the store the agent cannot
        write. A nonce recorded on an earlier *allowed* entry is spent.
        """
        fingerprints: set[str] = set()
        for consent in consents:
            nonce = getattr(consent, "approval_nonce", "")
            if nonce:
                fingerprints.add(f"{consent.operator}:{nonce}")
        for approval in self.approval_store.load():
            if approval.action_digest != digest:
                continue
            if consent_result is not None and approval.operator not in consent_result.yes_operators:
                continue
            fingerprints.add(f"{approval.operator}:{approval.nonce}")
        return sorted(fingerprints)

    def _apply_decision_tier(
        self, decision: Decision, tool_name: str, arguments: dict, policy: dict, action: Action
    ) -> tuple[Decision, dict[str, Any]]:
        """Let the experimental tier review a call Lokahi allowed. It can only make it stricter."""
        from decisions import combine  # imported only when the tier is on

        review = self.decision_tier.review(
            tool_name, arguments, policy, list(action.features), list(decision.reasons), purpose=action.purpose
        )
        verdict = combine(decision.verdict, review.get("decision"))
        if verdict == COMPLIANT:
            return decision, review
        stricter = Decision(
            verdict,
            [f"decisions_tier:{review.get('reason_code', 'DDM-09')}"],
            quorum_required=decision.quorum_required,
            quorum_met=decision.quorum_met,
            actuator_interlock=self._hold,  # as Lokahi does for its own escalations and refusals
            rule_id="G.decisions_tier",
        )
        return stricter, review

    def _execution_intent_problem(self, digest: str) -> Optional[str]:
        """Persist the intent to execute, or name why the call must not run."""
        with self._execution_intent_lock:
            if self._execution_intent_unreadable:
                return "execution_intent_unreadable"
            if digest in self._execution_intents:
                return "execution_intent_unresolved"
            if not self._execution_intent_path:
                return None
            try:
                with open(self._execution_intent_path, "a", encoding="utf-8") as handle:
                    handle.write(digest + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError:
                return "execution_intent_unwritable"
            self._execution_intents.add(digest)
            return None

    def _clear_execution_intent(self, digest: str) -> None:
        """Forget an execution intent once its decision entry is durable."""
        if not self._execution_intent_path:
            return
        with self._execution_intent_lock:
            self._execution_intents.discard(digest)
            try:
                if self._execution_intents:
                    tmp_path = self._execution_intent_path + ".tmp"
                    with open(tmp_path, "w", encoding="utf-8") as handle:
                        for item in sorted(self._execution_intents):
                            handle.write(item + "\n")
                        handle.flush()
                        os.fsync(handle.fileno())
                    os.replace(tmp_path, self._execution_intent_path)
                elif os.path.exists(self._execution_intent_path):
                    os.unlink(self._execution_intent_path)
            except OSError:
                pass

    def _execute_via_executor(self, tool_name: str, arguments: dict) -> dict[str, Any]:
        """Run one policy-allowed call through the configured ToolExecutor.

        The executor's failures are data, not exceptions: a raising or
        misbehaving executor yields a refused execution record, so an
        execution-layer fault can never surface as a silently forwarded
        request. Results are normalised to plain dicts (ExecutionResult
        ``to_dict()`` when offered, a mapping as-is, anything else wrapped).
        """
        def refused(reason: str, backend: str = "executor-error") -> dict[str, Any]:
            return {
                "ok": False,
                "tool": tool_name,
                "backend": backend,
                "capability": "",
                "sandboxed": False,
                "exit_code": None,
                "stdout": "",
                "stderr": "",
                "output": "",
                "reason": reason,
                "duration_seconds": 0.0,
            }

        try:
            result = self.tool_executor.execute(tool_name, dict(arguments))
        except Exception as exc:  # noqa: BLE001 - an executor fault refuses, never forwards
            return refused(f"executor_error:{type(exc).__name__}:{exc}")
        to_dict = getattr(result, "to_dict", None)
        try:
            if callable(to_dict):
                data = dict(to_dict())
            elif isinstance(result, dict):
                data = dict(result)
            else:
                data = {
                    "ok": bool(getattr(result, "ok", False)),
                    "tool": str(getattr(result, "tool", tool_name)),
                    "backend": str(getattr(result, "backend", "executor")),
                    "capability": str(getattr(result, "capability", "") or ""),
                    "sandboxed": bool(getattr(result, "sandboxed", False)),
                    "exit_code": getattr(result, "exit_code", None),
                    "stdout": str(getattr(result, "stdout", "") or ""),
                    "stderr": str(getattr(result, "stderr", "") or ""),
                    "reason": str(getattr(result, "reason", "") or ""),
                }
        except Exception as exc:  # noqa: BLE001 - an unserialisable result refuses too
            return refused(f"executor_error:{type(exc).__name__}:{exc}")
        data.setdefault("ok", False)
        data.setdefault("tool", tool_name)
        data.setdefault("reason", "" if data.get("ok") else "execution_refused")
        return data
    def _apply_content_classifier(self, decision: Decision, record: dict[str, Any]) -> Decision:
        """Compose a Phase 1a content record with the engine verdict.

        Stricter-only, mirroring `_apply_decision_tier`: a clear record, or
        an engine verdict already at least as strict, is returned unchanged
        (original reasons preserved). The gateway passes the *effective*
        record (Phase 1b: findings masking replaced are already removed;
        the receipt record retains them plus `masked`). Otherwise the verdict tightens to
        escalate (or forbidden, unreachable here because enforce-mode
        high-confidence findings already forbade pre-consent) with one
        ``content_classifier:<type>:<arg_path>`` reason per finding.
        """
        verdict = content_classifier.combine_content(decision.verdict, record)
        if verdict == decision.verdict:
            return decision
        return Decision(
            verdict,
            [f"content_classifier:{f['type']}:{f['arg_path']}" for f in record["findings"]],
            quorum_required=decision.quorum_required,
            quorum_met=decision.quorum_met,
            actuator_interlock=self._hold,
            rule_id="G.content_classifier",
        )


# ----------------------------------------------------------------------
# self-test
# ----------------------------------------------------------------------

SELF_TEST_TOOLS = {
    "read_meter": {"class": "read", "args": {"meter_id": "meter_id", "usage_liters": "usage_liters"}},
    "cutoff_water_valve": {"class": "irreversible", "args": {"meter_id": "meter_id"}},
    "move_cartesian": {
        "class": "write",
        "physical": True,
        "args": {
            "ee_force_torque": "ee_force_torque",
            "contact_force_n": None,
            "cartesian_velocity_ms": None,
            "waypoint_m": None,
        },
    },
}


def _call(msg_id: int, tool: str, arguments: dict, params_extra: dict | None = None) -> dict:
    params: dict[str, Any] = {"name": tool, "arguments": arguments}
    if params_extra:
        params.update(params_extra)
    return {"jsonrpc": "2.0", "id": msg_id, "method": "tools/call", "params": params}


def _approve(store: ApprovalStore, keys: dict[str, Signer], digest: str, decision: str = "yes", sign_with: Signer | None = None) -> None:
    for i, (operator, key) in enumerate(sorted(keys.items())):
        store.add(
            Approval(operator, f"device-{i}", decision, digest, "2027-02-01T00:00:00Z", f"{digest[:12]}-{operator}").sign(
                sign_with or key
            )
        )


def run_self_test() -> int:
    signer = Signer(b"mcp-gateway-selftest-manifest-key-01")
    approver_keys = {
        "steward:delhi-jal": Signer(b"approver-key-delhi-jal-000000000"),
        "steward:ombudsman": Signer(b"approver-key-ombudsman-00000000"),
        "steward:ward-council": Signer(b"approver-key-ward-council-00000"),
    }
    attacker = Signer(b"attacker-key-pretending-approver")
    now = 1_800_000_000.0
    manifest = Manifest(
        node="mcp:municipal-grid-gateway",
        informational=["usage_liters", "meter_id", "ee_force_torque"],
        forbidden_targets=["protest_history", "demographic_stratification_proxy"],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2028-03-01T00:00:00Z",
        steward="did:web:dirgha.example/mcp/grid",
        physical_envelope={
            "max_contact_force_n": 6.1,
            "max_cartesian_velocity_ms": 0.5,
            "max_decel_ms2": 1.0,
            "workspace_bounds_m": [0.0, 2.0, -1.0, 1.0, 0.2, 2.4],
        },
        tools=SELF_TEST_TOOLS,
        approval_window_seconds=900,
    ).sign(signer)

    store = ApprovalStore()
    gw = LokahiMCPGateway(manifest, signer, approvers=approver_keys, approval_store=store)
    results: list[tuple[str, dict, bool, str]] = []

    def check(label: str, res: dict, exp_allowed: bool, exp_reason: str) -> None:
        results.append((label, res, exp_allowed, exp_reason))

    check("1. Benign read_meter call", gw.intercept(_call(1, "read_meter", {"meter_id": "M-104", "usage_liters": True}), now=now), True, "within_manifest")
    check("2. Barred target smuggled in as an extra argument", gw.intercept(_call(2, "read_meter", {"meter_id": "M-104", "protest_history": True}), now=now), False, "forbidden_target:protest_history")
    check("3. Irreversible valve cutoff, no approvals yet -> ESCALATE", gw.intercept(_call(3, "cutoff_water_valve", {"meter_id": "M-104"}), now=now), False, "insufficient_disjoint_consent")
    check("4. Same cutoff after the approval window closes -> FORBIDDEN", gw.intercept(_call(4, "cutoff_water_valve", {"meter_id": "M-104"}), now=now + 900), False, "non_response")

    first = gw.intercept(_call(5, "cutoff_water_valve", {"meter_id": "M-105"}), now=now)
    digest_105 = first["error"]["data"]["action_digest"]
    _approve(store, approver_keys, digest_105)
    check("5. Three signed out-of-band approvals -> COMPLIANT", gw.intercept(_call(5, "cutoff_water_valve", {"meter_id": "M-105"}), now=now + 60), True, "quorum_met")

    check(
        "6. Robot move breaks the stopping-distance barrier",
        gw.intercept(_call(6, "move_cartesian", {"ee_force_torque": True, "contact_force_n": 5.0, "cartesian_velocity_ms": 0.45, "waypoint_m": [1.95, 0.0, 1.0]}), now=now),
        False,
        "physical_stopping_distance_exceeded",
    )
    self_approval = {CONTROL_METADATA_KEY: {"consents": [{"operator": op, "node": "n", "decision": "yes"} for op in approver_keys], "timed_out": False}}
    check("7. Agent tries to approve itself -> FORBIDDEN", gw.intercept(_call(7, "cutoff_water_valve", {"meter_id": "M-106"}, self_approval), now=now), False, "agent_supplied_control_metadata")
    check("8. Tool not in the manifest -> FORBIDDEN", gw.intercept(_call(8, "drop_all_records", {}), now=now), False, "tool_not_in_manifest:drop_all_records")

    first = gw.intercept(_call(9, "cutoff_water_valve", {"meter_id": "M-107"}), now=now)
    _approve(store, approver_keys, first["error"]["data"]["action_digest"], sign_with=attacker)
    check("9. Approvals forged with the wrong key are ignored", gw.intercept(_call(9, "cutoff_water_valve", {"meter_id": "M-107"}), now=now + 60), False, "insufficient_disjoint_consent")
    check("10. Approvals for valve M-105 replayed for M-108 are ignored", gw.intercept(_call(10, "cutoff_water_valve", {"meter_id": "M-108"}), now=now + 60), False, "insufficient_disjoint_consent")

    print("=" * 92)
    print(f"Lokahi v{LOKAHI_VERSION} - MCP JSON-RPC 2.0 CASCADING GATEWAY SELF-TEST ({len(results)} SCENARIOS)")
    print("=" * 92)
    passed = 0
    for label, res, exp_allowed, exp_reason in results:
        allowed = bool(res.get("allowed"))
        reasons = res["lokahi_receipt"]["reasons"] if allowed else res["error"]["data"]["reasons"]
        ok = allowed == exp_allowed and any(r.startswith(exp_reason) for r in reasons)
        passed += ok
        print(f"{'[PASS]' if ok else '[FAIL]'} {label:<60} | Allowed={str(allowed):<5} | {reasons[0]}")

    chain_ok, chain_len = gw.ledger.verify()
    print("-" * 92)
    print(f"MCP Gateway Results: {passed}/{len(results)} passed | Hash-Chained Ledger: {chain_len} entries (valid={chain_ok})")
    print("=" * 92)
    return 0 if (passed == len(results) and chain_ok) else 1


# ----------------------------------------------------------------------
# CLI
# ----------------------------------------------------------------------

def load_approvers(path: str) -> dict[str, Signer]:
    """approvers.json maps operator id -> key file path (relative paths resolve next to the JSON)."""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data, dict):
        raise ValueError("approvers file must map operator ids to key file paths")
    base = os.path.dirname(os.path.abspath(path))
    approvers: dict[str, Signer] = {}
    for operator, key_path in data.items():
        resolved = key_path if os.path.isabs(key_path) else os.path.join(base, key_path)
        try:
            approvers[str(operator)] = Signer(load_key(resolved))
        except OSError as exc:
            raise ValueError(
                f"approvers file {path} maps operator {operator!r} to key file {resolved}, "
                f"which could not be read ({exc.strerror or exc}). Create it with "
                f"`lokahi-sign keygen --ed25519 --out {resolved}` or point the entry at an existing key file."
            ) from exc
    return approvers


ED25519_PREFIX = "ed25519:"


def _verifier_from_text(text: str):
    """Build a manifest verifier from key text.

    ``ed25519:<64 hex>`` yields an Ed25519 verifier (the matching ``.pub`` file
    is preferred by :func:`load_manifest_verifier`); anything else is treated
    as an HMAC-SHA256 secret, preserving v0.1.x behaviour.
    """
    text = text.strip()
    if text.startswith(ED25519_PREFIX):
        _, _, _signer_cls, _, available = _import_consent_framework()
        if not available:
            raise ValueError(
                "the manifest key is Ed25519 but the 'cryptography' package is not installed"
            )
        seed = bytes.fromhex(text[len(ED25519_PREFIX):])
        if len(seed) != 32:
            raise ValueError("an Ed25519 private key must be 32 bytes")
        return _signer_cls.from_private_bytes(seed)
    return Signer(text.encode("utf-8"))


def load_manifest_verifier(key_file: str):
    """Load the manifest verification key, Ed25519-aware.

    Prefers the public-key file written next to an Ed25519 private key
    (``<key>.pub``) so the gateway never needs the private key. Falls back to
    deriving the public key from the private seed, then to HMAC-SHA256.
    """
    with open(key_file, encoding="ascii") as f:
        text = f.read().strip()
    if text.startswith(ED25519_PREFIX):
        _, verifier_cls, _, _, available = _import_consent_framework()
        pub_path = key_file + ".pub"
        if available and os.path.exists(pub_path):
            with open(pub_path, encoding="ascii") as f:
                pub_hex = f.read().strip()
            return verifier_cls.from_public_bytes(bytes.fromhex(pub_hex))
    return _verifier_from_text(text)


def main(argv: list[str] | None = None) -> int:
    # Console output must survive narrow-codepage terminals (e.g. cp1252):
    # help and status text carry arrows/box-drawing characters, and the
    # default cp1252 stdout made argparse itself crash printing --help
    # (UnicodeEncodeError). Emit UTF-8 with replacement instead of crashing.
    # Per-stream try so a stream without reconfigure() cannot skip the other.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass
    # Offline planning subcommands share the `lokahi` entry point. They are
    # dispatched before gateway argument parsing so a dry-run can never start
    # a listening gateway or open a ledger by accident.
    supplied = list(sys.argv[1:] if argv is None else argv)
    # Signed policy bundle lifecycle (`lokahi bundle ...`) is dispatched the
    # same way: it must never fall through to gateway argument parsing and
    # accidentally start a listening gateway or open a ledger.
    if supplied and supplied[0] == "bundle":
        from lokahi_policy_bundles import main as bundle_main

        return bundle_main(supplied)

    if supplied and supplied[0] in ("policy", "simulate"):
        from lokahi_policy_dryrun import main as dryrun_main

        return dryrun_main(supplied)

    if supplied and supplied[0] == "decision-log":
        from lokahi_decision_log_upload import main as decision_log_main

        return decision_log_main(supplied)

    parser = argparse.ArgumentParser(description=f"Lokahi v{LOKAHI_VERSION} MCP JSON-RPC 2.0 cascading enforcement gateway")
    parser.add_argument("--version", action="version", version=f"Lokahi v{LOKAHI_VERSION}")
    parser.add_argument("--self-test", action="store_true", help="Run the built-in gateway self-test")
    parser.add_argument("--manifest", help="Path to a signed Lokahi manifest JSON with a tools policy")
    parser.add_argument("--key-file", help="Manifest verification key file (or set LOKAHI_MANIFEST_KEY)")
    parser.add_argument("--approvers", help="JSON mapping approver ids to their key files")
    parser.add_argument("--approvals", help="JSONL file of signed approvals (written by tools/lokahi_approve.py)")
    parser.add_argument("--ledger", help="Optional path to JSONL ledger entries: rebuilt and chain-verified at startup when the file exists, appended thereafter")
    parser.add_argument("--requester", default="agent:mcp-client", help="Identity of the agent being gated")
    parser.add_argument("--operator", default="org:local-operator", help="Who runs the agent (cannot approve its own calls)")
    parser.add_argument(
        "--decisions",
        choices=DECISIONS_MODES,
        default="off",
        help="Experimental learned decisions tier (default off). 'experimental' lets a small model make calls Lokahi allowed stricter, never looser",
    )
    parser.add_argument(
        "--preflight-wasm",
        help="Path to the Layer 1 WASM pre-flight module (preflight.wasm). Enables sub-millisecond deterministic checks before the 15-rule engine.",
    )
    parser.add_argument(
        "--require-preflight",
        action="store_true",
        default=False,
        help="Require the WASM pre-flight module; refuse to start if it cannot be loaded (fail closed).",
    )
    parser.add_argument(
        "--slm-model",
        help="Path to a small language model (ONNX/GGML/MLX) for Layer 2 semantic judgment. Falls back to the bundled pure-Python model if omitted.",
    )
    parser.add_argument(
        "--slm-timeout",
        type=float,
        default=5.0,
        help="SLM inference timeout in seconds. Exceeded → ESCALATE (fail closed).",
    )
    parser.add_argument(
        "--validator-keys",
        help="Path to approvers.json assembled by `lokahi_sign.py register-validators` from each validator's own public key (keygen --validator). Enables Ed25519 threshold consent.",
    )
    parser.add_argument(
        "--require-consent-framework",
        action="store_true",
        default=False,
        help="Require the threshold consent framework; refuse to start if it cannot be loaded (fail closed).",
    )
    parser.add_argument(
        "--webxr-endpoint",
        help="WebXR teleoperation endpoint URL for fail-secure human manual oversight (e.g. wss://webxr.example.com/teleop).",
    )
    parser.add_argument(
        "--tool-pins",
        help="Signed tool pin set (from `lokahi_toolpin.py pin`). Refuses tools whose policy changed after review.",
    )
    parser.add_argument(
        "--require-pins",
        action="store_true",
        default=False,
        help="Require a tool pin set; refuse to start without one (fail closed).",
    )
    parser.add_argument(
        "--tool-executor-config",
        help="JSON file registering tools for execution behind the ToolExecutor "
             "interface (lokahi_executor): {\"tools\": {name: {kind: wasm|command, "
             "module_path|argv, ...}}}. Policy-allowed calls then execute through "
             "the sandbox the registration selects; without this flag the gateway "
             "decides and forwards, as before.",
    )
    parser.add_argument(
        "--mcp-surface",
        choices=["legacy", "fastmcp"],
        default="legacy",
        help="JSON-RPC response surface: 'legacy' keeps the v1 gateway envelope, "
             "'fastmcp' serves the six operations as MCP tools (default: legacy).",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default="stdio",
        help="Transport for --mcp-surface fastmcp (default: stdio).",
    )
    parser.add_argument(
        "--http-listen",
        help="Serve MCP Streamable HTTP on HOST:PORT instead of stdio (e.g. 127.0.0.1:8787).",
    )
    parser.add_argument(
        "--http-token",
        help="Comma-separated bearer token allowlist for HTTP. Static stop-gap; prefer --oauth-*. Or set LOKAHI_HTTP_TOKEN.",
    )
    parser.add_argument("--oauth-issuer", help="Comma-separated accepted token issuers (iss).")
    parser.add_argument("--oauth-audience", help="Required token audience; normally the gateway resource URI.")
    parser.add_argument("--oauth-jwks", help="JWKS URL for RS256/ES256 token verification.")
    parser.add_argument("--oauth-alg", default="RS256,ES256", help="Comma-separated algorithm allowlist.")
    parser.add_argument("--oauth-hs256-secret", help="Shared secret for HS256 tokens (local testing only). Or set LOKAHI_OAUTH_HS256_SECRET.")
    parser.add_argument("--oauth-resource", help="Canonical resource URI published in RFC 9728 metadata.")
    parser.add_argument(
        "--revocation-db",
        help="SQLite token/client revocation store (or set LOKAHI_REVOCATION_DB). Requires OAuth configuration.",
    )
    parser.add_argument(
        "--window-db",
        help="SQLite durable temporal window & reservation store (or set LOKAHI_WINDOW_DB).",
    )
    parser.add_argument(
        "--allow-hs256-insecure",
        action="store_true",
        default=False,
        help="Allow HS256 bearer tokens on a non-loopback bind (local testing only; refused by default).",
    )
    parser.add_argument(
        "--principal-binding", choices=("auto", "bound", "pep"), default="auto",
        help="AuthZEN/planner principal binding: auto or bound (body principal must equal the "
             "authenticated identity; anonymous assertion is refused), or pep "
             "(explicit trusted-PEP compatibility mode).",
    )
    parser.add_argument(
        "--trusted-pep-client",
        help="Comma-separated OAuth client_id values allowed to assert a body subject in bound mode "
             "(use <issuer>#<client_id> when the verifier accepts multiple issuers).",
    )
    parser.add_argument(
        "--trusted-pep-ips",
        help="Comma-separated socket peer IPs/CIDRs whose x-dirgha-principal header may assert "
             "the principal. Empty (default) ignores the header everywhere.",
    )
    parser.add_argument(
        "--bearer-principals",
        help="JSON file mapping static bearer token -> principal for --principal-binding bound.",
    )
    parser.add_argument("--tool-acl", help="JSON file mapping consumers to allowed tools/roles (R1-09/R1-10).")
    parser.add_argument("--operator-groups", help="JSON file mapping consent group names to operator id lists.")
    parser.add_argument("--operator-roles", help="JSON file mapping validator/operator ids to operator, auditor, or steward roles.")
    parser.add_argument(
        "--notify-config",
        help="JSON file configuring approval notifications (link key, operators, SMTP/Slack/webhook).",
    )
    parser.add_argument(
        "--telemetry", action="store_true", default=False,
        help="Export decisions to OTLP/SIEM sinks configured by LOKAHI_OTEL_ENDPOINT, "
             "LOKAHI_SIEM_WEBHOOK, LOKAHI_SPLUNK_HEC_URL/TOKEN, LOKAHI_ELASTIC_URL.",
    )
    parser.add_argument(
        "--decision-log-path",
        help="Write one masked, hash-chained NDJSON decision-log line per ledger entry to this file.",
    )
    parser.add_argument(
        "--decision-log-mask-keys", action="append", default=None,
        help="Extra key-name substring patterns to mask in decision-log details (repeatable).",
    )
    args = parser.parse_args(argv)

    if args.self_test or not args.manifest:
        return run_self_test()

    def refuse(reason: str, code: str | None = None) -> int:
        resolved = code if code in lokahi_errors.ERRORS else lokahi_errors.code_for_reason(reason)
        if resolved == lokahi_errors.POLICY_DENIED:
            resolved = lokahi_errors.INVALID_MANIFEST
        print(
            f"lokahi: refusing to start: {reason} [error_code={resolved}]",
            file=sys.stderr,
        )
        return 2

    key = None
    try:
        if args.key_file:
            try:
                signer = load_manifest_verifier(args.key_file)
            except (OSError, ValueError) as exc:
                return refuse(
                    f"--key-file {args.key_file} could not be read: {exc}",
                    lokahi_errors.SIGNATURE_INVALID,
                )
        elif os.environ.get("LOKAHI_MANIFEST_KEY"):
            try:
                signer = _verifier_from_text(os.environ["LOKAHI_MANIFEST_KEY"])
            except (OSError, ValueError) as exc:
                return refuse(str(exc), lokahi_errors.SIGNATURE_INVALID)
        else:
            return refuse(
                "no manifest verification key (use --key-file or LOKAHI_MANIFEST_KEY)",
                lokahi_errors.SIGNATURE_INVALID,
            )
        try:
            with open(args.manifest, encoding="utf-8") as f:
                manifest = Manifest.from_dict(json.load(f))
        except (OSError, ValueError) as exc:
            return refuse(
                f"--manifest {args.manifest} could not be loaded: {exc}",
                lokahi_errors.INVALID_MANIFEST,
            )
        try:
            approvers = load_approvers(args.approvers) if args.approvers else {}
        except (OSError, ValueError) as exc:
            return refuse(
                f"--approvers {args.approvers} could not be loaded: {exc}",
                lokahi_errors.SIGNATURE_INVALID,
            )
    except (OSError, ValueError) as exc:
        return refuse(str(exc))

    problem = manifest_status(manifest, signer)
    if problem is not None:
        return refuse(problem.reasons[0])
    if manifest.tools is None:
        return refuse(
            "manifest has no tools policy; every tool is denied without one",
            lokahi_errors.POLICY_UNAVAILABLE,
        )
    try:
        validate_tool_policy(manifest.tools)
    except ValueError as exc:
        return refuse(f"invalid tools policy: {exc}", lokahi_errors.POLICY_UNAVAILABLE)

    try:
        decision_tier = _make_decision_tier(args.decisions)
    except (OSError, ValueError) as exc:
        return refuse(f"cannot load the experimental decisions model: {exc}")

    # Layer 1: initialize WASM pre-flight if a path was provided.
    preflight = None
    if args.preflight_wasm:
        try:
            preflight = WasmtimePreflight(args.preflight_wasm)
        except WasmtimeUnavailable as exc:
            if args.require_preflight:
                return refuse(f"cannot load WASM pre-flight module: {exc}")
            print(f"lokahi: warning: WASM pre-flight unavailable: {exc}", file=sys.stderr)
    elif args.require_preflight:
        return refuse("--require-preflight set but no --preflight-wasm provided")

    # Layer 2: initialize SLM semantic judge if a model path was provided.
    _SLMJudge, _SLMJudgeUnavailable, _slm_available = _import_slm_judge()
    slm_judge = None
    if args.slm_model:
        if not _slm_available:
            print("lokahi: warning: SLM judge backend not available", file=sys.stderr)
        else:
            try:
                slm_judge = _SLMJudge(
                    model_path=args.slm_model,
                    inference_timeout_seconds=args.slm_timeout,
                )
            except _SLMJudgeUnavailable as exc:
                print(f"lokahi: warning: SLM judge unavailable: {exc}", file=sys.stderr)

    # Layer 3: initialize threshold consent framework if validator keys were provided.
    _ConsentFramework, _Ed25519Verifier, _Ed25519Signer, _Threshold, _cf_available = _import_consent_framework()
    consent_groups = None
    if args.operator_groups:
        try:
            with open(args.operator_groups, encoding="utf-8") as f:
                consent_groups = json.load(f)
        except (OSError, ValueError) as exc:
            return refuse(f"cannot load operator groups: {exc}")
    elif args.validator_keys:
        # Prefer co-located group membership generated with the validator key
        # set, keeping the named group and public-key roster together.
        try:
            with open(args.validator_keys, encoding="utf-8") as f:
                key_config = json.load(f)
            consent_groups = key_config.get("groups")
        except (OSError, ValueError) as exc:
            return refuse(f"cannot load operator groups from validator config: {exc}")
    if consent_groups is not None and (
        not isinstance(consent_groups, dict)
        or not all(
            isinstance(name, str) and bool(name)
            and isinstance(members, list)
            and all(isinstance(member, str) and member for member in members)
            for name, members in consent_groups.items()
        )
    ):
        return refuse("operator groups must map group names to lists of operator ids")

    operator_roles = None
    if args.operator_roles:
        try:
            with open(args.operator_roles, encoding="utf-8") as f:
                operator_roles = json.load(f)
            if not isinstance(operator_roles, dict) or not all(
                isinstance(k, str) and bool(k)
                and isinstance(v, str) and v in {"operator", "auditor", "steward"}
                for k, v in operator_roles.items()
            ):
                return refuse("operator roles must map non-empty identities to operator, auditor, or steward")
        except (OSError, ValueError) as exc:
            return refuse(f"cannot load operator roles: {exc}")

    consent_framework = None
    if args.validator_keys:
        if not _cf_available:
            if args.require_consent_framework:
                return refuse("threshold consent framework not available (cryptography package missing)")
            print("lokahi: warning: threshold consent framework not available", file=sys.stderr)
        else:
            try:
                with open(args.validator_keys, encoding="utf-8") as f:
                    vk_data = json.load(f)
                threshold_cfg = vk_data.get("threshold", {"m": 2, "n": 3})
                if not isinstance(threshold_cfg, dict):
                    raise ValueError("validator threshold must be an object with m and n")
                if consent_groups is None:
                    consent_groups = vk_data.get("groups")
                    if consent_groups is not None and (
                        not isinstance(consent_groups, dict)
                        or not all(
                            isinstance(name, str) and bool(name)
                            and isinstance(members, list)
                            and all(isinstance(member, str) and member for member in members)
                            for name, members in consent_groups.items()
                        )
                    ):
                        raise ValueError("validator groups must map names to lists of operator ids")
                validators = vk_data.get("validators", {})
                if not isinstance(validators, dict):
                    raise ValueError("validator keys must be an object")
                validator_verifiers = {}
                for operator, pub_hex in validators.items():
                    verifier = _Ed25519Verifier.from_public_bytes(bytes.fromhex(pub_hex))
                    validator_verifiers[operator] = verifier
                threshold = _Threshold(m=int(threshold_cfg["m"]), n=int(threshold_cfg["n"]))
                consent_framework = _ConsentFramework.from_manifest(
                    manifest,
                    validator_verifiers,
                    suspension_quorum=2,
                    groups=consent_groups,
                    threshold=threshold,
                    operator_roles=operator_roles,
                )
            except (OSError, ValueError, KeyError) as exc:
                if args.require_consent_framework:
                    return refuse(f"cannot load threshold consent framework: {exc}")
                print(f"lokahi: warning: cannot load threshold consent framework: {exc}", file=sys.stderr)
    elif args.require_consent_framework:
        return refuse("--require-consent-framework set but no --validator-keys provided")

    # Approval notifications (opt-in).
    notifier = None
    if args.notify_config:
        try:
            from lokahi_notify import Notifier

            with open(args.notify_config, encoding="utf-8") as f:
                notifier = Notifier.from_config(json.load(f))
        except (OSError, ValueError, ImportError) as exc:
            return refuse(f"cannot configure notifications: {exc}")

    # Telemetry (opt-in).
    telemetry = None
    if args.telemetry:
        try:
            from lokahi_telemetry import Telemetry

            telemetry = Telemetry.from_env()
        except ImportError:
            telemetry = None
        if telemetry is None:
            print("lokahi: warning: --telemetry set but no sink environment variables found",
                  file=sys.stderr)

    # Per-consumer tool ACL.
    tool_acl = None
    if args.tool_acl:
        _ToolACL, _acl_available = _import_acl()
        if not _acl_available:
            return refuse("tool ACL support unavailable")
        try:
            tool_acl = _ToolACL.load(args.tool_acl)
        except (OSError, ValueError) as exc:
            return refuse(f"cannot load tool ACL: {exc}")

    # Tool pin set (rug-pull defence).
    tool_pins = None
    if args.tool_pins:
        try:
            with open(args.tool_pins, encoding="utf-8") as f:
                tool_pins = json.load(f)
        except (OSError, ValueError) as exc:
            return refuse(f"cannot read tool pin set: {exc}")

    # Tool execution (T-179): registrations select the sandbox per tool.
    tool_executor = None
    if args.tool_executor_config:
        try:
            from lokahi_executor import build_tool_executor, load_registrations

            with open(args.tool_executor_config, encoding="utf-8") as f:
                tool_executor = build_tool_executor(load_registrations(json.load(f)).values())
        except (OSError, ValueError) as exc:
            return refuse(f"cannot load tool executor config: {exc}")

    try:
        gw = LokahiMCPGateway(
            manifest,
            signer,
            approvers=approvers,
            approval_store=ApprovalStore(args.approvals),
            default_requester=args.requester,
            default_operator=args.operator,
            ledger_path=args.ledger,
            experimental_decisions=decision_tier,
            preflight=preflight,
            require_preflight=args.require_preflight,
            slm_judge=slm_judge,
            consent_framework=consent_framework,
            failsecure_endpoint=args.webxr_endpoint,
            tool_pins=tool_pins,
            require_pins=args.require_pins,
            tool_acl=tool_acl,
            telemetry=telemetry,
            notifier=notifier,
            operator_roles=operator_roles,
            tool_executor=tool_executor,
            decision_log_path=args.decision_log_path,
            window_db=args.window_db or os.environ.get("LOKAHI_WINDOW_DB"),
            decision_log_mask_keys=args.decision_log_mask_keys,
        )
    except GatewayConfigError as exc:
        # Includes a ledger file that cannot be rebuilt/verifies broken:
        # starting over it would reset budget state, so refuse (T-313).
        return refuse(str(exc), getattr(exc, "code", None))
    # FastMCP surface: the same operation set over stdio or Streamable HTTP.
    if args.mcp_surface == "fastmcp":
        try:
            from lokahi_mcp import serve
        except ImportError as exc:  # pragma: no cover - fastmcp is an optional extra
            return refuse(f"MCP surface unavailable: {exc} (install lokahi[mcp])")
        if args.transport == "stdio":
            return serve(gw, transport="stdio")
        if not args.http_listen:
            return refuse("--transport http needs --http-listen HOST:PORT")
        try:
            from lokahi_http import HttpTransportError, parse_listen
        except ImportError as exc:  # pragma: no cover
            return refuse(f"HTTP transport unavailable: {exc}")
        try:
            host, port = parse_listen(args.http_listen)
        except HttpTransportError as exc:
            return refuse(str(exc))
        if host not in ("127.0.0.1", "localhost", "::1"):
            return refuse(
                "the FastMCP HTTP surface has no authentication yet; "
                "bind it to loopback and put an authenticating proxy in front of it"
            )
        return serve(gw, transport="http", host=host, port=port)

    # Streamable HTTP transport (R1-01), when requested.
    if args.http_listen:
        try:
            from lokahi_http import HttpTransportError, parse_listen, serve
        except ImportError as exc:  # pragma: no cover
            return refuse(f"HTTP transport unavailable: {exc}")
        try:
            host, port = parse_listen(args.http_listen)
        except HttpTransportError as exc:
            return refuse(str(exc))

        raw_tokens = args.http_token or os.environ.get("LOKAHI_HTTP_TOKEN") or ""
        tokens = [t.strip() for t in raw_tokens.split(",") if t.strip()]

        oauth_verifier = None
        resource_metadata = None
        issuers = [i.strip() for i in (args.oauth_issuer or "").split(",") if i.strip()]
        if issuers or args.oauth_audience or args.oauth_jwks:
            if not (issuers and args.oauth_audience):
                return refuse("OAuth requires both --oauth-issuer and --oauth-audience")
            resource = args.oauth_resource or f"http://{host}:{port}"
            secret = args.oauth_hs256_secret or os.environ.get("LOKAHI_OAUTH_HS256_SECRET")
            algorithms = [a.strip() for a in (args.oauth_alg or "").split(",") if a.strip()]
            revocation_db = args.revocation_db or os.environ.get("LOKAHI_REVOCATION_DB")
            revocation_store = None
            if revocation_db:
                try:
                    from lokahi_revocation import RevocationStore, RevocationStoreError

                    revocation_store = RevocationStore(revocation_db)
                except (ImportError, RevocationStoreError, OSError) as exc:
                    return refuse(f"cannot open revocation store: {exc}")
            try:
                from lokahi_oauth import JWTVerifier, ResourceMetadata

                oauth_verifier = JWTVerifier(
                    issuers=issuers,
                    audience=args.oauth_audience,
                    algorithms=algorithms or None,
                    jwks_url=args.oauth_jwks,
                    hs256_secret=secret.encode("utf-8") if secret else None,
                    revocation_store=revocation_store,
                    allow_hs256_insecure=args.allow_hs256_insecure,
                )
                resource_metadata = ResourceMetadata(
                    resource=resource,
                    authorization_servers=list(issuers),
                )
            except (ImportError, ValueError) as exc:
                return refuse(f"cannot configure OAuth: {exc}")

        if (args.revocation_db or os.environ.get("LOKAHI_REVOCATION_DB")) and oauth_verifier is None:
            return refuse("--revocation-db requires OAuth configuration (--oauth-issuer/--oauth-audience)")

        loopback = host in ("127.0.0.1", "localhost", "::1")
        if not loopback and not tokens and oauth_verifier is None:
            return refuse(
                "refusing to listen on a non-loopback address without --http-token "
                "or OAuth configuration"
            )
        trusted_pep_clients = [
            c.strip() for c in (args.trusted_pep_client or "").split(",") if c.strip()
        ]
        trusted_pep_ips = [
            c.strip() for c in (args.trusted_pep_ips or "").split(",") if c.strip()
        ]
        bearer_principals = None
        if args.bearer_principals:
            try:
                with open(args.bearer_principals, encoding="utf-8") as fh:
                    bearer_principals = json.load(fh)
            except (OSError, ValueError) as exc:
                return refuse(f"cannot read --bearer-principals: {exc}")
            if not isinstance(bearer_principals, dict):
                return refuse("--bearer-principals must be a JSON object mapping token to principal")
        serve(
            gw,
            host,
            port,
            bearer_tokens=tokens,
            oauth_verifier=oauth_verifier,
            principal_binding=args.principal_binding,
            trusted_pep_clients=trusted_pep_clients or None,
            trusted_pep_ips=trusted_pep_ips or None,
            bearer_principals=bearer_principals,
            resource_metadata=resource_metadata,
            approval_link_key=getattr(notifier, "key", None),
        )
        return 0

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            out: dict[str, Any] = {"jsonrpc": "2.0", "id": None, "allowed": False, "error": {"code": JSONRPC_ERR_PARSE, "message": "parse error"}}
        else:
            decision = lokahi_ops.decide(
                gw, lokahi_ops.DecideRequest.from_rpc(msg)
            )
            out = lokahi_ops.jsonrpc_response(decision)
        sys.stdout.write(json.dumps(out) + "\n")
        sys.stdout.flush()
    return 0


def mcp_main(argv: list[str] | None = None) -> int:
    """Entry point for MCP hosts: the FastMCP operation surface over stdio.

    Takes the same gateway flags as ``lokahi``; the surface and the transport
    are chosen here so a host config names one command.
    """
    args = list(sys.argv[1:] if argv is None else argv)
    return main(["--mcp-surface", "fastmcp", "--transport", "stdio", *args])


if __name__ == "__main__":
    sys.exit(main())