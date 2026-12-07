# -*- coding: utf-8 -*-
"""Phase 1a content classifier for tool arguments (T-359, roadmap Phase 1a).

A stdlib-only regex secret detector over *tool argument values*. This is the
deterministic first slice of the design in
``docs/content-classifier-sidecar.md``: no Presidio/spaCy, no model downloads,
no third-party imports (the core ships with ``dependencies = []``).

Seam (design doc section 2, severity-split, one scan per call):
  * The gateway scans the post-whitelist ``arguments`` dict once, after
    temporal clamping and before the consent digest -- so an enforce-mode
    high-confidence finding can forbid *before* a human is asked to approve
    a call carrying a live secret.
  * All other findings compose post-gate, stricter-only, mirroring
    ``decisions.tier.combine``: they can turn ``compliant`` into
    ``escalate`` and can never relax ``escalate``/``forbidden``.

Modes (env ``LOKAHI_CONTENT_CLASSIFIER``):
  * ``off``      -- no scan, no ``content_classifier`` receipt/ledger field;
                    behaviour is byte-identical to a gateway without this
                    layer, so pre-existing hash chains are unaffected.
  * ``advisory`` -- **default when the env var is unset.** Any finding
                    escalates a compliant verdict and is recorded.
  * ``enforce``  -- as advisory, plus high-confidence finding types
                    (``AWS_ACCESS_KEY_ID``, ``PRIVATE_KEY_BLOCK``; see
                    ``HIGH_CONFIDENCE_TYPES``) forbid pre-consent.

Receipt hygiene (design doc section 3): a record carries the classifier
name/version/profile, its verdict, finding *types* with arg paths and
integer milli-scores, and a digest of the scanned arguments. Matched text
is never stored -- not in the record, and therefore not in the ledger entry
the record is hash-chained into. Scores are ints (1000) because the v1
canonical form hashes floats via Python ``repr`` (``lokahi.canonical``);
integer milli-scores hash identically under v1 and v2.

Scope limits, deliberate for 1a:
  * Argument *values* only (dict keys are manifest-whitelisted identifiers,
    already policy-checked before this seam). Non-string values are not
    scanned and cannot match these text patterns.
  * Arguments are **never mutated**: masking/clamp-redact of the forwarded
    copy is Phase 1b. In 1a the host still executes the original bytes on a
    ``compliant`` verdict; findings only tighten the verdict.
  * Tool results are Phase 2 and out of scope here -- the gateway is a
    decision filter and never sees a result.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Iterable

ENV_VAR = "LOKAHI_CONTENT_CLASSIFIER"

MODE_OFF = "off"
MODE_ADVISORY = "advisory"
MODE_ENFORCE = "enforce"
MODES = (MODE_OFF, MODE_ADVISORY, MODE_ENFORCE)
DEFAULT_MODE = MODE_ADVISORY

CLASSIFIER_NAME = "regex-secrets"
CLASSIFIER_VERSION = "1"
RECORD_VERSION = 1
PHASE = "arguments"

# Every Phase 1a pattern is a deterministic, high-precision regex shape, so
# every finding carries the same integer milli-score.
SCORE_MILLI = 1000

# Bound receipt/ledger entry size (design doc section 3). The classifier
# verdict is computed from the full finding set before this cap is applied
# to the recorded list.
MAX_FINDINGS = 20

VERDICT_CLEAR = "clear"
VERDICT_ESCALATE = "escalate"
VERDICT_FORBIDDEN = "forbidden"


@dataclass(frozen=True)
class SecretPattern:
    """One named regex detector. ``name`` is the stable finding type."""

    name: str
    regex: re.Pattern[str]


# Small, documented pattern list (Phase 1a). Keep it that way: each entry is
# a shape a human reviewer can eyeball, not a scoring model.
PATTERNS: tuple[SecretPattern, ...] = (
    # AWS access key id: the literal AKIA prefix plus 16 upper-case/digit
    # characters (20 chars total).
    SecretPattern("AWS_ACCESS_KEY_ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    # PEM private-key block header, e.g. "-----BEGIN RSA PRIVATE KEY-----"
    # or a bare "-----BEGIN PRIVATE KEY-----".
    SecretPattern(
        "PRIVATE_KEY_BLOCK",
        re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"),
    ),
    # JSON Web Token: three base64url segments, the first starting "eyJ"
    # (the base64url encoding of a ``{"...`` JSON header).
    SecretPattern(
        "JWT",
        re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    ),
    # Generic credential assignment with a quoted value:
    # ``api_key = "…"``, ``password: '…'``, ``token="…"``. The quotes are
    # required on purpose -- prose that merely mentions a password (the
    # decisions corpus is full of it) is not an assignment of a secret.
    SecretPattern(
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"""(?i)\b(?:api[_-]?key|secret|password|token)\b\s*[:=]\s*(?:"[^"]+"|'[^']+')"""
        ),
    ),
)

# Finding types that forbid (rather than escalate) in enforce mode. These
# two shapes are unambiguous live credentials; a JWT or a generic
# assignment can be a fixture/example, so in enforce mode they still only
# escalate (the stricter-only combine in the gateway).
HIGH_CONFIDENCE_TYPES = frozenset({"AWS_ACCESS_KEY_ID", "PRIVATE_KEY_BLOCK"})

_SEVERITY = {"compliant": 0, "escalate": 1, "forbidden": 2}
_BY_SEVERITY = {v: k for k, v in _SEVERITY.items()}


def normalize_mode(value: Any) -> str:
    """Validate a mode value (constructor argument). Raises ValueError."""
    if not isinstance(value, str):
        raise ValueError(f"{ENV_VAR} mode must be a string, got {type(value).__name__}")
    mode = value.strip().lower()
    if mode not in MODES:
        raise ValueError(f"{ENV_VAR} must be one of {'|'.join(MODES)}")
    return mode


def mode_from_env(env: Any = None) -> str:
    """Mode from ``LOKAHI_CONTENT_CLASSIFIER``; unset/empty means advisory.

    Raises ValueError on an unrecognised value (the raw value is not echoed
    into the message). Callers at startup turn that into a config error;
    the gateway turns a mid-run change to an invalid value into a refusal.
    """
    source = os.environ if env is None else env
    raw = source.get(ENV_VAR)
    if raw is None or not str(raw).strip():
        return DEFAULT_MODE
    return normalize_mode(str(raw))


def _canonical_bytes(arguments: Any) -> bytes:
    """Same canonical form as ``lokahi.canonical`` (v1), kept local so this
    module stays importable without the gateway stack. ``sort_keys`` makes
    the digest independent of dict insertion order."""
    return json.dumps(
        arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def input_digest(arguments: Any) -> str:
    """SHA-256 (bare hex, like ``action_digest``/``ledger_hash``) of the
    canonical form of the scanned arguments. Binds the recorded verdict to
    the exact bytes scanned without storing them."""
    return hashlib.sha256(_canonical_bytes(arguments)).hexdigest()


def _iter_strings(value: Any, path: str = "") -> Iterable[tuple[str, str]]:
    """Yield ``(arg_path, string)`` for every string value in ``value``.

    Paths: top-level keys bare (``manuscript_text``), nested keys dotted
    (``a.b``), list items bracketed (``a[1]``, ``items[0].body``).
    """
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, dict):
        for key in sorted(value, key=str):
            child = f"{key}" if not path else f"{path}.{key}"
            yield from _iter_strings(value[key], child)
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            yield from _iter_strings(item, f"{path}[{index}]")


def scan_arguments(arguments: Any) -> list[dict[str, Any]]:
    """All findings in ``arguments``, sorted by (arg_path, type).

    One finding per (pattern, arg_path): the receipt records that a shape
    was present at a path, never how many times or what it matched.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path, text in _iter_strings(arguments):
        for pattern in PATTERNS:
            if (pattern.name, path) in seen:
                continue
            if pattern.regex.search(text):
                seen.add((pattern.name, path))
                findings.append(
                    {"type": pattern.name, "arg_path": path, "score_milli": SCORE_MILLI}
                )
    findings.sort(key=lambda f: (f["arg_path"], f["type"]))
    return findings


def has_high_confidence(findings: Iterable[dict[str, Any]]) -> bool:
    """True if any finding is a type that forbids in enforce mode."""
    return any(f.get("type") in HIGH_CONFIDENCE_TYPES for f in findings)


def classify_arguments(arguments: Any, mode: str) -> dict[str, Any] | None:
    """Scan ``arguments`` and build the receipt record for ``mode``.

    Returns None when the mode is ``off`` (no record, no field anywhere).
    The record's verdict is the classifier's own mapping -- ``clear``,
    ``escalate`` or ``forbidden`` (enforce + high-confidence type) -- before
    the gateway composes it with the engine verdict.
    """
    mode = normalize_mode(mode)
    if mode == MODE_OFF:
        return None
    findings = scan_arguments(arguments)
    if not findings:
        verdict = VERDICT_CLEAR
    elif mode == MODE_ENFORCE and has_high_confidence(findings):
        verdict = VERDICT_FORBIDDEN
    else:
        verdict = VERDICT_ESCALATE
    recorded = findings[:MAX_FINDINGS]
    if verdict == VERDICT_FORBIDDEN and not has_high_confidence(recorded):
        # The cap must never hide the finding that caused a forbid.
        recorded.append(next(f for f in findings if f["type"] in HIGH_CONFIDENCE_TYPES))
        recorded.sort(key=lambda f: (f["arg_path"], f["type"]))
    return {
        "v": RECORD_VERSION,
        "phase": PHASE,
        "classifier": {
            "name": CLASSIFIER_NAME,
            "version": CLASSIFIER_VERSION,
            "profile": mode,
        },
        "verdict": verdict,
        "findings": recorded,
        "input_digest": input_digest(arguments),
    }


def combine_content(engine_verdict: str, record: dict[str, Any] | None) -> str:
    """Final verdict: the stricter of the engine's and the classifier's.

    Mirrors ``decisions.tier.combine``. ``record=None`` (mode off) and a
    ``clear`` record leave the engine verdict untouched; an unknown engine
    verdict raises, so a typo can never read as permission. The classifier
    can only ever tighten -- it cannot relax, waive consent, or widen args.
    """
    if engine_verdict not in _SEVERITY:
        raise ValueError(f"unknown engine verdict {engine_verdict!r}")
    if not record or not record.get("findings"):
        return engine_verdict
    mapped = record.get("verdict")
    if mapped == VERDICT_FORBIDDEN:
        classifier_verdict = "forbidden"
    elif mapped in (VERDICT_ESCALATE, VERDICT_CLEAR):
        # A record with findings is never "clear"; treat a defensive
        # clear-with-findings as escalate (unknown is never a yes).
        classifier_verdict = "escalate"
    elif record.get("classifier", {}).get("profile") == MODE_ENFORCE and has_high_confidence(
        record["findings"]
    ):
        classifier_verdict = "forbidden"
    else:
        classifier_verdict = "escalate"
    return _BY_SEVERITY[max(_SEVERITY[engine_verdict], _SEVERITY[classifier_verdict])]
