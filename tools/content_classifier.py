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

Masking (Phase 1b, env ``LOKAHI_CONTENT_MASK``): opt-in via exactly
``on``/``1``/``true`` (case-insensitive, surrounding whitespace ignored;
unset/empty and ``off``/``0``/``false`` mean off; anything else is a
config error, mirroring classifier-mode validation). Masking applies
*only* in ``enforce`` mode, at the same pre-consent seam, after the
forbid check and before the consent digest: ``mask_arguments`` replaces
each matched span of the maskable types (``AWS_ACCESS_KEY_ID``,
``PRIVATE_KEY_BLOCK``, ``JWT``, ``CREDIT_CARD``, ``IBAN``; see
``MASKABLE_TYPES`` and the Phase 1d note below) with
``[REDACTED:<TYPE>]`` in a deep copy of the arguments, and the gateway
then binds nonce/digest/consent and the forwarded request to the masked
copy. Interaction, precisely: enforce-mode forbid stays first, so an
``AWS_ACCESS_KEY_ID``/``PRIVATE_KEY_BLOCK`` call is refused pre-consent
and is *never* rescued by masking (no ``masked`` evidence is recorded
for it -- the call does not proceed). A masked JWT finding is recorded
(findings plus a ``masked`` list) but is removed from the record the
gateway composes post-gate, so a JWT-only call proceeds with the masked
bytes instead of escalating on a secret that no longer exists in them;
any unmasked finding (e.g. ``GENERIC_SECRET_ASSIGNMENT``) still
escalates under the usual stricter-only combine. ``GENERIC_SECRET_
ASSIGNMENT`` never masks: its span is a whole ``key = "…"`` assignment,
and redacting it would corrupt legitimate structured configuration
(placeholders, rotation config) whose key name is part of the value.
The ``masked`` field is added to the hash-chained record only when
masking actually replaced something, and carries types/paths only --
never original values. With masking off/unset the arguments, digests
and record shape are byte-identical to Phase 1a.

Payment patterns (Phase 1d): ``PATTERNS`` gains ``CREDIT_CARD`` and
``IBAN`` through an optional per-pattern *validator* hook -- the
scanner applies the regex first, then the validator to the matched
text only, and emits a finding only when the validator passes
(validators are pure and never raise; a malformed candidate is simply
no finding). The four Phase 1a patterns carry no validator and behave
exactly as before. ``CREDIT_CARD`` matches a canonical 4-4-4-4 grouping
(one consistent space/hyphen separator) or an ungrouped 13-19 digit
run, word-bounded, gated by the Luhn checksum over the
separator-stripped digits. ``IBAN`` matches the conservative
upper-case shape (country letters, check digits, grouped alphanumerics)
gated by ISO mod-97 == 1 over the space-stripped, upper-cased value
with total length 15-34; no per-country length table is applied --
mod-97 plus the length bounds is the documented gate. The IBAN regex
is upper-case only, so a lower-case IBAN is not a finding. Mode
semantics are unchanged: neither payment type is in
``HIGH_CONFIDENCE_TYPES`` (only ``AWS_ACCESS_KEY_ID`` and
``PRIVATE_KEY_BLOCK`` forbid pre-consent in enforce mode), so payment
findings escalate under advisory/enforce composition. Both payment
types ARE in ``MASKABLE_TYPES``: in enforce mode with masking opted
in, their exact validated regex spans are replaced with
``[REDACTED:<TYPE>]`` in arguments (and, through the same table, in
responses via the Phase 1c relay). Operator consequence, deliberate:
a payment-processing tool running enforce+mask will have its
PAN/IBAN redacted before dispatch -- that is the opt-in consequence
of the masking toggle. Masking replaces only validator-passing
matches; a checksum-invalid candidate is left untouched.

Response scanning (Phase 1c; pure core wired via ``tools/mcp_relay.py``):
the egress complement of 1a/1b. ``scan_response_text`` walks string values in a tool
result / JSON-RPC response reusing the SAME ``PATTERNS`` table (never a
second copy), but reports ``response_path`` instead of ``arg_path``.
``mask_response_text`` mirrors ``mask_arguments``: deep copy, span
replacement with ``[REDACTED:<TYPE>]`` for ``MASKABLE_TYPES`` only,
``GENERIC_SECRET_ASSIGNMENT`` reported but never masked, non-string
leaves untouched, capped at ``MAX_FINDINGS``, input never mutated, and
records carrying types/paths only. Root conventions mirror the shapes
this codebase emits (``lokahi_ops.tool_result`` / ``jsonrpc_response``:
result ``content`` blocks ``{"type": "text", "text": ...}`` plus
``structuredContent``/``_meta``): a full envelope or ``{"result": ...}``
fragment keeps its leading ``result.`` segment
(``result.content[0].text``); a bare result dict/list is rooted at
``result`` so paths read the same; a bare string is the result text
itself (path ``result``).

Feasibility, inspected not guessed: there is NO response interception
seam in the gateway, so the proxy loop is deliberately not restructured
for this wiring. ``mcp_stdio_proxy`` remains a decision filter, not a
forwarding proxy -- its module docstring states it "does not launch or
relay to the tool server and does not inspect tool results";
``intercept`` only decides a request and ``_record`` returns
``forwarded_request`` to the caller, nothing dispatches to a host tool
server or reads a reply; ``lokahi_ops.tool_result`` renders Lokahi's
OWN decision as an MCP result, not an upstream tool result. Phase 1c is
instead wired in a NEW module, ``tools/mcp_relay.py``: a bidirectional
relay supervising a host tool server that reuses ``lokahi_ops.decide``
for the agent->host direction and only then has host replies to scan.
The relay's post-dispatch record mirrors ``_record``'s
evidence-allowlist mechanics -- one new top-level evidence key,
``content_classifier_response``, appended via ``Ledger.append`` on the
gateway's own hash-chained ledger and persisted with the proxy's
``append_ledger_line`` -- so there is no parallel ledger and the proxy
decision path is untouched.

Wiring (``tools/mcp_relay.py``): (1) launch/supervise the host server
and correlate its replies to the forwarded ``tools/call`` by JSON-RPC
id (registered before the request bytes reach the host); (2) hook
AFTER parsing a host response and BEFORE writing its bytes to the
agent: scan the ``result`` subtree with ``scan_response_text`` and --
only in enforce mode with ``LOKAHI_CONTENT_MASK`` on (validated exactly
as in 1b) -- forward the ``mask_response_text`` copy with
``jsonrpc``/``id``/framing preserved, otherwise forward the original
bytes untouched (not a re-serialisation); (3) record
types/``response_path``s only (capped like 1a, plus a digest of the
scanned result via ``input_digest``) through a post-dispatch append on
the existing hash-chained ledger, before the (possibly masked) bytes
are forwarded, so record and forwarded bytes agree. Defaults stay
record-only because a result can legitimately carry credential-shaped
data an authorised tool was asked to return, and rewriting bytes by
default would break clients that parse or hash ``content`` /
``structuredContent``; generic assignments are config-like and are
never masked (see 1b). The proxy alone still never sees a result: this
core is pure and is called by the relay around the gateway, not by any
gateway path, and classifier-off behaviour is unchanged (no scan, no
record, in either direction).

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
  * Arguments are never mutated in place. Phase 1b masking (above) is
    opt-in and operates on a deep copy; with it off the host still
    executes the original bytes on a ``compliant`` verdict and findings
    only tighten the verdict.
  * Tool results: Phase 1c's pure response scanner/masker is wired
    through ``tools/mcp_relay.py`` only -- the gateway/proxy decision
    path is a decision filter and never sees a result (see the Phase 1c
    note above), so running the proxy alone scans arguments only.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable

ENV_VAR = "LOKAHI_CONTENT_CLASSIFIER"
MASK_ENV_VAR = "LOKAHI_CONTENT_MASK"

MODE_OFF = "off"
MODE_ADVISORY = "advisory"
MODE_ENFORCE = "enforce"
MODES = (MODE_OFF, MODE_ADVISORY, MODE_ENFORCE)
DEFAULT_MODE = MODE_ADVISORY

# Phase 1b masking toggle (env ``LOKAHI_CONTENT_MASK``). Exact accepted
# spellings, matched case-insensitively after stripping whitespace:
# masking is on only for MASK_ON_VALUES; unset/empty means off (opt-in).
MASK_ON_VALUES = frozenset({"on", "1", "true"})
MASK_OFF_VALUES = frozenset({"off", "0", "false"})
MASK_DEFAULT = False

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
    """One named regex detector. ``name`` is the stable finding type.

    ``validator`` (Phase 1d, optional) is a pure checksum callable applied
    to the matched text only, after the regex matches. A finding is emitted
    only when it returns True; ``None`` (every Phase 1a pattern) means the
    regex alone decides, byte-identical to the pre-1d behaviour. Validators
    must never raise -- a malformed candidate is simply not a finding.
    """

    name: str
    regex: re.Pattern[str]
    validator: Callable[[str], bool] | None = None


def _credit_card_checksum_ok(candidate: Any) -> bool:
    """Luhn check over a ``CREDIT_CARD`` regex match (Phase 1d).

    Separators (space/hyphen) are stripped first; the result must be
    13-19 ASCII digits with a Luhn sum divisible by 10. Pure and total:
    any malformed input (wrong type, non-digit residue, wrong length)
    returns False rather than raising. No issuer-prefix gate is applied:
    the regex shape + canonical grouping + Luhn is the documented gate
    (a random digit string of the right length passes Luhn ~1 time in
    10, which is why this type escalates but never forbids pre-consent
    and only masks under the enforce+opt-in toggle).
    """
    try:
        if not isinstance(candidate, str):
            return False
        digits = candidate.replace(" ", "").replace("-", "")
        if not digits.isascii() or not digits.isdigit():
            return False
        if not 13 <= len(digits) <= 19:
            return False
        total = 0
        for index, char in enumerate(reversed(digits)):
            value = ord(char) - ord("0")
            if index % 2 == 1:
                value *= 2
                if value > 9:
                    value -= 9
            total += value
        return total % 10 == 0
    except Exception:
        return False


def _iban_checksum_ok(candidate: Any) -> bool:
    """ISO 13616 mod-97 check over an ``IBAN`` regex match (Phase 1d).

    The value is normalised by removing spaces and upper-casing (the
    scanner regex is uppercase-only, so lower-case IBANs never reach
    this validator through the scanner -- see the Phase 1d docstring
    note; upper-casing here keeps the validator correct standalone).
    Total length must be 15-34. No per-country length table is applied,
    deliberately: country lengths change and an incomplete table would
    false-negative valid IBANs, while mod-97 == 1 over the rearranged
    value plus the length bounds and the ``[A-Z]{2}[0-9]{2}`` shape is
    already a ~1-in-97 gate on shape-matching candidates. Pure and
    total: any malformed input returns False rather than raising.
    """
    try:
        if not isinstance(candidate, str):
            return False
        compact = candidate.replace(" ", "").upper()
        if not 15 <= len(compact) <= 34:
            return False
        if re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]+", compact) is None:
            return False
        rearranged = compact[4:] + compact[:4]
        remainder = 0
        for char in rearranged:
            if "0" <= char <= "9":
                remainder = (remainder * 10 + (ord(char) - ord("0"))) % 97
            else:
                # Letters map A=10 .. Z=35 (two decimal digits).
                remainder = (remainder * 100 + (ord(char) - ord("A") + 10)) % 97
        return remainder == 1
    except Exception:
        return False


# Small, documented pattern list (Phase 1a, extended in Phase 1d). Keep it
# that way: each entry is a shape a human reviewer can eyeball, not a
# scoring model.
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
    # Payment card number (Phase 1d): canonical 4-4-4-4 grouping with one
    # consistent separator (space or hyphen, via the back-reference), or
    # an ungrouped run of 13-19 digits, word-bounded so a longer digit
    # string cannot match by prefix. The Luhn validator is the real
    # gate; mixed-separator and Amex-style 4-6-5 groupings deliberately
    # do not match (ungrouped Amex numbers still can).
    SecretPattern(
        "CREDIT_CARD",
        re.compile(r"\b(?:[0-9]{4}([ -])[0-9]{4}\1[0-9]{4}\1[0-9]{4}|[0-9]{13,19})\b"),
        validator=_credit_card_checksum_ok,
    ),
    # IBAN (Phase 1d): two upper-case country letters, two check digits,
    # then up to seven groups of 1-4 upper-case alphanumerics (each
    # optionally preceded by one space, as in printed IBANs) plus a
    # 0-2 character tail -- 34 normalised characters at most. The
    # mod-97 validator (length 15-34, remainder 1) is the real gate.
    # Upper-case only: a lower-case IBAN does not match.
    SecretPattern(
        "IBAN",
        re.compile(r"\b[A-Z]{2}[0-9]{2}(?:[ ]?[A-Z0-9]{1,4}){1,7}[A-Z0-9]{0,2}\b"),
        validator=_iban_checksum_ok,
    ),
)

# Finding types that forbid (rather than escalate) in enforce mode. These
# two shapes are unambiguous live credentials; a JWT or a generic
# assignment can be a fixture/example, so in enforce mode they still only
# escalate (the stricter-only combine in the gateway). Phase 1d payment
# types (CREDIT_CARD, IBAN) are deliberately NOT here either: a
# checksum-valid PAN/IBAN can be a published test number or the
# legitimate payload of a payment tool, so they escalate in
# advisory/enforce composition but never forbid pre-consent.
HIGH_CONFIDENCE_TYPES = frozenset({"AWS_ACCESS_KEY_ID", "PRIVATE_KEY_BLOCK"})

# Finding types whose matched spans Phase 1b masking replaces. JWT is
# maskable here even though it never forbids in enforce mode (see
# HIGH_CONFIDENCE_TYPES): its shape is an unambiguous credential token,
# unlike GENERIC_SECRET_ASSIGNMENT, whose whole-assignment span must
# never be redacted (rewriting ``password = "…"`` would corrupt
# legitimate structured config; the assignment still escalates/forbids
# through the usual verdict composition, it just is not masked).
# CREDIT_CARD/IBAN (Phase 1d) are maskable on the same reasoning: the
# regex span is exact and the checksum validator has already vetted
# the candidate. Operator consequence, deliberate: in enforce mode with
# masking opted in, a payment-processing tool's PAN/IBAN arguments (and,
# via the relay, PAN/IBAN-bearing results) are replaced with
# ``[REDACTED:<TYPE>]`` before dispatch. That is the opt-in consequence
# of turning masking on; with masking off they escalate like JWT.
MASKABLE_TYPES = frozenset(
    {"AWS_ACCESS_KEY_ID", "PRIVATE_KEY_BLOCK", "JWT", "CREDIT_CARD", "IBAN"}
)

# Single source of truth: masking substitution reuses the very regexes
# the scanner searches with, derived from PATTERNS above -- never a
# second copy of the shapes. Pinned by test (masked output rescans
# clean for the masked types, and this map is PATTERNS by identity).
_PATTERN_BY_NAME: dict[str, re.Pattern[str]] = {p.name: p.regex for p in PATTERNS}
_PATTERN_OBJ_BY_NAME: dict[str, SecretPattern] = {p.name: p for p in PATTERNS}


def _validator_accepts(pattern: SecretPattern, candidate: str) -> bool:
    """True when ``pattern`` fires on ``candidate``: no validator, or the
    checksum validator accepts the matched text. A validator that raises
    (it must not, by contract) is treated as a rejection, never a crash
    and never a finding."""
    if pattern.validator is None:
        return True
    try:
        return bool(pattern.validator(candidate))
    except Exception:
        return False


def _pattern_matches(pattern: SecretPattern, text: str) -> bool:
    """Scanner predicate: regex first, then the optional validator.

    Patterns without a validator keep the plain ``search`` behaviour.
    Validated patterns iterate every regex candidate in the string, so
    an invalid near-miss earlier in the string cannot hide a valid
    candidate later in the same string."""
    if pattern.validator is None:
        return pattern.regex.search(text) is not None
    return any(
        _validator_accepts(pattern, match.group(0))
        for match in pattern.regex.finditer(text)
    )


def _mask_pattern_spans(text: str, pattern: SecretPattern) -> str:
    """Replace ``pattern`` spans in ``text`` with ``[REDACTED:<NAME>]``.

    Exactly the regex span is replaced. For validated patterns only
    validator-passing matches are replaced -- a Luhn/mod-97-invalid
    candidate at the same path is left untouched, so masking never
    rewrites a value the scanner did not report. Patterns without a
    validator replace every regex match, as before Phase 1d."""
    replacement = f"[REDACTED:{pattern.name}]"
    if pattern.validator is None:
        return pattern.regex.sub(lambda _m: replacement, text)
    return pattern.regex.sub(
        lambda m: replacement if _validator_accepts(pattern, m.group(0)) else m.group(0),
        text,
    )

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


def normalize_mask(value: Any) -> bool:
    """Validate a masking toggle value (constructor argument). Raises ValueError.

    Accepted: a bool (returned unchanged) or a string in
    ``MASK_ON_VALUES``/``MASK_OFF_VALUES`` (case-insensitive, stripped).
    The raw value is never echoed into the error message.
    """
    if isinstance(value, bool):
        return value
    if not isinstance(value, str):
        raise ValueError(
            f"{MASK_ENV_VAR} must be a boolean or one of "
            f"{'|'.join(sorted(MASK_ON_VALUES | MASK_OFF_VALUES))}, got {type(value).__name__}"
        )
    lowered = value.strip().lower()
    if lowered in MASK_ON_VALUES:
        return True
    if lowered in MASK_OFF_VALUES:
        return False
    raise ValueError(
        f"{MASK_ENV_VAR} must be one of {'|'.join(sorted(MASK_ON_VALUES | MASK_OFF_VALUES))}"
    )


def mask_from_env(env: Any = None) -> bool:
    """Masking toggle from ``LOKAHI_CONTENT_MASK``; unset/empty means off.

    Raises ValueError on an unrecognised value (the raw value is not
    echoed), mirroring ``mode_from_env``: callers at startup turn that
    into a config error; the gateway turns a mid-run change to an
    invalid value into a refusal.
    """
    source = os.environ if env is None else env
    raw = source.get(MASK_ENV_VAR)
    if raw is None or not str(raw).strip():
        return MASK_DEFAULT
    return normalize_mask(str(raw))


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
    For validated patterns (Phase 1d) a shape counts only when its
    checksum validator accepts a regex match in the string.
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path, text in _iter_strings(arguments):
        for pattern in PATTERNS:
            if (pattern.name, path) in seen:
                continue
            if _pattern_matches(pattern, text):
                seen.add((pattern.name, path))
                findings.append(
                    {"type": pattern.name, "arg_path": path, "score_milli": SCORE_MILLI}
                )
    findings.sort(key=lambda f: (f["arg_path"], f["type"]))
    return findings


def mask_arguments(
    arguments: Any, findings: Iterable[dict[str, Any]] | None
) -> tuple[Any, list[dict[str, Any]]]:
    """Phase 1b masking (pure): deep-copy ``arguments`` with secret spans replaced.

    For each finding (capped at ``MAX_FINDINGS`` like the scanner's
    recorded list) whose type is maskable (``MASKABLE_TYPES``), every
    span matched by that pattern's regex -- the *same* regex object the
    scanner searches with (``_PATTERN_BY_NAME``, derived from
    ``PATTERNS``) -- in the string at the finding's ``arg_path`` is
    replaced with ``[REDACTED:<TYPE>]``. For validated patterns
    (``CREDIT_CARD``, ``IBAN``) only validator-passing matches are
    replaced, exactly their regex spans; checksum-invalid candidates
    are left untouched. ``GENERIC_SECRET_ASSIGNMENT``
    findings are deliberately ignored (see ``MASKABLE_TYPES``): masking
    a whole ``key = "…"`` assignment would corrupt legitimate
    structured config. Malformed/unknown findings are skipped.
    Non-string leaves are copied untouched. The input is never mutated;
    the result is a fresh structure (dicts/lists/tuples rebuilt,
    other leaves deep-copied).

    Returns ``(masked_arguments, mask_record)`` where ``mask_record``
    is a list of ``{"type", "arg_path"}`` dicts -- one per finding that
    actually replaced at least one span -- sorted by (arg_path, type)
    like findings. It never contains matched text, so it is safe to
    hash-chain into the receipt/ledger inside the content_classifier
    record. Masking replaces matched spans only (e.g. a PEM header, not
    the key body that follows it -- the pattern matches the header).
    """
    wanted: dict[str, set[str]] = {}
    capped = ([] if findings is None else list(findings))[:MAX_FINDINGS]
    for finding in capped:
        if not isinstance(finding, dict):
            continue
        ftype = finding.get("type")
        fpath = finding.get("arg_path")
        if ftype not in MASKABLE_TYPES or not isinstance(fpath, str):
            continue
        wanted.setdefault(fpath, set()).add(ftype)

    replaced: set[tuple[str, str]] = set()

    def _walk(value: Any, path: str = "") -> Any:
        # Path generation mirrors _iter_strings exactly (bare top-level
        # keys, dotted nesting, bracketed list items), so a finding's
        # arg_path lands on the same leaf the scanner reported.
        if isinstance(value, str):
            masked_text = value
            for ftype in sorted(wanted.get(path, ())):
                new_text = _mask_pattern_spans(masked_text, _PATTERN_OBJ_BY_NAME[ftype])
                if new_text != masked_text:
                    replaced.add((ftype, path))
                    masked_text = new_text
            return masked_text
        if isinstance(value, dict):
            return {
                key: _walk(item, f"{key}" if not path else f"{path}.{key}")
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [_walk(item, f"{path}[{index}]") for index, item in enumerate(value)]
        if isinstance(value, tuple):
            return tuple(_walk(item, f"{path}[{index}]") for index, item in enumerate(value))
        return copy.deepcopy(value)

    masked_arguments = _walk(arguments)
    mask_record = [
        {"type": ftype, "arg_path": fpath}
        for ftype, fpath in sorted(replaced, key=lambda pair: (pair[1], pair[0]))
    ]
    return masked_arguments, mask_record


# Phase 1c pure core (response scanning). Top-level keys that mark a bare
# MCP tool-result dict as opposed to a JSON-RPC envelope/fragment carrying
# one under "result" (see `_response_root`).
_MCP_RESULT_KEYS = frozenset({"content", "structuredContent", "isError", "_meta"})


def _response_root(text: Any) -> str:
    """Starting ``response_path`` for ``text`` (see module docstring).

    A dict carrying ``result`` and none of the MCP result keys is an
    envelope/fragment, so paths keep their leading ``result.`` segment
    from an empty root. Everything else (bare MCP result dict/list, bare
    string, any other leaf) is rooted at ``result``.
    """
    if isinstance(text, dict) and "result" in text and not (_MCP_RESULT_KEYS & text.keys()):
        return ""
    return "result"


def scan_response_text(text: Any) -> list[dict[str, Any]]:
    """All findings in a tool result/response, sorted by (response_path, type).

    The egress complement of ``scan_arguments``: the SAME ``PATTERNS``
    regex table (never a second copy) over every string *value* in
    ``text`` -- a bare string, a bare MCP result (``content`` text blocks,
    ``structuredContent``, ``_meta``; see ``lokahi_ops.tool_result``), a
    ``{"result": ...}`` fragment, or a full JSON-RPC envelope -- with the
    location reported as ``response_path`` (e.g. ``result.content[0].text``,
    ``result.structuredContent.token``, bare text at ``result``) instead of
    ``arg_path``. One finding per (pattern, response_path), like 1a, and
    matched text is never included. Non-string leaves (and dict keys,
    mirroring the 1a scope limits) are not scanned. Pure: the gateway
    itself never calls this -- ``tools/mcp_relay.py`` calls it on
    correlated host results (see the Phase 1c module-docstring note).
    """
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for path, string in _iter_strings(text, _response_root(text)):
        for pattern in PATTERNS:
            if (pattern.name, path) in seen:
                continue
            if _pattern_matches(pattern, string):
                seen.add((pattern.name, path))
                findings.append(
                    {"type": pattern.name, "response_path": path, "score_milli": SCORE_MILLI}
                )
    findings.sort(key=lambda f: (f["response_path"], f["type"]))
    return findings


def mask_response_text(
    text: Any, findings: Iterable[dict[str, Any]] | None
) -> tuple[Any, list[dict[str, Any]]]:
    """Phase 1c masking (pure): deep-copy ``text`` with secret spans replaced.

    Mirrors ``mask_arguments`` span rules exactly: for each finding
    (capped at ``MAX_FINDINGS``) whose type is maskable
    (``MASKABLE_TYPES``), every span matched by that pattern's regex --
    the *same* regex object the scanner searches with
    (``_PATTERN_BY_NAME``, derived from ``PATTERNS``) -- in the string at
    the finding's ``response_path`` (``arg_path`` accepted as an alias) is
    replaced with ``[REDACTED:<TYPE>]``; for validated patterns
    (``CREDIT_CARD``, ``IBAN``) only validator-passing matches are
    replaced. ``GENERIC_SECRET_ASSIGNMENT``
    findings are deliberately ignored: reported, never masked. Malformed
    or unknown findings are skipped. Non-string leaves are copied
    untouched and the input is never mutated.

    Bare-string convenience: when ``text`` itself is a string it is one
    leaf, so maskable types in ``findings`` are applied regardless of the
    path they were reported at (the caller may pass the text leaf extracted
    from a nested result); the mask record then keeps the finding's
    ``response_path`` (or ``result`` when it carries none).

    Returns ``(masked_text, mask_record)`` where ``mask_record`` is a list
    of ``{"type", "response_path"}`` dicts -- one per finding that
    actually replaced at least one span -- sorted by (response_path, type)
    like findings. It never contains matched text.
    """
    capped = ([] if findings is None else list(findings))[:MAX_FINDINGS]
    wanted: dict[str, set[str]] = {}
    bare_types: set[str] = set()
    bare_paths: dict[str, str] = {}
    for finding in capped:
        if not isinstance(finding, dict):
            continue
        ftype = finding.get("type")
        if ftype not in MASKABLE_TYPES:
            continue
        fpath = finding.get("response_path")
        if not isinstance(fpath, str):
            fpath = finding.get("arg_path")
        bare_types.add(ftype)
        if isinstance(fpath, str):
            wanted.setdefault(fpath, set()).add(ftype)
            bare_paths.setdefault(ftype, fpath)

    replaced: set[tuple[str, str]] = set()

    if isinstance(text, str):
        masked_text = text
        for ftype in sorted(bare_types):
            new_text = _mask_pattern_spans(masked_text, _PATTERN_OBJ_BY_NAME[ftype])
            if new_text != masked_text:
                replaced.add((ftype, bare_paths.get(ftype, "result")))
                masked_text = new_text
        mask_record = [
            {"type": ftype, "response_path": fpath}
            for ftype, fpath in sorted(replaced, key=lambda pair: (pair[1], pair[0]))
        ]
        return masked_text, mask_record

    def _walk(value: Any, path: str) -> Any:
        # Path generation mirrors _iter_strings exactly (bare top-level
        # keys, dotted nesting, bracketed list items) from the same root
        # _response_root picked, so a finding's response_path lands on the
        # same leaf the scanner reported.
        if isinstance(value, str):
            masked_str = value
            for ftype in sorted(wanted.get(path, ())):
                new_str = _mask_pattern_spans(masked_str, _PATTERN_OBJ_BY_NAME[ftype])
                if new_str != masked_str:
                    replaced.add((ftype, path))
                    masked_str = new_str
            return masked_str
        if isinstance(value, dict):
            return {
                key: _walk(item, f"{key}" if not path else f"{path}.{key}")
                for key, item in value.items()
            }
        if isinstance(value, list):
            return [_walk(item, f"{path}[{index}]") for index, item in enumerate(value)]
        if isinstance(value, tuple):
            return tuple(_walk(item, f"{path}[{index}]") for index, item in enumerate(value))
        return copy.deepcopy(value)

    masked = _walk(text, _response_root(text))
    mask_record = [
        {"type": ftype, "response_path": fpath}
        for ftype, fpath in sorted(replaced, key=lambda pair: (pair[1], pair[0]))
    ]
    return masked, mask_record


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
