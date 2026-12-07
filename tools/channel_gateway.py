# -*- coding: utf-8 -*-
"""Channel-gateway core for remote approvals (T-349 slice 1).

A stdlib-only, network-free core for Telegram/WhatsApp-style approval cards:
the pure signing/verification and in-memory card state machine that a later,
approval-gated transport slice would sit on top of. There is deliberately
**no network client and no proxy integration in this slice** -- nothing here
imports the gateway stack, opens a socket, or executes a tool. See
``docs/channel-gateway.md`` for the architecture, threat model and the
credential/transport decisions that must be approved before live wiring.

Trust shape (design doc section 2): the channel gateway is an *untrusted
client outside the gate*. A chat callback can at most produce a signed
approval *request* that still flows through the normal evidence/gate path
in ``tools/mcp_stdio_proxy.py`` (digest-bound approvals, engine rules,
threshold consent). A verified callback here never executes a tool, never
writes the ledger, and never relaxes a verdict.

Data hygiene: ``ApprovalCard.target_summary`` is a caller-supplied,
pre-redacted string. This module never receives raw tool arguments -- the
caller (which sits at the gate seam and can run the T-359 content
classifier first) owns redaction. Nothing in a rendered callback payload
carries the summary or any argument value.

Callback authentication: ``sign_callback`` is HMAC-SHA256 (hex) over a
canonical, domain-separated string::

    lokahi-channel-callback-v1\n<card_id>\n<decision>\n<nonce>\n<expires_token>

``card_id`` and ``nonce`` are restricted to a compact charset without
separators (``[A-Za-z0-9][A-Za-z0-9._-]*``) so the canonical form and the
compact ``callback_data`` encoding below are unambiguous.
``expires_token`` is ``repr(float(expires_at))``, which round-trips exactly
through ``float()``.

Compact callbacks (slice 2, additive -- the full-HMAC form above is
untouched): Telegram caps ``callback_data`` at 64 bytes, which the 64-hex
signature blows. ``Gateway.issue_callback`` therefore registers an issued
callback server-side (card, decision, expiry) and hands back a short,
unguessable token (16 hex chars / 64 bits from ``secrets.token_hex`` by
default); the button carries only ``lg2|<token>|<decision>``. The registry
record is authoritative -- the decision in the payload is a convenience
hint, and a mismatch is rejected. See ``docs/channel-gateway.md`` section
3.1 for the token/burn semantics and residual risks.

Scope limits, deliberate for slice 1:
  * In-memory store only. Cards and consumed nonces live in process memory:
    a restart forgets both. That is safe here only because this slice is
    not wired to anything -- the forgotten cards are unknown to a restarted
    gateway and are rejected. A persistent store is a transport-slice
    decision and must persist the nonce log atomically with card state.
  * No rate limiting, no platform webhook verification, no chat-identity
    binding. Those belong to the transport slice (design doc sections 4-5).
  * ``now`` is always injected by the caller (the gateway clock decides
    when a window closes, mirroring the proxy's approval windows); this
    module never reads a clock itself, so verdicts are deterministic.
"""
from __future__ import annotations

import hashlib
import hmac
import math
import re
import secrets
import threading
from dataclasses import dataclass

CALLBACK_DOMAIN = "lokahi-channel-callback-v1"
CALLBACK_DATA_PREFIX = "lg1"
COMPACT_DATA_PREFIX = "lg2"

DECISION_APPROVE = "approve"
DECISION_DENY = "deny"
DECISIONS = (DECISION_APPROVE, DECISION_DENY)

STATUS_PENDING = "pending"
STATUS_APPROVED = "approved"
STATUS_DENIED = "denied"
STATUS_EXPIRED = "expired"
STATUSES = (STATUS_PENDING, STATUS_APPROVED, STATUS_DENIED, STATUS_EXPIRED)

# Machine-readable rejection/acceptance reasons on CallbackResult.reason.
REASON_APPROVED = "approved"
REASON_DENIED = "denied"
REASON_UNKNOWN_CARD = "unknown_card"
REASON_INVALID_SIGNATURE = "invalid_signature"
REASON_INVALID_DECISION = "invalid_decision"
REASON_MALFORMED_CALLBACK = "malformed_callback"
REASON_REPLAYED_NONCE = "replayed_nonce"
REASON_EXPIRED_CARD = "expired_card"
REASON_NOT_PENDING = "not_pending"
# Compact-callback reasons (slice 2). ``replayed_token`` is the compact
# analogue of ``replayed_nonce``; the rest have no lg1 counterpart.
REASON_UNKNOWN_TOKEN = "unknown_token"
REASON_DECISION_MISMATCH = "decision_mismatch"
REASON_REPLAYED_TOKEN = "replayed_token"

_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]*\Z")
_SIGNATURE_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_TOKEN_RE = re.compile(r"\A[0-9a-f]{12,32}\Z")
_DEFAULT_TOKEN_BYTES = 8  # 16 hex chars = 64 bits of entropy (floor: 12 chars / 48 bits)


def _validate_id(value: object, field: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(
            f"{field} must match [A-Za-z0-9][A-Za-z0-9._-]* (no separators), got {value!r}"
        )
    return value


def _validate_secret(secret: object) -> bytes:
    if isinstance(secret, (bytearray, memoryview)):
        secret = bytes(secret)
    if not isinstance(secret, bytes) or not secret:
        raise ValueError("secret must be non-empty bytes")
    return secret


def _validate_time(value: object, field: str) -> float:
    # bool is an int subclass; a True/False timestamp is a caller bug, not 1/0.
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field} must be an epoch float, got {type(value).__name__}")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field} must be finite, got {result!r}")
    return result


def _expiry_token(expires_at: float) -> str:
    """Canonical expiry spelling shared by signatures and callback_data.

    ``repr(float(...))`` round-trips exactly through ``float()``, so a
    token parsed out of callback_data re-signs to the same signature.
    """
    return repr(float(expires_at))


@dataclass
class ApprovalCard:
    """One escalation presented for remote approval.

    ``target_summary`` is caller-supplied and pre-redacted (see module
    docstring): this dataclass accepts no raw tool arguments by design --
    there is no field that could carry them.
    """

    card_id: str
    tool_name: str
    target_summary: str
    created_at: float
    expires_at: float
    status: str = STATUS_PENDING

    def __post_init__(self) -> None:
        _validate_id(self.card_id, "card_id")
        if not isinstance(self.tool_name, str) or not self.tool_name.strip():
            raise ValueError("tool_name must be a non-empty string")
        if not isinstance(self.target_summary, str):
            raise ValueError("target_summary must be a (pre-redacted) string")
        self.created_at = _validate_time(self.created_at, "created_at")
        self.expires_at = _validate_time(self.expires_at, "expires_at")
        if self.expires_at <= self.created_at:
            raise ValueError("expires_at must be after created_at")
        if self.status not in STATUSES:
            raise ValueError(f"status must be one of {'|'.join(STATUSES)}, got {self.status!r}")

    @property
    def tool(self) -> str:
        """Alias for ``tool_name`` (the short name transports tend to use)."""
        return self.tool_name

    @property
    def summary(self) -> str:
        """Alias for ``target_summary``."""
        return self.target_summary


def _canonical_callback(card_id: str, decision: str, nonce: str, expires_at: float) -> str:
    return "\n".join(
        (CALLBACK_DOMAIN, card_id, decision, nonce, _expiry_token(expires_at))
    )


def sign_callback(secret: bytes, card_id: str, decision: str, nonce: str, expires_at: float) -> str:
    """HMAC-SHA256 hex signature over the canonical callback string.

    Raises ValueError on malformed inputs (empty/non-bytes secret, card_id
    or nonce outside the compact charset, decision not approve/deny,
    non-finite expiry): signing a malformed callback must never silently
    produce a usable signature.
    """
    secret = _validate_secret(secret)
    _validate_id(card_id, "card_id")
    _validate_id(nonce, "nonce")
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {'|'.join(DECISIONS)}, got {decision!r}")
    expires_at = _validate_time(expires_at, "expires_at")
    canonical = _canonical_callback(card_id, decision, nonce, expires_at)
    return hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def verify_callback(
    secret: bytes,
    card_id: str,
    decision: str,
    nonce: str,
    expires_at: float,
    signature: object,
    now: float | None = None,
) -> bool:
    """Constant-time check of a callback signature. Never raises.

    Rejects (returns False) on: malformed inputs of any kind, a decision
    outside approve/deny, a non-hex or wrong-length signature, a signature
    mismatch, and -- when ``now`` is given -- an expiry at or before
    ``now`` (the same ``now >= closes`` convention as the proxy's approval
    windows: at the expiry instant the callback is already too late).
    Pass ``now=None`` for a pure cryptographic check.
    """
    try:
        secret_bytes = _validate_secret(secret)
        _validate_id(card_id, "card_id")
        _validate_id(nonce, "nonce")
        if decision not in DECISIONS:
            return False
        expires_at_value = _validate_time(expires_at, "expires_at")
        if now is not None:
            now_value = _validate_time(now, "now")
            if now_value >= expires_at_value:
                return False
        if not isinstance(signature, str) or not _SIGNATURE_RE.match(signature):
            return False
        expected = sign_callback(secret_bytes, card_id, decision, nonce, expires_at_value)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(expected, signature.lower())


@dataclass(frozen=True)
class CallbackResult:
    """Outcome of ``Gateway.handle_callback``.

    ``ok`` is True only when an authenticated callback was applied to a
    pending card (approve -> status ``approved``, deny -> ``denied``).
    Every rejection has ``ok=False``, a machine-readable ``reason``, and --
    expiry aside -- leaves the card exactly as it was. ``status`` is the
    card's status after handling (None for an unknown card).
    """

    ok: bool
    reason: str
    card_id: str | None
    status: str | None
    decision: str | None

    @property
    def accepted(self) -> bool:
        """Alias for ``ok``: the callback was authenticated and applied."""
        return self.ok


@dataclass
class _IssuedCallback:
    """One server-side compact-callback registry record (slice 2).

    The record -- never the payload bytes -- is authoritative for card,
    decision and expiry. ``burned`` flips on the first presentation of this
    token with a matching decision (see ``handle_compact_callback``);
    records are kept after burning/expiry so a replay is distinguishable
    from an unknown token and a token is never reissued in-process.
    """

    token: str
    card_id: str
    decision: str
    expires_at: float
    burned: bool = False


def _default_token_factory() -> str:
    """Production token source: 64 bits from the OS CSPRNG, hex-encoded."""
    return secrets.token_hex(_DEFAULT_TOKEN_BYTES)


class Gateway:
    """In-memory approval-card store and callback state machine.

    Slice 1 only: cards and consumed nonces are process memory (see module
    docstring). ``secret`` is the callback HMAC key; it never leaves this
    object and is never rendered into a card.

    ``token_factory`` (slice 2, keyword-only) mints compact-callback
    tokens; it must return 12-32 lowercase hex chars and is called under
    the gateway lock, so it must be fast and non-reentrant. The default is
    ``secrets.token_hex(8)`` (64-bit tokens). Inject a deterministic
    factory in tests only -- never in production.
    """

    def __init__(self, secret: bytes, *, token_factory=None) -> None:
        self._secret = _validate_secret(secret)
        if token_factory is not None and not callable(token_factory):
            raise ValueError("token_factory must be callable or None")
        self._token_factory = token_factory if token_factory is not None else _default_token_factory
        self._cards: dict[str, ApprovalCard] = {}
        self._spent_nonces: set[str] = set()
        self._issued_callbacks: dict[str, _IssuedCallback] = {}
        self._lock = threading.Lock()

    def issue(self, card: ApprovalCard) -> ApprovalCard:
        """Register a pending card. Duplicates and non-pending cards raise."""
        if not isinstance(card, ApprovalCard):
            raise ValueError(f"issue() needs an ApprovalCard, got {type(card).__name__}")
        if card.status != STATUS_PENDING:
            raise ValueError(f"only a pending card can be issued, got status {card.status!r}")
        with self._lock:
            if card.card_id in self._cards:
                raise ValueError(f"duplicate card_id {card.card_id!r}")
            self._cards[card.card_id] = card
        return card

    def get(self, card_id: str) -> ApprovalCard | None:
        """The stored card object for ``card_id``, or None if unknown."""
        with self._lock:
            return self._cards.get(card_id)

    def handle_callback(
        self,
        card_id: str,
        decision: str,
        nonce: str,
        signature: str,
        now: float,
    ) -> CallbackResult:
        """Apply one channel callback. Deny-by-default; deterministic.

        Order of checks (any failure leaves the card unchanged except the
        expiry transition, step 5):

        1. Malformed input (bad types, empty fields, non-finite ``now``,
           decision outside approve/deny) -> ``malformed_callback`` /
           ``invalid_decision``.
        2. Unknown card -> ``unknown_card``.
        3. Signature verified (constant-time, against the stored card's
           expiry) -> ``invalid_signature``. Unauthenticated input changes
           nothing and does not spend the nonce, so a forged attempt cannot
           burn a legitimate callback's nonce.
        4. Nonce already spent -> ``replayed_nonce``, even with a valid
           signature. An authenticated nonce is spent here, before the
           expiry/status checks, so it can never be used twice.
        5. Card pending but ``now >= expires_at`` -> the card transitions
           to ``expired`` and the result is ``expired_card``; an expired
           card never approves, whatever the decision.
        6. Card no longer pending -> ``not_pending``.
        7. Apply: approve -> ``approved``, deny -> ``denied``.
        """
        # 1. Shape checks. Nothing here may raise: a hostile callback is data.
        try:
            now_value = _validate_time(now, "now")
            _validate_id(card_id, "card_id")
            _validate_id(nonce, "nonce")
        except (ValueError, TypeError):
            return CallbackResult(False, REASON_MALFORMED_CALLBACK, None, None, None)
        if not isinstance(signature, str) or not signature:
            return CallbackResult(False, REASON_MALFORMED_CALLBACK, card_id, None, None)
        if decision not in DECISIONS:
            return CallbackResult(False, REASON_INVALID_DECISION, card_id, None, None)

        with self._lock:
            # 2. Unknown card.
            card = self._cards.get(card_id)
            if card is None:
                return CallbackResult(False, REASON_UNKNOWN_CARD, card_id, None, decision)

            # 3. Authenticate before touching any state (crypto-only check;
            #    expiry is step 5, against the stored card's own expiry).
            if not verify_callback(
                self._secret, card_id, decision, nonce, card.expires_at, signature
            ):
                return CallbackResult(
                    False, REASON_INVALID_SIGNATURE, card_id, card.status, decision
                )

            # 4. Single-use nonce: replay is rejected even with a valid
            #    signature, and the nonce is spent on first authenticated use.
            if nonce in self._spent_nonces:
                return CallbackResult(
                    False, REASON_REPLAYED_NONCE, card_id, card.status, decision
                )
            self._spent_nonces.add(nonce)

            # 5. Expiry: the one failure that mutates state.
            if card.status == STATUS_EXPIRED or (
                card.status == STATUS_PENDING and now_value >= card.expires_at
            ):
                card.status = STATUS_EXPIRED
                return CallbackResult(
                    False, REASON_EXPIRED_CARD, card_id, card.status, decision
                )

            # 6. Only a pending card can be decided.
            if card.status != STATUS_PENDING:
                return CallbackResult(False, REASON_NOT_PENDING, card_id, card.status, decision)

            # 7. Apply the decision.
            card.status = STATUS_APPROVED if decision == DECISION_APPROVE else STATUS_DENIED
            reason = REASON_APPROVED if decision == DECISION_APPROVE else REASON_DENIED
            return CallbackResult(True, reason, card_id, card.status, decision)

    def _fresh_token_locked(self) -> str:
        """A never-before-issued token. Caller must hold ``self._lock``.

        Retries a colliding factory a bounded number of times, then raises:
        a factory stuck on one value must fail loudly at issue time, never
        silently reissue a live/burned token.
        """
        for _ in range(10):
            token = self._token_factory()
            if not isinstance(token, str) or not _TOKEN_RE.match(token):
                raise ValueError(
                    "token_factory must return 12-32 lowercase hex characters, "
                    f"got {token!r}"
                )
            if token not in self._issued_callbacks:
                return token
        raise ValueError("token_factory kept returning already-issued tokens")

    def issue_callback(
        self,
        card_id: str,
        decision: str,
        now: float,
        ttl: float | None = None,
    ) -> str:
        """Register one compact callback and return its bare token.

        The registry record binds the token to ``(card_id, decision,
        expiry)``; the token string alone (12-32 hex chars, 16 by default)
        is what a button carries alongside the decision hint. Expiry is
        the card's own ``expires_at``, optionally tightened by ``ttl``
        (seconds from ``now``) -- never extended past the card's expiry.

        Raises ValueError on caller bugs (unlike ``handle_*``, nothing
        arrives from an attacker here): malformed id/decision/now/ttl,
        unknown card, card not pending, or a card already expired at
        ``now``. Re-issuing for a still-pending card mints an additional
        live token; the card-once guard in ``handle_compact_callback``
        bounds the damage, but a transport should render a card once.
        """
        _validate_id(card_id, "card_id")
        if decision not in DECISIONS:
            raise ValueError(f"decision must be one of {'|'.join(DECISIONS)}, got {decision!r}")
        now_value = _validate_time(now, "now")
        ttl_value: float | None = None
        if ttl is not None:
            if isinstance(ttl, bool) or not isinstance(ttl, (int, float)):
                raise ValueError(f"ttl must be a positive number of seconds, got {ttl!r}")
            ttl_value = float(ttl)
            if not math.isfinite(ttl_value) or ttl_value <= 0:
                raise ValueError(f"ttl must be finite and positive, got {ttl!r}")
        with self._lock:
            card = self._cards.get(card_id)
            if card is None:
                raise ValueError(f"issue_callback for unknown card_id {card_id!r}")
            if card.status != STATUS_PENDING:
                raise ValueError(
                    f"issue_callback needs a pending card, got status {card.status!r}"
                )
            if now_value >= card.expires_at:
                raise ValueError("issue_callback for a card already expired at now")
            expires_at = card.expires_at
            if ttl_value is not None:
                expires_at = min(card.expires_at, now_value + ttl_value)
            token = self._fresh_token_locked()
            self._issued_callbacks[token] = _IssuedCallback(
                token=token, card_id=card_id, decision=decision, expires_at=expires_at
            )
        return token

    def handle_compact_callback(self, callback_data: object, now: float) -> CallbackResult:
        """Apply one ``lg2|<token>|<decision>`` callback. Never raises.

        The registry record is authoritative: the token names the record,
        and the record's card/decision/expiry decide the outcome. The
        decision carried in the payload is only a hint that must match
        the record. Order of checks (mirroring ``handle_callback``):

        1. Malformed input (non-string/empty ``callback_data``, wrong
           shape or prefix, token outside 12-32 lowercase hex, non-finite
           ``now``) -> ``malformed_callback``.
        2. Token not in the registry -> ``unknown_token``.
        3. Presented decision outside approve/deny ->
           ``invalid_decision``; presented decision != registry decision
           -> ``decision_mismatch``. Neither burns the token: a forged
           flip must not spend the legitimate button.
        4. Token already burned -> ``replayed_token``.
        5. **Burn.** A valid token presented with its matching decision
           is single-use from here, even if the next checks reject it --
           the compact analogue of spending the nonce in step 4 of
           ``handle_callback``.
        6. Expiry: the card is already ``expired``, or is pending and
           ``now`` is at/after the token expiry (registry expiry, which
           is <= the card expiry; a ttl-tightened token expires on its
           own clock) -> ``expired_card``. A still-pending card whose
           own expiry has passed transitions to ``expired``; a card
           killed only by a short token ttl stays pending.
        7. Card no longer pending -> ``not_pending`` (token burned).
        8. Apply the *registry* decision: approve -> ``approved``,
           deny -> ``denied``.
        """
        # 1. Shape checks. Nothing here may raise: a hostile callback is data.
        try:
            now_value = _validate_time(now, "now")
        except (ValueError, TypeError):
            return CallbackResult(False, REASON_MALFORMED_CALLBACK, None, None, None)
        if not isinstance(callback_data, str) or not callback_data:
            return CallbackResult(False, REASON_MALFORMED_CALLBACK, None, None, None)
        parts = callback_data.split("|")
        if len(parts) != 3 or parts[0] != COMPACT_DATA_PREFIX or not _TOKEN_RE.match(parts[1]):
            return CallbackResult(False, REASON_MALFORMED_CALLBACK, None, None, None)
        _, token, presented = parts
        presented_valid = presented if presented in DECISIONS else None

        with self._lock:
            # 2. Unknown token (includes tokens minted by another gateway).
            record = self._issued_callbacks.get(token)
            if record is None:
                return CallbackResult(
                    False, REASON_UNKNOWN_TOKEN, None, None, presented_valid
                )
            card = self._cards.get(record.card_id)
            if card is None:  # defensive: records only exist for known cards
                return CallbackResult(
                    False, REASON_UNKNOWN_CARD, record.card_id, None, presented_valid
                )

            # 3. Decision checks against the authoritative record. No burn:
            #    a tampered/forged decision cannot spend the real button.
            if presented not in DECISIONS:
                return CallbackResult(
                    False, REASON_INVALID_DECISION, record.card_id, card.status, None
                )
            if presented != record.decision:
                return CallbackResult(
                    False, REASON_DECISION_MISMATCH, record.card_id, card.status, presented
                )

            # 4. Single-use: a burned token is spent whatever comes next.
            if record.burned:
                return CallbackResult(
                    False, REASON_REPLAYED_TOKEN, record.card_id, card.status, presented
                )

            # 5. Burn on first valid token+decision-match presentation.
            record.burned = True

            # 6. Expiry: the one failure that can mutate card state.
            if card.status == STATUS_EXPIRED or (
                card.status == STATUS_PENDING and now_value >= record.expires_at
            ):
                if card.status == STATUS_PENDING and now_value >= card.expires_at:
                    card.status = STATUS_EXPIRED
                return CallbackResult(
                    False, REASON_EXPIRED_CARD, record.card_id, card.status, presented
                )

            # 7. Only a pending card can be decided.
            if card.status != STATUS_PENDING:
                return CallbackResult(
                    False, REASON_NOT_PENDING, record.card_id, card.status, presented
                )

            # 8. Apply the registry decision (presented == record here).
            card.status = (
                STATUS_APPROVED if record.decision == DECISION_APPROVE else STATUS_DENIED
            )
            reason = (
                REASON_APPROVED if record.decision == DECISION_APPROVE else REASON_DENIED
            )
            return CallbackResult(True, reason, record.card_id, card.status, record.decision)


def _callback_data(secret: bytes, card_id: str, decision: str, nonce: str, expires_at: float) -> str:
    """Compact callback payload: prefix|card_id|decision|nonce|expiry|sig.

    Carries nothing else -- no tool name, no target summary, no arguments.
    ``card_id``/``nonce`` charset excludes ``|``, expiry token and hex
    signature cannot contain it either, so splitting is unambiguous.
    """
    signature = sign_callback(secret, card_id, decision, nonce, expires_at)
    return "|".join(
        (CALLBACK_DATA_PREFIX, card_id, decision, nonce, _expiry_token(expires_at), signature)
    )


def parse_callback_data(data: object) -> dict:
    """Parse ``_callback_data`` output back into its fields.

    Returns ``{"card_id", "decision", "nonce", "expires_at", "signature"}``.
    Raises ValueError on any malformed input. Parsing proves nothing about
    authenticity -- feed the fields to ``Gateway.handle_callback`` (or
    ``verify_callback``), which re-checks the signature.
    """
    if not isinstance(data, str):
        raise ValueError("callback_data must be a string")
    parts = data.split("|")
    if len(parts) != 6 or parts[0] != CALLBACK_DATA_PREFIX:
        raise ValueError("callback_data has an unrecognised shape")
    _, card_id, decision, nonce, expiry_token, signature = parts
    _validate_id(card_id, "card_id")
    _validate_id(nonce, "nonce")
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {'|'.join(DECISIONS)}, got {decision!r}")
    if not _SIGNATURE_RE.match(signature):
        raise ValueError("signature must be 64 hex characters")
    if not expiry_token:
        raise ValueError("callback_data is missing its expiry")
    expires_at = _validate_time(float(expiry_token), "expires_at")
    return {
        "card_id": card_id,
        "decision": decision,
        "nonce": nonce,
        "expires_at": expires_at,
        "signature": signature,
    }


def _card_text(card: ApprovalCard) -> str:
    """The one card-text shape, shared by ``render_card`` and
    ``render_card_compact`` so the compact form cannot drift from it:
    tool name, caller-supplied (pre-redacted) summary, card id, expiry."""
    return "\n".join(
        (
            "Lokahi approval requested",
            f"Tool: {card.tool_name}",
            f"Target: {card.target_summary}",
            f"Card: {card.card_id}",
            f"Expires: {_expiry_token(card.expires_at)}",
        )
    )


def render_card(card: ApprovalCard, secret: bytes, nonce: str) -> dict:
    """Render a card as plain ``text`` plus Approve/Deny ``buttons``.

    The text carries the tool name, the caller-supplied (pre-redacted)
    target summary, the card id and the expiry -- nothing else. Each
    button's ``callback_data`` is the compact signed payload from
    ``_callback_data``; a transport hands it back verbatim on tap.
    Rendering is pure formatting: it does not check status (the gateway
    enforces pending/expiry at callback time) and it signs with the given
    ``nonce`` exactly once per button.
    """
    if not isinstance(card, ApprovalCard):
        raise ValueError(f"render_card() needs an ApprovalCard, got {type(card).__name__}")
    secret = _validate_secret(secret)
    _validate_id(nonce, "nonce")
    text = _card_text(card)
    return {
        "text": text,
        "buttons": [
            {
                "label": "Approve",
                "callback_data": _callback_data(
                    secret, card.card_id, DECISION_APPROVE, nonce, card.expires_at
                ),
            },
            {
                "label": "Deny",
                "callback_data": _callback_data(
                    secret, card.card_id, DECISION_DENY, nonce, card.expires_at
                ),
            },
        ],
    }


def _compact_callback_data(token: str, decision: str) -> str:
    """Compact callback payload: ``lg2|<token>|<decision>``.

    With tokens capped at 32 hex chars this is at most 44 bytes -- always
    inside Telegram's 64-byte ``callback_data`` cap, by construction.
    Carries nothing else: no card id (the registry record holds it), no
    tool name, no summary.
    """
    if not isinstance(token, str) or not _TOKEN_RE.match(token):
        raise ValueError("token must be 12-32 lowercase hex characters")
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {'|'.join(DECISIONS)}, got {decision!r}")
    return "|".join((COMPACT_DATA_PREFIX, token, decision))


def parse_compact_callback_data(data: object) -> dict:
    """Parse ``_compact_callback_data`` output into ``{"token", "decision"}``.

    Raises ValueError on any malformed input. Parsing proves nothing
    about authenticity or liveness -- feed the string to
    ``Gateway.handle_compact_callback``, which resolves the token against
    the registry.
    """
    if not isinstance(data, str):
        raise ValueError("callback_data must be a string")
    parts = data.split("|")
    if len(parts) != 3 or parts[0] != COMPACT_DATA_PREFIX:
        raise ValueError("callback_data has an unrecognised shape")
    _, token, decision = parts
    if not _TOKEN_RE.match(token):
        raise ValueError("token must be 12-32 lowercase hex characters")
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {'|'.join(DECISIONS)}, got {decision!r}")
    return {"token": token, "decision": decision}


def render_card_compact(card: ApprovalCard, gateway: Gateway, now: float) -> dict:
    """Render a card whose buttons fit Telegram's 64-byte ``callback_data``.

    Same ``{"text", "buttons": [{label, callback_data}]}`` shape and same
    text as ``render_card`` (shared ``_card_text``); only the payload
    differs: each button mints a fresh registry token via
    ``gateway.issue_callback`` (Approve and Deny get *different* tokens,
    unlike the shared nonce in ``render_card``).

    The card must already be registered pending in ``gateway`` (raise via
    ``issue_callback`` otherwise) -- registration is the trusted side
    recording state before anything leaves the building. Rendering is
    NOT pure formatting here: it spends registry state, so render a card
    once.
    """
    if not isinstance(card, ApprovalCard):
        raise ValueError(
            f"render_card_compact() needs an ApprovalCard, got {type(card).__name__}"
        )
    if not isinstance(gateway, Gateway):
        raise ValueError(
            f"render_card_compact() needs a Gateway, got {type(gateway).__name__}"
        )
    approve_token = gateway.issue_callback(card.card_id, DECISION_APPROVE, now)
    deny_token = gateway.issue_callback(card.card_id, DECISION_DENY, now)
    return {
        "text": _card_text(card),
        "buttons": [
            {
                "label": "Approve",
                "callback_data": _compact_callback_data(approve_token, DECISION_APPROVE),
            },
            {
                "label": "Deny",
                "callback_data": _compact_callback_data(deny_token, DECISION_DENY),
            },
        ],
    }


__all__ = [
    "CALLBACK_DATA_PREFIX",
    "CALLBACK_DOMAIN",
    "COMPACT_DATA_PREFIX",
    "DECISIONS",
    "DECISION_APPROVE",
    "DECISION_DENY",
    "REASON_APPROVED",
    "REASON_DECISION_MISMATCH",
    "REASON_DENIED",
    "REASON_EXPIRED_CARD",
    "REASON_INVALID_DECISION",
    "REASON_INVALID_SIGNATURE",
    "REASON_MALFORMED_CALLBACK",
    "REASON_NOT_PENDING",
    "REASON_REPLAYED_NONCE",
    "REASON_REPLAYED_TOKEN",
    "REASON_UNKNOWN_CARD",
    "REASON_UNKNOWN_TOKEN",
    "STATUSES",
    "STATUS_APPROVED",
    "STATUS_DENIED",
    "STATUS_EXPIRED",
    "STATUS_PENDING",
    "ApprovalCard",
    "CallbackResult",
    "Gateway",
    "parse_callback_data",
    "parse_compact_callback_data",
    "render_card",
    "render_card_compact",
    "sign_callback",
    "verify_callback",
]
