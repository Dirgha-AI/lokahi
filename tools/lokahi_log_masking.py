# -*- coding: utf-8 -*-
"""Pure value-level PII and credential masking for decision logs.

This module is stdlib-only and has no I/O.  It is the value-masking half of
the decision-log contract: key-name masking runs first in
``lokahi_decision_log`` and then every surviving string value is scanned for
email addresses, phone numbers, payment cards (Luhn-valid), national
identifiers, one-time codes and inline secret assignments.

The function is deterministic, never mutates its input, and is idempotent:
masking an already-masked value produces the same value with zero further
redactions.  Cycles and extreme nesting collapse to the caller's placeholder.
"""
from __future__ import annotations

import math
import re
from typing import Any, Mapping

EMAIL = "EMAIL"
PHONE = "PHONE"
CARD = "CARD"
AADHAAR = "AADHAAR"
PAN = "PAN"
OTP = "OTP"
SECRET = "SECRET"

PLACEHOLDERS = {
    EMAIL: "[EMAIL]",
    PHONE: "[PHONE]",
    CARD: "[CARD]",
    AADHAAR: "[AADHAAR]",
    PAN: "[PAN]",
    OTP: "[OTP]",
    SECRET: "[SECRET]",
}

_DEPTH_LIMIT = 100

_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\b"
)
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_AADHAAR_RE = re.compile(
    r"(?<!\d)(?<!\d )(?<!\d-)\d{4}[ -]\d{4}[ -]\d{4}(?![\s-]?\d)|(?<!\d)\d{12}(?!\d)"
)
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_PHONE_RE = re.compile(
    r"(?<![\w.])(?:\+\d{1,3}[ -]?)?(?:\(?\d{2,4}\)?[ -]?)?\d{3,5}[ -]?\d{3,5}(?![\w.])"
)
_OTP_RE = re.compile(
    r"(?i)\b(otp|code|verification(?:\s+code)?|2fa)(\s*(?:[:=#-]|\bis\b)?\s*)(\d{4,8})\b"
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|"
    r"authorization|credential|client[_-]?secret)\b(\s*[:=]\s*|\s+)([^\s,;]+)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{6,}")
_SECRET_KEY_CONTEXT = ("otp", "code", "verification", "2fa")


def _luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for index, ch in enumerate(reversed(digits)):
        value = ord(ch) - 48
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _card_repl(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = "".join(ch for ch in raw if ch.isdigit())
    if _luhn_ok(digits):
        return PLACEHOLDERS[CARD]
    return raw


def _phone_repl(match: re.Match[str]) -> str:
    raw = match.group(0)
    digits = "".join(ch for ch in raw if ch.isdigit())
    if not (10 <= len(digits) <= 15):
        return raw
    # Epoch-second strings are timestamps, not phone numbers.
    if len(digits) == 10 and digits[0] == "1" and digits[1] in "56789":
        return raw
    # A bare 4-4-4 national identifier is handled by the Aadhaar pass first.
    if re.fullmatch(r"\d{4}[ -]\d{4}[ -]\d{4}", raw.strip()):
        return raw
    return PLACEHOLDERS[PHONE]


def mask_text(text: str, *, key: str = "") -> tuple[str, int]:
    """Mask PII/secret spans in one string.  Returns ``(masked, count)``."""
    if not isinstance(text, str) or not text:
        return text, 0
    redactions = 0
    out = text
    key_l = key.lower() if isinstance(key, str) else ""
    # OTP under an explicit key context (e.g. {"otp": "123456"}).
    if any(token in key_l for token in _SECRET_KEY_CONTEXT):
        stripped = out.strip()
        if re.fullmatch(r"\d{4,8}", stripped):
            return PLACEHOLDERS[OTP], 1

    def sub(pattern: re.Pattern[str], repl: Any, value: str) -> tuple[str, int]:
        if callable(repl):
            result = pattern.sub(repl, value)
        else:
            result = pattern.sub(repl, value)
        return result, (1 if result != value else 0)

    out, count = sub(_SECRET_ASSIGN_RE, lambda m: f"{m.group(1)}{m.group(2)}{PLACEHOLDERS[SECRET]}", out)
    if count:
        redactions += count
    out, count = sub(_BEARER_RE, PLACEHOLDERS[SECRET], out)
    if count:
        redactions += count
    out, count = sub(_EMAIL_RE, PLACEHOLDERS[EMAIL], out)
    if count:
        redactions += count
    out, count = sub(_PAN_RE, PLACEHOLDERS[PAN], out)
    if count:
        redactions += count
    out, count = sub(_CARD_CANDIDATE_RE, _card_repl, out)
    if count:
        redactions += count
    out, count = sub(_AADHAAR_RE, PLACEHOLDERS[AADHAAR], out)
    if count:
        redactions += count
    out, count = sub(_OTP_RE, PLACEHOLDERS[OTP], out)
    if count:
        redactions += count
    out, count = sub(_PHONE_RE, _phone_repl, out)
    if count:
        redactions += count
    return out, redactions


def mask_pii(value: Any, *, placeholder: str = "[MASKED]") -> tuple[Any, int]:
    """Deep-copy ``value`` masking PII/secret spans in every string.

    Non-string scalars are returned unchanged.  Containers are copied so the
    caller's object is never mutated.  Sets are sorted by ``repr`` for
    deterministic output.  Returns ``(masked_value, redactions)``.
    """
    return _mask_pii(value, placeholder, set(), 0)


def _mask_pii(value: Any, placeholder: str, seen: set[int], depth: int) -> tuple[Any, int]:
    if depth > _DEPTH_LIMIT:
        return placeholder, 1
    if isinstance(value, str):
        return mask_text(value)
    if isinstance(value, Mapping):
        marker = id(value)
        if marker in seen:
            return placeholder, 1
        seen.add(marker)
        try:
            out: dict[str, Any] = {}
            total = 0
            for key, item in value.items():
                name = key if isinstance(key, str) else str(key)
                masked, count = _mask_pii(item, placeholder, seen, depth + 1)
                if isinstance(masked, str) and not count:
                    masked, count = mask_text(masked, key=name)
                out[name] = masked
                total += count
            return out, total
        finally:
            seen.discard(marker)
    if isinstance(value, (list, tuple)):
        marker = id(value)
        if marker in seen:
            return placeholder, 1
        seen.add(marker)
        try:
            out_list: list[Any] = []
            total = 0
            for item in value:
                masked, count = _mask_pii(item, placeholder, seen, depth + 1)
                out_list.append(masked)
                total += count
            return out_list, total
        finally:
            seen.discard(marker)
    if isinstance(value, (set, frozenset)):
        try:
            items = sorted(value, key=repr)
        except Exception:  # noqa: BLE001
            items = list(value)
        out_list = []
        total = 0
        for item in items:
            masked, count = _mask_pii(item, placeholder, seen, depth + 1)
            out_list.append(masked)
            total += count
        return out_list, total
    if value is None or isinstance(value, (bool, int)):
        return value, 0
    if isinstance(value, float):
        return (value if math.isfinite(value) else str(value)), 0
    if isinstance(value, (bytes, bytearray)):
        text = bytes(value).decode("utf-8", errors="replace")
        return mask_text(text)
    try:
        text = str(value)
    except Exception:  # noqa: BLE001
        return placeholder, 1
    return mask_text(text)


__all__ = [
    "EMAIL", "PHONE", "CARD", "AADHAAR", "PAN", "OTP", "SECRET",
    "PLACEHOLDERS", "mask_text", "mask_pii",
]
