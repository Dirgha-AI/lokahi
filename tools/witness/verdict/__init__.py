"""Hetu verdict determinism (H1): reference, independent impl, vectors, CLI."""

from .reference import (
    VERDICT_SPEC_VERSION,
    VerdictInputError,
    VerdictResult,
    evaluate_request,
    evaluate_text,
    parse_request_text,
)

__all__ = [
    "VERDICT_SPEC_VERSION",
    "VerdictInputError",
    "VerdictResult",
    "evaluate_request",
    "evaluate_text",
    "parse_request_text",
]
