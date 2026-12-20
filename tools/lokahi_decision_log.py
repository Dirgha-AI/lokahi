# -*- coding: utf-8 -*-
"""Decision-log streaming with masking -- NDJSON export of PDP decisions.

Gap 3 from ``competitive/opa/GAPS.md`` (OPA parity): OPA's decision-log
plugin streams every evaluation to a configured destination, with a masking
option that redacts sensitive fields. Lokahi already had the two halves this
builds on -- the signed ledger / receipt records in ``lokahi`` and the
row normalisation in ``lokahi_decision_log_ui`` (one vocabulary for verdict,
outcome, policy version and receipt state). This module is the streaming
export on top of them:

* :class:`DecisionLogger` consumes an existing ledger entry, a normalised
  UI row, a ``DecideResult`` dict, or any mapping in those shapes, and emits
  exactly one JSON line (NDJSON) per decision.
* The line carries a stable schema -- always the same keys, in every sink::

      timestamp     ISO-8601 UTC (``...Z``) of the decision
      decision_id   explicit decision id, else the receipt id
      receipt_id    receipt/ledger hash identifying the signed record ("")
      principal     who was evaluated
      action        what was evaluated (tool/method)
      resource      what it was evaluated on
      verdict       UI verdict: ALLOW/CLAMPED/FORBIDDEN/REFUSED/...
      outcome       core outcome: ALLOW/FORBIDDEN/REFUSED/NOT_APPLICABLE
      on_fail       Guardrails-style action: noop/fix/filter/exception
      policy_version
      receipt_state missing/recorded/verified (see lokahi_decision_log_ui)
      ledger_seq    ledger sequence, or null when the record has none
      reasons       decision reasons (codes, no argument values)
      details       every other source field, masked (see below)

  ``details`` is where the request-side data lives (``arguments``/``args``,
  AuthZEN ``context``, DAK evaluations, ...). Nothing outside the schema is
  dropped silently, but nothing in ``details`` is emitted unmasked either.

Masking (key-based, recursive, fail-safe):

* Any key whose name matches a configured pattern -- or, by default, looks
  like a credential (``key``/``token``/``secret``/``password``/``passwd``/
  ``authorization``/``credential`` as a substring of the normalised key
  name) -- has its whole value replaced with the fixed placeholder
  ``"[MASKED]"``, at any depth, in dicts and in lists/tuples/sets.
* ``DecisionLogger(..., mask_keys=[...])`` adds operator patterns, e.g.
  ``["args", "context"]`` redacts those subtrees entirely. The HTTP layer
  exposes the same knob as ``decision_log_mask_keys``.
* Masking applies to core field names too (an operator pattern matching
  e.g. ``principal`` masks it), but the defaults match no core field, so
  the stable schema above is emitted intact unless configured otherwise.
* Values are converted to a JSON-safe copy while masking (bytes decode,
  tuples/sets become lists, unknowns stringify, cycles and extreme depth
  collapse to the placeholder), so serialisation cannot fail on shape.

Sinks are injectable: a sink is anything with ``write(line: str)`` (or a
callable accepting the line). Two ship here:

* :class:`RotatingFileSink` -- appends to a file and rotates by size,
  keeping at most a bounded number of files (active file included).
* :class:`RingSink` -- a bounded in-memory ring for tests/inspection.

Delivery rules (deliberately):

* **Fail-open for logging, never for decisions.** ``emit`` never raises:
  a broken sink is counted in ``stats()`` (``failed``/``last_error``) and
  returns ``False``. ``lokahi_http`` additionally wraps the call, so no
  logger -- built-in or caller-supplied -- can change a verdict or a
  response. The decision itself keeps its own fail-closed behaviour.
* Synchronous: one ``emit`` is one line in the sink before it returns, so
  a caller (and a test) can rely on the line existing after the call.

Standard library only; no new dependencies.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Optional, Union

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

import lokahi_decision_log_ui  # noqa: E402
import lokahi_log_masking  # noqa: E402
from lokahi import CANON_JCS, GENESIS, canonical_jcs, digest, on_fail_for_outcome  # noqa: E402

__all__ = [
    "MASKED_PLACEHOLDER",
    "REDACTED_PLACEHOLDER",
    "DEFAULT_MASK_KEYS",
    "DEFAULT_MASK_PATTERNS",
    "RECORD_FIELDS",
    "RECORD_FIELDS_V1",
    "LOG_CHAIN_GENESIS",
    "DecisionLogError",
    "DecisionLogConfigError",
    "DecisionLogSink",
    "Sink",
    "NullSink",
    "RingSink",
    "MemorySink",
    "InMemoryRingSink",
    "RotatingFileSink",
    "ChainedFileSink",
    "FileSink",
    "DecisionLogger",
    "mask_value",
    "redact_value",
    "is_masked_key",
    "format_record",
    "record_from_entry",
]

MASKED_PLACEHOLDER = "[MASKED]"
REDACTED_PLACEHOLDER = MASKED_PLACEHOLDER

#: Key-name substrings that look like a credential. Matching is a plain
#: (case-insensitive) substring test on the normalised key name, so
#: ``api_key``, ``accessToken``, ``password_hash`` and ``Authorization``
#: all match -- over-redaction is the safe direction for a log.
DEFAULT_MASK_KEYS = (
    "key", "token", "secret", "password", "passwd", "authorization", "credential",
)
DEFAULT_MASK_PATTERNS = DEFAULT_MASK_KEYS

#: Version 1 stable decision-log schema (always the same keys on every line).
RECORD_FIELDS_V1 = (
    "v", "log_seq", "log_prev", "log_hash",
    "timestamp", "decision_id", "receipt_id", "principal", "action",
    "resource", "verdict", "outcome", "on_fail", "policy_version",
    "receipt_state", "ledger_seq", "ledger_hash", "reasons", "rule_id",
    "trace_digest", "details", "masking",
)
# Backwards-compatible name: existing callers/tests import RECORD_FIELDS.
RECORD_FIELDS = RECORD_FIELDS_V1
LOG_CHAIN_GENESIS = "GENESIS"

_MASK_DEPTH_LIMIT = 100

# Top-level source keys already promoted into the schema by
# lokahi_decision_log_ui / the extraction below. Everything else in a
# source mapping lands in ``details`` (masked).
_CONSUMED_KEYS = frozenset({
    "time", "ts", "timestamp", "decided_at", "created_at", "occurred_at",
    "principal", "requester", "consumer", "actor", "subject_id", "operator",
    "declared_by",
    "action", "tool", "tool_name", "name", "method", "operation",
    "resource", "resource_id", "resourceId", "target", "object", "destination",
    "verdict", "decision", "effect",
    "policy_version", "policyVersion", "manifest_version", "version",
    "receipt_id", "receiptId", "decision_id",
    "ledger_hash", "receipt_hash", "hash", "id",
    "receipt_verified", "verified", "receipt_state", "receipt_status", "state",
    "reasons", "reason", "outcome", "on_fail",
    "seq", "ledger_seq", "ledger_hash", "rule_id", "trace_digest",
    "v", "log_seq", "log_prev", "log_hash", "masking",
    "explain_trace_digest",
})


class DecisionLogError(Exception):
    """Base class for decision-log configuration errors."""


class DecisionLogConfigError(DecisionLogError, ValueError):
    """The decision logger/sink was configured in a way that cannot be served."""


def _normalise_pattern(pattern: Any) -> str:
    if not isinstance(pattern, str) or not pattern.strip():
        raise DecisionLogConfigError(
            f"mask key patterns must be non-empty strings, got {pattern!r}"
        )
    return pattern.strip().lower().replace("-", "_").replace(" ", "_")


def _patterns(mask_keys: Optional[Union[str, Iterable[str]]]) -> tuple[str, ...]:
    """Effective patterns: the credential defaults plus operator additions."""
    effective = list(DEFAULT_MASK_KEYS)
    if isinstance(mask_keys, str):
        mask_keys = (mask_keys,)
    for pattern in mask_keys or ():
        normalised = _normalise_pattern(pattern)
        if normalised not in effective:
            effective.append(normalised)
    return tuple(effective)


def _compact(text: str) -> str:
    return "".join(ch for ch in text.lower() if ch.isalnum())


def _key_matches(key: Any, patterns: Iterable[str]) -> bool:
    text = str(key).strip().lower().replace("-", "_").replace(" ", "_")
    compact = _compact(text)
    for pattern in patterns:
        if pattern and (pattern in text or _compact(pattern) in compact):
            return True
    return False


def is_masked_key(key: Any, mask_keys: Optional[Iterable[str]] = None) -> bool:
    """True when ``key`` should be redacted under the defaults + ``mask_keys``."""
    return _key_matches(key, _patterns(mask_keys))


def _mask_copy(value: Any, patterns: tuple[str, ...], placeholder: str,
               seen: set[int], depth: int, counter: Optional[list[int]] = None) -> Any:
    if depth > _MASK_DEPTH_LIMIT:
        if counter is not None:
            counter[0] += 1
        return placeholder
    if isinstance(value, Mapping):
        marker = id(value)
        if marker in seen:
            if counter is not None:
                counter[0] += 1
            return placeholder
        seen.add(marker)
        try:
            out: dict[str, Any] = {}
            for key, item in value.items():
                name = key if isinstance(key, str) else str(key)
                if _key_matches(name, patterns):
                    out[name] = placeholder
                    if counter is not None:
                        counter[0] += 1
                else:
                    out[name] = _mask_copy(item, patterns, placeholder, seen, depth + 1, counter)
            return out
        finally:
            seen.discard(marker)
    if isinstance(value, (list, tuple)):
        marker = id(value)
        if marker in seen:
            if counter is not None:
                counter[0] += 1
            return placeholder
        seen.add(marker)
        try:
            return [_mask_copy(v, patterns, placeholder, seen, depth + 1, counter) for v in value]
        finally:
            seen.discard(marker)
    if isinstance(value, (set, frozenset)):
        try:
            items = sorted(value, key=repr)
        except Exception:  # noqa: BLE001 - an unordered set still has to serialise
            items = list(value)
        return [_mask_copy(v, patterns, placeholder, seen, depth + 1, counter) for v in items]
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else str(value)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace")
    try:
        return str(value)
    except Exception:  # noqa: BLE001 - a hostile __str__ must not break logging
        return placeholder


def mask_value(value: Any, mask_keys: Optional[Iterable[str]] = None, *,
               placeholder: str = MASKED_PLACEHOLDER,
               pii_masking: bool = True) -> Any:
    """Deep-copy ``value`` redacting credential keys then PII/secret values."""
    masked = _mask_copy(value, _patterns(mask_keys), placeholder, set(), 0)
    if pii_masking:
        masked, _ = lokahi_log_masking.mask_pii(masked, placeholder=placeholder)
    return masked


redact_value = mask_value


def format_record(record: Mapping[str, Any]) -> str:
    """Serialise one record as a single NDJSON line (no trailing newline)."""
    return json.dumps(
        dict(record), sort_keys=True, separators=(",", ":"),
        ensure_ascii=False, default=str,
    )


def _scalar_text(value: Any) -> str:
    if value is None or isinstance(value, (Mapping, list, tuple, set, frozenset)):
        return ""
    return str(value).strip()


def _first_text(entry: Mapping[str, Any], specs: Iterable[tuple[Optional[str], str]]) -> str:
    for container, key in specs:
        source: Any = entry
        if container is not None:
            source = entry.get(container)
            if not isinstance(source, Mapping):
                continue
        text = _scalar_text(source.get(key))
        if text:
            return text
    return ""


def _format_timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    if isinstance(value, bool):
        return str(value)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc).isoformat(
                timespec="seconds"
            ).replace("+00:00", "Z")
        except (OverflowError, OSError, ValueError):
            return str(value)
    if value is None:
        return ""
    return str(value).strip()


def _ledger_seq_of(entry: Any) -> Optional[int]:
    if not isinstance(entry, Mapping):
        return None
    for key in ("ledger_seq", "seq"):
        value = entry.get(key)
        if isinstance(value, bool):
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, str) and value.strip().lstrip("-").isdigit():
            return int(value.strip())
    return None


class DecisionLogSink:
    """Sink interface: ``write(line)`` receives one NDJSON line (no newline).

    Implementations must be safe to call from concurrent decision threads
    or serialise themselves. ``flush``/``close`` are optional lifecycle
    hooks (the built-in sinks open per write, so theirs are no-ops).
    """

    name = "sink"

    def write(self, line: str) -> None:  # pragma: no cover - interface
        raise NotImplementedError

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


Sink = DecisionLogSink


class NullSink(DecisionLogSink):
    """Discards every line. The sink of a logger built with ``sink=None``."""

    name = "null"

    def write(self, line: str) -> None:
        pass


class RingSink(DecisionLogSink):
    """Bounded in-memory ring of NDJSON lines (oldest dropped past capacity)."""

    name = "ring"

    def __init__(self, capacity: int = 1000) -> None:
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise DecisionLogConfigError(
                f"ring sink capacity must be a positive integer, got {capacity!r}"
            )
        self.capacity = capacity
        self._lines: deque[str] = deque(maxlen=capacity)
        self._lock = threading.Lock()

    def write(self, line: str) -> None:
        if isinstance(line, (bytes, bytearray)):
            text = bytes(line).decode("utf-8", errors="replace")
        elif isinstance(line, str):
            text = line
        elif isinstance(line, Mapping):
            text = format_record(line)
        else:
            text = str(line)
        with self._lock:
            self._lines.append(text)

    def snapshot(self) -> list[str]:
        with self._lock:
            return list(self._lines)

    @property
    def lines(self) -> list[str]:
        return self.snapshot()

    def records(self) -> list[Any]:
        """Parsed JSON records for the retained lines, in emission order."""
        out: list[Any] = []
        for line in self.snapshot():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    def clear(self) -> None:
        with self._lock:
            self._lines.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._lines)

    def __iter__(self):  # type: ignore[no-untyped-def]
        return iter(self.snapshot())


MemorySink = RingSink
InMemoryRingSink = RingSink


class RotatingFileSink(DecisionLogSink):
    """Append-only NDJSON file with size rotation and a bounded file count.

    The active file is ``path``; rotated backups are ``path.1`` (newest)
    through ``path.(max_files - 1)`` (oldest) -- at most ``max_files``
    files exist in total, active included. ``max_files=1`` keeps only the
    active file (rotation truncates it). A single line larger than
    ``max_bytes`` is written whole to an empty file rather than rotated
    forever. Thread-safe within one process; the file is opened per write,
    so there is no buffered state to lose or flush.
    """

    name = "file"

    def __init__(self, path: Union[str, os.PathLike], *,
                 max_bytes: int = 10 * 1024 * 1024, max_files: int = 3,
                 encoding: str = "utf-8") -> None:
        if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
            raise DecisionLogConfigError(
                f"file sink max_bytes must be a positive integer, got {max_bytes!r}"
            )
        if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 1:
            raise DecisionLogConfigError(
                f"file sink max_files must be a positive integer, got {max_files!r}"
            )
        if isinstance(path, (str, os.PathLike)) and not str(path).strip():
            raise DecisionLogConfigError("file sink path must not be empty")
        try:
            self.path = Path(path)
        except (TypeError, ValueError) as exc:
            raise DecisionLogConfigError(f"file sink path is invalid: {path!r}") from exc
        if self.path.is_dir():
            raise DecisionLogConfigError(
                f"file sink path is a directory: {path!r}"
            )
        self.max_bytes = max_bytes
        self.max_files = max_files
        self.encoding = encoding
        self._lock = threading.Lock()

    def _backup(self, index: int) -> Path:
        return Path(f"{self.path}.{index}")

    def _rotate_if_needed(self, incoming: int) -> None:
        try:
            size = self.path.stat().st_size
        except FileNotFoundError:
            return
        if size == 0 or size + incoming <= self.max_bytes:
            return
        if self.max_files == 1:
            self.path.unlink(missing_ok=True)
            return
        self._backup(self.max_files - 1).unlink(missing_ok=True)
        for index in range(self.max_files - 2, 0, -1):
            source = self._backup(index)
            if source.exists():
                source.replace(self._backup(index + 1))
        self.path.replace(self._backup(1))

    def write(self, line: str) -> None:
        if isinstance(line, (bytes, bytearray)):
            data = bytes(line)
            if not data.endswith(b"\n"):
                data += b"\n"
        else:
            text = line if isinstance(line, str) else format_record(line)  # type: ignore[arg-type]
            data = (text.rstrip("\r\n") + "\n").encode(self.encoding)
        with self._lock:
            parent = self.path.parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
            self._rotate_if_needed(len(data))
            with open(self.path, "ab") as handle:
                handle.write(data)


class ChainedFileSink(DecisionLogSink):
    """Append-only NDJSON file with no rotation (chain-safe).

    A hash-chained decision log cannot silently drop old lines on rotation:
    the next writer would lose the chain head.  This sink keeps one growing
    file.  If bounded retention is required, rotate the whole file together
    with a chain-continuity sidecar and document the segment boundary; the
    default chained logger refuses malformed tails at startup instead.
    """

    name = "chained_file"

    def __init__(self, path: Union[str, os.PathLike], *, encoding: str = "utf-8") -> None:
        if isinstance(path, (str, os.PathLike)) and not str(path).strip():
            raise DecisionLogConfigError("file sink path must not be empty")
        try:
            self.path = Path(path)
        except (TypeError, ValueError) as exc:
            raise DecisionLogConfigError(f"file sink path is invalid: {path!r}") from exc
        if self.path.is_dir():
            raise DecisionLogConfigError(f"file sink path is a directory: {path!r}")
        self.encoding = encoding
        self._lock = threading.Lock()

    def write(self, line: str) -> None:
        if isinstance(line, (bytes, bytearray)):
            data = bytes(line)
            if not data.endswith(b"\n"):
                data += b"\n"
        else:
            text = line if isinstance(line, str) else format_record(line)  # type: ignore[arg-type]
            data = (text.rstrip("\r\n") + "\n").encode(self.encoding)
        with self._lock:
            parent = self.path.parent
            if str(parent):
                parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "ab") as handle:
                handle.write(data)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:
                    pass


FileSink = RotatingFileSink


class DecisionLogger:
    """Turn ledger/decision records into masked NDJSON lines for one sink.

    ``sink=None`` selects :class:`NullSink` (emissions counted, lines
    discarded) -- construction alone never implies a destination.
    ``mask_keys`` adds operator key patterns on top of the credential
    defaults. ``clock`` is injectable for deterministic timestamps.
    ``enabled=False`` makes :meth:`emit` a counted no-op.
    """

    def __init__(self, sink: Any = None, *,
                 mask_keys: Optional[Iterable[str]] = None,
                 mask_patterns: Optional[Iterable[str]] = None,
                 placeholder: str = MASKED_PLACEHOLDER,
                 default_policy_version: str = "",
                 clock: Optional[Callable[[], Any]] = None,
                 enabled: bool = True,
                 pii_masking: bool = True,
                 chain_id: str = "lokahi-decision-log/1",
                 resume: bool = True) -> None:
        if sink is None:
            sink = NullSink()
        elif not (callable(getattr(sink, "write", None)) or callable(sink)):
            raise DecisionLogConfigError(
                "decision log sink must provide write(line) or be callable"
            )
        if not isinstance(placeholder, str) or not placeholder:
            raise DecisionLogConfigError("mask placeholder must be a non-empty string")
        if clock is not None and not callable(clock):
            raise DecisionLogConfigError("decision log clock must be callable")
        extra_patterns: list[str] = []
        for source in (mask_keys, mask_patterns):
            if source is None:
                continue
            if isinstance(source, str):
                extra_patterns.append(source)
            else:
                try:
                    extra_patterns.extend(source)
                except TypeError as exc:
                    raise DecisionLogConfigError(
                        "mask key patterns must be a string or iterable of strings"
                    ) from exc
        self.sink = sink
        self._patterns = _patterns(extra_patterns)
        self.placeholder = placeholder
        self.default_policy_version = str(default_policy_version or "")
        self.clock: Callable[[], Any] = clock if clock is not None else time.time
        self.enabled = bool(enabled)
        self.pii_masking = bool(pii_masking)
        self.chain_id = str(chain_id or "lokahi-decision-log/1")
        self._lock = threading.RLock()
        self._emitted = 0
        self._failed = 0
        self._disabled = 0
        self._last_error: Optional[str] = None
        self._log_seq = 0
        self._log_prev = LOG_CHAIN_GENESIS
        if resume:
            self._resume_chain()

    def _resume_chain(self) -> None:
        path = getattr(self.sink, "path", None)
        if path is None:
            return
        try:
            path_obj = Path(path)
        except TypeError:
            return
        if not path_obj.exists():
            return
        try:
            raw_lines = path_obj.read_text(encoding=getattr(self.sink, "encoding", "utf-8")).splitlines()
        except (OSError, UnicodeDecodeError) as exc:
            raise DecisionLogConfigError(f"cannot read decision log for chain resume: {exc}") from exc
        nonblank = [line for line in raw_lines if line.strip()]
        if not nonblank:
            return
        try:
            last = json.loads(nonblank[-1])
        except ValueError as exc:
            raise DecisionLogConfigError(
                "decision log tail is malformed; refusing to continue an unverified hash chain"
            ) from exc
        if not isinstance(last, dict):
            raise DecisionLogConfigError("decision log tail is not a JSON object")
        seq = last.get("log_seq")
        prev_hash = last.get("log_hash")
        if (
            isinstance(seq, bool) or not isinstance(seq, int) or seq < 0
            or not isinstance(prev_hash, str) or len(prev_hash) != 64
        ):
            raise DecisionLogConfigError("decision log tail has no valid chain state")
        body = {k: v for k, v in last.items() if k != "log_hash"}
        try:
            recomputed = digest(CANON_JCS, body)
        except (TypeError, ValueError) as exc:
            raise DecisionLogConfigError(
                f"decision log tail cannot be re-hashed: {exc}"
            ) from exc
        if recomputed != prev_hash:
            raise DecisionLogConfigError(
                "decision log tail hash does not verify; refusing to extend a tampered chain"
            )
        self._log_seq = seq + 1
        self._log_prev = prev_hash

    @property
    def log_seq(self) -> int:
        with self._lock:
            return self._log_seq

    @property
    def log_prev(self) -> str:
        with self._lock:
            return self._log_prev

    @property
    def log_head(self) -> str:
        return self.log_prev

    # -- introspection ----------------------------------------------------

    @property
    def mask_keys(self) -> tuple[str, ...]:
        """Effective mask patterns (credential defaults + operator additions)."""
        return self._patterns

    @property
    def mask_patterns(self) -> tuple[str, ...]:
        return self._patterns

    def is_masked_key(self, key: Any) -> bool:
        return _key_matches(key, self._patterns)

    def mask_value(self, value: Any) -> Any:
        masked = _mask_copy(value, self._patterns, self.placeholder, set(), 0)
        if self.pii_masking:
            masked, _ = lokahi_log_masking.mask_pii(masked, placeholder=self.placeholder)
        return masked

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self.enabled,
                "emitted": self._emitted,
                "failed": self._failed,
                "disabled": self._disabled,
                "sink": getattr(self.sink, "name", type(self.sink).__name__),
                "mask_keys": list(self._patterns),
                "pii_masking": self.pii_masking,
                "chain_id": self.chain_id,
                "log_seq": self._log_seq,
                "log_prev": self._log_prev,
                "last_error": self._last_error,
            }

    # -- record building ----------------------------------------------------

    def build_record(self, entry: Any, *,
                     policy_version: Optional[str] = None,
                     chain_verified: Optional[bool] = None,
                     timestamp: Any = None,
                     details: Optional[Mapping[str, Any]] = None) -> dict[str, Any]:
        """Build the stable-schema record for one source entry (already masked)."""
        source: Mapping[str, Any]
        if isinstance(entry, Mapping):
            source = entry
        elif callable(getattr(entry, "to_dict", None)):
            converted = entry.to_dict()
            source = converted if isinstance(converted, Mapping) else {}
        else:
            source = {}

        row = lokahi_decision_log_ui.normalize_row(
            source,
            chain_verified=chain_verified,
            default_policy_version=(
                str(policy_version) if policy_version else self.default_policy_version
            ),
        )

        if timestamp is not None:
            ts_text = _format_timestamp(timestamp)
        elif row["time"] and row["time"] != "unknown":
            ts_text = row["time"]
        else:
            ts_text = _format_timestamp(self.clock())

        receipt_id = row["receipt_id"]
        decision_id = _first_text(source, [
            (None, "decision_id"), ("receipt", "decision_id"),
            ("extra", "decision_id"), (None, "receipt_id"),
            ("receipt", "receipt_id"),
        ]) or receipt_id

        explicit_on_fail = _first_text(source, [
            (None, "on_fail"), ("extra", "on_fail"), ("receipt", "on_fail"),
        ]).lower()
        if explicit_on_fail:
            on_fail = explicit_on_fail
        else:
            obligations = source.get("obligations")
            clamped = row["verdict"] == "CLAMPED" or bool(obligations)
            on_fail = on_fail_for_outcome(row["outcome"], clamped=clamped)

        details_src: dict[str, Any] = {}
        for key, value in source.items():
            if str(key) not in _CONSUMED_KEYS:
                details_src[key] = value
        # Re-emitting an already-built record: unfold its details one level
        # so the output stays the same shape instead of nesting forever.
        existing_details = details_src.get("details")
        if isinstance(existing_details, Mapping):
            unfolded = dict(existing_details)
            unfolded.update({k: v for k, v in details_src.items() if k != "details"})
            details_src = unfolded
        if details is not None:
            if not isinstance(details, Mapping):
                raise TypeError("details must be a mapping")
            details_src.update(details)
        redactions = [0]
        masked_details = _mask_copy(
            details_src, self._patterns, self.placeholder, set(), 0, redactions
        )
        if self.pii_masking:
            masked_details, pii_count = lokahi_log_masking.mask_pii(
                masked_details, placeholder=self.placeholder
            )
            redactions[0] += pii_count

        def _mask_core(value: Any) -> Any:
            if not isinstance(value, str):
                return value
            out = value
            if self.pii_masking:
                out, count = lokahi_log_masking.mask_text(out)
                redactions[0] += count
            return out

        principal = _mask_core(row["principal"])
        action_name = _mask_core(row["action"])
        resource = _mask_core(row["resource"])

        ledger_hash = _first_text(source, [
            (None, "ledger_hash"), (None, "hash"), ("receipt", "hash"),
            ("extra", "ledger_hash"), (None, "receipt_hash"),
        ]) or receipt_id
        rule_id = _first_text(source, [
            (None, "rule_id"), ("extra", "rule_id"),
            ("trace", "rule_id"), ("_meta", "rule_id"),
        ])
        trace_digest = _first_text(source, [
            (None, "trace_digest"), ("extra", "trace_digest"),
            (None, "explain_trace_digest"), ("_meta", "trace_digest"),
            ("trace", "trace_id"), ("trace", "trace_hash"),
        ])
        with self._lock:
            log_seq = self._log_seq
            log_prev = self._log_prev
        record: dict[str, Any] = {
            "v": 1,
            "log_seq": log_seq,
            "log_prev": log_prev,
            "log_hash": "",
            "timestamp": ts_text,
            "decision_id": decision_id,
            "receipt_id": receipt_id,
            "principal": principal,
            "action": action_name,
            "resource": resource,
            "verdict": row["verdict"],
            "outcome": row["outcome"],
            "on_fail": on_fail,
            "policy_version": row["policy_version"],
            "receipt_state": row["receipt_state"],
            "ledger_seq": _ledger_seq_of(source),
            "ledger_hash": ledger_hash,
            "reasons": list(row["reasons"]),
            "rule_id": rule_id,
            "trace_digest": trace_digest,
            "details": masked_details,
            "masking": {"applied": bool(redactions[0] > 0), "redactions": int(redactions[0])},
        }
        # Operator patterns may name a core field too; the defaults match
        # none of them, so this is a no-op unless configured otherwise.
        for field in list(record):
            if self.is_masked_key(field):
                record[field] = self.placeholder
        record["log_hash"] = digest(
            CANON_JCS, {k: v for k, v in record.items() if k != "log_hash"}
        )
        return record

    # -- emission -------------------------------------------------------------

    def _send(self, line: str) -> None:
        write = getattr(self.sink, "write", None)
        if callable(write):
            write(line)
            return
        # Validated callable at construction; invoked with the NDJSON line.
        self.sink(line)

    def _count(self, **counts: int) -> None:
        with self._lock:
            for key, delta in counts.items():
                attr = f"_{key}"
                setattr(self, attr, getattr(self, attr) + delta)

    def _record_failure(self, exc: Exception) -> None:
        with self._lock:
            self._failed += 1
            self._last_error = f"{type(exc).__name__}: {exc}"[:500]

    def emit(self, entry: Any, *,
             policy_version: Optional[str] = None,
             chain_verified: Optional[bool] = None,
             timestamp: Any = None,
             details: Optional[Mapping[str, Any]] = None) -> bool:
        """Emit one masked NDJSON line for ``entry``. Never raises.

        Returns ``True`` when the sink accepted the line, ``False`` when
        logging is disabled or the sink/build failed (see :meth:`stats`).
        A failure here must never change a decision: callers treat this
        as fail-open telemetry, exactly like ``lokahi_telemetry``.
        """
        if not self.enabled:
            self._count(disabled=1)
            return False
        try:
            with self._lock:
                record = self.build_record(
                    entry, policy_version=policy_version,
                    chain_verified=chain_verified, timestamp=timestamp,
                    details=details,
                )
                self._send(format_record(record))
                self._log_seq = int(record["log_seq"]) + 1
                self._log_prev = str(record["log_hash"])
        except Exception as exc:  # noqa: BLE001 - logging must never raise
            self._record_failure(exc)
            return False
        self._count(emitted=1)
        return True

    # Aliases: one obvious verb per calling style.
    log_decision = emit
    record_decision = emit
    log = emit

    def log_entries(self, entries: Iterable[Any], **kwargs: Any) -> int:
        """Emit one line per entry; return how many the sink accepted."""
        sent = 0
        for entry in entries or ():
            if self.emit(entry, **kwargs):
                sent += 1
        return sent

    def log_ledger(self, ledger: Any, *, policy_version: Optional[str] = None,
                   **kwargs: Any) -> int:
        """Emit every entry of a ``Ledger``-shaped object, chain-checked once.

        Receipt state follows ``rows_from_ledger``: entries before the
        first bad chain index are ``verified``, the rest are demoted to
        ``recorded``. Raw entries (not normalised rows) are emitted, so
        ``details`` keeps the ledger fields the UI row drops.
        """
        entries = getattr(ledger, "entries", None)
        if entries is None:
            try:
                snapshot = list(ledger)
            except TypeError:
                return 0
        else:
            snapshot = [dict(e) if isinstance(e, Mapping) else e for e in list(entries)]
        flags: list[Optional[bool]] = [None] * len(snapshot)
        verify = getattr(ledger, "verify", None)
        if callable(verify):
            try:
                ok, bad_index = verify()
                flags = [bool(ok) or i < int(bad_index) for i in range(len(snapshot))]
            except Exception:  # noqa: BLE001 - unverifiable means not verified
                flags = [None] * len(snapshot)
        sent = 0
        for entry, flag in zip(snapshot, flags):
            if self.emit(entry, policy_version=policy_version,
                         chain_verified=flag, **kwargs):
                sent += 1
        return sent

    # -- lifecycle ------------------------------------------------------------

    def flush(self) -> None:
        flush = getattr(self.sink, "flush", None)
        if callable(flush):
            flush()

    def close(self) -> None:
        close = getattr(self.sink, "close", None)
        if callable(close):
            close()

    def __enter__(self) -> "DecisionLogger":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


def record_from_entry(entry: Any, *,
                      mask_keys: Optional[Iterable[str]] = None,
                      default_policy_version: str = "",
                      policy_version: Optional[str] = None,
                      chain_verified: Optional[bool] = None,
                      timestamp: Any = None) -> dict[str, Any]:
    """Build one masked record without constructing a logger/sink by hand."""
    logger = DecisionLogger(
        NullSink(), mask_keys=mask_keys,
        default_policy_version=default_policy_version,
    )
    return logger.build_record(
        entry, policy_version=policy_version,
        chain_verified=chain_verified, timestamp=timestamp,
    )
