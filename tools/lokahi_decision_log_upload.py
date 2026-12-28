# -*- coding: utf-8 -*-
"""OPA-compatible decision-log uploader for Lokahi decision records.

Lokahi's decision log (``lokahi_decision_log``) writes NDJSON records with a
stable v1 schema. OPA's decision-log plugin uploads batches as a
gzip-compressed JSON array to ``POST /logs`` (configurable resource) with
``labels``, ``decision_id``, ``bundles.revision``, ``path``, ``input``,
``result``, ``timestamp`` and optional ``metrics``/``erased``/``masked``
fields. This module bridges the two:

* :func:`convert_record` -- map one Lokahi decision-log record (or a
  ``DecideResult`` dict / ledger entry) to the OPA decision-log event shape,
  masking credential-looking keys in ``input``.
* :class:`DecisionLogUploader` -- buffer events and upload them as gzip
  JSON arrays with OPA's default limits (``upload_size_limit_bytes`` 32768,
  ``buffer_size_limit_events`` 10000, unlimited bytes by default), retry
  with exponential backoff, and a ``console`` mode that prints events
  instead of posting them.
* CLI: ``lokahi decision-log upload --file decisions.ndjson --url URL`` and
  ``lokahi decision-log convert --file decisions.ndjson``.

Standard library only.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from lokahi_decision_log import mask_value
from lokahi_url import open_http

__all__ = [
    "OPA_DECISION_LOG_DEFAULTS",
    "UploadError",
    "convert_record",
    "DecisionLogUploader",
    "main",
]

#: OPA decision_logs plugin defaults (docs: management-decision-logs).
OPA_DECISION_LOG_DEFAULTS = {
    "resource": "/logs",
    "upload_size_limit_bytes": 32768,
    "buffer_size_limit_events": 10000,
    "buffer_size_limit_bytes": None,
    "min_delay_seconds": 300,
    "max_delay_seconds": 600,
    "trigger": "periodic",
    "console": False,
}


class UploadError(RuntimeError):
    """A batch could not be uploaded after all retries."""


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, default=str)


def _decision_id(record: Mapping[str, Any]) -> str:
    existing = record.get("decision_id")
    if isinstance(existing, str) and existing:
        return existing
    for key in ("receipt_id", "ledger_hash", "action_digest"):
        value = record.get(key)
        if isinstance(value, str) and value:
            return "dec-" + hashlib.sha256(value.encode("utf-8")).hexdigest()[:24]
    return "dec-" + hashlib.sha256(_canonical(record).encode("utf-8")).hexdigest()[:24]


def convert_record(record: Mapping[str, Any], *, labels: Optional[Mapping[str, Any]] = None,
                   path: str = "lokahi/decision",
                   mask_keys: Optional[Iterable[str]] = None,
                   default_policy_version: str = "") -> dict:
    """Convert one Lokahi decision record to the OPA decision-log event shape."""
    if not isinstance(record, Mapping):
        raise ValueError("decision record must be a JSON object")
    verdict = record.get("verdict")
    if not isinstance(verdict, str) or not verdict:
        verdict = "ALLOW" if record.get("allowed") is True else "REFUSE"
    outcome = record.get("outcome")
    if not isinstance(outcome, str) or not outcome:
        outcome = "ALLOW" if record.get("allowed") is True or verdict.upper() == "ALLOW" else "REFUSED"
    reasons = record.get("reasons")
    reasons = list(reasons) if isinstance(reasons, (list, tuple)) else []
    principal = record.get("principal") or record.get("requester") or record.get("consumer") or ""
    action = record.get("action") or record.get("tool") or ""
    resource = record.get("resource") or ""
    details: dict[str, Any] = {}
    raw_details = record.get("details")
    if isinstance(raw_details, Mapping):
        details.update(raw_details)
    for key in ("arguments", "args", "context"):
        if key in record and key not in details:
            details[key] = record[key]
    input_doc = {
        "principal": principal,
        "action": action,
        "resource": resource,
        "details": details,
    }
    masked_input = mask_value(input_doc, mask_keys, pii_masking=False)
    policy_version = record.get("policy_version") or default_policy_version or ""
    event: dict[str, Any] = {
        "labels": dict(labels or {}),
        "decision_id": _decision_id(record),
        "path": path,
        "input": masked_input,
        "result": {
            "allow": outcome == "ALLOW" or verdict.upper() == "ALLOW",
            "verdict": verdict,
            "outcome": outcome,
            "reasons": reasons,
            "rule_id": record.get("rule_id") or "",
            "on_fail": record.get("on_fail") or "",
            "receipt_id": record.get("receipt_id") or "",
            "receipt_state": record.get("receipt_state") or "",
            "ledger_seq": record.get("ledger_seq"),
            "ledger_hash": record.get("ledger_hash") or "",
            "action_digest": record.get("action_digest") or "",
        },
        "timestamp": record.get("timestamp") or _iso_now(),
    }
    if policy_version:
        event["bundles"] = {"revision": str(policy_version)}
    metrics = record.get("metrics")
    if isinstance(metrics, Mapping):
        event["metrics"] = dict(metrics)
    elif isinstance(record.get("latency_us"), (int, float)):
        event["metrics"] = {"latency_us": record["latency_us"]}
    for key in ("erased", "masked"):
        value = record.get(key)
        if isinstance(value, (list, tuple)) and value:
            event[key] = list(value)
    return event


class DecisionLogUploader:
    """Buffer OPA-shaped decision events and upload them as gzip JSON arrays."""

    def __init__(self, url: str = "http://127.0.0.1:8181/logs", *,
                 labels: Optional[Mapping[str, Any]] = None,
                 upload_size_limit_bytes: int = OPA_DECISION_LOG_DEFAULTS["upload_size_limit_bytes"],
                 buffer_size_limit_events: int = OPA_DECISION_LOG_DEFAULTS["buffer_size_limit_events"],
                 buffer_size_limit_bytes: Optional[int] = None,
                 max_retries: int = 3,
                 backoff_base: float = 0.5,
                 backoff_max: float = 30.0,
                 timeout: float = 10.0,
                 console: bool = False,
                 path: str = "lokahi/decision",
                 mask_keys: Optional[Iterable[str]] = None,
                 opener: Optional[Callable[..., Any]] = None,
                 sleep: Callable[[float], None] = time.sleep,
                 console_stream: Any = None) -> None:
        if not isinstance(upload_size_limit_bytes, int) or isinstance(
                upload_size_limit_bytes, bool) or upload_size_limit_bytes <= 0:
            raise ValueError("upload_size_limit_bytes must be a positive integer")
        if not isinstance(buffer_size_limit_events, int) or isinstance(
                buffer_size_limit_events, bool) or buffer_size_limit_events <= 0:
            raise ValueError("buffer_size_limit_events must be a positive integer")
        if buffer_size_limit_bytes is not None and (
                not isinstance(buffer_size_limit_bytes, int)
                or isinstance(buffer_size_limit_bytes, bool)
                or buffer_size_limit_bytes <= 0):
            raise ValueError("buffer_size_limit_bytes must be a positive integer or None")
        if not isinstance(max_retries, int) or isinstance(max_retries, bool) or max_retries < 0:
            raise ValueError("max_retries must be a non-negative integer")
        if not console and not (isinstance(url, str) and url.startswith(("http://", "https://"))):
            raise ValueError("url must be an http(s) URL")
        self.url = url
        self.labels = dict(labels or {})
        self.upload_size_limit_bytes = upload_size_limit_bytes
        self.buffer_size_limit_events = buffer_size_limit_events
        self.buffer_size_limit_bytes = buffer_size_limit_bytes
        self.max_retries = max_retries
        self.backoff_base = backoff_base
        self.backoff_max = backoff_max
        self.timeout = timeout
        self.console = console
        self.path = path
        self.mask_keys = list(mask_keys) if mask_keys is not None else None
        self._opener = opener or open_http
        self._sleep = sleep
        self._console_stream = console_stream
        self._buffer: list[dict] = []
        self._buffer_bytes = 0
        self._stats = {
            "events_added": 0, "events_uploaded": 0, "batches_uploaded": 0,
            "failed_attempts": 0, "bytes_uploaded": 0, "last_error": "",
        }

    def stats(self) -> dict:
        snapshot = dict(self._stats)
        snapshot["buffered_events"] = len(self._buffer)
        snapshot["buffered_bytes"] = self._buffer_bytes
        return snapshot

    def add_event(self, event: Mapping[str, Any]) -> None:
        if not isinstance(event, Mapping):
            raise ValueError("event must be a JSON object")
        event_dict = dict(event)
        size = len(_canonical(event_dict).encode("utf-8"))
        self._buffer.append(event_dict)
        self._buffer_bytes += size
        self._stats["events_added"] += 1
        if (self._buffer_bytes >= self.upload_size_limit_bytes
                or len(self._buffer) >= self.buffer_size_limit_events
                or (self.buffer_size_limit_bytes is not None
                    and self._buffer_bytes >= self.buffer_size_limit_bytes)):
            self.flush()

    def add_record(self, record: Mapping[str, Any]) -> None:
        self.add_event(convert_record(
            record, labels=self.labels, path=self.path, mask_keys=self.mask_keys))

    def _encode_batch(self, events: list[dict]) -> bytes:
        payload = json.dumps(events, separators=(",", ":"), ensure_ascii=False,
                             default=str).encode("utf-8")
        return gzip.compress(payload, mtime=0)

    def flush(self) -> int:
        """Upload buffered events; returns the number of events uploaded."""
        if not self._buffer:
            return 0
        events = list(self._buffer)
        if self.console:
            stream = self._console_stream or sys.stdout
            for event in events:
                stream.write(json.dumps(event, sort_keys=True, separators=(",", ":"),
                                        ensure_ascii=False, default=str) + "\n")
            stream.flush()
            self._buffer.clear()
            self._buffer_bytes = 0
            self._stats["events_uploaded"] += len(events)
            self._stats["batches_uploaded"] += 1
            return len(events)
        body = self._encode_batch(events)
        last_error = ""
        for attempt in range(self.max_retries + 1):
            request = urllib.request.Request(
                self.url, data=body, method="POST",
                headers={
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                    "Content-Length": str(len(body)),
                })
            try:
                with self._opener(request, timeout=self.timeout) as response:
                    status = getattr(response, "status", None) or response.getcode()
                    if status is None or not (200 <= int(status) < 300):
                        raise UploadError(f"unexpected HTTP status {status}")
                self._buffer.clear()
                self._buffer_bytes = 0
                self._stats["events_uploaded"] += len(events)
                self._stats["batches_uploaded"] += 1
                self._stats["bytes_uploaded"] += len(body)
                self._stats["last_error"] = ""
                return len(events)
            except urllib.error.HTTPError as exc:
                last_error = f"HTTP {exc.code}"
            except (urllib.error.URLError, OSError, UploadError) as exc:
                last_error = str(exc)
            self._stats["failed_attempts"] += 1
            self._stats["last_error"] = last_error
            if attempt < self.max_retries:
                delay = min(self.backoff_max, self.backoff_base * (2 ** attempt))
                if delay > 0:
                    self._sleep(delay)
        raise UploadError(
            f"upload to {self.url} failed after {self.max_retries + 1} attempt(s): {last_error}")


def _parse_labels(values: Optional[Sequence[str]]) -> dict[str, str]:
    labels: dict[str, str] = {}
    for item in values or []:
        if "=" not in item:
            raise ValueError(f"label {item!r} must be key=value")
        key, value = item.split("=", 1)
        if not key:
            raise ValueError(f"label {item!r} has an empty key")
        labels[key] = value
    return labels


def _read_records(path: str) -> list[dict]:
    if path == "-":
        text = sys.stdin.read()
    else:
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            raise ValueError(f"cannot read {path}: {exc}") from None
    records: list[dict] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError as exc:
            raise ValueError(f"{path}:{lineno}: invalid JSON: {exc}") from None
        if not isinstance(record, dict):
            raise ValueError(f"{path}:{lineno}: decision record must be a JSON object")
        records.append(record)
    return records


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="lokahi decision-log",
        description="Convert and upload Lokahi decision logs in OPA's decision-log format.")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--file", required=True, help="Decision-log NDJSON file (or - for stdin)")
        p.add_argument("--labels", action="append", default=[], metavar="K=V",
                       help="Event labels (repeatable)")
        p.add_argument("--path", default="lokahi/decision", help="Event path field")
        p.add_argument("--mask-key", action="append", default=[],
                       help="Extra key pattern to mask in input (repeatable)")

    upload = sub.add_parser("upload", help="Upload decision records to an OPA /logs endpoint")
    add_common(upload)
    upload.add_argument("--url", default="http://127.0.0.1:8181/logs",
                        help="Upload URL (default: http://127.0.0.1:8181/logs)")
    upload.add_argument("--upload-size-limit-bytes", type=int,
                        default=OPA_DECISION_LOG_DEFAULTS["upload_size_limit_bytes"])
    upload.add_argument("--buffer-size-limit-events", type=int,
                        default=OPA_DECISION_LOG_DEFAULTS["buffer_size_limit_events"])
    upload.add_argument("--buffer-size-limit-bytes", type=int, default=None)
    upload.add_argument("--max-retries", type=int, default=3)
    upload.add_argument("--backoff-base", type=float, default=0.5)
    upload.add_argument("--backoff-max", type=float, default=30.0)
    upload.add_argument("--timeout", type=float, default=10.0)
    upload.add_argument("--console", action="store_true",
                        help="Print events as NDJSON instead of uploading")
    upload.add_argument("--json", action="store_true", help="Emit upload stats as JSON")

    convert = sub.add_parser("convert", help="Write OPA-shaped events as NDJSON")
    add_common(convert)
    convert.add_argument("--output", "-o", help="Output file (default: stdout)")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and args_list[0] == "decision-log":
        args_list = args_list[1:]
    parser = _build_parser()
    try:
        parsed = parser.parse_args(args_list)
        labels = _parse_labels(parsed.labels)
        records = _read_records(parsed.file)
        if parsed.command == "convert":
            lines = [
                json.dumps(convert_record(record, labels=labels, path=parsed.path,
                                          mask_keys=parsed.mask_key or None),
                           sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                for record in records
            ]
            text = "\n".join(lines) + ("\n" if lines else "")
            if parsed.output and parsed.output != "-":
                with open(parsed.output, "w", encoding="utf-8", newline="\n") as handle:
                    handle.write(text)
            else:
                sys.stdout.write(text)
            return 0
        uploader = DecisionLogUploader(
            parsed.url, labels=labels,
            upload_size_limit_bytes=parsed.upload_size_limit_bytes,
            buffer_size_limit_events=parsed.buffer_size_limit_events,
            buffer_size_limit_bytes=parsed.buffer_size_limit_bytes,
            max_retries=parsed.max_retries, backoff_base=parsed.backoff_base,
            backoff_max=parsed.backoff_max, timeout=parsed.timeout,
            console=parsed.console, path=parsed.path,
            mask_keys=parsed.mask_key or None)
        for record in records:
            uploader.add_record(record)
        uploader.flush()
        stats = uploader.stats()
        if parsed.json:
            print(json.dumps(stats, indent=2, sort_keys=True))
        else:
            print(
                f"decision-log upload: {stats['events_uploaded']} event(s) in "
                f"{stats['batches_uploaded']} batch(es), "
                f"{stats['bytes_uploaded']} byte(s), "
                f"failed_attempts={stats['failed_attempts']}")
        return 0
    except UploadError as exc:
        print(f"lokahi decision-log: {exc}", file=sys.stderr)
        return 1
    except (OSError, ValueError, TypeError) as exc:
        print(f"lokahi decision-log: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover - exercised through the console entry point
    raise SystemExit(main())
