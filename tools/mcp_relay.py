# -*- coding: utf-8 -*-
"""Bidirectional MCP relay: supervise a host tool server, scan its results.

This is the Phase 1c wiring point designed in
``tools/content_classifier.py``. The stdio proxy
(``tools/mcp_stdio_proxy.py``) stays exactly what it was -- a decision
filter that does not launch or relay to a tool server and does not
inspect tool results. This module is the separate relay in front of a
real host server:

    agent --stdin--> [relay: lokahi_ops.decide] --forwarded--> host tool server
    agent <--stdout-- [relay: scan result]      <--response--- host tool server

Framing is the proxy's stdio convention, inspected at
``mcp_stdio_proxy.main``: newline-delimited JSON-RPC 2.0, one message per
line, blank lines skipped, each line flushed as it is written. The relay
works on raw bytes (``sys.stdin.buffer`` /
``subprocess`` pipes) so "byte-identical" is a property of the code, not
an aspiration: unless a rule below says otherwise, the exact bytes read
on one side are written to the other side.

Agent -> host:

* Every parsed message goes through ``lokahi_ops.decide`` (which wraps
  ``LokahiMCPGateway.intercept``); the cascade is reused, never
  re-implemented here. A ``tools/call`` verdict of forbidden/escalate
  produces the proxy's normal decision response
  (``lokahi_ops.jsonrpc_response``) back to the agent and the call is
  NOT forwarded to the host.
* A compliant ``tools/call`` forwards the gateway's
  ``forwarded_request``. When the gateway did not rewrite the request
  (no temporal clamp, no Phase 1b argument masking) that is the
  original message, so the original raw bytes go to the host untouched.
  When the gateway did rewrite it, the forwarded copy is re-serialised
  (``json.dumps`` -- re-serialisation may normalise whitespace, and
  nothing else about the message changes).
* Non-``tools/call`` messages also pass through ``decide`` (which
  classifies them passthrough with no ledger entry) and are then
  forwarded byte-identical. Notifications and responses without an id
  are never correlated (see below) and pass through unscanned.
* Malformed JSON cannot be gated, so it is never forwarded. Mirroring
  the proxy loop exactly, the relay drops the line and writes the
  proxy's synthetic parse-error envelope to the agent
  (``id: None``, ``allowed: False``, error code -32700,
  ``"parse error"``).

Host -> agent:

* Each line is parsed. If it is malformed JSON it is forwarded
  untouched: the relay cannot scan what it cannot parse, and dropping
  host bytes would desynchronise the agent's stream. If it carries an
  ``id`` that correlates to a ``tools/call`` the relay forwarded (see
  Correlation), its ``result`` subtree is scanned with
  ``content_classifier.scan_response_text`` -- the same pattern table,
  the same pure core ux12 shipped.
* Findings are recorded BEFORE the (possibly masked) bytes are
  forwarded, through a post-dispatch append on the gateway's existing
  hash-chained ledger. ``_record`` in the proxy has a fixed evidence
  allowlist, so this module mirrors its mechanics instead of touching
  the decision path: ``Ledger.append`` directly on the gateway ledger
  with the single new top-level evidence key
  ``content_classifier_response`` (same sealing/canonicalisation as a
  decision entry), then persisted with the proxy's
  ``append_ledger_line`` when a ledger file is configured. The record
  carries finding types and ``response_path``s only (capped like 1a,
  ``score_milli`` ints), the classifier name/version/mode, a verdict
  mapped like 1a (enforce + high-confidence type = forbidden, else
  escalate), an ``input_digest`` of the scanned result subtree, the
  tool name and the pre-dispatch ``action_digest`` -- never matched
  text, never the result itself. Only responses with findings are
  recorded; a clean correlated response already has its pre-dispatch
  decision entry, and recording a second clean entry per call would
  double-count compliant calls for ledger consumers. With classifier
  mode ``off`` there is no scan and no record, exactly as in 1a.
* Forwarding is byte-identical (the original host line) UNLESS the
  classifier mode is ``enforce`` AND ``LOKAHI_CONTENT_MASK`` is on AND
  masking actually replaced a span -- only then is the masked result
  forwarded, re-serialised as one JSON line (``json.dumps`` may
  normalise whitespace/key spacing; ``jsonrpc``/``id``/framing are
  preserved). The default, in every other mode, is record-only:
  secret-bearing results still reach the agent byte-identical, because
  a result can legitimately carry credential-shaped data an authorised
  tool was asked to return. ``GENERIC_SECRET_ASSIGNMENT`` findings are
  reported but never masked (see Phase 1b in content_classifier.py).

Correlation: an outstanding map keyed by the JSON-RPC ``id`` (canonically
serialised, so ``1`` and ``"1"`` do not collide). A pending entry is
registered BEFORE the request bytes are written to the host -- a fast
host reply can therefore never arrive before its correlation exists --
and popped by the first host message carrying that id. Reused ids
overwrite a stale entry (JSON-RPC requires ids unique among outstanding
requests; last registration wins). Messages without an id, with a null
id, with an unserialisable id, or whose id was never forwarded pass
through unscanned and unlogged, as do host error responses for a
correlated id (there is no ``result`` subtree to scan).

Method allowlist and strict response contract (G-33):

* ``allowed_methods`` (CLI ``--allowed-method``, repeatable) restricts the
  non-``tools/call`` MCP methods the relay forwards: an unknown method gets a
  JSON-RPC ``-32601`` error (notifications are dropped), never the host.
* ``response_contract="strict"`` (CLI ``--response-contract strict``) refuses
  anything the relay cannot scan or correlate: host error responses (no
  ``result``), uncorrelated ids, unparseable lines and a classifier config
  that fails to resolve all return a ``-32001`` refusal instead of passing
  through; id-less host notifications are dropped and logged. Allowlisted
  non-``tools/call`` replies are correlated and pass through unscanned.
  ``compat`` keeps the legacy pass-through.

Concurrency: two daemon threads (agent->host, host->agent) plus the main
thread supervising lifecycle. One relay lock serialises ledger appends
between the threads (the gateway appends inside ``decide``; the relay
appends post-dispatch entries) so sequence allocation and file order
stay consistent; one write lock serialises agent-stdout lines so the
two directions can never interleave partial lines.

Lifecycle:

* EOF on agent stdin: close the host's stdin, drain host->agent until
  host EOF, exit 0. As a safety bound the drain waits at most
  ``drain_timeout_seconds`` (default 5) for a host that ignores its
  stdin EOF; such a host is then terminated and the relay still exits
  0, because shutdown was agent-initiated. A host that exits nonzero
  after agent EOF is noted on stderr; the exit code stays 0.
* Host exits (or its stdout reaches EOF) while the agent side is still
  open: the host is terminated if still alive, a note goes to stderr,
  and the relay exits 1 -- the agent's outstanding calls can never be
  answered. There is no orphan host process on any exit path.
* SIGTERM/SIGINT (main thread): terminate the host -- ``terminate()``
  (SIGTERM where the platform supports it), a brief grace
  (``terminate_grace_seconds``, default 2), then ``kill()`` -- and
  exit 0.

The CLI sets ``terminate_process_on_exit``: after the lifecycle
decision every write has already been flushed (per-line agent writes,
fsynced ledger appends, stderr notes), and the process exits via
``os._exit``. The alternative -- interpreter finalisation while the
agent thread is still blocked reading a live stdin pipe, which is the
early-exit/signal case -- crashes CPython on Windows
(0xC0000005, verified in tests). Library callers who embed ``run()``
leave the flag off and simply receive the exit code.

Host stderr is inherited (operator-visible diagnostics, never the
protocol channel). All relay diagnostics go to stderr; stdout carries
JSON-RPC lines only.

CLI (exit 0 = agent-initiated shutdown, 1 = host early-exit / relay
failure, 2 = usage or configuration refusal)::

    python -m tools.mcp_relay --manifest M --key-file K \
        [--ledger-path P] [--approvers A] [--approvals F] \
        [--requester R] [--operator O] -- <host argv...>

The host command is everything after ``--``, spawned as an argv list,
never through a shell. ``--ledger`` is accepted as an alias for
``--ledger-path`` (the proxy's spelling). The ledger path defaults to
the proxy's documented ``.lokahi-ledger.jsonl``; because the relay
writes audit entries by default, the effective path is always printed
to stderr at startup so the choice is operator-visible, never silent.
Standard library only, plus the existing tools modules.
"""
from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import threading
import time
import traceback
from typing import Any, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
if __package__ != "lokahi" and HERE not in sys.path:  # source checkout only
    sys.path.insert(0, HERE)

from lokahi import COMPLIANT, Action, Decision  # noqa: E402
import content_classifier  # noqa: E402
import lokahi_ops  # noqa: E402
import mcp_stdio_proxy  # noqa: E402

__all__ = ["McpRelay", "main", "DEFAULT_LEDGER_PATH", "RESPONSE_EVIDENCE_KEY"]

# The proxy's documented default ledger file (its usage example). The
# relay always prints the effective path to stderr at startup.
DEFAULT_LEDGER_PATH = ".lokahi-ledger.jsonl"

# Post-dispatch evidence key, mirroring `_record`'s top-level evidence
# shape (`content_classifier`, `action_digest`, ...) in ledger entries.
RESPONSE_EVIDENCE_KEY = "content_classifier_response"

DEFAULT_REQUESTER = "agent:mcp-client"
DEFAULT_OPERATOR = "org:local-operator"

# The proxy's parse-error envelope, mirrored byte-for-byte in shape
# (json.dumps with default separators, one line, flushed).
_PARSE_ERROR_ENVELOPE: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": None,
    "allowed": False,
    "error": {"code": mcp_stdio_proxy.JSONRPC_ERR_PARSE, "message": "parse error"},
}


def _id_key(value: Any) -> Optional[str]:
    """Canonical correlation key for a JSON-RPC id, or None if unusable.

    Canonical serialisation keeps ``1`` and ``"1"`` distinct and makes
    any JSON scalar hashable as a dict key. Unhashable-by-construction
    ids (list/dict) still serialise, but JSON-RPC forbids them; they are
    keyed the same way on both sides, which is harmless.
    """
    try:
        return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return None


def _scalar_request_id(value: Any) -> Any:
    """The id as recorded in evidence: a JSON string/int only, else None."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (str, int)):
        return value
    return None


class RelayClassifierConfigError(ValueError):
    """Raised when an invalid classifier env value meets the strict contract."""


class McpRelay:
    """Supervise one host tool server between an agent and its results.

    ``gateway`` is a fully constructed ``LokahiMCPGateway`` (it owns the
    manifest, signer, approvals and the hash-chained ledger, including
    the ledger file path, exactly as the proxy CLI constructs it).
    ``agent_in``/``agent_out`` are binary streams (defaults:
    ``sys.stdin.buffer`` / ``sys.stdout.buffer``); ``error_out`` is a
    text stream for diagnostics (default: ``sys.stderr``).
    """

    def __init__(
        self,
        gateway: Any,
        host_argv: Any,
        *,
        agent_in: Any = None,
        agent_out: Any = None,
        error_out: Any = None,
        terminate_grace_seconds: float = 2.0,
        drain_timeout_seconds: float = 5.0,
        terminate_process_on_exit: bool = False,
        allowed_methods: Any = None,
        response_contract: str = "compat",
    ) -> None:
        if not isinstance(host_argv, (list, tuple)) or not host_argv \
                or not all(isinstance(a, str) and a for a in host_argv):
            raise ValueError("host_argv must be a non-empty argv list of strings")
        self.gateway = gateway
        self.host_argv = list(host_argv)
        self.agent_in = agent_in if agent_in is not None else sys.stdin.buffer
        self.agent_out = agent_out if agent_out is not None else sys.stdout.buffer
        self.error_out = error_out if error_out is not None else sys.stderr
        self.terminate_grace_seconds = terminate_grace_seconds
        self.drain_timeout_seconds = drain_timeout_seconds
        self._terminate_process_on_exit = terminate_process_on_exit
        if allowed_methods is not None:
            if isinstance(allowed_methods, str):
                raise ValueError("allowed_methods must be an iterable of method names")
            methods = list(allowed_methods)
            if any(not isinstance(m, str) or not m for m in methods):
                raise ValueError("allowed_methods entries must be non-empty strings")
            self.allowed_methods: Optional[frozenset[str]] = frozenset(methods)
        else:
            self.allowed_methods = None
        if response_contract not in ("compat", "strict"):
            raise ValueError("response_contract must be 'compat' or 'strict'")
        self.response_contract = response_contract
        self.strict_responses = response_contract == "strict"

        self.host_process: Optional[subprocess.Popen] = None
        self._pending: dict[str, dict[str, Any]] = {}
        self._pending_lock = threading.Lock()
        self._ledger_lock = threading.Lock()
        self._out_lock = threading.Lock()
        self._signal_requested = threading.Event()
        self._agent_eof = threading.Event()
        self._host_eof = threading.Event()
        self._host_write_failed = threading.Event()
        self._fatal = threading.Event()
        self._started = False

    # ------------------------------------------------------------------
    # diagnostics / stream helpers
    # ------------------------------------------------------------------
    def _log(self, message: str) -> None:
        try:
            self.error_out.write(f"lokahi relay: {message}\n")
            self.error_out.flush()
        except (OSError, ValueError, AttributeError):
            pass

    def _write_agent(self, chunk: bytes) -> None:
        with self._out_lock:
            self.agent_out.write(chunk)
            self.agent_out.flush()

    def _write_error(self, request_id: Any, code: int, message: str) -> None:
        out = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": code, "message": message, "data": {"lokahi_relay": True}},
        }
        self._write_agent((json.dumps(out) + "\n").encode("utf-8"))

    def _close_host_stdin(self) -> None:
        host = self.host_process
        if host is None or host.stdin is None:
            return
        try:
            if not host.stdin.closed:
                host.stdin.close()
        except (OSError, ValueError):
            pass

    def _terminate_host(self) -> None:
        """SIGTERM (platform terminate), brief grace, then SIGKILL."""
        host = self.host_process
        if host is None:
            return
        self._close_host_stdin()
        if host.poll() is not None:
            return
        try:
            host.terminate()
        except OSError:
            pass
        try:
            host.wait(timeout=self.terminate_grace_seconds)
            return
        except subprocess.TimeoutExpired:
            pass
        except OSError:
            return
        try:
            host.kill()
        except OSError:
            pass
        try:
            host.wait(timeout=self.terminate_grace_seconds)
        except (subprocess.TimeoutExpired, OSError):
            pass

    # ------------------------------------------------------------------
    # classifier settings for the response side
    # ------------------------------------------------------------------
    def _response_classifier_settings(self) -> tuple[str, bool]:
        """(mode, mask_on) resolved exactly as the gateway resolves them.

        A pinned gateway override wins; otherwise the env vars are
        re-read per response, mirroring the gateway's per-call seam. A
        mid-run invalid env value cannot be honoured: mode falls back
        to off (forward unscanned, nothing recorded) and masking to
        off, each noted on stderr -- the relay never invents a mode.
        """
        mode_override = getattr(self.gateway, "_content_classifier_mode_override", None)
        if mode_override is not None:
            mode = mode_override
        else:
            try:
                mode = content_classifier.mode_from_env()
            except ValueError as exc:
                if self.strict_responses:
                    self._log(f"content classifier mode invalid ({exc}); "
                              "strict response contract refuses the response")
                    raise RelayClassifierConfigError(str(exc)) from exc
                self._log(f"content classifier mode unavailable ({exc}); "
                          "forwarding response unscanned")
                return content_classifier.MODE_OFF, False
        mask_override = getattr(self.gateway, "_content_classifier_mask_override", None)
        if mask_override is not None:
            mask_on = bool(mask_override)
        else:
            try:
                mask_on = content_classifier.mask_from_env()
            except ValueError as exc:
                if self.strict_responses:
                    self._log(f"content masking toggle invalid ({exc}); "
                              "strict response contract refuses the response")
                    raise RelayClassifierConfigError(str(exc)) from exc
                self._log(f"content masking toggle unavailable ({exc}); "
                          "masking off for this response")
                mask_on = False
        return mode, mask_on

    # ------------------------------------------------------------------
    # post-dispatch ledger record
    # ------------------------------------------------------------------
    def _record_response(
        self,
        *,
        tool: str,
        action_digest: str,
        request_id: Any,
        mode: str,
        findings: list[dict[str, Any]],
        masked_record: list[dict[str, Any]],
        result_subtree: Any,
    ) -> None:
        """Append the post-dispatch evidence entry for one scanned result.

        Mirrors `_record`: the evidence rides in ``Ledger.append``'s
        ``extra`` under one new allowlist-style key, so the entry is
        sealed by the same canonical digest and persisted through the
        proxy's ``append_ledger_line``. Types/paths/digest only.
        """
        if mode == content_classifier.MODE_ENFORCE and content_classifier.has_high_confidence(findings):
            verdict = content_classifier.VERDICT_FORBIDDEN
        else:
            verdict = content_classifier.VERDICT_ESCALATE
        recorded = findings[: content_classifier.MAX_FINDINGS]
        if verdict == content_classifier.VERDICT_FORBIDDEN and not content_classifier.has_high_confidence(recorded):
            # Mirror classify_arguments: the cap must never hide the
            # finding that caused a forbid verdict.
            recorded.append(
                next(f for f in findings if f["type"] in content_classifier.HIGH_CONFIDENCE_TYPES)
            )
            recorded.sort(key=lambda f: (f["response_path"], f["type"]))
        record: dict[str, Any] = {
            "v": content_classifier.RECORD_VERSION,
            "phase": "response",
            "classifier": {
                "name": content_classifier.CLASSIFIER_NAME,
                "version": content_classifier.CLASSIFIER_VERSION,
                "profile": mode,
            },
            "verdict": verdict,
            "findings": recorded,
            "input_digest": content_classifier.input_digest(result_subtree),
            "tool": tool,
        }
        recorded_id = _scalar_request_id(request_id)
        if recorded_id is not None:
            record["request_id"] = recorded_id
        if action_digest:
            record["action_digest"] = action_digest
        if masked_record:
            record["masked"] = masked_record

        action = Action(
            requester=self.gateway.default_requester,
            tool=tool,
            features=[],
            jurisdiction=self.gateway.manifest.jurisdiction,
            requester_operator=self.gateway.default_operator,
            purpose=f"mcp:{tool}:response",
        )
        decision = Decision(COMPLIANT, ["content_classifier_response_scan"])
        extra: dict[str, Any] = {RESPONSE_EVIDENCE_KEY: record}
        if action_digest:
            extra["action_digest"] = action_digest
        with self._ledger_lock:
            entry = self.gateway.ledger.append(
                decision, action, self.gateway.manifest, ts=time.time(), extra=extra
            )
            if self.gateway.ledger_path:
                mcp_stdio_proxy.append_ledger_line(self.gateway.ledger_path, entry)

    def _strict_refusal_bytes(self, msg: Any, reason: str) -> bytes:
        request_id = msg.get("id") if isinstance(msg, dict) else None
        out = {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": -32001, "message": f"lokahi: {reason}",
                      "data": {"lokahi_relay": True, "contract": "strict"}},
        }
        return (json.dumps(out) + "\n").encode("utf-8")

    def _scan_host_result(self, raw: bytes, msg: dict[str, Any], info: dict[str, Any]) -> bytes:
        """Scan one correlated host result; return bytes to forward.

        Records findings before returning. Returns the original raw
        line untouched in every case except enforce-mode masking that
        actually replaced a span (then a re-serialised line).
        """
        mode, mask_on = self._response_classifier_settings()
        if mode == content_classifier.MODE_OFF:
            return raw
        try:
            findings = content_classifier.scan_response_text(msg["result"])
        except Exception as exc:  # noqa: BLE001 - an unscanable result forwards untouched
            self._log(f"response scan failed ({exc}); forwarding untouched")
            if self.strict_responses:
                return self._strict_refusal_bytes(msg, "response scan failed")
            return raw
        if not findings:
            return raw

        masked_record: list[dict[str, Any]] = []
        out = raw
        if mode == content_classifier.MODE_ENFORCE and mask_on:
            masked_result, masked_record = content_classifier.mask_response_text(
                msg["result"], findings
            )
            if masked_record:
                masked_msg = dict(msg)
                masked_msg["result"] = masked_result
                # Re-serialisation may normalise whitespace/key spacing;
                # jsonrpc/id/framing are preserved (see module docstring).
                out = json.dumps(masked_msg).encode("utf-8") + b"\n"

        try:
            self._record_response(
                tool=info["tool"],
                action_digest=info.get("action_digest", ""),
                request_id=info.get("request_id"),
                mode=mode,
                findings=findings,
                masked_record=masked_record,
                result_subtree=msg["result"],
            )
        except Exception as exc:  # noqa: BLE001 - a ledger fault must not drop the response
            self._log(f"response ledger record failed ({exc}); forwarding anyway")
        return out

    # ------------------------------------------------------------------
    # agent -> host thread
    # ------------------------------------------------------------------
    def _agent_to_host_loop(self) -> None:
        try:
            while True:
                raw = self.agent_in.readline()
                if not raw:
                    break
                if not raw.strip():
                    continue  # blank lines skipped, mirroring the proxy loop
                try:
                    msg = json.loads(raw)
                except ValueError:
                    # Cannot be gated: never forwarded. Synthetic parse
                    # error to the agent, exactly as the proxy loop does.
                    self._write_agent((json.dumps(_PARSE_ERROR_ENVELOPE) + "\n").encode("utf-8"))
                    continue

                if (self.allowed_methods is not None and isinstance(msg, dict)
                        and isinstance(msg.get("method"), str)
                        and msg.get("method") != "tools/call"
                        and msg.get("method") not in self.allowed_methods):
                    request_id = msg.get("id")
                    if request_id is not None:
                        self._write_error(request_id, -32601,
                                          "lokahi: method not allowed by relay policy")
                    else:
                        self._log("dropped notification for a disallowed method "
                                  f"({msg.get('method')!r})")
                    continue

                with self._ledger_lock:
                    decision = lokahi_ops.decide(
                        self.gateway, lokahi_ops.DecideRequest.from_rpc(msg)
                    )

                if decision.verdict == lokahi_ops.PASSTHROUGH:
                    # Non-tools/call (or a response/notification): the
                    # gateway decided passthrough with no ledger entry;
                    # forward the original bytes untouched. An allowlisted
                    # request with an id is correlated so a strict response
                    # contract recognises its reply instead of refusing it.
                    pending_info: Optional[dict[str, Any]] = None
                    if (isinstance(msg, dict)
                            and isinstance(msg.get("method"), str)
                            and msg.get("method") != "tools/call"
                            and msg.get("id") is not None):
                        key = _id_key(msg.get("id"))
                        if key is not None:
                            pending_info = {
                                "key": key,
                                "tool": None,
                                "action_digest": "",
                                "request_id": msg.get("id"),
                            }
                    if not self._forward_to_host(raw, pending=pending_info):
                        break
                    continue

                if not decision.allowed:
                    # Forbidden/escalate: the proxy's normal decision
                    # response goes back to the agent; host never sees it.
                    out = lokahi_ops.jsonrpc_response(decision)
                    self._write_agent((json.dumps(out) + "\n").encode("utf-8"))
                    continue

                forwarded = decision.response.get("forwarded_request", msg)
                if forwarded == msg:
                    chunk = raw  # gateway did not rewrite it: byte-identical
                else:
                    chunk = (json.dumps(forwarded) + "\n").encode("utf-8")

                pending_info: Optional[dict[str, Any]] = None
                if isinstance(msg, dict) and msg.get("method") == "tools/call" and "id" in msg \
                        and msg.get("id") is not None:
                    key = _id_key(msg.get("id"))
                    if key is not None:
                        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                        raw_name = params.get("name")
                        pending_info = {
                            "key": key,
                            "tool": raw_name if isinstance(raw_name, str) and raw_name else "unknown_tool",
                            "action_digest": decision.action_digest,
                            "request_id": msg.get("id"),
                        }
                # Registered BEFORE the bytes reach the host (see docstring).
                if not self._forward_to_host(chunk, pending=pending_info):
                    break
        except (BrokenPipeError, OSError) as exc:
            self._log(f"agent channel failed ({exc}); stopping relay")
            self._fatal.set()
        except Exception:  # noqa: BLE001 - surface, then fail the relay loudly
            traceback.print_exc(file=self.error_out)
            self._fatal.set()
        finally:
            self._agent_eof.set()
            self._close_host_stdin()

    def _forward_to_host(self, chunk: bytes, *, pending: Optional[dict[str, Any]]) -> bool:
        """Register correlation (if any), then write to the host. False = stop."""
        host = self.host_process
        if host is None or host.stdin is None:
            return False
        if pending is not None:
            with self._pending_lock:
                self._pending[pending["key"]] = pending
        try:
            host.stdin.write(chunk)
            host.stdin.flush()
        except (BrokenPipeError, OSError, ValueError) as exc:
            if pending is not None:
                with self._pending_lock:
                    self._pending.pop(pending["key"], None)
            self._log(f"writing to host failed ({exc}); host channel broken")
            self._host_write_failed.set()
            return False
        return True

    # ------------------------------------------------------------------
    # host -> agent thread
    # ------------------------------------------------------------------
    def _host_to_agent_loop(self) -> None:
        host = self.host_process
        assert host is not None and host.stdout is not None
        try:
            while True:
                raw = host.stdout.readline()
                if not raw:
                    break
                if not raw.strip():
                    continue  # blank lines skipped, mirroring the proxy loop
                chunk = raw
                try:
                    msg = json.loads(raw)
                except ValueError:
                    if self.strict_responses:
                        chunk = self._strict_refusal_bytes(None, "unparseable host response")
                    else:
                        chunk = raw  # cannot scan what we cannot parse: forward untouched
                else:
                    if self.strict_responses and not isinstance(msg, dict):
                        chunk = self._strict_refusal_bytes(None, "host message is not an object")
                    elif self.strict_responses and (
                            "id" not in msg or msg.get("id") is None):
                        self._log("strict contract dropped an id-less host message")
                        continue
                    elif isinstance(msg, dict) and "id" in msg and msg.get("id") is not None:
                        key = _id_key(msg.get("id"))
                        info: Optional[dict[str, Any]] = None
                        if key is not None:
                            with self._pending_lock:
                                info = self._pending.pop(key, None)
                        if info is not None and info.get("tool") is None:
                            chunk = raw  # allowlisted passthrough reply, not a tool result
                        elif info is not None and "result" in msg:
                            try:
                                chunk = self._scan_host_result(raw, msg, info)
                            except RelayClassifierConfigError as exc:
                                self._log(f"classifier configuration refused: {exc}")
                                chunk = self._strict_refusal_bytes(msg, "classifier configuration invalid")
                        elif self.strict_responses and info is None:
                            chunk = self._strict_refusal_bytes(msg, "uncorrelated host response")
                        elif self.strict_responses and "result" not in msg:
                            chunk = self._strict_refusal_bytes(msg, "host error response refused")
                self._write_agent(chunk)
        except (BrokenPipeError, OSError) as exc:
            self._log(f"agent channel failed ({exc}); stopping relay")
            self._fatal.set()
        except Exception:  # noqa: BLE001 - surface, then fail the relay loudly
            traceback.print_exc(file=self.error_out)
            self._fatal.set()
        finally:
            self._host_eof.set()

    # ------------------------------------------------------------------
    # signals / lifecycle
    # ------------------------------------------------------------------
    def _handle_signal(self, signum: int, frame: Any) -> None:
        self._signal_requested.set()

    def _install_signal_handlers(self) -> None:
        if threading.current_thread() is not threading.main_thread():
            return
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                signal.signal(sig, self._handle_signal)
            except (ValueError, OSError, AttributeError):
                pass

    def run(self) -> int:
        """Spawn the host and relay until a lifecycle exit condition fires.

        Exit 0: agent EOF (drained) or signal. Exit 1: host early-exit
        or a fatal relay error. Exit 2: the host could not be spawned.
        """
        if self._started:
            raise RuntimeError("McpRelay.run() may be called only once")
        self._started = True
        try:
            self.host_process = subprocess.Popen(
                self.host_argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                shell=False,
            )
        except OSError as exc:
            self._log(f"cannot spawn host {self.host_argv!r}: {exc}")
            return 2

        self._install_signal_handlers()
        agent_thread = threading.Thread(
            target=self._agent_to_host_loop, name="lokahi-relay-agent-to-host", daemon=True
        )
        host_thread = threading.Thread(
            target=self._host_to_agent_loop, name="lokahi-relay-host-to-agent", daemon=True
        )
        agent_thread.start()
        host_thread.start()

        def finish(code: int) -> int:
            # Best-effort: let a host thread that is finishing a line land
            # its write before we leave. The agent thread is only joined
            # when it already signalled EOF (joining a thread blocked on a
            # live stdin pipe would hang the shutdown it is deciding).
            host_thread.join(timeout=1.0)
            if self._agent_eof.is_set():
                agent_thread.join(timeout=1.0)
            if self._terminate_process_on_exit:
                for stream in (self.agent_out, self.error_out):
                    try:
                        stream.flush()
                    except Exception:  # noqa: BLE001 - flushing is best-effort here
                        pass
                os._exit(code)
            return code

        host = self.host_process
        while True:
            if self._signal_requested.wait(0.02):
                self._log("signal received; terminating host")
                self._terminate_host()
                return finish(0)
            if self._fatal.is_set():
                self._log("fatal relay error; terminating host")
                self._terminate_host()
                return finish(1)
            if self._agent_eof.is_set():
                self._close_host_stdin()
                if not self._host_eof.wait(timeout=self.drain_timeout_seconds):
                    self._log("host did not exit after agent EOF; terminating host")
                    self._terminate_host()
                else:
                    try:
                        code = host.wait(timeout=self.terminate_grace_seconds)
                    except (subprocess.TimeoutExpired, OSError):
                        self._terminate_host()
                    else:
                        if code:
                            self._log(f"host exited with code {code} after agent EOF")
                return finish(0)
            if self._host_eof.is_set() or self._host_write_failed.is_set():
                code: Optional[int] = None
                try:
                    code = host.wait(timeout=0.5)
                except (subprocess.TimeoutExpired, OSError):
                    self._terminate_host()
                    code = host.poll()
                if host.poll() is None:
                    self._terminate_host()
                    code = host.poll()
                self._log(f"host exited early (code={code}) before agent EOF; "
                          "exiting nonzero")
                return finish(1)


def main(argv: Any = None) -> int:
    # Help/diagnostics text on Windows cp1252 streams historically
    # crashed argparse (proxy CLI precedent). Stdout here is the
    # protocol channel via sys.stdout.buffer; reconfiguring the text
    # wrapper does not affect the binary buffer.
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError, OSError):
            pass

    supplied = list(sys.argv[1:] if argv is None else argv)
    if "--" in supplied:
        split = supplied.index("--")
        relay_args, host_argv = supplied[:split], supplied[split + 1:]
    else:
        relay_args, host_argv = supplied, []

    parser = argparse.ArgumentParser(
        prog="python -m tools.mcp_relay",
        description="Bidirectional MCP relay: gate agent tools/call requests through "
        "Lokahi, forward compliant calls to a supervised host tool server, and "
        "scan host results for secret-shaped content (Phase 1c).",
        epilog="Exit codes: 0 = agent-initiated shutdown (EOF drained, or signal); "
        "1 = host early-exit or relay failure; 2 = usage/configuration refusal. "
        "The host command is everything after --, spawned as an argv list (never a shell).",
    )
    parser.add_argument("--manifest", required=True, help="Path to a signed Lokahi manifest JSON with a tools policy")
    parser.add_argument("--key-file", help="Manifest verification key file (or set LOKAHI_MANIFEST_KEY)")
    parser.add_argument(
        "--ledger-path", "--ledger", dest="ledger_path", default=DEFAULT_LEDGER_PATH,
        help=f"JSONL ledger entries: rebuilt and chain-verified at startup when the "
        f"file exists, appended thereafter (default: {DEFAULT_LEDGER_PATH}). "
        f"The effective path is printed to stderr at startup.",
    )
    parser.add_argument("--approvers", help="JSON mapping approver ids to their key files")
    parser.add_argument("--approvals", help="JSONL file of signed approvals (written by tools/lokahi_approve.py)")
    parser.add_argument("--requester", default=DEFAULT_REQUESTER, help="Identity of the agent being gated")
    parser.add_argument("--operator", default=DEFAULT_OPERATOR, help="Who runs the agent (cannot approve its own calls)")
    parser.add_argument(
        "--decision-log-path",
        help="Write one masked, hash-chained NDJSON decision-log line per ledger entry to this file.",
    )
    parser.add_argument(
        "--decision-log-mask-keys", action="append", default=None,
        help="Extra key-name substring patterns to mask in decision-log details (repeatable).",
    )
    parser.add_argument(
        "--allowed-method", action="append", default=None, dest="allowed_methods",
        help="Allow a non-tools/call MCP method through the relay (repeatable); any other "
        "non-tools/call method is refused (G-33).",
    )
    parser.add_argument(
        "--response-contract", choices=("compat", "strict"), default="compat",
        help="Host response contract: compat (default) forwards unscannable/uncorrelated "
        "responses; strict refuses them and invalid classifier configuration fails closed.",
    )
    parsed = parser.parse_args(relay_args)

    def refuse(reason: str, code: str | None = None) -> int:
        errors = mcp_stdio_proxy.lokahi_errors
        resolved = code if code in errors.ERRORS else errors.code_for_reason(reason)
        if resolved == errors.POLICY_DENIED:
            resolved = errors.INVALID_MANIFEST
        print(
            f"lokahi relay: refusing to start: {reason} [error_code={resolved}]",
            file=sys.stderr,
        )
        return 2

    if not host_argv:
        return refuse("no host command after -- (expected: -- <host argv...>)")

    try:
        if parsed.key_file:
            try:
                signer = mcp_stdio_proxy.load_manifest_verifier(parsed.key_file)
            except (OSError, ValueError) as exc:
                return refuse(str(exc), mcp_stdio_proxy.lokahi_errors.SIGNATURE_INVALID)
        elif os.environ.get("LOKAHI_MANIFEST_KEY"):
            signer = mcp_stdio_proxy._verifier_from_text(os.environ["LOKAHI_MANIFEST_KEY"])
        else:
            return refuse(
                "no manifest verification key (use --key-file or LOKAHI_MANIFEST_KEY)",
                mcp_stdio_proxy.lokahi_errors.SIGNATURE_INVALID,
            )
        try:
            with open(parsed.manifest, encoding="utf-8") as f:
                manifest = mcp_stdio_proxy.Manifest.from_dict(json.load(f))
        except (OSError, ValueError) as exc:
            return refuse(str(exc), mcp_stdio_proxy.lokahi_errors.INVALID_MANIFEST)
        approvers = mcp_stdio_proxy.load_approvers(parsed.approvers) if parsed.approvers else {}
    except (OSError, ValueError) as exc:
        return refuse(str(exc))

    problem = mcp_stdio_proxy.manifest_status(manifest, signer)
    if problem is not None:
        return refuse(problem.reasons[0])
    if manifest.tools is None:
        return refuse(
            "manifest has no tools policy; every tool is denied without one",
            mcp_stdio_proxy.lokahi_errors.POLICY_UNAVAILABLE,
        )
    try:
        mcp_stdio_proxy.validate_tool_policy(manifest.tools)
    except ValueError as exc:
        return refuse(f"invalid tools policy: {exc}", mcp_stdio_proxy.lokahi_errors.POLICY_UNAVAILABLE)

    try:
        gateway = mcp_stdio_proxy.LokahiMCPGateway(
            manifest,
            signer,
            approvers=approvers,
            approval_store=mcp_stdio_proxy.ApprovalStore(parsed.approvals),
            default_requester=parsed.requester,
            default_operator=parsed.operator,
            ledger_path=parsed.ledger_path,
            decision_log_path=parsed.decision_log_path,
            decision_log_mask_keys=parsed.decision_log_mask_keys,
        )
    except mcp_stdio_proxy.GatewayConfigError as exc:
        return refuse(str(exc), getattr(exc, "code", None))

    # Operator-visible ledger choice: stdout is the protocol channel, so
    # this (and every diagnostic) goes to stderr.
    print(f"lokahi relay: ledger_path={parsed.ledger_path}", file=sys.stderr)
    relay = McpRelay(
        gateway,
        host_argv,
        terminate_process_on_exit=True,
        allowed_methods=parsed.allowed_methods,
        response_contract=parsed.response_contract,
    )
    return relay.run()


if __name__ == "__main__":
    sys.exit(main())
