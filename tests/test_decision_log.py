# -*- coding: utf-8 -*-
"""Decision-log streaming with masking (OPA parity gap 3).

Covers ``lokahi_decision_log`` (NDJSON schema, recursive credential
masking, operator mask patterns, file rotation, ring bounds, fail-open
emission) and its ``lokahi_http`` wiring (off by default, records every
PDP decision for tools/call and AuthZEN, a broken sink never breaks a
decision).

Run: python -m pytest tests/test_decision_log.py
"""
from __future__ import annotations

import json
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))

from lokahi import COMPLIANT, FORBIDDEN, Action, Decision, Ledger, Manifest, Signer  # noqa: E402
from lokahi_decision_log import (  # noqa: E402
    MASKED_PLACEHOLDER,
    RECORD_FIELDS,
    DecisionLogConfigError,
    DecisionLogger,
    RotatingFileSink,
    RingSink,
    format_record,
    mask_value,
    record_from_entry,
)
from lokahi_http import HttpTransportError, ThreadingHTTPServer, build_server, make_handler  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, LokahiMCPGateway  # noqa: E402

KEY = b"decision-log-test-key-000000000"
TOKEN = "decision-log-test-token"
TS = 1735689600  # 2025-01-01T00:00:00Z


def _ledger_entry(**overrides):
    entry = {
        "seq": 7,
        "ts": TS,
        "node": "log-node",
        "requester": "svc-meter",
        "tool": "read_meter",
        "verdict": "compliant",
        "outcome": "ALLOW",
        "on_fail": "noop",
        "reasons": [],
        "hash": "abc123hash",
        "prev": "genesis",
    }
    entry.update(overrides)
    return entry


def _records(ring: RingSink) -> list[dict]:
    return [json.loads(line) for line in ring.snapshot()]


class TestSchemaAndMasking(unittest.TestCase):
    def test_one_line_per_decision_with_stable_schema(self):
        ring = RingSink()
        logger = DecisionLogger(ring)
        self.assertTrue(logger.emit(_ledger_entry()))
        self.assertTrue(logger.emit(_ledger_entry(
            seq=8, verdict="forbidden", outcome="FORBIDDEN", on_fail="filter",
            hash="def456hash", reasons=["tool_not_in_manifest:cut_valve"],
            tool="cut_valve",
        )))

        lines = ring.snapshot()
        self.assertEqual(len(lines), 2)
        for line in lines:
            self.assertNotIn("\n", line)
        first, second = _records(ring)
        for record in (first, second):
            self.assertEqual(set(record), set(RECORD_FIELDS))
            self.assertEqual(record["timestamp"], "2025-01-01T00:00:00Z")
            self.assertEqual(record["decision_id"], record["receipt_id"])
            self.assertTrue(record["receipt_id"])
            self.assertEqual(record["resource"], "log-node")
            self.assertIsInstance(record["details"], dict)
        self.assertEqual(first["principal"], "svc-meter")
        self.assertEqual(first["action"], "read_meter")
        self.assertEqual((first["verdict"], first["outcome"], first["on_fail"]),
                         ("ALLOW", "ALLOW", "noop"))
        self.assertEqual(first["ledger_seq"], 7)
        self.assertEqual(first["receipt_state"], "recorded")
        self.assertEqual(second["ledger_seq"], 8)
        self.assertEqual((second["verdict"], second["outcome"], second["on_fail"]),
                         ("FORBIDDEN", "FORBIDDEN", "filter"))
        self.assertEqual(second["reasons"], ["tool_not_in_manifest:cut_valve"])

    def test_ledger_records_chain_verified_and_on_fail(self):
        manifest = Manifest(
            node="ui-node", informational=["data_reading"], forbidden_targets=[],
            jurisdiction="IN-DL", residency=["IN-DL"], exceptions={},
            expires="2030-01-01T00:00:00Z", steward="steward-1",
        )
        ledger = Ledger()
        ledger.append(
            Decision(COMPLIANT, []),
            Action(requester="svc-a", tool="read_meter", features=[], jurisdiction="IN-DL"),
            manifest, ts=TS,
        )
        ledger.append(
            Decision(FORBIDDEN, ["tool_not_in_manifest:cut_valve"]),
            Action(requester="svc-c", tool="cut_valve", features=[], jurisdiction="IN-DL"),
            manifest, ts=TS + 60,
        )
        ring = RingSink()
        logger = DecisionLogger(ring)
        self.assertEqual(logger.log_ledger(ledger, policy_version="2026-12-07"), 2)
        first, second = _records(ring)
        self.assertEqual(first["receipt_state"], "verified")
        self.assertEqual(first["decision_id"], first["receipt_id"])
        self.assertEqual(first["policy_version"], "2026-12-07")
        self.assertEqual(first["on_fail"], "noop")
        self.assertEqual((second["verdict"], second["on_fail"]), ("FORBIDDEN", "filter"))

    def test_on_fail_derived_when_source_lacks_it(self):
        # No on_fail on the source; CLAMPED ALLOW derives "fix".
        clamped = record_from_entry({
            "ts": TS, "requester": "svc", "tool": "pay", "verdict": "CLAMPED",
            "reasons": ["clamped_to_bound:x"],
        })
        self.assertEqual(clamped["verdict"], "CLAMPED")
        self.assertEqual(clamped["outcome"], "ALLOW")
        self.assertEqual(clamped["on_fail"], "fix")

        forbidden = record_from_entry({
            "ts": TS, "requester": "svc", "tool": "cut", "verdict": "forbidden",
            "reasons": ["deny_listed"],
        })
        self.assertEqual(forbidden["on_fail"], "filter")

    def test_masking_nested_credential_keys_and_non_secrets_untouched(self):
        entry = _ledger_entry(arguments={
            "meter_id": "M-101",
            "count": 3,
            "enabled": True,
            "tags": ["a", "b"],
            "api_key": "sk-live-123",
            "nested": {
                "access_token": "tok-999",
                "Authorization": "Bearer abc",
                "client_secret": "shh",
                "password_hash": "pbkdf2",
                "region": "IN-DL",
                "deep": [{"token": "t-1", "name": "kept"}],
            },
        })
        ring = RingSink()
        logger = DecisionLogger(ring)
        self.assertTrue(logger.emit(entry))
        (record,) = _records(ring)
        args = record["details"]["arguments"]
        # Non-secret fields untouched, exactly.
        self.assertEqual(args["meter_id"], "M-101")
        self.assertEqual(args["count"], 3)
        self.assertEqual(args["enabled"], True)
        self.assertEqual(args["tags"], ["a", "b"])
        self.assertEqual(args["nested"]["region"], "IN-DL")
        self.assertEqual(args["nested"]["deep"][0]["name"], "kept")
        # Credential-shaped keys redacted, at any depth.
        for key in ("api_key",):
            self.assertEqual(args[key], MASKED_PLACEHOLDER)
        for key in ("access_token", "Authorization", "client_secret", "password_hash"):
            self.assertEqual(args["nested"][key], MASKED_PLACEHOLDER, key)
        self.assertEqual(args["nested"]["deep"][0]["token"], MASKED_PLACEHOLDER)
        # No secret value survives anywhere on the line.
        line = ring.snapshot()[0]
        for secret in ("sk-live-123", "tok-999", "Bearer abc", "shh", "pbkdf2", "t-1"):
            self.assertNotIn(secret, line)
        # Masking copies: the caller's entry is not mutated.
        self.assertEqual(entry["arguments"]["api_key"], "sk-live-123")

    def test_configured_patterns_redact_whole_subtrees(self):
        entry = _ledger_entry(
            args={"meter_id": "M-1", "api_key": "sk-1"},
            context={"region": "IN-DL", "session": "abc"},
        )
        default_ring = RingSink()
        record = DecisionLogger(default_ring).build_record(entry)
        self.assertEqual(record["details"]["args"]["meter_id"], "M-1")
        self.assertEqual(record["details"]["args"]["api_key"], MASKED_PLACEHOLDER)
        self.assertEqual(record["details"]["context"]["session"], "abc")

        masked_ring = RingSink()
        logger = DecisionLogger(masked_ring, mask_keys=["args", "context"])
        logger.emit(entry)
        (masked,) = _records(masked_ring)
        self.assertEqual(masked["details"]["args"], MASKED_PLACEHOLDER)
        self.assertEqual(masked["details"]["context"], MASKED_PLACEHOLDER)
        # Core schema fields are not collateral damage.
        self.assertEqual(masked["principal"], "svc-meter")
        self.assertEqual(masked["verdict"], "ALLOW")

    def test_mask_value_helper_and_cycle_safety(self):
        source = {"a": {"my_password": "x", "ok": 1}, "list": [{"secret": "y"}]}
        masked = mask_value(source)
        self.assertEqual(masked["a"]["my_password"], MASKED_PLACEHOLDER)
        self.assertEqual(masked["a"]["ok"], 1)
        self.assertEqual(masked["list"][0]["secret"], MASKED_PLACEHOLDER)
        self.assertEqual(source["a"]["my_password"], "x")

        cyclic: dict = {"ts": TS, "verdict": "compliant", "requester": "svc", "tool": "t"}
        cyclic["loop"] = cyclic
        ring = RingSink()
        self.assertTrue(DecisionLogger(ring).emit(cyclic))
        (record,) = _records(ring)
        self.assertEqual(record["details"]["loop"]["loop"], MASKED_PLACEHOLDER)

    def test_format_record_is_one_json_object(self):
        record = record_from_entry(_ledger_entry())
        line = format_record(record)
        self.assertNotIn("\n", line)
        self.assertEqual(json.loads(line), record)

    def test_callable_sink_is_accepted(self):
        lines: list[str] = []
        logger = DecisionLogger(lines.append)
        self.assertTrue(logger.emit(_ledger_entry()))
        self.assertEqual(len(lines), 1)
        self.assertEqual(json.loads(lines[0])["principal"], "svc-meter")

    def test_config_refusals(self):
        with self.assertRaises(DecisionLogConfigError):
            DecisionLogger(object())
        with self.assertRaises(DecisionLogConfigError):
            DecisionLogger(RingSink(), mask_keys=[""])
        with self.assertRaises(DecisionLogConfigError):
            DecisionLogger(RingSink(), mask_keys=[42])
        with self.assertRaises(DecisionLogConfigError):
            DecisionLogger(RingSink(), clock="not-callable")


class _BrokenSink:
    name = "broken"

    def write(self, line):
        raise OSError("disk full (injected)")


class TestSinks(unittest.TestCase):
    def test_ring_bounds_drop_oldest(self):
        ring = RingSink(capacity=3)
        for i in range(5):
            ring.write(format_record({"i": i}))
        self.assertEqual(len(ring), 3)
        self.assertEqual([r["i"] for r in ring.records()], [2, 3, 4])
        self.assertEqual([json.loads(l)["i"] for l in ring.snapshot()], [2, 3, 4])

    def test_ring_config_refusals(self):
        for bad in (0, -1, True, "3"):
            with self.assertRaises(DecisionLogConfigError, msg=repr(bad)):
                RingSink(capacity=bad)

    def test_file_rotation_bounded_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "decisions.ndjson"
            probe = format_record({"i": 0, "pad": "x" * 16}) + "\n"
            max_bytes = len(probe.encode("utf-8")) * 3  # exactly 3 lines/file
            sink = RotatingFileSink(path, max_bytes=max_bytes, max_files=3)
            for i in range(10):
                line = format_record({"i": i, "pad": "x" * 16})
                self.assertEqual(len((line + "\n").encode("utf-8")), len(probe.encode("utf-8")))
                sink.write(line)

            files = sorted(p for p in Path(tmp).iterdir() if p.is_file())
            self.assertEqual(len(files), 3)  # bounded: active + 2 backups
            self.assertEqual(
                {p.name for p in files},
                {"decisions.ndjson", "decisions.ndjson.1", "decisions.ndjson.2"},
            )
            for f in files:
                self.assertLessEqual(f.stat().st_size, max_bytes)
            retained: list[int] = []
            for f in files:
                for raw in f.read_text(encoding="utf-8").splitlines():
                    retained.append(json.loads(raw)["i"])
            self.assertLess(len(retained), 10)  # oldest rotated away
            self.assertNotIn(0, retained)
            self.assertIn(9, retained)  # newest always present

    def test_file_sink_single_file_mode_and_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "one.ndjson"
            sink = RotatingFileSink(path, max_bytes=30, max_files=1)
            for i in range(5):
                sink.write(format_record({"i": i, "pad": "x" * 8}))
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ["one.ndjson"])
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["i"], 4)

        with self.assertRaises(DecisionLogConfigError):
            RotatingFileSink("x.ndjson", max_bytes=0)
        with self.assertRaises(DecisionLogConfigError):
            RotatingFileSink("x.ndjson", max_files=0)
        with self.assertRaises(DecisionLogConfigError):
            RotatingFileSink("")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(DecisionLogConfigError):
                RotatingFileSink(tmp)

    def test_broken_sink_fails_open_and_disabled_logger_is_noop(self):
        broken = DecisionLogger(_BrokenSink())
        self.assertFalse(broken.emit(_ledger_entry()))  # never raises
        self.assertFalse(broken.emit(_ledger_entry()))
        stats = broken.stats()
        self.assertEqual(stats["failed"], 2)
        self.assertEqual(stats["emitted"], 0)
        self.assertIn("disk full", stats["last_error"])

        ring = RingSink()
        disabled = DecisionLogger(ring, enabled=False)
        self.assertFalse(disabled.emit(_ledger_entry()))
        self.assertEqual(len(ring), 0)
        self.assertEqual(disabled.stats()["disabled"], 1)


def _manifest() -> Manifest:
    manifest = Manifest(
        node="log-node",
        informational=["meter_id"],
        forbidden_targets=["unlisted_field"],
        jurisdiction="IN-DL",
        residency=["IN-DL"],
        exceptions={"read_meter": 10},
        expires="2030-01-01T00:00:00Z",
        steward="log-steward",
        tools={
            "read_meter": {
                "class": "read",
                "stores_in": ["IN-DL"],
                "args": {"meter_id": "meter_id"},
            },
        },
        approval_window_seconds=60,
    )
    manifest.sign(Signer(KEY))
    return manifest


def _gateway() -> LokahiMCPGateway:
    return LokahiMCPGateway(
        _manifest(), Signer(KEY), approvers={}, approval_store=ApprovalStore()
    )


class TestHttpDecisionLog(unittest.TestCase):
    def setUp(self):
        self._servers: list[tuple] = []

    def tearDown(self):
        for server, thread in reversed(self._servers):
            server.shutdown()
            server.server_close()
            thread.join(timeout=5.0)

    def _serve(self, gateway, **handler_kw):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        handler_kw.setdefault("bearer_tokens", [TOKEN])
        handler_kw.setdefault("principal_binding", "pep")
        handler = make_handler(gateway, **handler_kw)
        server = ThreadingHTTPServer(("127.0.0.1", port), handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        time.sleep(0.05)
        self._servers.append((server, thread))
        return handler, port

    def _post(self, port, path, payload):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {TOKEN}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def _tools_call(self, port, arguments, tool="read_meter"):
        return self._post(port, "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        })

    def test_disabled_by_default(self):
        handler, port = self._serve(_gateway())
        self.assertIsNone(handler.decision_logger)
        status, _body = self._tools_call(port, {"meter_id": "M-1"})
        self.assertEqual(status, 200)

    def test_records_every_pdp_decision_masked(self):
        ring = RingSink()
        _handler, port = self._serve(_gateway(), decision_log_sink=ring)
        status, body = self._tools_call(port, {"meter_id": "M-1"})
        self.assertEqual(status, 200)
        self.assertFalse(body["result"].get("isError", False))

        status, _body = self._tools_call(
            port, {"meter_id": "M-2", "api_key": "sk-live-secret-123"}
        )
        self.assertEqual(status, 200)

        records = _records(ring)
        self.assertEqual(len(records), 2)  # one line per decision
        for record in records:
            self.assertEqual(set(record), set(RECORD_FIELDS))
            self.assertTrue(record["decision_id"])
            self.assertEqual(record["action"], "read_meter")
        self.assertEqual(records[0]["verdict"], "ALLOW")
        self.assertEqual(records[0]["details"]["arguments"]["meter_id"], "M-1")
        # The secret-shaped argument never reaches the log, whatever the
        # (separate) policy verdict on the undeclared argument was.
        for line in ring.snapshot():
            self.assertNotIn("sk-live-secret-123", line)
        self.assertEqual(
            records[1]["details"]["arguments"]["api_key"], MASKED_PLACEHOLDER
        )
        self.assertEqual(records[1]["details"]["arguments"]["meter_id"], "M-2")

    def test_mask_keys_config_redacts_arguments_subtree(self):
        ring = RingSink()
        _handler, port = self._serve(
            _gateway(), decision_log_sink=ring, decision_log_mask_keys=["arguments"]
        )
        self._tools_call(port, {"meter_id": "M-1"})
        (record,) = _records(ring)
        self.assertEqual(record["details"]["arguments"], MASKED_PLACEHOLDER)

    def test_passthrough_protocol_messages_are_not_decisions(self):
        ring = RingSink()
        _handler, port = self._serve(_gateway(), decision_log_sink=ring)
        status, body = self._post(port, "/mcp", {
            "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {},
        })
        self.assertEqual(status, 200)
        self.assertTrue(body.get("passthrough"))
        self.assertEqual(len(ring), 0)

    def test_authzen_decisions_are_logged(self):
        ring = RingSink()
        _handler, port = self._serve(_gateway(), decision_log_sink=ring)
        status, body = self._post(port, "/access/v1/evaluation", {
            "subject": {"type": "workload", "id": "agent:log-test"},
            "action": {"name": "read_meter", "properties": {"meter_id": "M-9"}},
            "resource": {"type": "tool", "id": "read_meter", "properties": {}},
            "context": {"source": "test", "api_key": "sk-context-secret"},
        })
        self.assertEqual(status, 200)
        self.assertTrue(body["decision"])
        (record,) = _records(ring)
        self.assertEqual(record["principal"], "consumer:agent:log-test")
        self.assertEqual(record["action"], "read_meter")
        self.assertEqual(record["resource"], "read_meter")
        self.assertEqual(record["verdict"], "ALLOW")
        self.assertEqual(record["details"]["arguments"]["meter_id"], "M-9")
        self.assertEqual(record["details"]["context"]["source"], "test")
        self.assertEqual(
            record["details"]["context"]["api_key"], MASKED_PLACEHOLDER
        )
        self.assertNotIn("sk-context-secret", ring.snapshot()[0])

    def test_broken_sink_does_not_break_a_decision(self):
        logger = DecisionLogger(_BrokenSink())
        _handler, port = self._serve(_gateway(), decision_logger=logger)
        status, body = self._tools_call(port, {"meter_id": "M-1"})
        self.assertEqual(status, 200)
        self.assertFalse(body["result"].get("isError", False))
        self.assertEqual(logger.stats()["failed"], 1)
        self.assertEqual(logger.stats()["emitted"], 0)

    def test_raising_custom_logger_does_not_break_a_decision(self):
        class RaisingLogger:
            def emit(self, entry, **kwargs):
                raise RuntimeError("logger exploded")

        _handler, port = self._serve(_gateway(), decision_logger=RaisingLogger())
        status, body = self._tools_call(port, {"meter_id": "M-1"})
        self.assertEqual(status, 200)
        self.assertFalse(body["result"].get("isError", False))

    def test_path_sink_writes_ndjson_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "decisions.ndjson"
            _handler, port = self._serve(_gateway(), decision_log_path=str(path))
            self._tools_call(port, {"meter_id": "M-1"})
            lines = path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), 1)
            self.assertEqual(json.loads(lines[0])["action"], "read_meter")

    def test_build_server_exposes_decision_logger(self):
        ring = RingSink()
        server = build_server(
            _gateway(), "127.0.0.1", 0,
            bearer_tokens=[TOKEN], decision_log_sink=ring,
        )
        try:
            self.assertIsNotNone(server.decision_logger)
            self.assertIs(server.decision_logger.sink, ring)
        finally:
            server.server_close()

    def test_config_refusals(self):
        gateway = _gateway()
        ring = RingSink()
        logger = DecisionLogger(RingSink())
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_log_sink=ring, decision_log_path="x.ndjson")
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_log_sink=ring, decision_logger=logger)
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_log_mask_keys=["arguments"])
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_logger=logger,
                         decision_log_mask_keys=["arguments"])
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_log_sink=object())
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_logger=object())
        with self.assertRaises(HttpTransportError):
            make_handler(gateway, decision_log_path="x.ndjson", decision_log_max_files=0)


if __name__ == "__main__":
    unittest.main()
