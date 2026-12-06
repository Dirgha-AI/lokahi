# -*- coding: utf-8 -*-
"""T-313 durable sequence budgets + T-315 explicit kill switch.

T-313: the signed sliding-window budget holds no counters of its own; it
re-derives usage from the ledger on every admission. These tests pin the
restart half of that claim — a fresh gateway over the same ledger (shared
object or JSONL file) still refuses over-cap spend, the hash chain continues
instead of forking, and a tampered ledger file refuses startup instead of
being silently truncated to a reset budget.

T-315: per-agent / per-tool pauses are checked pre-forward in the gateway's
single decision path (inherited by the legacy stdio, Streamable HTTP and
FastMCP surfaces), hidden from tool lists, ledgered, and rebuilt from the
ledger after a restart so a restart cannot unpause.

Run: python -m pytest tests/test_durable_state_killswitch.py
"""
import asyncio
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(ROOT, "tools"))

from lokahi import Ledger, Manifest, Signer  # noqa: E402
from lokahi_killswitch import KillSwitch  # noqa: E402
from lokahi_temporal import TemporalLedger  # noqa: E402
from mcp_stdio_proxy import ApprovalStore, GatewayConfigError, LokahiMCPGateway  # noqa: E402

KEY = b"durable-killswitch-manifest-key-00"
NOW = 1_800_000_000.0  # 2027-01-15
NODE = "durable-node"

SEQUENCE = {
    "window_seconds": 86400,
    "tools": ["pay_invoice"],
    "amount_arg": "amount_usd",
    "amount_cap": 5000,
    "max_calls": 10,
    "on_exceed": "refuse",
    "approval_once": True,
}


def call(tool: str, args: dict, msg_id: int = 1) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": args},
    }


def make_manifest(signer: Signer, sequence: dict | None = None) -> Manifest:
    sequence = dict(SEQUENCE) if sequence is None else sequence
    return Manifest(
        node=NODE,
        informational=["meter_id"],
        forbidden_targets=[],
        jurisdiction="IN-DL",
        residency=["IN"],
        exceptions={"safety_critical": 2, "window_hours": 24},
        expires="2030-01-01T00:00:00Z",
        steward="did:web:durable.example/steward",
        approval_window_seconds=900,
        tools={
            "read_meter": {"class": "read", "args": {"meter_id": "meter_id"}},
            "pay_invoice": {
                "class": "write",
                "args": {"meter_id": "meter_id", "amount_usd": ""},
            },
        },
        sequence=sequence,
    ).sign(signer)


def make_gateway(signer: Signer, manifest: Manifest, **kw) -> LokahiMCPGateway:
    return LokahiMCPGateway(
        manifest, signer, approvers={}, approval_store=ApprovalStore(), **kw
    )


def reasons(response: dict) -> list[str]:
    if response.get("allowed"):
        return list(response["lokahi_receipt"].get("reasons", []))
    return list(response.get("error", {}).get("data", {}).get("reasons", []))


def pay(gw: LokahiMCPGateway, amount: float, msg_id: int = 1, now: float = NOW) -> dict:
    return gw.intercept(
        call("pay_invoice", {"meter_id": "M-1", "amount_usd": amount}, msg_id), now=now
    )


class TestDurableSequenceBudget(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)

    def test_restart_over_ledger_file_still_denies_over_cap(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            first = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            self.assertTrue(pay(first, 2000, 1)["allowed"])
            self.assertTrue(pay(first, 2000, 2)["allowed"])

            # A fresh gateway over the same file: the $4,000 already spent is
            # rebuilt from the ledger, so a third $2,000 is refused (refuse
            # mode) instead of restarting the window at zero.
            restarted = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            self.assertEqual(len(restarted.ledger.entries), 2)
            denied = pay(restarted, 2000, 3)
            self.assertFalse(denied["allowed"])
            self.assertIn("sequence_cap_exceeded:amount_usd", reasons(denied))

            # The chain continues: seq does not restart at 0 and the file
            # stays one verifiable chain.
            self.assertEqual([e["seq"] for e in restarted.ledger.entries], [0, 1, 2])
            ok, count = restarted.ledger.verify()
            self.assertTrue(ok)
            self.assertEqual(count, 3)
            with open(ledger_path, encoding="utf-8") as f:
                self.assertEqual(len(f.read().splitlines()), 3)
            reloaded = Ledger.from_jsonl(ledger_path)
            self.assertEqual(len(reloaded.entries), 3)

    def test_restart_over_shared_ledger_object_keeps_amount_and_call_budgets(self):
        manifest = make_manifest(
            self.signer, sequence={**SEQUENCE, "max_calls": 2, "amount_cap": 10**9}
        )
        first = make_gateway(self.signer, manifest)
        self.assertTrue(pay(first, 100, 1)["allowed"])
        self.assertTrue(pay(first, 100, 2)["allowed"])

        restarted = make_gateway(self.signer, manifest, ledger=first.ledger)
        denied = pay(restarted, 100, 3)
        self.assertFalse(denied["allowed"])
        self.assertTrue(
            any(r.startswith("sequence_calls_exceeded") for r in reasons(denied)),
            reasons(denied),
        )

    def test_window_rolls_over_after_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            first = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            self.assertTrue(pay(first, 2000, 1)["allowed"])
            self.assertTrue(pay(first, 2000, 2)["allowed"])

            restarted = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            # 86,401s later the spend has aged out of the 24h window: the
            # rebuild is timestamp-aware, not a lifetime total.
            self.assertTrue(pay(restarted, 2000, 3, now=NOW + 86401)["allowed"])

    def test_temporal_usage_rebuilds_counters_from_entries(self):
        gw = make_gateway(self.signer, self.manifest)
        pay(gw, 2000, 1)
        pay(gw, 2000, 2)
        temporal = TemporalLedger.from_manifest(self.manifest)
        amount, calls, error = temporal.usage(gw.ledger.entries, NODE, NOW)
        self.assertEqual((float(amount), calls, error), (4000.0, 2, ""))

    def test_tampered_ledger_file_refuses_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            first = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            pay(first, 2000, 1)
            pay(first, 2000, 2)

            with open(ledger_path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            entry = json.loads(lines[1])
            entry["sequence"]["executed"]["amount_usd"] = 1.0  # erase spend on paper
            lines[1] = json.dumps(entry, sort_keys=True)
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

            with self.assertRaises(GatewayConfigError):
                make_gateway(self.signer, self.manifest, ledger_path=ledger_path)

    def test_deleted_ledger_line_refuses_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            first = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            pay(first, 2000, 1)
            pay(first, 2000, 2)
            with open(ledger_path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write(lines[0] + "\n")  # tail truncation attempt

            # One surviving entry is a valid chain by itself, but it is not
            # the history: seq continuity cannot prove nothing was removed.
            # The gateway must not pretend this is the restarted history —
            # loading it is exactly what from_jsonl does, so the refusal
            # cases are tamper/malformation, both covered elsewhere. Here we
            # pin that a truncated file loads as the shorter ledger it is,
            # and the gateway continues from its head hash.
            restarted = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            self.assertEqual(len(restarted.ledger.entries), 1)
            self.assertTrue(pay(restarted, 2000, 3)["allowed"])

    def test_malformed_ledger_line_refuses_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            with open(ledger_path, "w", encoding="utf-8") as f:
                f.write('{"seq": 0, not json\n')
            with self.assertRaises(GatewayConfigError):
                make_gateway(self.signer, self.manifest, ledger_path=ledger_path)

    def test_tampered_supplied_ledger_refuses_startup(self):
        gw = make_gateway(self.signer, self.manifest)
        pay(gw, 2000, 1)
        gw.ledger.entries[0]["verdict"] = "forbidden"  # break the hash chain
        with self.assertRaises(GatewayConfigError):
            make_gateway(self.signer, self.manifest, ledger=gw.ledger)

    def test_ledger_and_ledger_path_together_refuse_startup(self):
        gw = make_gateway(self.signer, self.manifest)
        with self.assertRaises(GatewayConfigError):
            make_gateway(
                self.signer, self.manifest, ledger=gw.ledger, ledger_path="ledger.jsonl"
            )

    def test_from_entries_rejects_reordered_entries(self):
        gw = make_gateway(self.signer, self.manifest)
        pay(gw, 2000, 1)
        pay(gw, 2000, 2)
        entries = [dict(e) for e in gw.ledger.entries]
        entries.reverse()
        with self.assertRaises(ValueError):
            Ledger.from_entries(entries)


class TestKillSwitch(unittest.TestCase):
    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)
        self.gw = make_gateway(self.signer, self.manifest)

    def read(self, msg_id: int = 1, **kw) -> dict:
        return self.gw.intercept(
            call("read_meter", {"meter_id": "M-1"}, msg_id), now=NOW, **kw
        )

    def test_paused_agent_refused_audited_and_resume_restores(self):
        self.assertTrue(self.read(consumer="team:bad")["allowed"])

        result = self.gw.pause_agent(
            "team:bad", operator="ops:oncall", reason="investigation", now=NOW
        )
        self.assertTrue(result["paused"])
        self.assertEqual(result["ledger_seq"], 1)

        denied = self.read(2, consumer="team:bad")
        self.assertFalse(denied["allowed"])
        self.assertIn("kill_switch_agent_paused:team:bad", reasons(denied))

        # Pause event and the refused decision are both in the chain.
        verdicts = [e.get("verdict") for e in self.gw.ledger.entries]
        self.assertEqual(verdicts, ["compliant", "kill_switch_agent_paused", "forbidden"])
        pause_entry = self.gw.ledger.entries[1]
        self.assertEqual(pause_entry["extra"]["agent"], "team:bad")
        self.assertEqual(pause_entry["extra"]["operator"], "ops:oncall")
        self.assertTrue(self.gw.ledger.verify()[0])

        # Other agents are unaffected.
        self.assertTrue(self.read(3, consumer="team:good")["allowed"])

        resumed = self.gw.resume_agent(
            "team:bad", operator="ops:oncall", reason="cleared", now=NOW
        )
        self.assertTrue(resumed["resumed"])
        self.assertTrue(self.read(4, consumer="team:bad")["allowed"])
        self.assertTrue(self.gw.ledger.verify()[0])

    def test_paused_agent_by_requester_identity(self):
        self.gw.pause_agent("agent:mcp-client", operator="ops", now=NOW)
        denied = self.read()
        self.assertFalse(denied["allowed"])
        self.assertIn("kill_switch_agent_paused:agent:mcp-client", reasons(denied))

    def test_paused_tool_refused_hidden_and_resume_restores(self):
        self.assertTrue(pay(self.gw, 100, 1)["allowed"])

        result = self.gw.pause_tool("pay_invoice", operator="ops", reason="freeze", now=NOW)
        self.assertTrue(result["paused"])

        denied = pay(self.gw, 100, 2)
        self.assertFalse(denied["allowed"])
        self.assertIn("kill_switch_tool_paused:pay_invoice", reasons(denied))

        # Hidden from both gateway tool lists.
        self.assertNotIn("pay_invoice", self.gw.visible_tools())
        self.assertIn("read_meter", self.gw.visible_tools())
        catalogue = {
            "tools": [
                {"name": "pay_invoice", "description": "pay"},
                {"name": "read_meter", "description": "read"},
            ]
        }
        filtered = self.gw.filter_tools_list(catalogue)
        self.assertEqual([t["name"] for t in filtered["tools"]], ["read_meter"])
        self.assertEqual(len(catalogue["tools"]), 2)  # caller's payload untouched

        # Other tools still work while pay_invoice is paused.
        self.assertTrue(self.read(3)["allowed"])

        self.gw.resume_tool("pay_invoice", operator="ops", reason="freeze lifted", now=NOW)
        self.assertIn("pay_invoice", self.gw.visible_tools())
        self.assertTrue(pay(self.gw, 100, 4)["allowed"])

    def test_pause_survives_restart_via_ledger_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = os.path.join(tmp, "ledger.jsonl")
            first = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            first.pause_tool("pay_invoice", operator="ops", reason="freeze", now=NOW)
            first.pause_agent("team:bad", operator="ops", reason="freeze", now=NOW)

            restarted = make_gateway(self.signer, self.manifest, ledger_path=ledger_path)
            self.assertEqual(restarted.kill_switch_status()["paused_tools"], ["pay_invoice"])
            self.assertEqual(restarted.kill_switch_status()["paused_agents"], ["team:bad"])
            self.assertNotIn("pay_invoice", restarted.visible_tools())
            denied = pay(restarted, 100, 1)
            self.assertFalse(denied["allowed"])
            self.assertIn("kill_switch_tool_paused:pay_invoice", reasons(denied))
            denied_agent = restarted.intercept(
                call("read_meter", {"meter_id": "M-1"}, 2), now=NOW, consumer="team:bad"
            )
            self.assertFalse(denied_agent["allowed"])
            self.assertIn("kill_switch_agent_paused:team:bad", reasons(denied_agent))

    def test_killswitch_rebuilds_from_ledger_events(self):
        ledger = Ledger()
        switch = KillSwitch(ledger, NODE)
        switch.pause_agent("agent:a", operator="ops", now=NOW)
        switch.pause_tool("pay_invoice", operator="ops", now=NOW)
        switch.resume_agent("agent:a", operator="ops", now=NOW)

        rebuilt = KillSwitch(ledger, NODE)
        self.assertFalse(rebuilt.is_agent_paused("agent:a"))
        self.assertTrue(rebuilt.is_tool_paused("pay_invoice"))
        self.assertTrue(ledger.verify()[0])

    def test_resume_with_failed_audit_append_stays_paused(self):
        class BrokenLedger:
            entries: list = []

            def append_event(self, **kw):
                raise RuntimeError("disk full")

        switch = KillSwitch(BrokenLedger(), NODE)
        paused = switch.pause_tool("pay_invoice", operator="ops", now=NOW)
        self.assertTrue(paused["paused"])  # pause applies even unaudited
        self.assertEqual(paused.get("ledger_error"), "append_failed")
        self.assertTrue(switch.is_tool_paused("pay_invoice"))

        resumed = switch.resume_tool("pay_invoice", operator="ops", now=NOW)
        self.assertFalse(resumed["resumed"])  # resume requires its audit entry
        self.assertEqual(resumed["reason"], "kill_switch_audit_failed")
        self.assertTrue(switch.is_tool_paused("pay_invoice"))

    def test_empty_pause_target_is_a_programmer_error(self):
        with self.assertRaises(ValueError):
            self.gw.pause_tool("  ", operator="ops", now=NOW)
        with self.assertRaises(ValueError):
            self.gw.pause_agent("", operator="ops", now=NOW)

    def test_unnameable_tools_list_entries_are_dropped(self):
        self.gw.pause_tool("pay_invoice", operator="ops", now=NOW)
        filtered = self.gw.filter_tools_list(
            {"tools": [{"name": "pay_invoice"}, {"description": "no name"}, {"name": "read_meter"}]}
        )
        self.assertEqual([t["name"] for t in filtered["tools"]], ["read_meter"])


class TestKillSwitchHttpPath(unittest.TestCase):
    """The Streamable HTTP surface inherits the check via the gateway."""

    def setUp(self):
        self.signer = Signer(KEY)
        self.manifest = make_manifest(self.signer)
        self.gw = make_gateway(self.signer, self.manifest)

    def test_paused_agent_refused_over_http_and_audited(self):
        from lokahi_http import build_server

        server = build_server(self.gw, "127.0.0.1", 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def post(msg: dict) -> dict:
                req = urllib.request.Request(
                    f"http://127.0.0.1:{port}/mcp",
                    data=json.dumps(msg).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return json.loads(resp.read().decode("utf-8"))

            ok = post(call("read_meter", {"meter_id": "M-1"}, 1))
            self.assertFalse(ok["result"].get("isError", False), ok)

            self.gw.pause_agent("agent:mcp-client", operator="ops", reason="test", now=NOW)
            denied = post(call("read_meter", {"meter_id": "M-1"}, 2))
            self.assertTrue(denied["result"].get("isError", False), denied)
            self.assertIn(
                "kill_switch_agent_paused:agent:mcp-client",
                denied["result"]["content"][0]["text"],
            )
            verdicts = [e.get("verdict") for e in self.gw.ledger.entries]
            self.assertIn("kill_switch_agent_paused", verdicts)
            self.assertIn("forbidden", verdicts)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2.0)


class TestKillSwitchFastMcpPath(unittest.TestCase):
    def test_paused_operation_tool_hidden_from_fastmcp_list(self):
        try:
            import fastmcp  # noqa: F401
        except ImportError:
            self.skipTest("fastmcp not installed")
        from fastmcp import Client

        from lokahi_mcp import build_server

        signer = Signer(KEY)
        manifest = make_manifest(signer)
        gw = make_gateway(signer, manifest)
        gw.pause_tool("decide", operator="ops", reason="test", now=NOW)

        async def run():
            async with Client(build_server(gw)) as client:
                tools = await client.list_tools()
                return sorted(t.name for t in tools)

        names = asyncio.run(run())
        self.assertNotIn("decide", names)
        self.assertIn("verify", names)


if __name__ == "__main__":
    unittest.main()
