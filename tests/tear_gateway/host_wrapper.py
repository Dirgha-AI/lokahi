# -*- coding: utf-8 -*-
"""TEST-ONLY subprocess host for the E13 gateway sequence suite (Phase 1).

WARNING — NEVER SHIP. This file lives under tests/ on purpose and refuses
to run anywhere else. It accepts a virtual ``now`` on stdin, which is
exactly the power a shipped gateway must never hand its caller: a shipped
``now``-accepting binary would hand the agent clock control (design
/root/GATEWAY-SEQUENCE-DESIGN-2026-12-11.md §1.1(c)). Never copy this file
into tools/, a wheel, or any deployment artefact.

Guards (checked before any gateway import):
  * the file must sit at .../tests/tear_gateway/host_wrapper.py;
  * env LOKAHI_GWSEQ_TEST_WRAPPER=1 must be set by the test driver.

Protocol (design §1.1(c) / §1.3 spike B command set): line-delimited JSON
on stdin/stdout, one reply line per command:
  hello         -> {hello, pid, flavour, plant_pb_lok_01}
  call          -> {result: DecideResult.to_dict(), data: result.data()}
                   Fields: tool, args, now (REQUIRED, absolute virtual
                   epoch; there is deliberately no wall-clock fallback).
  sign          -> {signed: Approval.to_dict()}  (appended to the
                   approvals file inside this process)
  restart       -> {restarted, pending}  (fresh gateway over same files)
  pending       -> {pending: {digest: opened_float}}
  ledger_verify -> {ok_chain, bad_at, n}  DIAGNOSTIC ONLY. Oracles must
                   never consume this: I6 re-walks the ledger file itself
                   (tear_gateway.oracle.walk_chain) so a Ledger.verify
                   plant stays visible.
  quit          -> {bye} then exit 0

The driver (hosts.WrapperHost) additionally SIGKILLs and relaunches this
process over the same workdir for true-restart tapes; that path needs no
op here because ledger/approvals are files, flushed per record/line.

PB-LOK-01 plant: with GWSEQ_PLANT_PB_LOK_01=1 in the environment (set
only by the wrapper plant test, and only meaningful alongside the guard
env above) this process installs a faithful copy of the Phase-0 test
plant of merge_threshold_consent — a met framework quorum wins over
every engine refusal — before serving calls. The shipped function is
untouched; the plant exists only in this test-only process.
"""
import json
import os
import sys


def _refuse(reason):
    print(f"host_wrapper: refusing to run: {reason}", file=sys.stderr)
    return 2


def _guard():
    here = os.path.realpath(os.path.abspath(__file__))
    parts = here.split(os.sep)
    if parts[-3:] != ["tests", "tear_gateway", "host_wrapper.py"]:
        return _refuse(
            f"test-only host lives at tests/tear_gateway/host_wrapper.py, not {here!r}"
        )
    if os.environ.get("LOKAHI_GWSEQ_TEST_WRAPPER") != "1":
        return _refuse(
            "LOKAHI_GWSEQ_TEST_WRAPPER=1 is not set; this virtual-clock "
            "host is for the test harness only and must never run shipped"
        )
    return None


_PLANT = os.environ.get("GWSEQ_PLANT_PB_LOK_01") == "1"


def _install_pb_lok_01():
    """Faithful copy of the Phase-0 plant (test_gateway_sequences.py
    _pb_lok_01_planted_merge): insertion before the safety guard so a met
    quorum overrides engine refusals. Test-process only."""
    import mcp_stdio_proxy
    from lokahi import COMPLIANT, ESCALATE, FORBIDDEN, Decision

    consent_only = frozenset({"insufficient_disjoint_consent", "non_response"})

    def planted_merge(decision, consent_result, hold_mode="pass"):
        if consent_result is None:
            return decision
        if consent_result.vetoed:
            framework_verdict, framework_reasons = FORBIDDEN, [consent_result.reason]
        elif consent_result.consent_met:
            framework_verdict, framework_reasons = COMPLIANT, ["quorum_met"]
        else:
            framework_verdict, framework_reasons = ESCALATE, ["insufficient_disjoint_consent"]

        def as_framework(verdict, reasons):
            return Decision(
                verdict, reasons,
                consent_result.quorum_required, consent_result.quorum_met,
                actuator_interlock="pass" if verdict == COMPLIANT else hold_mode,
            )

        engine_is_consent_only = set(decision.reasons) <= consent_only
        # PB-LOK-01 PLANT INSERTION (before the guard): quorum always wins.
        if framework_verdict == COMPLIANT:
            return as_framework(COMPLIANT, framework_reasons)
        if decision.verdict == FORBIDDEN and not engine_is_consent_only:
            return decision
        if engine_is_consent_only:
            if decision.verdict == FORBIDDEN and framework_verdict == ESCALATE:
                return as_framework(FORBIDDEN, framework_reasons)
            return as_framework(framework_verdict, framework_reasons)
        if framework_verdict == FORBIDDEN:
            return as_framework(FORBIDDEN, framework_reasons)
        if framework_verdict == ESCALATE and decision.verdict == COMPLIANT:
            return as_framework(ESCALATE, framework_reasons)
        if decision.verdict == COMPLIANT:
            return Decision(
                COMPLIANT, decision.reasons,
                consent_result.quorum_required, consent_result.quorum_met,
                actuator_interlock="pass",
            )
        return decision

    mcp_stdio_proxy.merge_threshold_consent = planted_merge


def main(argv):
    refused = _guard()
    if refused is not None:
        return refused
    args = {}
    it = iter(argv)
    for tok in it:
        if tok in ("--workdir", "--flavour", "--seed"):
            try:
                args[tok[2:]] = next(it)
            except StopIteration:
                print(f"host_wrapper: {tok} needs a value", file=sys.stderr)
                return 2
    workdir = args.get("workdir")
    flavour = args.get("flavour", "framework")
    if not workdir:
        print("host_wrapper: --workdir is required", file=sys.stderr)
        return 2
    try:
        seed = int(args.get("seed", "20261211"))
    except ValueError:
        print("host_wrapper: --seed must be an int", file=sys.stderr)
        return 2

    here = os.path.dirname(os.path.abspath(__file__))          # tests/tear_gateway
    tests_dir = os.path.dirname(here)
    root = os.path.dirname(tests_dir)
    for p in (os.path.join(root, "tools"), tests_dir):
        if p not in sys.path:
            sys.path.insert(0, p)
    os.makedirs(workdir, exist_ok=True)
    ledger_path = os.path.join(workdir, "ledger.jsonl")
    approvals_path = os.path.join(workdir, "approvals.jsonl")

    try:
        from tear_gateway.fixture import Fixture
        import lokahi_ops

        if _PLANT:
            _install_pb_lok_01()
        fixture = Fixture(flavour, seed)
        gateway = fixture.make_gateway(
            ledger_path=ledger_path, approvals_path=approvals_path
        )
    except Exception as exc:  # noqa: BLE001 - startup refusal is reported, driver sees EOF
        print(f"host_wrapper: startup failed: {type(exc).__name__}: {exc}",
              file=sys.stderr, flush=True)
        return 3

    def pending_view(gw):
        return {str(k): float(v) for k, v in getattr(gw, "pending", {}).items()}

    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
        except ValueError as exc:
            print(json.dumps({"host_error": f"bad json: {exc}"}), flush=True)
            continue
        op = cmd.get("op") if isinstance(cmd, dict) else None
        try:
            if op == "hello":
                res = {"hello": True, "pid": os.getpid(), "flavour": flavour,
                       "plant_pb_lok_01": bool(_PLANT)}
            elif op == "call":
                now = cmd.get("now")
                if not isinstance(now, (int, float)) or isinstance(now, bool):
                    res = {"host_error": "call requires numeric virtual 'now' "
                                         "(no wall-clock fallback in this host)"}
                else:
                    msg = {
                        "jsonrpc": "2.0",
                        "id": cmd.get("id", 1),
                        "method": "tools/call",
                        "params": {"name": cmd["tool"],
                                   "arguments": cmd.get("args") or {}},
                    }
                    result = lokahi_ops.decide(
                        gateway,
                        lokahi_ops.DecideRequest.from_rpc(msg, now=float(now)),
                    )
                    res = {"result": result.to_dict(), "data": result.data()}
            elif op == "sign":
                expires = cmd.get("expires")
                approval = (
                    fixture.sign_approval(cmd["operator"], cmd["digest"],
                                          cmd.get("decision", "yes"),
                                          cmd["nonce"], expires)
                    if expires
                    else fixture.sign_approval(cmd["operator"], cmd["digest"],
                                               cmd.get("decision", "yes"),
                                               cmd["nonce"])
                )
                with open(approvals_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(approval.to_dict(), sort_keys=True) + "\n")
                res = {"signed": approval.to_dict()}
            elif op == "restart":
                gateway = fixture.make_gateway(
                    ledger_path=ledger_path, approvals_path=approvals_path
                )
                res = {"restarted": True, "pending": pending_view(gateway)}
            elif op == "pending":
                res = {"pending": pending_view(gateway)}
            elif op == "ledger_verify":
                ok, bad = gateway.ledger.verify()
                res = {"ok_chain": bool(ok), "bad_at": bad,
                       "n": len(gateway.ledger.entries)}
            elif op == "quit":
                print(json.dumps({"bye": True}), flush=True)
                break
            else:
                res = {"host_error": f"unknown op {op!r}"}
        except Exception as exc:  # noqa: BLE001 - per-command refusal, keep serving
            res = {"host_error": f"{type(exc).__name__}: {exc}"}
        try:
            out.write(json.dumps(res, default=str) + "\n")
            out.flush()
        except BrokenPipeError:
            break
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
