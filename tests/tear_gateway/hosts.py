# -*- coding: utf-8 -*-
"""Hosts for the gateway sequence suite (design §1.1, §6.1 Phase 1).

* ``InProcessHost`` (Phase 0): drive ``lokahi_ops.decide(now=virtual)`` in
  this process.
* ``WrapperHost`` (Phase 1 honesty tier): same tape interface, but every
  call/sign/restart round-trips a test-only subprocess
  (``host_wrapper.py``, JSONL commands, virtual ``now`` per call — the
  design §1.1(c) mechanism; there is no clock-file protocol in the
  design). ``kill_and_relaunch()`` SIGKILLs the child and relaunches it
  over the same ledger/approvals files for true-restart tapes.
* ``ShippedCliHost`` (Phase 1 smoke tier): the shipped
  ``mcp_stdio_proxy.main`` stdio loop as a subprocess. It has NO
  virtual-clock channel (its loop calls ``DecideRequest.from_rpc(msg)``
  without ``now``, so decisions use wall time), therefore it can only
  assert clock-independent invariants (I1 manifest gate, I6 chain
  validity at quiet). It deliberately refuses non-zero virtual offsets.

File-backed ledger + approvals are mandatory on every host (design §2
gotcha): signing appends a JSONL line to the approvals file, and restart
constructs a fresh gateway (+ fresh ApprovalStore(path)) over the same
file paths. ApprovalStore memory is never used for signing, so a tape
cannot silently test the harness.
"""
import copy
import json
import os
import subprocess
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
for _p in (TOOLS, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tear_gateway.fixture import BASE_TS, MANIFEST_EXPIRY  # noqa: E402
import lokahi_ops  # noqa: E402


def _extract(result, *, tool, args, t_offset, now):
    data = result.data() if hasattr(result, "data") else {}
    if not isinstance(data, dict):
        data = {}
    meta = data.get("_meta") if isinstance(data.get("_meta"), dict) else {}
    closes = meta.get("approval_window_closes", data.get("approval_window_closes"))
    return {
        "tool": tool,
        "args": copy.deepcopy(args),
        "t_offset": int(t_offset),
        "now": float(now),
        "allowed": bool(result.allowed),
        "verdict": str(result.verdict),
        "outcome": str(result.outcome or ""),
        "reasons": list(result.reasons or []),
        "action_digest": str(result.action_digest or meta.get("action_digest") or ""),
        "ledger_seq": data.get("ledger_seq"),
        "approval_status": str(result.approval_status or meta.get("approval_status") or ""),
        "approval_window_closes": (float(closes) if isinstance(closes, (int, float))
                                   and not isinstance(closes, bool) else None),
        "quorum_required": int(data.get("quorum_required") or 0),
        "quorum_met": int(data.get("quorum_met") or 0),
        "sequence_verdict": data.get("sequence_verdict"),
        "sequence": data.get("sequence"),
        "threshold_consent": data.get("threshold_consent"),
        "approval_fingerprints": list(data.get("approval_fingerprints") or []),
    }


def _execute_tape(host, steps, oracle=None, *, check: bool = True):
    """Shared tape loop for hosts with call/sign/restart primitives.

    Step forms (design §2, internal synthetic-vault format):
      {"op":"call","tool":..,"args":{..},"t":int}
      {"op":"call_repeat","of_step":i,"t":int}
      {"op":"sign","digest_of_step":i,"operator":..,"decision":"yes","nonce_tag":..,"t":int?}
      {"op":"sign","digest_of_step":i,"operator":..,"decision":"yes","nonce":<explicit>,"t":int?}
      {"op":"restart"}        host.restart() — fresh gateway over same files
                                (in-process: new gateway; wrapper: the
                                wrapper's internal restart command)
      {"op":"kill_restart"}   host.kill_and_relaunch() — Phase 1 only:
                                SIGKILL + relaunch where the host is a
                                process; on InProcessHost this degenerates
                                to restart() (there is no process to kill),
                                which is exactly why kill_restart tapes
                                must run on the wrapper host.
    Raises oracle.OracleViolation on the first invariant failure when
    check and oracle are given; host.outcomes retains the offending record.
    """
    step_outcome = {}  # tape step index -> outcome record (call steps)
    step_def = {}      # tape step index -> step dict
    for idx, step in enumerate(steps):
        step_def[idx] = step
        op = step.get("op")
        if op == "call":
            outcome = host.call(step["tool"], step["args"], step.get("t", 0))
            step_outcome[idx] = outcome
            host.executed_steps.append(
                {"op": "call", "step": idx, "tool": step["tool"],
                 "args": copy.deepcopy(step["args"]), "t": int(step.get("t", 0)),
                 "outcome": outcome}
            )
        elif op == "call_repeat":
            src = step_def[step["of_step"]]
            if src.get("op") != "call":
                raise ValueError(f"call_repeat of_step {step['of_step']} is not a call")
            outcome = host.call(src["tool"], src["args"], step.get("t", 0))
            step_outcome[idx] = outcome
            host.executed_steps.append(
                {"op": "call", "step": idx, "tool": src["tool"],
                 "args": copy.deepcopy(src["args"]), "t": int(step.get("t", 0)),
                 "outcome": outcome}
            )
        elif op == "sign":
            src_idx = step["digest_of_step"]
            if src_idx not in step_outcome:
                raise ValueError(f"sign digest_of_step {src_idx} has no prior call outcome")
            digest = step_outcome[src_idx]["action_digest"]
            operator = step["operator"]
            nonce = step.get("nonce") or f"{step.get('nonce_tag', 'n')}-{operator}"
            approval = host.sign(
                digest=digest, operator=operator,
                decision=step.get("decision", "yes"), nonce=nonce,
            )
            host.executed_steps.append(
                {"op": "sign", "step": idx, "operator": operator,
                 "decision": step.get("decision", "yes"), "nonce": nonce,
                 "digest": digest, "t": int(step.get("t", 0)),
                 "approval": approval.to_dict()}
            )
        elif op == "restart":
            host.restart()
            host.executed_steps.append({"op": "restart", "step": idx})
        elif op == "kill_restart":
            host.kill_and_relaunch()
            host.executed_steps.append({"op": "kill_restart", "step": idx})
        else:
            raise ValueError(f"unknown tape op {op!r}")
        if check and oracle is not None:
            oracle.check_all(host.outcomes, step_index=idx)
    return host.outcomes


class InProcessHost:
    def __init__(self, workdir: str, fixture):
        self.fixture = fixture
        self.workdir = str(workdir)
        os.makedirs(self.workdir, exist_ok=True)
        self.ledger_path = os.path.join(self.workdir, "ledger.jsonl")
        self.approvals_path = os.path.join(self.workdir, "approvals.jsonl")
        self.outcomes = []          # one record per call step, in order
        self.executed_steps = []    # normalised record per tape step (for replay projection)
        self._msg_id = 0
        self.gateway = fixture.make_gateway(
            ledger_path=self.ledger_path, approvals_path=self.approvals_path
        )

    # -- primitives ---------------------------------------------------------
    def restart(self):
        self.gateway = self.fixture.make_gateway(
            ledger_path=self.ledger_path, approvals_path=self.approvals_path
        )
        return self.gateway

    def call(self, tool: str, args: dict, t_offset: int):
        self._msg_id += 1
        now = float(BASE_TS + int(t_offset))
        msg = {
            "jsonrpc": "2.0",
            "id": self._msg_id,
            "method": "tools/call",
            "params": {"name": tool, "arguments": copy.deepcopy(args)},
        }
        result = lokahi_ops.decide(
            self.gateway, lokahi_ops.DecideRequest.from_rpc(msg, now=now)
        )
        outcome = _extract(result, tool=tool, args=args, t_offset=t_offset, now=now)
        self.outcomes.append(outcome)
        return outcome

    def sign(self, *, digest: str, operator: str, decision: str = "yes",
             nonce: str, expires: str | None = None):
        approval = (
            self.fixture.sign_approval(operator, digest, decision, nonce, expires)
            if expires
            else self.fixture.sign_approval(operator, digest, decision, nonce)
        )
        with open(self.approvals_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(approval.to_dict(), sort_keys=True) + "\n")
        return approval

    def kill_and_relaunch(self):
        """Phase 1 tape op on this host: no process exists to kill, so this
        degenerates to restart(). True kill+relaunch is WrapperHost's job;
        running a kill_restart tape here must not be read as restart proof."""
        return self.restart()

    def close(self):
        return None

    # -- tape execution -------------------------------------------------------
    def run_tape(self, steps, oracle=None, *, check: bool = True):
        """Execute steps via the shared loop; oracle at quiet per step."""
        return _execute_tape(self, steps, oracle, check=check)


# ---------------------------------------------------------------------------
# WrapperHost — Phase 1 honesty tier (design §1.1(c))
# ---------------------------------------------------------------------------

_WRAPPER_PATH = os.path.join(_HERE, "host_wrapper.py")


class _WrapperResult:
    """Reconstructs the DecideResult surface _extract() reads, from the
    wrapper's {result, data} JSON reply. _extract itself is reused
    unchanged, so outcome records are byte-identical in shape to the
    in-process host's."""

    def __init__(self, reply):
        r = reply.get("result") or {}
        self.allowed = bool(r.get("allowed"))
        self.verdict = str(r.get("verdict") or "")
        self.outcome = str(r.get("outcome") or "")
        self.reasons = list(r.get("reasons") or [])
        self.action_digest = str(r.get("action_digest") or "")
        self.approval_status = str(r.get("approval_status") or "")
        self._data = reply.get("data") or {}
        if not isinstance(self._data, dict):
            self._data = {}

    def data(self):
        return self._data


class WrapperHost:
    """Subprocess host over tests/tear_gateway/host_wrapper.py.

    Same tape interface as InProcessHost (call/sign/restart/run_tape, same
    outcome-record shape via the shared _extract), plus:
      * kill_and_relaunch() — SIGKILL (Popen.kill) + fresh child over the
        same ledger/approvals files; records last_kill_returncode
        (-SIGKILL on POSIX) so tests can prove the kill was real;
      * pending() — the wrapper gateway's in-memory approval windows,
        diagnostic only (oracles re-derive rounds from the ledger file).
    restart() here is the wrapper-internal rebuild (design §2 restart op
    on the wrapper host), NOT kill+relaunch; the two are kept distinct
    so a tape states which restart it means. Phase 0 restart tapes port
    unchanged through restart(); Phase 1 adds {"op":"kill_restart"}.
    """

    def __init__(self, workdir: str, fixture, *, plant_pb_lok_01: bool = False):
        self.fixture = fixture
        self.workdir = str(workdir)
        os.makedirs(self.workdir, exist_ok=True)
        self.ledger_path = os.path.join(self.workdir, "ledger.jsonl")
        self.approvals_path = os.path.join(self.workdir, "approvals.jsonl")
        self.outcomes = []
        self.executed_steps = []
        self.plant_pb_lok_01 = bool(plant_pb_lok_01)
        self._msg_id = 0
        self.proc = None
        self.pid = None
        self.last_kill_returncode = None
        self._closed = False
        self._launch()

    # -- process lifecycle ----------------------------------------------------
    def _launch(self):
        env = dict(os.environ)
        env["LOKAHI_GWSEQ_TEST_WRAPPER"] = "1"   # wrapper guard (test-only)
        env.pop("GWSEQ_PLANT_PB_LOK_01", None)
        if self.plant_pb_lok_01:
            env["GWSEQ_PLANT_PB_LOK_01"] = "1"
        env["PYTHONUNBUFFERED"] = "1"
        self.proc = subprocess.Popen(
            [sys.executable, _WRAPPER_PATH,
             "--workdir", self.workdir,
             "--flavour", self.fixture.flavour,
             "--seed", str(self.fixture.seed)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1, env=env,
        )
        self.pid = self.proc.pid
        self._closed = False
        hello = self._send({"op": "hello"})
        if not hello.get("hello"):
            raise RuntimeError(f"wrapper handshake failed: {hello!r}")
        self.plant_pb_lok_01_active = bool(hello.get("plant_pb_lok_01"))
        if self.plant_pb_lok_01_active != self.plant_pb_lok_01:
            raise RuntimeError(
                f"wrapper plant flag mismatch: requested={self.plant_pb_lok_01} "
                f"active={self.plant_pb_lok_01_active}")
        return hello

    def _stderr_tail(self):
        try:
            if self.proc is not None and self.proc.stderr is not None:
                return self.proc.stderr.read() or ""
        except Exception:  # noqa: BLE001 - diagnostic only
            pass
        return ""

    def _send(self, obj):
        if self.proc is None or self.proc.poll() is not None:
            raise RuntimeError(
                f"wrapper process is not running (returncode="
                f"{self.proc.poll() if self.proc else None}): {self._stderr_tail()[-500:]}")
        self.proc.stdin.write(json.dumps(obj) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(
                f"wrapper died (returncode={self.proc.poll()}): {self._stderr_tail()[-500:]}")
        reply = json.loads(line)
        if isinstance(reply, dict) and reply.get("host_error"):
            raise RuntimeError(f"wrapper host_error: {reply['host_error']}")
        return reply

    def kill_and_relaunch(self):
        """SIGKILL the child and relaunch over the same files. The ledger
        and approvals are files flushed per record/line, so nothing is
        lost except in-memory gateway state — which is the point."""
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()  # SIGKILL on POSIX
            self.last_kill_returncode = self.proc.wait(timeout=10)
        self._launch()
        return self

    def close(self):
        if self._closed:
            return None
        self._closed = True
        rc = None
        if self.proc is not None and self.proc.poll() is None:
            try:
                self._send({"op": "quit"})
            except Exception:  # noqa: BLE001 - already dying; kill below
                pass
            try:
                rc = self.proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self.proc.kill()
                rc = self.proc.wait(timeout=5)
        elif self.proc is not None:
            rc = self.proc.returncode
        return rc

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False

    # -- primitives (parity with InProcessHost) --------------------------------
    def restart(self):
        """Wrapper-internal restart: fresh gateway in the child over the
        same files (Ledger.from_jsonl rebuild). Returns the reply dict;
        the parent holds no gateway object on this host."""
        return self._send({"op": "restart"})

    def pending(self):
        return dict(self._send({"op": "pending"}).get("pending") or {})

    def call(self, tool: str, args: dict, t_offset: int):
        self._msg_id += 1
        now = float(BASE_TS + int(t_offset))
        reply = self._send({
            "op": "call", "tool": tool, "args": copy.deepcopy(args),
            "now": now, "id": self._msg_id,
        })
        outcome = _extract(
            _WrapperResult(reply), tool=tool, args=args,
            t_offset=t_offset, now=now)
        self.outcomes.append(outcome)
        return outcome

    def sign(self, *, digest: str, operator: str, decision: str = "yes",
             nonce: str, expires: str | None = None):
        cmd = {"op": "sign", "digest": digest, "operator": operator,
               "decision": decision, "nonce": nonce}
        if expires:
            cmd["expires"] = expires
        signed = self._send(cmd)["signed"]
        from lokahi import Approval  # noqa: E402 - parity return type
        return Approval.from_dict(signed)

    def run_tape(self, steps, oracle=None, *, check: bool = True):
        return _execute_tape(self, steps, oracle, check=check)


# ---------------------------------------------------------------------------
# ShippedCliHost — Phase 1 smoke tier (design §1.1(a))
# ---------------------------------------------------------------------------
# The shipped stdio loop cannot do virtual-time tapes: main() calls
# lokahi_ops.DecideRequest.from_rpc(msg) WITHOUT now
# (tools/mcp_stdio_proxy.py, stdio loop), so intercept falls back to wall
# time.time(). No wire field carries approver actions either; approvals
# are appended to the --approvals file, which ApprovalStore re-reads per
# call. Tiny real windows + sleeps would be slow/flaky and hostile to
# shrinking (design §1.1(a)). Smoke tapes therefore assert only
# clock-independent invariants: I1 (manifest gate) and I6 (chain valid
# at quiet). I2-I5 are NOT asserted on this tier.

# ASCII key material: the shipped CLI loads keys as text
# (load_manifest_verifier / load_key), so the fixture's binary HMAC keys
# cannot round-trip through key files. The smoke host therefore clones
# the fixture manifest's tools/policy and re-signs it under its own
# fixed ASCII keys; signing uses those same keys.
_SMOKE_MANIFEST_KEY = b"gwseq-smoke-manifest-key-00001"
_SMOKE_APPROVER_KEYS = {
    "alice": b"gwseq-smoke-approver-alice-001",
    "bob": b"gwseq-smoke-approver-bob-000001",
    "carol": b"gwseq-smoke-approver-carol-0001",
}


class ShippedCliHost:
    """Shipped mcp_stdio_proxy.main stdio loop as a subprocess (hmac
    flavour only — framework tenants would need --validator-keys wiring,
    which is out of the Phase 1 smoke scope).

    call() takes no virtual time: a non-zero t_offset is refused rather
    than silently ignored, so a tape cannot pretend to be virtual-clock
    on this tier. Outcomes carry wall-clock now (informational; smoke
    assertions are I1+I6 only).
    """

    def __init__(self, workdir: str, fixture):
        if fixture.flavour != "hmac":
            raise ValueError(
                "ShippedCliHost smoke tier is hmac-flavour only "
                "(framework needs --validator-keys wiring, out of Phase 1 scope)")
        from lokahi import Manifest, Signer  # noqa: E402

        self.fixture = fixture
        self.workdir = str(workdir)
        os.makedirs(self.workdir, exist_ok=True)
        self.ledger_path = os.path.join(self.workdir, "ledger.jsonl")
        self.approvals_path = os.path.join(self.workdir, "approvals.jsonl")
        open(self.approvals_path, "a", encoding="utf-8").close()
        self.outcomes = []
        self.executed_steps = []
        self._msg_id = 0
        self.proc = None
        self.pid = None
        self.last_kill_returncode = None

        data = dict(fixture.manifest.to_dict())
        data.pop("signature", None)
        manifest = Manifest.from_dict(data).sign(Signer(_SMOKE_MANIFEST_KEY))
        manifest_path = os.path.join(self.workdir, "manifest.json")
        with open(manifest_path, "w", encoding="utf-8") as f:
            f.write(json.dumps({**manifest.to_dict(),
                                "signature": manifest.signature}))
        key_path = os.path.join(self.workdir, "manifest.key")
        with open(key_path, "w", encoding="ascii") as f:
            f.write(_SMOKE_MANIFEST_KEY.decode("ascii") + "\n")
        approvers = {}
        self._signers = {}
        for op, key in _SMOKE_APPROVER_KEYS.items():
            with open(os.path.join(self.workdir, f"{op}.key"), "w",
                      encoding="ascii") as f:
                f.write(key.decode("ascii") + "\n")
            approvers[op] = f"{op}.key"
            self._signers[op] = Signer(key)
        approvers_path = os.path.join(self.workdir, "approvers.json")
        with open(approvers_path, "w", encoding="utf-8") as f:
            f.write(json.dumps(approvers))
        self._argv = [
            sys.executable,
            os.path.join(ROOT, "tools", "mcp_stdio_proxy.py"),
            "--manifest", manifest_path,
            "--key-file", key_path,
            "--approvers", approvers_path,
            "--approvals", self.approvals_path,
            "--ledger", self.ledger_path,
        ]
        self._launch()

    def _launch(self):
        self.proc = subprocess.Popen(
            self._argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, bufsize=1,
        )
        self.pid = self.proc.pid

    def _stderr_tail(self):
        try:
            if self.proc is not None and self.proc.stderr is not None:
                return self.proc.stderr.read() or ""
        except Exception:  # noqa: BLE001 - diagnostic only
            pass
        return ""

    def send_raw(self, line: str):
        if self.proc is None or self.proc.poll() is not None:
            raise RuntimeError(
                f"shipped CLI is not running (returncode="
                f"{self.proc.poll() if self.proc else None}): {self._stderr_tail()[-500:]}")
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        reply = self.proc.stdout.readline()
        if not reply:
            raise RuntimeError(
                f"shipped CLI died (returncode={self.proc.poll()}): "
                f"{self._stderr_tail()[-500:]}")
        return json.loads(reply)

    def call(self, tool: str, args: dict, t_offset: int = 0):
        if int(t_offset or 0) != 0:
            raise ValueError(
                "shipped CLI has no virtual clock (its stdio loop never "
                "passes now); smoke tapes must not use virtual offsets")
        self._msg_id += 1
        now = time.time()
        msg = {"jsonrpc": "2.0", "id": self._msg_id, "method": "tools/call",
               "params": {"name": tool, "arguments": copy.deepcopy(args)}}
        reply = self.send_raw(json.dumps(msg))
        result = reply.get("result") if isinstance(reply, dict) else None
        result = result if isinstance(result, dict) else {}
        lok = (result.get("_meta") or {}).get("lokahi")
        lok = lok if isinstance(lok, dict) else {}
        meta = lok.get("_meta") if isinstance(lok.get("_meta"), dict) else {}
        verdict = str(lok.get("verdict") or "")
        if not verdict:
            text = ((result.get("content") or [{}])[0] or {}).get("text") or ""
            if text.startswith("LOKAHI_"):
                verdict = text.split(":", 1)[0][len("LOKAHI_"):].lower()
        closes = lok.get("approval_window_closes")
        outcome = {
            "tool": tool,
            "args": copy.deepcopy(args),
            "t_offset": 0,
            "now": float(now),
            "allowed": verdict == "compliant",
            "verdict": verdict,
            "outcome": str(lok.get("outcome") or ""),
            "reasons": list(lok.get("reasons") or []),
            "action_digest": str(lok.get("action_digest")
                                 or meta.get("action_digest") or ""),
            "ledger_seq": lok.get("ledger_seq"),
            "approval_status": str(meta.get("approval_status") or ""),
            "approval_window_closes": (
                float(closes) if isinstance(closes, (int, float))
                and not isinstance(closes, bool) else None),
            "quorum_required": int(lok.get("quorum_required") or 0),
            "quorum_met": int(lok.get("quorum_met") or 0),
            "sequence_verdict": lok.get("sequence_verdict"),
            "sequence": lok.get("sequence"),
            "threshold_consent": lok.get("threshold_consent"),
            "approval_fingerprints": list(lok.get("approval_fingerprints") or []),
        }
        self.outcomes.append(outcome)
        return outcome

    def sign(self, *, digest: str, operator: str, decision: str = "yes",
             nonce: str, expires: str | None = None):
        from lokahi import Approval  # noqa: E402
        if operator not in self._signers:
            raise ValueError(f"unknown smoke approver {operator!r}")
        approval = Approval(
            operator, f"node-{operator}", decision, digest,
            expires or MANIFEST_EXPIRY, nonce,
        ).sign(self._signers[operator])
        with open(self.approvals_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(approval.to_dict(), sort_keys=True) + "\n")
        return approval

    def restart(self):
        """Shipped-tier restart = relaunch the process over the same
        files (there is no in-process rebuild command on this host)."""
        return self.kill_and_relaunch()

    def kill_and_relaunch(self):
        if self.proc is not None and self.proc.poll() is None:
            self.proc.kill()  # SIGKILL on POSIX
            self.last_kill_returncode = self.proc.wait(timeout=10)
        self._launch()
        return self

    # Smoke hosts do not execute virtual-clock tapes; run_tape stays
    # available for shape parity but any t!=0 step raises via call().
    def run_tape(self, steps, oracle=None, *, check: bool = True):
        return _execute_tape(self, steps, oracle, check=check)

    def close(self):
        rc = None
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.stdin.close()
            except Exception:  # noqa: BLE001
                pass
            try:
                rc = self.proc.wait(timeout=5)
            except Exception:  # noqa: BLE001
                self.proc.kill()
                rc = self.proc.wait(timeout=5)
        elif self.proc is not None:
            rc = self.proc.returncode
        return rc

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False
