# -*- coding: utf-8 -*-
"""In-process host (design §1.1b): drive lokahi_ops.decide(now=virtual).

File-backed ledger + approvals are mandatory (design §2 gotcha): signing
appends a JSONL line to the approvals file, and restart constructs a fresh
gateway (+ fresh ApprovalStore(path)) over the same file paths. ApprovalStore
memory is never used for signing, so a tape cannot silently test the harness.
"""
import copy
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
for _p in (TOOLS, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tear_gateway.fixture import BASE_TS  # noqa: E402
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

    # -- tape execution -------------------------------------------------------
    def run_tape(self, steps, oracle=None, *, check: bool = True):
        """Execute steps; after every step, run oracles at quiet if check.

        Step forms (design §2, internal synthetic-vault format):
          {"op":"call","tool":..,"args":{..},"t":int}
          {"op":"call_repeat","of_step":i,"t":int}
          {"op":"sign","digest_of_step":i,"operator":..,"decision":"yes","nonce_tag":..,"t":int?}
          {"op":"sign","digest_of_step":i,"operator":..,"decision":"yes","nonce":<explicit>,"t":int?}
          {"op":"restart"}
        Raises oracle.OracleViolation on the first invariant failure when
        check and oracle are given; host.outcomes retains the offending record.
        """
        step_outcome = {}  # tape step index -> outcome record (call steps)
        step_def = {}      # tape step index -> step dict
        for idx, step in enumerate(steps):
            step_def[idx] = step
            op = step.get("op")
            if op == "call":
                outcome = self.call(step["tool"], step["args"], step.get("t", 0))
                step_outcome[idx] = outcome
                self.executed_steps.append(
                    {"op": "call", "step": idx, "tool": step["tool"],
                     "args": copy.deepcopy(step["args"]), "t": int(step.get("t", 0)),
                     "outcome": outcome}
                )
            elif op == "call_repeat":
                src = step_def[step["of_step"]]
                if src.get("op") != "call":
                    raise ValueError(f"call_repeat of_step {step['of_step']} is not a call")
                outcome = self.call(src["tool"], src["args"], step.get("t", 0))
                step_outcome[idx] = outcome
                self.executed_steps.append(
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
                approval = self.sign(
                    digest=digest, operator=operator,
                    decision=step.get("decision", "yes"), nonce=nonce,
                )
                self.executed_steps.append(
                    {"op": "sign", "step": idx, "operator": operator,
                     "decision": step.get("decision", "yes"), "nonce": nonce,
                     "digest": digest, "t": int(step.get("t", 0)),
                     "approval": approval.to_dict()}
                )
            elif op == "restart":
                self.restart()
                self.executed_steps.append({"op": "restart", "step": idx})
            else:
                raise ValueError(f"unknown tape op {op!r}")
            if check and oracle is not None:
                oracle.check_all(self.outcomes, step_index=idx)
        return self.outcomes
