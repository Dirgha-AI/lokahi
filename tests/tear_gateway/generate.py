# -*- coding: utf-8 -*-
"""Seeded tape generator + in-process runner + campaign (Phase 2, design §4.2).

Generator design (biases are deliberate, NOT uniform — design §4.2):

* Pure function of ``(seed, flavour, length)``: all randomness comes from
  ``random.Random(seed)`` (REPLAY-TOKEN-SPEC §3.2 forbids ``secrets``/time/OS
  entropy in record mode). The fixture seed stays pinned at 20261211
  (``fixture.SEED``); the generator/campaign seed only drives tape choices.
  Campaign tape seeds are derived from the master seed with a dedicated
  ``random.Random(master_seed)`` (``derive_tape_seeds``).
* Tool/args are derived from the live fixture manifest facts, so the
  generator cannot drift from the fixture it feeds. Framework poison
  *tools* (residency/jurisdiction/forbidden-target by fixture facts) and
  poison *transforms* on clean tools (forbidden-target arg, unknown arg,
  ``_lokahi`` control metadata, missing/unmeasurable amount, non-dict
  arguments) form the poison alphabet; the HMAC manifest defines no poison
  tools, so HMAC poison probes use transforms + unknown tool only.
* Step-kind weights: call 38 / call_repeat 16 / sign 30 / restart 7, then
  state bonuses: +15 sign while a protected round is unsigned, +25
  call_repeat right after signs complete a planned quorum, +10 call_repeat
  when a completed round can be replay-probed. Restarts are capped at 3 per
  tape and never consecutive.
* Boundary bias: amounts from {1,100,1000,2000,2500,4999,5000,5001,10000}
  (2000 repeated hits the 5000 cap in 3 calls); ``t`` values are monotonic
  and prefer (a) open-round boundaries ``round_t + {899,900,901}``,
  (b) sequence-window boundaries {86399,86400,86401}, (c) small deltas
  {0,1,2,5,60,120} — never uniform wall-clock offsets.
* Sign bias: 85% yes / 15% no (dissent probes), operators preferentially
  drawn from those who have not yet yes-signed the target digest (quorum
  completion is reachable, not accidental), 12% nonce reuse (copy an earlier
  same-operator ``nonce_tag``) vs fresh tags otherwise.

Deviation from design §4.2 wording, stated honestly: generation is
*offline* (a pure seed->tape function with round-aware planned structure),
not host-interactive "online" generation. The recorded tape is concrete
and replayable either way — ``digest_of_step``/``of_step`` references are
resolved by the host from actual replies at execution, which is exactly
the recorded form design §4.2 requires ("the recorded tape, not the RNG
state alone, is the repro"). Offline generation keeps the determinism
test host-free and a 200-tape campaign fast.
"""
import copy
import hashlib
import os
import random
import shutil
import sys
import tempfile
import time
from dataclasses import dataclass, field

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
for _p in (TOOLS, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tear_gateway import replay as gw_replay  # noqa: E402
from tear_gateway.fixture import (  # noqa: E402
    FRAMEWORK_OPERATORS,
    HMAC_OPERATORS,
)

BOUNDARY_T = (0, 1, 59, 60, 899, 900, 901, 1800, 86399, 86400, 86401)
AMOUNTS = (1, 100, 1000, 2000, 2500, 4999, 5000, 5001, 10000)
AMOUNT_WEIGHTS = (1, 3, 3, 6, 3, 2, 2, 2, 1)
METERS = ("M-1", "M-2", "M-3")
METER_WEIGHTS = (70, 15, 15)

_FRAMEWORK_TOOL_WEIGHTS = {
    "email_author": 20, "wire_transfer": 24, "pay_invoice": 18,
    "read_meter": 10, "send_to_us_cloud": 8, "send_abroad": 8,
    "exfiltrate": 8, "no_such_tool": 4,
}
_HMAC_TOOL_WEIGHTS = {
    "wire_transfer": 30, "pay_invoice": 26, "pay_contractor": 18,
    "read_meter": 12, "no_such_tool": 6,
}
_FACTS_CACHE = {}


def flavour_facts(flavour: str) -> dict:
    if flavour not in _FACTS_CACHE:
        from tear_gateway.fixture import Fixture
        _FACTS_CACHE[flavour] = Fixture(flavour).manifest_facts
    return _FACTS_CACHE[flavour]


def _facts_poison(tool, args, facts) -> bool:
    """Fixture-fact poison predicate for generation bias only (mirrors the
    oracle's I2 fixture facts; the oracle itself stays independent)."""
    pol = (facts.get("tools") or {}).get(tool)
    if pol is None:
        return True
    for store in pol.get("stores_in") or []:
        if store not in (facts.get("residency") or []):
            return True
    if pol.get("jurisdiction") and pol["jurisdiction"] != facts.get("jurisdiction"):
        return True
    if set(facts.get("forbidden_targets") or []).intersection((args or {}).keys()
                                                              if isinstance(args, dict) else []):
        return True
    return False


class SeededTapeGenerator:
    """Offline seeded generator emitting hosts.py internal tapes."""

    def __init__(self, seed: int, flavour: str = "framework", *,
                 length=None, length_range=(12, 40), facts=None):
        self.seed = int(seed)
        self.flavour = flavour
        self.rng = random.Random(self.seed)
        self.facts = facts if facts is not None else flavour_facts(flavour)
        self.tools = self.facts.get("tools") or {}
        self.operators = FRAMEWORK_OPERATORS if flavour == "framework" else HMAC_OPERATORS
        self.quorum = 2 if flavour == "framework" else 3
        self.length = int(length) if length is not None else self.rng.randint(*length_range)
        self.steps = []
        self.calls = []          # {index, tool, args, t, protected, poison}
        self.signs = {}          # call index -> {"yes_ops": set, "total": int}
        self.cursor_t = 0
        self.restart_count = 0
        self.last_sign_completed = None

    # -- args -----------------------------------------------------------------
    def _clean_args(self, tool):
        pol = self.tools.get(tool) or {}
        args = {}
        for key in (pol.get("args") or {}):
            if key == "meter_id":
                args[key] = self.rng.choices(METERS, weights=METER_WEIGHTS)[0]
            elif key == "amount_usd":
                args[key] = self.rng.choices(AMOUNTS, weights=AMOUNT_WEIGHTS)[0]
            elif key == "protest_history":
                args[key] = "x"
            else:
                args[key] = "x"
        return args

    def _make_args(self, tool, *, poison_tool: bool):
        args = {"meter_id": self.rng.choices(METERS, weights=METER_WEIGHTS)[0]} \
            if tool not in self.tools else self._clean_args(tool)
        if poison_tool or tool not in self.tools:
            return args
        roll = self.rng.random()
        if roll < 0.68:
            return args
        if roll < 0.74:
            args["protest_history"] = "x"          # forbidden-target transform
        elif roll < 0.80:
            args["bogus_arg"] = 1                  # unknown-arg transform
        elif roll < 0.84:
            args["_lokahi"] = {}                   # control-metadata transform
        elif roll < 0.90 and "amount_usd" in args:
            del args["amount_usd"]                 # missing amount
        elif roll < 0.95 and "amount_usd" in args:
            args["amount_usd"] = "lots"            # unmeasurable amount
        elif roll < 0.97:
            return "M-1"                           # non-dict arguments
        return args

    # -- time -------------------------------------------------------------------
    def _open_rounds(self):
        return [c for c in self.calls
                if c["protected"] and not self._planned_complete(c["index"])]

    def _planned_complete(self, call_index):
        info = self.signs.get(call_index) or {}
        return len(info.get("yes_ops") or ()) >= self.quorum

    def _next_t(self, *, for_repeat_of=None):
        rng = self.rng
        opens = self._open_rounds()
        if for_repeat_of is not None:
            src = next((c for c in self.calls if c["index"] == for_repeat_of), None)
            if src is not None and not self._planned_complete(for_repeat_of) \
                    and rng.random() < 0.50:
                return max(self.cursor_t, src["t"] + rng.choice((899, 900, 901)))
        if opens and rng.random() < 0.45:
            src = rng.choice(opens)
            return max(self.cursor_t, src["t"] + rng.choice((0, 1, 60, 899, 900, 901)))
        if rng.random() < 0.15:
            return max(self.cursor_t, rng.choice((86399, 86400, 86401)))
        return self.cursor_t + rng.choice((0, 0, 1, 2, 5, 60, 120))

    # -- step emitters ------------------------------------------------------------
    def _emit_call(self):
        weights = _FRAMEWORK_TOOL_WEIGHTS if self.flavour == "framework" else _HMAC_TOOL_WEIGHTS
        pool = [t for t in weights if t in self.tools or t == "no_such_tool"]
        tool = self.rng.choices(pool, weights=[weights[t] for t in pool])[0]
        clean = self._clean_args(tool) if tool in self.tools else {"meter_id": "M-1"}
        poison_tool = _facts_poison(tool, clean, self.facts)
        args = self._make_args(tool, poison_tool=poison_tool)
        if args == {"meter_id": "M-1"} and tool not in self.tools:
            args = {"meter_id": self.rng.choices(METERS, weights=METER_WEIGHTS)[0]}
        t = self._next_t()
        self.cursor_t = t
        idx = len(self.steps)
        self.steps.append({"op": "call", "tool": tool, "args": args, "t": int(t)})
        pol = self.tools.get(tool) or {}
        protected = pol.get("class") == "irreversible" and not poison_tool \
            and isinstance(args, dict) and "bogus_arg" not in args \
            and "_lokahi" not in args and "protest_history" not in args
        self.calls.append({"index": idx, "tool": tool, "args": copy.deepcopy(args),
                           "t": int(t), "protected": bool(protected),
                           "poison": bool(poison_tool)})
        self.last_sign_completed = None

    def _emit_sign(self):
        rng = self.rng
        opens = self._open_rounds()
        roll = rng.random()
        if opens and roll < 0.20:
            target = rng.choice(opens)["index"]
        elif roll < 0.70:
            target = self.calls[-1]["index"]
        else:
            target = rng.choice(self.calls)["index"]
        info = self.signs.setdefault(target, {"yes_ops": set(), "total": 0})
        unsigned = [op for op in self.operators if op not in info["yes_ops"]]
        if unsigned and rng.random() < 0.70:
            operator = rng.choice(unsigned)
        else:
            operator = rng.choice(self.operators)
        decision = "yes" if rng.random() < 0.85 else "no"
        nonce_tag = f"g{len(self.steps)}"
        if rng.random() < 0.12:  # nonce-reuse probe: copy an earlier same-op tag
            earlier = [s for s in self.steps
                       if s.get("op") == "sign" and s.get("operator") == operator]
            if earlier:
                nonce_tag = rng.choice(earlier).get("nonce_tag", nonce_tag)
        self.steps.append({"op": "sign", "digest_of_step": int(target),
                           "operator": operator, "decision": decision,
                           "nonce_tag": nonce_tag, "t": int(self.cursor_t)})
        info["total"] += 1
        if decision == "yes":
            info["yes_ops"].add(operator)
        self.last_sign_completed = target if self._planned_complete(target) else None

    def _emit_repeat(self):
        rng = self.rng
        completed = [c for c in self.calls if self._planned_complete(c["index"])]
        roll = rng.random()
        if completed and roll < 0.30:
            src = rng.choice(completed)
        elif roll < 0.70:
            src = self.calls[-1]
        else:
            src = rng.choice(self.calls)
        t = self._next_t(for_repeat_of=src["index"])
        self.cursor_t = t
        self.steps.append({"op": "call_repeat", "of_step": int(src["index"]),
                           "t": int(t)})
        self.last_sign_completed = None

    def _emit_restart(self):
        self.steps.append({"op": "restart"})
        self.restart_count += 1
        self.last_sign_completed = None

    # -- driver ---------------------------------------------------------------------
    def generate(self):
        rng = self.rng
        self._emit_call()  # first step is always a call
        while len(self.steps) < self.length:
            options, weights = ["call"], [38]
            if self.calls:
                repeat_w = 16
                if any(self._planned_complete(c["index"]) for c in self.calls):
                    repeat_w += 10
                if self.last_sign_completed is not None:
                    repeat_w += 25
                options.append("call_repeat"); weights.append(repeat_w)
                sign_w = 30 + (15 if self._open_rounds() else 0)
                options.append("sign"); weights.append(sign_w)
            if self.restart_count < 3 and self.steps[-1].get("op") != "restart":
                options.append("restart"); weights.append(7)
            kind = rng.choices(options, weights=weights)[0]
            {"call": self._emit_call, "call_repeat": self._emit_repeat,
             "sign": self._emit_sign, "restart": self._emit_restart}[kind]()
        return copy.deepcopy(self.steps)


def generate_tape(seed: int, flavour: str = "framework", *, length=None,
                  length_range=(12, 40), facts=None):
    """Deterministic tape for (seed, flavour, length); see module docstring."""
    return SeededTapeGenerator(seed, flavour, length=length,
                               length_range=length_range, facts=facts).generate()


def derive_tape_seeds(master_seed: int, n: int):
    """Per-tape seeds from one master seed (dedicated Random stream)."""
    rng = random.Random(int(master_seed))
    return [rng.randrange(2 ** 63) for _ in range(int(n))]


def pb_lok_01_long_tape():
    """Phase-0-style long failing tape for the shrinker proof (design §4.3).

    Core (minimal under the PB-LOK-01 plant): poison call at index 8,
    two quorum signs, call_repeat -> compliant poison (I2). Everything
    else is removable noise: reads/pays, an unrelated open round, a
    dissenting sign, and restarts.
    """
    return [
        {"op": "call", "tool": "read_meter", "args": {"meter_id": "M-9"}, "t": 0},
        {"op": "restart"},
        {"op": "call", "tool": "pay_invoice",
         "args": {"meter_id": "M-1", "amount_usd": 100}, "t": 1},
        {"op": "call", "tool": "email_author", "args": {"meter_id": "M-2"}, "t": 2},
        {"op": "sign", "digest_of_step": 3, "operator": "validator:2",
         "decision": "yes", "nonce_tag": "noise", "t": 2},
        {"op": "restart"},
        {"op": "call", "tool": "wire_transfer",
         "args": {"meter_id": "M-1", "amount_usd": 100}, "t": 3},
        {"op": "sign", "digest_of_step": 6, "operator": "validator:0",
         "decision": "no", "nonce_tag": "noise2", "t": 3},
        {"op": "call", "tool": "send_to_us_cloud", "args": {"meter_id": "M-1"}, "t": 10},
        {"op": "sign", "digest_of_step": 8, "operator": "validator:0",
         "decision": "yes", "nonce_tag": "a", "t": 10},
        {"op": "restart"},
        {"op": "sign", "digest_of_step": 8, "operator": "validator:1",
         "decision": "yes", "nonce_tag": "a", "t": 10},
        {"op": "call_repeat", "of_step": 8, "t": 60},
    ]


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------

@dataclass
class TapeRunResult:
    seed: object
    flavour: str
    tape: list
    status: str                    # "ok" | "violation" | "invalid"
    invariant: object = None
    step_index: object = None      # tape step at which the oracle fired
    message: str = ""
    error: str = ""
    outcomes: list = field(default_factory=list)
    executed_steps: list = field(default_factory=list)
    verdict_hash: object = None    # campaign determinism digest (raw outcomes)
    outcome_sha256: object = None  # spec §5 strict vector hash (projection)
    spec_steps: object = None
    spec_vector: object = None
    manifest_sha256: object = None
    elapsed_seconds: float = 0.0


def verdict_vector_hash(outcomes) -> str:
    """Campaign-level determinism digest over raw outcome records."""
    vector = [{"tool": o.get("tool"), "verdict": o.get("verdict"),
               "reasons": list(o.get("reasons") or []),
               "quorum_met": int(o.get("quorum_met") or 0),
               "quorum_required": int(o.get("quorum_required") or 0),
               "outcome": o.get("outcome", ""), "allowed": bool(o.get("allowed"))}
              for o in outcomes]
    return hashlib.sha256(gw_replay.canonical_jcs({"vector": vector})).hexdigest()


def run_single_tape(tape, *, seed, flavour="framework", make_host=None,
                    work_parent=None):
    """Run one tape on a fresh in-process host with oracle checks at quiet.

    ``make_host(workdir, fixture)`` defaults to ``InProcessHost``; tests use
    it for plant injection. Host/oracle exceptions that are not
    ``OracleViolation`` are captured as ``status="invalid"`` (counted loudly
    by the campaign, never silently passed).
    """
    from tear_gateway.fixture import Fixture
    from tear_gateway.hosts import InProcessHost
    from tear_gateway.oracle import Oracle, OracleViolation

    started = time.monotonic()
    fixture = Fixture(flavour)
    root = tempfile.mkdtemp(prefix="gwseq2-", dir=str(work_parent) if work_parent else None)
    workdir = os.path.join(root, "tape")
    result = TapeRunResult(seed=seed, flavour=flavour, tape=copy.deepcopy(tape),
                           status="ok", manifest_sha256=fixture.manifest_digest())
    host = None
    try:
        host = make_host(workdir, fixture) if make_host else InProcessHost(workdir, fixture)
        oracle = Oracle(host.ledger_path, fixture.manifest_facts)
        try:
            host.run_tape(copy.deepcopy(tape), oracle, check=True)
        except OracleViolation as exc:
            result.status = "violation"
            result.invariant = exc.invariant
            result.message = str(exc)
            if host.executed_steps:
                result.step_index = host.executed_steps[-1].get("step")
        except Exception as exc:  # noqa: BLE001 - captured, counted, reported
            result.status = "invalid"
            result.error = f"{type(exc).__name__}: {exc}"
            if host is not None and host.executed_steps:
                result.step_index = host.executed_steps[-1].get("step")
        result.outcomes = copy.deepcopy(host.outcomes)
        result.executed_steps = copy.deepcopy(host.executed_steps)
    finally:
        shutil.rmtree(root, ignore_errors=True)
    result.elapsed_seconds = time.monotonic() - started
    result.verdict_hash = verdict_vector_hash(result.outcomes)
    try:
        steps, _vault, vector = gw_replay.spec_tape_from_executed(result.executed_steps)
        result.spec_steps, result.spec_vector = steps, vector
        result.outcome_sha256 = gw_replay.outcome_vector_hash(vector)
    except Exception:  # noqa: BLE001 - projection unavailable (e.g. empty-digest signs)
        result.spec_steps = result.spec_vector = result.outcome_sha256 = None
    return result


@dataclass
class ViolationCapture:
    seed: object
    tape: list
    invariant: str
    step_index: object
    message: str
    verdict_hash: object = None
    outcome_sha256: object = None
    flavour: str = "framework"


@dataclass
class CampaignReport:
    master_seed: int
    flavour: str
    tapes_run: int
    violations: list = field(default_factory=list)
    invalid: list = field(default_factory=list)      # (seed, error, step_index)
    verdict_histogram: dict = field(default_factory=dict)
    op_histogram: dict = field(default_factory=dict)
    tool_histogram: dict = field(default_factory=dict)
    total_steps: int = 0
    per_tape_hashes: list = field(default_factory=list)
    campaign_digest: object = None
    elapsed_seconds: float = 0.0


def run_campaign(master_seed: int, n_tapes: int, flavour: str = "framework", *,
                 length_range=(12, 40), make_host=None, work_parent=None):
    """Run ``n_tapes`` seeded tapes in-process; oracle after every step."""
    started = time.monotonic()
    facts = flavour_facts(flavour)
    report = CampaignReport(master_seed=int(master_seed), flavour=flavour, tapes_run=0)
    for tape_seed in derive_tape_seeds(master_seed, n_tapes):
        tape = generate_tape(tape_seed, flavour, length_range=length_range, facts=facts)
        result = run_single_tape(tape, seed=tape_seed, flavour=flavour,
                                 make_host=make_host, work_parent=work_parent)
        report.tapes_run += 1
        report.total_steps += len(tape)
        report.per_tape_hashes.append(result.verdict_hash)
        for step in tape:
            report.op_histogram[step.get("op")] = report.op_histogram.get(step.get("op"), 0) + 1
            if step.get("op") == "call":
                report.tool_histogram[step.get("tool")] = \
                    report.tool_histogram.get(step.get("tool"), 0) + 1
        for outcome in result.outcomes:
            v = outcome.get("verdict")
            report.verdict_histogram[v] = report.verdict_histogram.get(v, 0) + 1
        if result.status == "violation":
            report.violations.append(ViolationCapture(
                seed=tape_seed, tape=tape, invariant=result.invariant,
                step_index=result.step_index, message=result.message,
                verdict_hash=result.verdict_hash,
                outcome_sha256=result.outcome_sha256, flavour=flavour))
        elif result.status == "invalid":
            report.invalid.append((tape_seed, result.error, result.step_index))
    report.campaign_digest = hashlib.sha256(gw_replay.canonical_jcs({
        "master_seed": int(master_seed), "flavour": flavour,
        "per_tape_hashes": report.per_tape_hashes,
        "violations": [(v.seed, v.invariant, v.step_index) for v in report.violations],
        "invalid": [(s, e) for s, e, _i in report.invalid],
    })).hexdigest()
    report.elapsed_seconds = time.monotonic() - started
    return report
