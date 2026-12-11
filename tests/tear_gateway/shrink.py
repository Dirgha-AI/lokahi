# -*- coding: utf-8 -*-
"""Budget-aware ddmin shrinker for gateway tapes (Phase 2, design §4.3).

Failure identity — reconciliation of the two specs, stated honestly:

* REPLAY-TOKEN-SPEC §5 defines the *token* identity strictly: the full
  outcome vector (per call: seq/tool/verdict/reasons/quorum/outcome),
  ``outcome_sha256 = sha256(canonical_jcs({"vector": ...}))``, element-wise
  identical. That strict vector is what ``replay.mint_token`` pins, and it
  is computed here for reporting (``full_outcome_sha256_before/after``).
  It cannot be the shrink *acceptance* predicate: deleting any call step
  shortens the vector (and renumbers ``seq``), so strict equality would
  reject every call-removing shrink by construction.
* Design §4.3 defines the shrink identity as
  ``(invariant_id, normalized_outcome_vector)`` with digests stripped from
  reasons (``decision_replayed:<hex>`` -> ``decision_replayed:*``), closes
  offsets for I4, and the I6 bad-index shape. The acceptance identity used
  here is the §4.3 normalization applied to the *violating* outcome (the
  last outcome at oracle-fire time): ``(invariant, normalized violating
  outcome)`` hashed as ``shrink_identity_hash``. A candidate is accepted
  iff this identity is unchanged — same invariant by name, same verdict/
  reasons/quorum/tool/closes-offset on the offending call. The task
  brief's "same outcome-vector hash prefix" is realised as this full
  normalized-outcome hash (reporting its 16-hex prefix in demos); the
  strict REPLAY §5 hash is reported alongside and *will* differ after
  call-removing shrinks, by design. Shrunk-tape tokens are minted fresh
  over the minimal tape with its own ``outcome_sha256``.

Algorithm: truncate after the violating step (steps after it never ran),
then greedy chunk-removal ddmin (chunk sizes halve from len//2 to 1,
restarting coarse after each improvement), then bounded parameter
ablation (``t`` towards boundary values, amounts towards {100, 2000}).
Every candidate replay runs on a fresh host (fresh tempdir); acceptance
is only ever by replayed identity, so deleting a ``restart`` step is a
valid move only when the failure persists without it — restart semantics
are never special-cased. Candidates whose ``digest_of_step``/``of_step``
source was deleted are remapped to a surviving call with identical
(tool, args) (digests are pure functions of fixture+args, design §1.3);
if no such call survives the candidate counts as non-reproducing.

Budget: ``budget_seconds`` is a hard wall-clock budget per tape checked
before every candidate evaluation (the initial verification run always
happens once). On exhaustion the best tape so far is returned with
``budget_exhausted=True`` and the evaluation count. Default 120s/tape
for demo shrinking; tests pass smaller budgets. No randomness anywhere
in the shrinker: trial order is deterministic.
"""
import copy
import hashlib
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
for _p in (TOOLS, os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tear_gateway import replay as gw_replay  # noqa: E402
from tear_gateway.fixture import BASE_TS  # noqa: E402
from tear_gateway.generate import run_single_tape  # noqa: E402

_HEX_SUFFIX = re.compile(r"^[0-9a-f]{8,}$")


def normalize_reason(reason: str) -> str:
    """Design §4.3: strip digest suffixes (decision_replayed:<hex> -> :*)."""
    if ":" in reason:
        head, _, tail = reason.partition(":")
        if _HEX_SUFFIX.match(tail):
            return head + ":*"
    return reason


def normalized_outcome(outcome: dict) -> dict:
    closes = outcome.get("approval_window_closes")
    return {
        "tool": outcome.get("tool"),
        "verdict": outcome.get("verdict"),
        "outcome": outcome.get("outcome", ""),
        "allowed": bool(outcome.get("allowed")),
        "reasons": sorted(normalize_reason(r) for r in (outcome.get("reasons") or [])),
        "quorum_met": int(outcome.get("quorum_met") or 0),
        "quorum_required": int(outcome.get("quorum_required") or 0),
        "closes_offset": (int(round(float(closes) - BASE_TS))
                          if isinstance(closes, (int, float)) else None),
    }


@dataclass(frozen=True)
class FailureIdentity:
    invariant: str
    violating: tuple          # sorted items of normalized_outcome(...)
    identity_hash: str        # sha256(canonical {invariant, violating})


def failure_identity(invariant: str, violating_outcome: dict) -> FailureIdentity:
    norm = normalized_outcome(violating_outcome or {})
    items = tuple(sorted(norm.items()))
    digest = hashlib.sha256(gw_replay.canonical_jcs(
        {"invariant": invariant, "violating": norm})).hexdigest()
    return FailureIdentity(invariant=invariant, violating=items, identity_hash=digest)


def identity_from_result(result):
    """Identity from a TapeRunResult, or None when it did not violate."""
    if result.status != "violation" or not result.invariant:
        return None
    last = result.outcomes[-1] if result.outcomes else {}
    return failure_identity(result.invariant, last)


# ---------------------------------------------------------------------------
# Reference remapping after step removal
# ---------------------------------------------------------------------------

def _resolve_tool_args(steps_by_index, src_idx, _depth=0):
    if src_idx not in steps_by_index or _depth > 10:
        return None
    step = steps_by_index[src_idx]
    if step.get("op") == "call":
        return (step.get("tool"), copy.deepcopy(step.get("args")))
    if step.get("op") == "call_repeat":
        return _resolve_tool_args(steps_by_index, step.get("of_step"), _depth + 1)
    return None


def remap_candidate(kept, original_steps):
    """kept: [(old_index, step)] -> concrete steps, or None if unresolvable.

    ``digest_of_step``/``of_step`` pointing at a deleted step re-resolve to
    a surviving earlier call/call_repeat with identical (tool, args)
    (digests are pure functions of fixture+args); otherwise the candidate
    is discarded as non-reproducing (design §4.3 invalid-candidate rule).
    """
    by_index = {i: s for i, s in enumerate(original_steps)}
    old_to_new = {old: new for new, (old, _s) in enumerate(kept)}
    out = []
    for new_idx, (old_idx, step) in enumerate(kept):
        step = copy.deepcopy(step)
        for ref in ("digest_of_step", "of_step"):
            if ref not in step:
                continue
            src_old = step[ref]
            if src_old in old_to_new:
                step[ref] = old_to_new[src_old]
                continue
            wanted = _resolve_tool_args(by_index, src_old)
            fallback = None
            if wanted is not None:
                for cand_new in range(new_idx):
                    cand_old, cand_step = kept[cand_new]
                    if cand_step.get("op") not in ("call", "call_repeat"):
                        continue
                    if _resolve_tool_args(by_index, cand_old) == wanted:
                        fallback = cand_new
                        break
            if fallback is None:
                return None
            step[ref] = fallback
        out.append(step)
    return out


# ---------------------------------------------------------------------------
# Core shrinker (predicate-injectable for unit tests)
# ---------------------------------------------------------------------------

class _BudgetExhausted(Exception):
    pass


@dataclass
class ShrinkConfig:
    budget_seconds: float = 120.0
    ablation: bool = True


@dataclass
class ShrinkResult:
    tape: list
    identity: object = None
    invariant: object = None
    evaluations: int = 0
    attempts: int = 0
    elapsed_seconds: float = 0.0
    budget_exhausted: bool = False
    original_length: int = 0
    truncated_length: int = 0
    seed: object = None
    flavour: object = None
    token: object = None
    token_payload: object = None
    token_error: str = ""
    token_spec_replayable: bool = False  # False when minimal tape has restart steps
    full_outcome_sha256_before: object = None
    full_outcome_sha256_after: object = None


def shrink_tape_core(tape, evaluate, *, target_identity=None, truncate_after=None,
                     config=None):
    """ddmin over ``tape``; ``evaluate(candidate_steps) -> identity|None``.

    ``truncate_after`` (index of violating step) cuts steps that never ran.
    ``target_identity`` defaults to the identity of the (truncated) input.
    """
    config = config or ShrinkConfig()
    started = time.monotonic()
    deadline = started + float(config.budget_seconds)
    result = ShrinkResult(tape=copy.deepcopy(tape), original_length=len(tape))
    counter = {"evals": 0, "attempts": 0}

    def run_eval(candidate):
        counter["attempts"] += 1
        # The initial verification run always happens once (evals == 0);
        # the wall-clock budget gates every candidate after that.
        if counter["evals"] > 0 and time.monotonic() > deadline:
            raise _BudgetExhausted
        counter["evals"] += 1
        return evaluate(candidate)

    truncated = list(tape) if truncate_after is None else list(tape[: truncate_after + 1])
    result.truncated_length = len(truncated)
    current = list(enumerate(copy.deepcopy(truncated)))  # (old_idx, step)

    def materialize(subset):
        mapped = remap_candidate(subset, truncated)
        return mapped if mapped is not None else [copy.deepcopy(s) for _i, s in subset]
    try:
        initial = run_eval([s for _i, s in current])
    except _BudgetExhausted:
        result.budget_exhausted = True
        result.tape = materialize(current)
        result.evaluations = counter["evals"]
        result.attempts = counter["attempts"]
        result.elapsed_seconds = time.monotonic() - started
        return result
    target = target_identity if target_identity is not None else initial
    if initial is None:
        raise ValueError("tape does not reproduce a failure (evaluate returned None)")
    if target_identity is not None and initial != target_identity:
        raise ValueError("tape does not reproduce the target failure identity")
    result.identity = target

    def try_subset(subset):
        candidate = remap_candidate(subset, truncated)
        if candidate is None or not candidate:
            counter["attempts"] += 1
            return False
        ident = run_eval(candidate)  # may raise _BudgetExhausted
        return ident is not None and ident == target

    try:
        # --- chunk-removal ddmin (greedy, deterministic order) ---
        improved = True
        while improved and len(current) > 1:
            improved = False
            chunk = max(1, len(current) // 2)
            while chunk >= 1:
                i = 0
                chunk_improved = False
                while i < len(current):
                    subset = current[:i] + current[i + chunk:]
                    if subset and try_subset(subset):
                        current = subset
                        chunk_improved = True
                        improved = True
                    else:
                        i += chunk
                if chunk_improved:
                    chunk = max(1, len(current) // 2)
                else:
                    chunk //= 2
        # --- parameter ablation (bounded, identity-guarded) ---
        if config.ablation:
            current = _ablate(current, truncated, try_subset)
    except _BudgetExhausted:
        result.budget_exhausted = True
    result.tape = materialize(current)
    result.evaluations = counter["evals"]
    result.attempts = counter["attempts"]
    result.elapsed_seconds = time.monotonic() - started
    return result


def _ablate(current, truncated, try_subset):
    by_index = {i: s for i, s in enumerate(truncated)}
    for pos in range(len(current)):
        _old, step = current[pos]
        alternatives = []
        if step.get("op") in ("call", "call_repeat") and "t" in step:
            preference = [0, 60, 899, 900, 901]
            src_idx = step.get("of_step")
            if src_idx in by_index:
                src_t = int(by_index[src_idx].get("t", 0))
                preference += [src_t, src_t + 60, src_t + 900]
            rank = {v: i for i, v in enumerate(dict.fromkeys(preference))}
            cur_rank = rank.get(step["t"], len(rank))
            alternatives += [("t", v) for v in preference
                             if v != step["t"] and rank[v] < cur_rank]
        if step.get("op") == "call" and isinstance(step.get("args"), dict) \
                and "amount_usd" in step["args"] \
                and isinstance(step["args"]["amount_usd"], (int, float)):
            preference = [100, 2000, 5000]
            rank = {v: i for i, v in enumerate(preference)}
            cur = step["args"]["amount_usd"]
            cur_rank = rank.get(cur, len(rank))
            alternatives += [("amount_usd", v) for v in preference
                             if v != cur and rank[v] < cur_rank]
        for field_name, value in alternatives:
            trial = copy.deepcopy(step)
            if field_name == "amount_usd":
                trial["args"] = dict(trial["args"]); trial["args"]["amount_usd"] = value
            else:
                trial[field_name] = value
            subset = list(current)
            subset[pos] = (current[pos][0], trial)
            if try_subset(subset):
                current = subset
                break  # one accepted simplification per step is enough
    return current


# ---------------------------------------------------------------------------
# Integration: shrink a real failing run + lokahi1_ token export
# ---------------------------------------------------------------------------

def git_head_and_tracked_dirty():
    try:
        head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, timeout=10)
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "--untracked-files=no"],
            cwd=ROOT, capture_output=True, text=True, timeout=10)
        if head.returncode or dirty.returncode:
            return None, False
        return head.stdout.strip() or None, bool(dirty.stdout.strip())
    except Exception:  # noqa: BLE001 - token minting must not depend on git
        return None, False


def mint_token_for_result(result):
    """lokahi1_ token over a recorded run's spec projection (replay.py)."""
    steps, _vault, vector = gw_replay.spec_tape_from_executed(result.executed_steps)
    commit_sha, tree_dirty = git_head_and_tracked_dirty()
    token = gw_replay.mint_token(
        seed=result.seed, steps=steps, vector=vector,
        manifest_sha256=result.manifest_sha256,
        commit_sha=commit_sha, tree_dirty=tree_dirty)
    return token, gw_replay.decode_token(token), steps, vector


def shrink_failing_tape(tape, *, seed, flavour="framework", make_host=None,
                        budget_seconds=120.0, ablation=True, work_parent=None,
                        mint=True):
    """Shrink a tape that violates an oracle on a fresh in-process host.

    Returns a ShrinkResult whose ``tape`` is minimal under the §4.3
    normalized identity, plus a freshly minted ``lokahi1_`` token for the
    minimal run (``token_error`` records why minting was unavailable).
    ``make_host`` is forwarded to the runner (plant injection in tests).
    """
    def evaluate(candidate):
        res = run_single_tape(candidate, seed=seed, flavour=flavour,
                              make_host=make_host, work_parent=work_parent)
        return identity_from_result(res)

    first = run_single_tape(tape, seed=seed, flavour=flavour,
                            make_host=make_host, work_parent=work_parent)
    target = identity_from_result(first)
    if target is None:
        raise ValueError(
            f"tape does not reproduce an oracle violation "
            f"(status={first.status} error={first.error!r})")
    result = shrink_tape_core(
        tape, evaluate, target_identity=target,
        truncate_after=first.step_index,
        config=ShrinkConfig(budget_seconds=budget_seconds, ablation=ablation))
    result.seed, result.flavour = seed, flavour
    result.invariant = target.invariant
    result.full_outcome_sha256_before = first.outcome_sha256
    minimal = run_single_tape(result.tape, seed=seed, flavour=flavour,
                              make_host=make_host, work_parent=work_parent)
    result.full_outcome_sha256_after = minimal.outcome_sha256
    assert identity_from_result(minimal) == target, (
        "shrunk tape lost its failure identity (internal error)")
    result.token_spec_replayable = not any(
        s.get("op") in ("restart", "kill_restart") for s in result.tape)
    if mint:
        try:
            token, payload, _steps, _vector = mint_token_for_result(minimal)
            result.token, result.token_payload = token, payload
        except Exception as exc:  # noqa: BLE001 - reported, not hidden
            result.token_error = f"{type(exc).__name__}: {exc}"
    return result
