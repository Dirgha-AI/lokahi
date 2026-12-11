# -*- coding: utf-8 -*-
"""Phase 2 demo evidence runner (not a pytest module).

Prints, in order:
1. CAMPAIGN  — seeded in-process campaign (default 200 tapes, framework)
   with oracle checks after every step; violations are REPORTED (shrunk
   below), never fixed here.
2. DETERMINISM — same master seed re-run; per-tape verdict-vector hashes
   and campaign digest must compare equal.
3. PLANT_SHRINK — PB-LOK-01 plant (test-only copy from
   test_gateway_sequences, installed in this process only): long
   Phase-0-style tape shrunk to minimal, token minted + spec-replayed.
4. FOUND_SHRINK — first violation of each invariant class the campaign
   found on the clean tree, shrunk (bug candidates, reported verbatim).

Usage: python3 tests/tear_gateway/demo_phase2.py [--tapes 200]
       [--seed 20261211] [--flavour framework] [--shrink-budget 120]
"""
import argparse
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
for _p in (os.path.join(ROOT, "tools"), os.path.dirname(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def _campaign(args):
    from tear_gateway.generate import run_campaign
    report = run_campaign(args.seed, args.tapes, args.flavour)
    by_invariant = {}
    for v in report.violations:
        by_invariant.setdefault(v.invariant, []).append(
            {"seed": v.seed, "step_index": v.step_index,
             "message": v.message, "outcome_sha256": v.outcome_sha256})
    print("CAMPAIGN " + json.dumps({
        "master_seed": args.seed, "flavour": args.flavour,
        "tapes_run": report.tapes_run, "total_steps_generated": report.total_steps,
        "violations_by_invariant": {k: len(v) for k, v in by_invariant.items()},
        "violations": by_invariant,
        "invalid_count": len(report.invalid), "invalid": report.invalid[:5],
        "verdict_histogram": report.verdict_histogram,
        "op_histogram": report.op_histogram,
        "tool_histogram": report.tool_histogram,
        "campaign_digest": report.campaign_digest,
        "elapsed_seconds": round(report.elapsed_seconds, 1),
    }, sort_keys=True))
    return report


def _determinism(args, report):
    from tear_gateway.generate import run_campaign
    again = run_campaign(args.seed, args.determinism_tapes, args.flavour)
    prefix_ok = again.per_tape_hashes == report.per_tape_hashes[:args.determinism_tapes]
    viol_ok = ([(v.seed, v.invariant, v.step_index) for v in again.violations]
               == [(v.seed, v.invariant, v.step_index)
                   for v in report.violations[:len(again.violations)]])
    print("DETERMINISM " + json.dumps({
        "master_seed": args.seed, "tapes_compared": args.determinism_tapes,
        "per_tape_verdict_hashes_identical": prefix_ok,
        "violations_identical": viol_ok,
        "first_campaign_digest_prefix": report.campaign_digest[:16],
        "rerun_digest_prefix": again.campaign_digest[:16],
        "note": "digests differ when tape counts differ; per-tape hashes are the comparison",
    }, sort_keys=True))
    return prefix_ok and viol_ok


def _plant_shrink(args):
    import mcp_stdio_proxy
    from tear_gateway import replay as gw_replay
    from tear_gateway.fixture import Fixture
    from tear_gateway.generate import pb_lok_01_long_tape, run_single_tape
    from tear_gateway.shrink import shrink_failing_tape
    from tear_gateway.test_gateway_sequences import _pb_lok_01_planted_merge

    tape = pb_lok_01_long_tape()
    original_fn = mcp_stdio_proxy.merge_threshold_consent
    mcp_stdio_proxy.merge_threshold_consent = _pb_lok_01_planted_merge
    try:
        result = shrink_failing_tape(tape, seed=99, flavour="framework",
                                     budget_seconds=args.shrink_budget)
        minimal = run_single_tape(result.tape, seed=99, flavour="framework")
        steps, vault, vector = gw_replay.spec_tape_from_executed(minimal.executed_steps)
        payload = gw_replay.decode_token(result.token)
        # Outcome reproduction is enforced inside replay_spec_tape via
        # outcome_sha256; commit pinning is asserted via payload fields
        # (a dirty-tree token is commit-unreplayable by spec §3.5).
        import shutil, tempfile
        replay_root = tempfile.mkdtemp(prefix="gwseq2-plant-replay-")
        try:
            replayed = gw_replay.replay_spec_tape(
                result.token, steps, vault, fixture=Fixture("framework"),
                workdir=os.path.join(replay_root, "tape"))
        finally:
            shutil.rmtree(replay_root, ignore_errors=True)
        print("PLANT_SHRINK " + json.dumps({
            "plant": "PB-LOK-01 (test-only copy, this process only)",
            "seed": 99, "invariant": result.invariant,
            "before_steps": len(tape), "after_steps": len(result.tape),
            "evaluations": result.evaluations,
            "elapsed_seconds": round(result.elapsed_seconds, 1),
            "budget_exhausted": result.budget_exhausted,
            "minimal_tape": result.tape,
            "token": result.token,
            "token_outcome_sha256_prefix": payload["outcome_sha256"][:16],
            "full_outcome_sha256_before_prefix":
                (result.full_outcome_sha256_before or "")[:16],
            "full_outcome_sha256_after_prefix":
                (result.full_outcome_sha256_after or "")[:16],
            "token_spec_replay_matches": replayed == vector,
        }, sort_keys=True))
    finally:
        mcp_stdio_proxy.merge_threshold_consent = original_fn


def _found_shrinks(args, report):
    from tear_gateway.shrink import shrink_failing_tape
    seen = set()
    for capture in report.violations:
        if capture.invariant in seen:
            continue
        seen.add(capture.invariant)
        result = shrink_failing_tape(
            capture.tape, seed=capture.seed, flavour=args.flavour,
            budget_seconds=args.shrink_budget)
        print("FOUND_SHRINK " + json.dumps({
            "invariant": capture.invariant, "seed": capture.seed,
            "original_step_index": capture.step_index,
            "message": capture.message,
            "before_steps": len(capture.tape), "after_steps": len(result.tape),
            "evaluations": result.evaluations,
            "budget_exhausted": result.budget_exhausted,
            "minimal_tape": result.tape,
            "shrink_identity_hash_prefix": result.identity.identity_hash[:16],
            "token": result.token, "token_error": result.token_error,
            "token_spec_replayable": result.token_spec_replayable,
        }, sort_keys=True))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tapes", type=int, default=200)
    parser.add_argument("--determinism-tapes", type=int, default=50)
    parser.add_argument("--seed", type=int, default=20261211)
    parser.add_argument("--flavour", default="framework")
    parser.add_argument("--shrink-budget", type=float, default=120.0)
    parser.add_argument("--skip-determinism", action="store_true")
    parser.add_argument("--skip-plant", action="store_true")
    parser.add_argument("--skip-found", action="store_true")
    args = parser.parse_args(argv)
    report = _campaign(args)
    if not args.skip_determinism:
        _determinism(args, report)
    if not args.skip_plant:
        _plant_shrink(args)
    if not args.skip_found and report.violations:
        _found_shrinks(args, report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
