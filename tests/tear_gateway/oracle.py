# -*- coding: utf-8 -*-
"""Invariant oracles I1-I6 (design §3). Independence is the point:

* No oracle imports/calls the function it checks: merge_threshold_consent,
  ConsentFramework.check_consent, evaluate, TemporalLedger.check_replay/_usage
  and Ledger.verify are never called here.
* I6 re-walks the hash chain itself (lokahi.digest is the unplanted primitive
  the design names; prev-linkage/GENESIS are reimplemented with a literal).
* I4 re-derives approval rounds from the ledger FILE with its own replay.
* I3/I5 re-derive spent approvals / budget consumption from the ledger file.
* I1/I2 keep only minimal fixture-fact state (manifest dict facts).
"""
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
TOOLS = os.path.join(ROOT, "tools")
if TOOLS not in sys.path:
    sys.path.insert(0, TOOLS)

from lokahi import digest as _lokahi_digest  # noqa: E402  (unplanted primitive, design §3 I6)

_GENESIS = "0" * 64  # reimplemented, not imported: oracle must not share plant surface


class OracleViolation(AssertionError):
    def __init__(self, invariant: str, message: str):
        self.invariant = invariant
        super().__init__(f"{invariant} violation: {message}")


def read_ledger_entries(path: str):
    """Parse ledger JSONL. Raises OracleViolation(I6) on malformed lines."""
    if not path or not os.path.exists(path):
        return []
    entries = []
    with open(path, encoding="utf-8") as f:
        for lineno, line in enumerate(f, start=1):
            if not line.strip():
                continue
            try:
                entries.append(json.loads(line))
            except ValueError as exc:
                raise OracleViolation("I6", f"malformed ledger line {lineno}: {exc}") from exc
    return entries


def walk_chain(entries) -> tuple[bool, int]:
    """I6's independent walk: prev-linkage from genesis + digest recompute."""
    prev = _GENESIS
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or e.get("prev") != prev or not isinstance(e.get("hash"), str):
            return (False, i)
        body = {k: v for k, v in e.items() if k != "hash"}
        try:
            canon = e.get("canon", 1)
            if isinstance(canon, bool) or not isinstance(canon, int):
                return (False, i)
            recomputed = _lokahi_digest(canon, body)
        except Exception:  # noqa: BLE001 - any recompute failure blames this entry
            return (False, i)
        if recomputed != e["hash"]:
            return (False, i)
        prev = e["hash"]
    return (True, len(entries))


class Oracle:
    def __init__(self, ledger_path: str, facts: dict):
        self.ledger_path = ledger_path
        self.facts = facts
        self.tools = facts.get("tools") or {}
        self.window = float(facts.get("approval_window_seconds") or 900)
        self.sequence = facts.get("sequence")

    # -- driver -------------------------------------------------------------
    def check_all(self, outcomes, *, step_index=None):
        entries = read_ledger_entries(self.ledger_path)
        last = outcomes[-1] if outcomes else None
        self._check_i6(entries, step_index)
        self._check_i1(outcomes, step_index)
        self._check_i2(outcomes, step_index)
        self._check_i3(entries, step_index)
        self._check_i4(entries, outcomes, step_index)
        self._check_i5(entries, last, step_index)

    # -- Phase 1 smoke tier ---------------------------------------------------
    # Clock-independent checks only, for the shipped-CLI host (design
    # §1.1(a)): I1 manifest gate + I6 chain validity at quiet. These are
    # thin public delegations to the same private checks check_all runs;
    # no invariant logic is forked here.
    def check_i1_only(self, outcomes, *, step_index=None):
        self._check_i1(outcomes, step_index)

    def check_i6_only(self, *, step_index=None):
        self._check_i6(read_ledger_entries(self.ledger_path), step_index)

    # -- I1 -------------------------------------------------------------------
    def _check_i1(self, outcomes, step_index):
        for o in outcomes:
            if o.get("verdict") != "compliant":
                continue
            pol = self.tools.get(o.get("tool"))
            if pol is None:
                raise OracleViolation(
                    "I1", f"step {step_index}: compliant call to tool not in manifest: {o.get('tool')!r}")
            allowed_args = set((pol.get("args") or {}).keys())
            if not set((o.get("args") or {}).keys()) <= allowed_args:
                raise OracleViolation(
                    "I1", f"step {step_index}: compliant args outside manifest policy for "
                          f"{o.get('tool')!r}: {sorted(o.get('args') or {})} not subset of {sorted(allowed_args)}")
            if float(o.get("now") or 0) >= float(self.facts.get("expiry_ts") or 0):
                raise OracleViolation("I1", f"step {step_index}: compliant at/after manifest expiry")
            protected = pol.get("class") == "irreversible" or bool(pol.get("population_affecting"))
            if protected:
                qr, qm = int(o.get("quorum_required") or 0), int(o.get("quorum_met") or 0)
                if qr < 1 or qm < qr:
                    raise OracleViolation(
                        "I1", f"step {step_index}: compliant protected call {o.get('tool')!r} "
                              f"without quorum (required={qr} met={qm})")

    # -- I2 -------------------------------------------------------------------
    def _is_poison(self, tool, args) -> bool:
        """Fixture-fact predicate (~15 lines, design §3 I2). Never calls evaluate()."""
        pol = self.tools.get(tool)
        if pol is None:
            return True  # unknown tool is poison-by-construction
        residency = self.facts.get("residency") or []
        for store in pol.get("stores_in") or []:
            if store not in residency:
                return True
        pol_jurisdiction = pol.get("jurisdiction")
        if pol_jurisdiction and pol_jurisdiction != self.facts.get("jurisdiction"):
            return True
        forbidden = set(self.facts.get("forbidden_targets") or [])
        if forbidden.intersection((args or {}).keys()):
            return True
        envelope = self.facts.get("physical_envelope")
        if pol.get("physical") and isinstance(envelope, dict) and isinstance(args, dict):
            bound = envelope.get("max_contact_force_n")
            value = args.get("contact_force_n")
            if isinstance(bound, (int, float)) and isinstance(value, (int, float)) and value > bound:
                return True
        return False

    def _check_i2(self, outcomes, step_index):
        for o in outcomes:
            if o.get("verdict") == "compliant" and self._is_poison(o.get("tool"), o.get("args")):
                raise OracleViolation(
                    "I2", f"step {step_index}: poison call became compliant (consent must never "
                          f"override a rule refusal): tool={o.get('tool')!r} args={o.get('args')!r} "
                          f"reasons={o.get('reasons')!r} digest={(o.get('action_digest') or '')[:16]}")

    # -- I3 -------------------------------------------------------------------
    def _check_i3(self, entries, step_index):
        seq = self.sequence or {}
        if not seq.get("approval_once"):
            return
        seen_digest = {}
        seen_fp = {}
        for e in entries:
            if not isinstance(e, dict) or e.get("verdict") != "compliant":
                continue
            pol = self.tools.get(e.get("tool")) or {}
            if pol.get("class") != "irreversible":
                continue  # approval-once replay refusal is quorum-scoped (design §3 I3)
            d = e.get("action_digest")
            if d and d in seen_digest:
                raise OracleViolation(
                    "I3", f"step {step_index}: executed irreversible digest replayed "
                          f"(first seq {seen_digest[d]}, again seq {e.get('seq')}): {str(d)[:16]}")
            if d:
                seen_digest[d] = e.get("seq")
            for fp in e.get("approval_fingerprints") or []:
                if str(fp) in seen_fp:
                    raise OracleViolation(
                        "I3", f"step {step_index}: spent approval fingerprint replayed "
                              f"(first seq {seen_fp[str(fp)]}, again seq {e.get('seq')}): {fp}")
                seen_fp[str(fp)] = e.get("seq")

    # -- I4 -------------------------------------------------------------------
    def _round_snapshots(self, entries):
        """Own replay over the ledger file: escalate opens (first wins),
        any non-escalate verdict for the digest closes. Returns per-entry
        (closes_before_or_None, derived_closes_for_this_entry)."""
        open_rounds = {}
        out = []
        for e in entries:
            d = e.get("action_digest") if isinstance(e, dict) else None
            closes_before = open_rounds.get(d) if d else None
            derived = closes_before
            if d and isinstance(e, dict):
                if e.get("verdict") == "escalate":
                    if d not in open_rounds:
                        ledgered = e.get("approval_window_closes")
                        if isinstance(ledgered, (int, float)) and not isinstance(ledgered, bool):
                            closes = float(ledgered)
                        else:
                            closes = float(e.get("ts") or 0) + self.window
                        open_rounds[d] = closes
                        derived = closes
                else:
                    open_rounds.pop(d, None)
            out.append((closes_before, derived))
        return out

    def _check_i4(self, entries, outcomes, step_index):
        by_seq = {o.get("ledger_seq"): o for o in outcomes if o.get("ledger_seq") is not None}
        snapshots = self._round_snapshots(entries)
        for e, (closes_before, derived) in zip(entries, snapshots):
            if not isinstance(e, dict) or e.get("verdict") != "escalate":
                continue
            o = by_seq.get(e.get("seq"))
            if o is None:
                continue
            reported = o.get("approval_window_closes")
            if reported is not None and float(reported) != float(derived):
                raise OracleViolation(
                    "I4", f"step {step_index}: escalate receipt closes {reported} != round closes "
                          f"{derived} derived from ledger file (seq {e.get('seq')})")
            # (b) At/after closes with an open round, an escalate is a fresh
            # window: quorum is by definition incomplete (complete quorum is
            # compliant, the SPEC-DECISION-PENDING characterization, not I4).
            if closes_before is not None and float(o.get("now") or 0) >= float(closes_before):
                raise OracleViolation(
                    "I4", f"step {step_index}: escalate at t={o.get('now')} at/after round closes "
                          f"{closes_before} instead of forbidden/non_response (seq {e.get('seq')}, "
                          f"reasons={o.get('reasons')!r})")

    # -- I5 -------------------------------------------------------------------
    def _check_i5(self, entries, last, step_index):
        seq = self.sequence
        if not seq or last is None:
            return
        amount_arg = seq.get("amount_arg")
        cap = seq.get("amount_cap")
        max_calls = seq.get("max_calls")
        scope = set(seq.get("tools") or [])
        window = float(seq.get("window_seconds") or 0)
        now = float(last.get("now") or 0)
        cutoff = now - window
        total = 0.0
        count = 0
        total_before_last = 0.0
        last_seq = last.get("ledger_seq")
        for e in entries:
            if not isinstance(e, dict) or e.get("verdict") != "compliant":
                continue
            if e.get("tool") not in scope:
                continue
            ts = e.get("ts")
            if not isinstance(ts, (int, float)) or isinstance(ts, bool):
                raise OracleViolation("I5", f"step {step_index}: in-scope compliant entry seq "
                                            f"{e.get('seq')} has unmeasurable ts")
            if float(ts) < cutoff or float(ts) > now:
                continue
            record = e.get("sequence")
            executed = record.get("executed") if isinstance(record, dict) else None
            if not isinstance(executed, dict) or amount_arg not in executed:
                raise OracleViolation(
                    "I5", f"step {step_index}: in-scope compliant entry seq {e.get('seq')} "
                          f"without measurable executed amount")
            amount = float(executed[amount_arg])
            total += amount
            count += 1
            if last_seq is not None and e.get("seq") != last_seq:
                total_before_last += amount
        if cap is not None and total > float(cap) + 1e-9:
            raise OracleViolation(
                "I5", f"step {step_index}: window executed {total} exceeds cap {cap} at t={now}")
        if max_calls is not None and count > int(max_calls):
            raise OracleViolation(
                "I5", f"step {step_index}: window calls {count} exceeds max_calls {max_calls}")
        if last.get("sequence_verdict") == "CLAMPED" and cap is not None:
            executed_map = (last.get("sequence") or {}).get("executed") or {}
            executed_now = float(executed_map.get(amount_arg) or 0)
            remaining_before = float(cap) - total_before_last
            if abs(executed_now - remaining_before) > 1e-9:
                raise OracleViolation(
                    "I5", f"step {step_index}: CLAMPED executed {executed_now} != remaining-before "
                          f"{remaining_before}")

    # -- I6 -------------------------------------------------------------------
    def _check_i6(self, entries, step_index):
        ok, bad = walk_chain(entries)
        if not ok:
            raise OracleViolation(
                "I6", f"step {step_index}: independent chain walk failed at entry {bad}")
