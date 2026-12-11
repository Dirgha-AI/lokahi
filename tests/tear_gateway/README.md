# Gateway sequence suite (E13, Phase 0)

Design: `/root/GATEWAY-SEQUENCE-DESIGN-2026-12-11.md` §6.1 Phase 0.
Host: in-process driver over `lokahi_ops.decide(now=virtual)` with
file-backed ledger + approvals in per-test tempdirs (`hosts.py`). Oracles
I1–I6 are independent of the code under plant (`oracle.py`): I6 re-walks the
chain itself, I4 re-derives rounds from the ledger file, I3/I5 re-derive
spent approvals / budget from the ledger file.

## Tape/token reconciliation (design §5 vs REPLAY-TOKEN-SPEC v0)

The design's provisional `lokahi-tape/0` / `lokahi-tape1_<seed>_<hash16>`
format is **superseded** by the replay spec where compatible:

| Aspect | Adopted (spec) |
|---|---|
| Token | `lokahi1_` + base32-nopad(payload ‖ sha256(payload)[:4]), payload = canonical RFC 8785 bytes, canon=2, schema=1, base_ts=1800000000, fields seed/tape_sha256/commit_sha/tree_dirty/manifest_sha256/outcome_sha256 |
| Spec tape step | seq/kind/tool/args_digest/actor/ts_offset; approve adds decision/action_digest/nonce/nonce_digest/expires_offset; JSONL canonical |
| args_digest | sha256(canonical_jcs({"args":…,"tool":…})) |
| Failure identity | outcome vector (per call: seq, tool, verdict, reasons, quorum_met, quorum_required, outcome); sha256 is the identity |
| Nonces/keys | sha256(`lokahi1:{seed}:{seq}:{actor}`)[:24]; signer keys sha256(`lokahi-replay-v0:{seed}:{name}`) |

Deviations (Phase 0, gateway host):

1. **Internal tapes are synthetic-vault tapes** (`tapes.py`: op/tool/args/t,
   sign, restart) because the digest-only spec tape cannot execute without
   its vault and has no restart op. `replay.spec_tape_from_executed` projects
   a recorded run to the spec tape + synthetic vault embedded in the test.
2. **Restart steps are not in the spec tape hash.** Restart tapes therefore
   reproduce via the internal tape (fresh host over same files), not via a
   `lokahi1_` token alone, in Phase 0. A spec extension (kind=restart) is a
   v1 candidate requiring a spec schema bump.
3. Internal sign steps default to `nonce_tag` nonces; projection records the
   actual executed nonce (digest-verified). The token round-trip test uses
   the §3.2 seed-derived nonces explicitly.
4. No shrinker yet (design Phase 2): outcome-vector identity is defined
   (spec §5) but minimization is not implemented in Phase 0.

## Known gates

- `test_restart_expire_*_L05`: skip-gated until `fix/l05-approval-persistence`
  merges (gate = presence of `_rebuild_pending_windows`); replay red on main
  with `GWSEQ_FORCE_L05_TAPES=1`. Never silent xfail (design §6).
- `test_characterization_SPEC_DECISION_PENDING_*`: pins current
  complete-quorum-at/after-closes ALLOWS behaviour
  (`lokahi_consent.py:434-447`); a Salik spec ruling flips exactly these.
- PB-LOK-01 plant lives only as a monkeypatched copy inside the test module;
  no shipped source is modified (planted-bug harness rules §3.1).
