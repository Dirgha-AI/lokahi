# Gateway sequence suite (E13, Phases 0–1)

Design: `/root/GATEWAY-SEQUENCE-DESIGN-2026-12-11.md` §6.1 Phases 0–1.
Hosts: in-process driver over `lokahi_ops.decide(now=virtual)` (Phase 0),
a test-only subprocess wrapper with the same tape interface (Phase 1
honesty tier), and the shipped stdio CLI as a smoke host (Phase 1), all
with file-backed ledger + approvals in per-test tempdirs (`hosts.py`).
Oracles I1–I6 are independent of the code under plant (`oracle.py`): I6
re-walks the chain itself, I4 re-derives rounds from the ledger file,
I3/I5 re-derive spent approvals / budget from the ledger file.

## Phase 1 hosts

* **WrapperHost / `host_wrapper.py`** (never shipped — design §1.1(c)):
  line-delimited JSON commands (`call`/`sign`/`restart`/`pending`/
  `ledger_verify`/`quit`) on stdin/stdout. The virtual clock is the
  per-call `now` field, passed to `lokahi_ops.decide`; the design
  specifies no clock-file protocol, and the wrapper deliberately has
  no wall-clock fallback (`call` without a numeric `now` is refused).
  Guards: the file must live at `tests/tear_gateway/host_wrapper.py`
  and `LOKAHI_GWSEQ_TEST_WRAPPER=1` must be set, else exit 2. The tape
  op `restart` is the wrapper-internal rebuild; the Phase 1 op
  `kill_restart` SIGKILLs the child and relaunches it over the same
  files (`last_kill_returncode == -SIGKILL` is asserted in tests).
  Phase 0 tapes port unchanged; oracle checks are the Phase 0 oracle,
  unmodified logic (I4 included). PB-LOK-01 is also catchable on this
  tier: `GWSEQ_PLANT_PB_LOK_01=1` (driver-set, wrapper-env-gated)
  installs the plant copy inside the child process only.
* **ShippedCliHost** (smoke tier only): the shipped
  `mcp_stdio_proxy.main` stdio loop. It cannot do virtual-time tapes —
  its loop calls `DecideRequest.from_rpc(msg)` without `now`, so the
  gateway reads wall time, and there is no wire field for approver
  actions (signing is appending to the `--approvals` file). Smoke tapes
  therefore assert only clock-independent invariants I1 (manifest gate)
  and I6 (chain validity at quiet) via `Oracle.check_i1_only` /
  `check_i6_only` (thin delegations, no forked logic); a non-zero
  virtual offset on this host raises instead of being silently ignored.
  HMAC flavour only: the shipped CLI loads keys as text, so the smoke
  host re-signs a clone of the fixture manifest under fixed ASCII keys.
  A shipped-tree grep gate asserts no wrapper entry point ever lands
  under `tools/`.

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

- `test_restart_expire_*_L05` (in-process) and
  `test_wrapper_*restart_expire_*_L05_semantics` (wrapper, internal +
  kill_restart): all skip-gated until `fix/l05-approval-persistence`
  merges (gate = presence of `_rebuild_pending_windows`, imported from
  the Phase 0 module); replay red on main with
  `GWSEQ_FORCE_L05_TAPES=1` (I4: fresh-window closes ≠ ledger-derived
  closes). Never silent xfail (design §6).
- `test_characterization_SPEC_DECISION_PENDING_*`: pins current
  complete-quorum-at/after-closes ALLOWS behaviour
  (`lokahi_consent.py:434-447`); a Salik spec ruling flips exactly these.
- PB-LOK-01 plant lives only as a monkeypatched copy inside the Phase 0
  test module and an env-gated copy inside the test-only wrapper
  process; no shipped source is modified (planted-bug harness rules §3.1).
