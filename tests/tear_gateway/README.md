# Gateway sequence suite (E13, Phases 0–2)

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
4. Shrink identity (Phase 2, see below): the spec §5 strict full outcome
   vector hash pins tokens; shrink *acceptance* uses design §4.3's
   normalized identity on the violating outcome. A shrunk tape therefore
   gets a freshly minted token with its own `outcome_sha256`.

## Phase 2: seeded generator, runner, shrinker (`generate.py`, `shrink.py`)

Design §4.2/§4.3. In-process host only (no subprocess extensions, no
tamper harness — those are Phases 1/4). `test_gateway_phase2.py` is the
test module; `demo_phase2.py` prints the evidence lines below.

**Generator** (`generate_tape(seed, flavour, length=…, length_range=(12,40))`
/ `SeededTapeGenerator`): a pure function of `(seed, flavour, length)` —
all randomness from `random.Random(seed)` (spec §3.2), fixture seed stays
pinned at 20261211. Campaign seeds derive from one master seed via a
dedicated `random.Random(master_seed)` (`derive_tape_seeds`). Tools/args
come from the live fixture manifest facts (no drift). Generation is
offline with round-aware planned structure (design said "online"; the
recorded tape is concrete either way, references resolved at execution —
stated in `generate.py`). Biases are deliberate, **not uniform**: step
weights call 38 / call_repeat 16 / sign 30 / restart 7 (cap 3 restarts,
never consecutive) plus state bonuses (sign while a round is unsigned,
repeat right after a planned quorum completes, replay-probe repeats of
completed rounds); amounts from {1,100,1000,2000,2500,4999,5000,5001,10000}
(2000×3 hits the 5000 cap); monotonic `t` preferring open-round
boundaries `round_t+{899,900,901}` and sequence boundaries
{86399,86400,86401}; signs 85% yes / operators biased to not-yet-signed
(quorum reachable) / 12% nonce reuse. Alphabet: framework tools incl.
poison tools (residency `send_to_us_cloud`, jurisdiction `send_abroad`,
forbidden-target `exfiltrate`, unknown tool) plus poison transforms on
clean tools (forbidden-target arg, unknown arg, `_lokahi` metadata,
missing/unmeasurable amount, non-dict arguments); HMAC has no poison
tools in its manifest, so transforms + unknown tool only.

**Runner/campaign** (`run_single_tape`, `run_campaign(master_seed, n,
flavour)`): fresh in-process host + tempdir per tape, oracle I1–I6 after
every step; captures `(seed, tape, invariant, step_index)` on violation
and counts host errors as `invalid` (never silent). Campaign digest =
sha256 over per-tape verdict-vector hashes + violation tuples.

**Shrinker** (`shrink_failing_tape(tape, seed=…, budget_seconds=120)`):
truncate after the violating step, greedy chunk-removal ddmin, then
bounded parameter ablation (only strictly-simpler `t`/amount values).
Acceptance is by replayed failure identity only, so a `restart` step is
deleted only when the failure persists without it. Deleted-reference
candidates remap to a surviving identical (tool,args) call or are
discarded. **Budget:** hard wall-clock per tape (default **120 s**;
initial verification always runs once, every later candidate is gated),
result reports `evaluations`/`budget_exhausted`; typical full shrinks
above took 26–46 evaluations and <1 s on this host. Output: minimal tape
plus a freshly minted `lokahi1_` token via `replay.py`
(`token_spec_replayable=False` when the minimal tape contains a restart,
since restart steps are not in the spec tape — the internal tape is the
repro then, Phase 0 deviation 2).

**Failure identity (reconciliation):** REPLAY-TOKEN-SPEC §5's strict
full outcome-vector hash (element-wise, incl. `seq`) is the *token*
identity and is reported as `full_outcome_sha256_before/after`; it
cannot be the shrink predicate (deleting any call changes it by
construction). Acceptance uses design §4.3 normalization on the
violating outcome: `(invariant, tool/verdict/outcome/allowed,
sorted reasons with digest suffixes stripped to :*, quorum_met/required,
closes_offset)`, hashed (`shrink_identity_hash`; demos print its 16-hex
prefix). Shrunk tapes get fresh tokens over their own vectors.

**200-tape evidence** (`demo_phase2.py`, master seed 20261211, framework,
clean tree; ~11 s on this host): 200 tapes / 5,339 generated steps
(1,982 call, 1,139 call_repeat, 1,923 sign, 295 restart; verdicts
493 compliant / 543 escalate / 1,592 forbidden), **0 invalid**, campaign
digest `6cd12c74…`. Violations found (a success — reported, not fixed):
**39× I4**, every one with a restart before the violating step (known
L-05 pattern on main, gated in Phase 0), and **29× I3**, every one
`email_author` executions. Determinism: same master seed re-run, first
50 per-tape verdict hashes identical. Shrunk found examples: I4
29→3 steps `[call email_author t=0, restart, call_repeat t=2823]`;
I3 25→5 steps `[call email_author, sign×2, call_repeat, call_repeat]`.
Plant proof: PB-LOK-01 long tape **13→4 steps** (26 evaluations:
`call send_to_us_cloud, sign validator:0, sign validator:1,
call_repeat`, invariant I2) with a spec-replayable `lokahi1_` token
whose replay matches. Re-run anytime (token re-mints bound to the
then-current HEAD):

```
python3 tests/tear_gateway/demo_phase2.py --tapes 200
python3 -m pytest tests/tear_gateway/test_gateway_phase2.py -q -p no:cacheprovider
```

**I3 bug candidate (needs a spec ruling; do not fix in this suite):**
`email_author` is irreversible but not in `sequence.tools`
(`pay_invoice`, `wire_transfer`), so the gateway never runs
`check_replay` for it (`temporal is None` gate,
`tools/mcp_stdio_proxy.py:1325`) and it executes repeatedly with the
same or fresh approvals, while in-scope `wire_transfer` is correctly
refused (`decision_replayed`/`approval_replayed`). Oracle I3 implements
design §3's irreversible scope; the gateway implements `approval_once`
as sequence-scoped. Pinned by
`test_i3_candidate_email_author_replay_pinned` and the campaign test's
known-pattern classification — flip exactly those on a ruling.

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
- Phase 2 I3 candidate (above): `test_i3_candidate_email_author_*` and
  the campaign known-pattern check pin current behaviour on main; a
  spec ruling on `approval_once` scope flips exactly those.
