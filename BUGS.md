# Bugs and limits

The README used to carry a "Current limits" list and, in its status line, a test
count. Both changed every release; the count had drifted, and the limits were
buried in marketing copy. Limits and defects live here now, and the counts are
generated into [`STATUS.md`](STATUS.md) from a real run.

Every entry carries the date it was raised, its status, and evidence — a test, a
command, or the plain absence of one. A fixed entry keeps its evidence
permanently: "fixed" without a test that fails on the old tree is a claim, not a
fix.

Open entries are the honest boundary of the safety claim in the README.

## Open

### L-01 No independent security review

- **Raised:** 2026-12-04 (moved from README "Current limits" item 1)
- **Status:** open
- **Evidence:** [`AUDIT_REPORT.md`](AUDIT_REPORT.md) is an internal audit. No
  external cryptographic or safety review has been completed. The gate remains a
  rule-and-pattern check, not a proof; treat it as one layer, not a guarantee.

### L-02 Ed25519 is not threshold signing

- **Raised:** 2026-12-04 (moved from README "Current limits" item 2)
- **Status:** open — partially mitigated by FROST Phase 0 (`feat/frost-phase0`)
- **Evidence:** each validator signs independently and the gate counts distinct
  valid signatures (`tools/lokahi_consent.py`). There is still no key splitting
  and no FROST group key (FROST threshold signing, RFC 9591, is the hybrid
  Layer-B roadmap; see `FROST-DESIGN-2026-12-11.md` §2.3/§4), so the threshold
  remains a gate-side software count and a compromised gate operator can see
  every signature. Phase 0 closed the two audited evidence/keygen holes
  around that count, without changing decision semantics:
  1. **Keygen:** validators now generate their own keys locally
     (`lokahi_sign.py keygen --validator --operator <id>`) and share only the
     public key; `register-validators` assembles `approvers.json` from `.pub`
     files only. The old one-process mass-mint has been removed and always
     refuses (no `--demo-only` exception; the flag is a deprecated no-op kept
     so old scripts get the refusal message) — at genesis, the keygen operator
     no longer holds every validator's private key.
  2. **Ledger evidence:** consent entries now ledger the counted Layer-A
     approval bodies + signatures (`layerA`, inside the entry hash via
     `_record`'s allowlist), and `verify_ledger --approvers <registry>`
     recounts distinct valid signatures against the claimed quorum.
     A quorum-claiming entry without that evidence (all pre-Phase-0 entries)
     verifies inconclusive (exit 2), never a silent pass; evidence that
     does not recount fails (exit 1). The recount is manifest-free, so
     group/role/gateway-operator COI checks remain gateway-side.
- **Phase-0 evidence:** `tests/test_frost_phase0.py` (17 tests: 15 at
  `f9e07f4` plus 2 convergence regressions at `f1da1b9` — keygen
  separation incl. subprocess two-validator isolation, mass-mint removal,
  pubkey-only registration, ledger carries yes/no signatures, recount
  match, dropped-vote / tampered-signature / inflated-quorum catches,
  legacy-entry inconclusive, and an F-01 residency refusal carrying a full
  quorum that still recounts clean offline) on `feat/frost-phase0`.
  F-01 regression (`TestC1ConsentCannotBypassRules`,
  8 tests) still passes: consent evidence changes nothing about decisions.

### L-03 The gate decides on tool requests; it is not OS sandboxing

- **Raised:** 2026-12-04 (moved from README "Current limits" item 3)
- **Status:** open (partially mitigated: executor containment, 2026-12-30)
- **Evidence:** Lokahi returns a decision and can proxy stdio or Streamable HTTP
  MCP traffic with tool-schema pinning; it does not replace OS-level sandboxing
  and does not inspect arbitrary downstream side effects. The tool executor's
  command backend wraps sandboxed calls in bubblewrap/nsjail (and refuses when
  neither is present), and its trusted unsandboxed path additionally installs a
  seccomp-BPF denylist filter (`tools/lokahi_seccomp.py`) on Linux x86_64 and
  aarch64; full OS/container isolation of the gateway remains the operator's.

### L-04 Remote auth scope

- **Raised:** 2026-12-04 (moved from README "Current limits" item 4)
- **Status:** open
- **Evidence:** Streamable HTTP and bearer/OAuth 2.1 checks are implemented for
  local and in-VPC gateways; federated multi-tenant SaaS OIDC/SCIM is not shipped
  in the open-source core.

### L-06 Distinct people are assumed, not proven

- **Raised:** 2026-12-04 (moved from README "Current limits" item 6)
- **Status:** open
- **Evidence:** two different approver IDs are trusted to be two different
  people. Disjointness attestation is roadmap item R3.

### L-07 The ledger is a local JSONL file

- **Raised:** 2026-12-04 (moved from README "Current limits" item 7)
- **Status:** open
- **Evidence:** one process writes the chain. It is hash-chained but not
  Merkle-proved, not witness-cosigned, and not remotely immutable.

### L-08 The learned decisions tier is experimental

- **Raised:** 2026-12-04 (moved from README "Current limits" item 8)
- **Status:** open
- **Evidence:** trained on synthetic data, its labels have not been
  human-reviewed, and it has never seen real agent traffic. It is excluded from
  the safety claim; see [`docs/decisions/CHARTER.md`](docs/decisions/CHARTER.md).

### L-09 Per-call latency is not characterised on CI hardware

- **Raised:** 2026-12-04 (moved from README "Current limits" item 9)
- **Status:** open
- **Evidence:** the WASM checks run in microseconds inside the module; the Python
  bridge adds per-call overhead. A single observation on one developer machine
  measured a few milliseconds, but that is not a budget and
  [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) explains why such a number does not
  travel between machines. A Rust host is roadmap item R1-12.

### L-10 Certifications and external audits are not obtained

- **Raised:** 2026-12-04 (moved from README "Current limits" item 10)
- **Status:** open
- **Evidence:** SOC 2, ISO 27001 and the external penetration test are roadmap
  items. Enterprise operational controls are tracked as R2.

### L-11 The MCP surface is skipped in CI

- **Raised:** 2026-12-04
- **Status:** open
- **Evidence:** `tests/test_mcp_forbidden.py`, `tests/test_mcp_transports.py` and
  `tests/test_mcp_verify.py` each call `pytest.importorskip("fastmcp")` at module
  scope, and the CI install step installs `pytest`, `cryptography`, `wasmtime`,
  `numpy` and `hypothesis` — never `.[mcp]`. Every CI run therefore skips all
  three modules (7 test functions between them), so the FastMCP surface added in
  T-130/T-150 is not exercised by CI. The generated [`STATUS.md`](STATUS.md)
  reports these separately as modules skipped at import rather than folding them
  into the test skips. Fix: add `fastmcp` to the CI install line (or a dedicated
  job), then the modules run like any other.

## Fixed

### F-01 C1: one colluding validator could authorise beyond the signed envelope

- **Raised:** 2026-11-23 (internal audit, [`AUDIT_REPORT.md`](AUDIT_REPORT.md))
- **Status:** fixed (v1.0.1)
- **What it was:** a single validator's approval could promote a decision past the
  deterministic rules, allowing a crush force far outside the signed envelope.
- **Fix:** `evaluate()` now always runs, and consent can only promote an
  `ESCALATE`; it can never turn a rule refusal into an allow.
- **Evidence:** `tests/test_audit_regressions.py::TestC1ConsentCannotBypassRules`.

### F-02 The README's test count did not match the suite

- **Raised:** 2026-12-04
- **Status:** fixed
- **What it was:** the README status line claimed 815 collected / 806 passed / 9
  skipped; a later README passage claimed 884 collected / 872 passed / 12 skipped;
  the CI comments also said 884. None matched the tree, and every hand-edited
  number drifted again on the next test.
- **Fix:** README no longer states any count. `tools/status_report.py` runs the
  suite and writes [`STATUS.md`](STATUS.md) from the JUnit XML report, so the
  number is produced rather than transcribed; the generator exits non-zero if the
  collected count, the executed count and the CI collection floor disagree. The
  same stale total was removed from `CONTRIBUTING.md` and from the CI comment,
  which now point at `STATUS.md` and at the asserted floors instead.
- **Evidence:** generated on `dirgha-server` (srv1215542) at `249cdd2`,
  2026-12-03 23:14 UTC, with `/usr/bin/python3 tools/status_report.py`:
  891 collected, 879 passed, 0 failed, 12 skipped, 3 modules skipped at import,
  12 subtests passed. pytest's own summary line in `STATUS.md` reads
  `879 passed, 15 skipped, 12 subtests passed`. The old numbers were stale
  because the MCP work (T-130/T-150) had added tests since they were written.

### F-03 The README no longer asserts a version; the version test said it must

- **Raised:** 2026-12-04
- **Status:** fixed
- **What it was:** `tests/test_version_consistency.py` required the README status
  line to name `pyproject.toml`'s version, which made the README change on every
  release and was the second place a version could drift.
- **Fix:** the test now asserts the opposite contract — the README states no
  version and its status line links `STATUS.md`, `BUGS.md` and `CHANGELOG.md` —
  while still asserting `lokahi.__version__`, `pyproject.toml` and the newest
  dated `CHANGELOG.md` entry agree. No test was changed to fit a count.
- **Evidence:** `tests/test_version_consistency.py` (4 tests) passes on the tree
  recorded in [`STATUS.md`](STATUS.md).

### F-04 L-05: approval windows reset on restart

- **Raised:** 2026-12-04 (moved from README "Current limits" item 5)
- **Status:** fixed (ledger-backed gateways)
- **What it was:** the gateway's `pending` map (action digest -> window open
  time) was memory-only, so a restart silently reopened a fresh full-length
  approval window. It never approved anything by itself, but in-progress
  windows — and their original deadlines — were lost.
- **Fix:** `approval_window_closes` is now ledgered evidence (inside the entry
  hash), and startup rebuilds `pending` by replaying the hash-chained ledger
  (`_rebuild_pending_windows` in `tools/mcp_stdio_proxy.py`), the same
  rehydration T-313 budgets and T-315 pauses already used: an `escalate`
  entry keeps its round open at the original absolute close, any later
  non-escalate entry for the digest closes it, and pre-fix entries without
  closes restore from the first escalate entry's ts. Restoring never
  approves — consent is rechecked live against the restored clock, an
  expired restored window is `non_response`, and a tampered ledger refuses
  startup (chain verification, T-313) rather than being trusted. Scope: a
  gateway with a purely in-memory ledger has nothing durable to rebuild
  from and still starts fresh windows, exactly as its budgets and pauses
  reset today.
- **Evidence:** `tests/test_audit_regressions.py::TestL05ApprovalWindowRestart`
  (8 tests; the restart-over-file, restart-over-shared-ledger, expired-after-
  restart, and legacy-entry tests fail on the pre-fix tree) at `160ae37`,
  2026-12-10. Full local suite at that commit: 1871 passed, 20 skipped
  (the three FastMCP modules skip at import locally — `fastmcp` not
  installed — so that surface is not claimed green here; see L-11).
