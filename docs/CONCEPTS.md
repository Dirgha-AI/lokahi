# Concepts — the mental model in ten minutes

Lokahi answers one question, repeatedly, for one action at a time:

> **May this agent take this specific action, now, with authority from the
> people the rules name?**

Everything else in the system exists to make that answer deterministic,
auditable, and safe when it cannot be given.

---

## 1. The manifest is the community's law

A signed JSON document. It states:

| Field | Meaning |
|---|---|
| `node` | the thing being protected (a desk, a utility, a robot) |
| `informational` | data features the agent may read |
| `forbidden_targets` | features it must never read or optimise for |
| `jurisdiction` | whose rules apply to actions here |
| `residency` | where derived data may be stored |
| `exceptions` | emergency rate cap and window |
| `expires` | when the manifest stops being valid |
| `steward` | the body that survives staff turnover |
| `tools` | per-tool policy: class, arguments, storage, physical flag |
| `consent_threshold` | `{m, n}` — how many distinct people must sign |
| `approval_window_seconds` | how long a consent round stays open |
| `physical_envelope` | force, torque, velocity, workspace bounds |
| `sequence` | signed sliding-window amount/call budget; `ALLOW` / `CLAMPED` / `FORBIDDEN` across decisions |

It is signed with HMAC-SHA256 (legacy) or Ed25519. An unsigned, unverifiable, or
expired manifest refuses everything. That is Rule 1–3 and it is not negotiable.

**Why a manifest and not a prompt?** A prompt is a request. A signed manifest is
an artefact the gate can check, an auditor can read, and a court can rely on.

---

## 2. The layers, and why the order matters

```
fail-secure gate ──────────────────► refuse everything while locked
        │
        ▼
tool ACL ──────────────────────────► may this consumer reach this tool?
        │
        ▼
tool pinning ──────────────────────► did the tool or policy change after review?
        │
        ▼
Layer 1: WASM pre-flight ──────────► blocklists, schema, rate limit, arniko
        │
        ▼
manifest rules (1–3) ──────────────► signed, verifiable, unexpired
        │
        ▼
sequence dimension ────────────────► sliding-window amount/call cap; may clamp
        │
        ▼
15-rule engine ────────────────────► targets, features, residency, conflicts
        │
        ▼
threshold consent ─────────────────► m-of-n signatures, silence = refusal
        │
        ▼
merge + ledger + evidence ─────────► stricter wins; everything recorded
```

Each layer fails closed. Nothing downstream can rescue a refusal upstream.

**The merge rule (learned the hard way).** Consent never relaxes a safety
refusal. It may only resolve a verdict that exists *because the quorum was not
met*. The audit found the opposite behaviour in an early build: a single
validator could approve a 999 N crush force outside a 6.1 N envelope. That is now
a property test.

---

## 3. Consent: what "disjoint" actually means

A quorum counts **distinct operators**, not agents. One operator running twelve
agents is one vote.

- Each validator holds their own Ed25519 key. The gate holds only public keys.
- An approval is bound to the exact action digest: tool name plus argument
  values. Approving `meter_id=M-105` does not approve `meter_id=M-108`.
- Approval carries an expiry and a nonce; replays and duplicates do not count.
- Two dissenters freeze the action regardless of how many say yes.
- A closed window with fewer than `m` signatures is a refusal (`non_response`).
- The agent cannot approve itself; the operator running the agent cannot approve
  it; an emergency declarant cannot vote on their own scope.
- Equivocating (yes *and* no in the same ring) disqualifies a "yes".

**What it does not prove.** That the keys belong to different *people*. That is
disjointness attestation, roadmap item R3. Today, distinct IDs are trusted.

---

## 4. Fail-secure, not fail-open

Any exception in any layer revokes the execution privilege. While revoked:

- every call is refused with `secure_state_active:<reason>`
- `/readyz` returns 503
- an actuator command resolves to `safe_mechanical_hold`, not "no answer"

The system stays locked until a human re-arms it. Re-arming requires a signature
recorded in the ledger. Nothing auto-re-arms.

The WebXR broker carries the human handoff: session, audited teleop actions, and
a re-arm request. It does not pretend WebAuthn is implemented where it is not.

---

## 4a. Four outcomes: allowed, forbidden, refused, not applicable

A gate that can only say "no" forces three different stories into one word.
Since T-164 every decision also carries one of four outcomes, in Lokahi's own
vocabulary:

| Outcome | Meaning | Legacy verdict words it refines |
|---|---|---|
| `ALLOW` | Permission was established (a clamp is `ALLOW` at a reduced amount; the legacy word keeps the clamp visible) | `compliant`, `ALLOW`, `CLAMPED` |
| `FORBIDDEN` | **A policy said no** — an applicable rule denied the call (barred target, deny-list, cap exceeded, residency denied) | `forbidden` with a deny reason |
| `REFUSED` | **Permission could not be established** — error, unknown or unmeasurable input, an escalation still pending, no established policy to apply — and the gate failed closed | `escalate`, `forbidden` with an unmeasurable/unverifiable reason, DAK step-1 `REFUSE` |
| `NOT_APPLICABLE` | **No rule matched** — no policy decision was made for this call | `passthrough` |

`REFUSED` is not a polite spelling of `FORBIDDEN`: nobody said no, the gate
could not say yes. An unsigned manifest, an unmeasurable spend amount and a
pending consent round are refusals; a deny-listed tool is forbidden. The
distinction matters to whoever acts on the answer — a refusal sends you to
fix measurement, identity or approvals; a forbidden sends you to change the
request or the policy. And `NOT_APPLICABLE` is not a quiet `ALLOW`: the
AuthZEN adapter, for example, renders both `REFUSED` and `NOT_APPLICABLE`
as a fail-closed `false`, distinguishable only in the context's `outcome`
field (and its embedded XACML view).

This is XACML 3.0's four-valued response — Permit, Deny, **Indeterminate**,
NotApplicable — revived in Lokahi's words, with Indeterminate ("the PDP could
not determine a decision") as the prior art for `REFUSED`. AuthzForce, the
surviving open-source XACML implementation (GPL-3.0, interop only), keeps
that vocabulary alive; we cite the words for interop, not the code. On the
wire, every XACML-shaped document therefore carries both: `decision`
(XACML's word) and `lokahi_outcome` (ours), always in agreement.

The legacy verdict fields (`compliant` / `escalate` / `forbidden`, DAK
`ALLOW` / `ESCALATE` / `REFUSE`, the UI's four labels) are unchanged — the
outcome is derived from verdict **plus reasons** by
`lokahi.outcome_for_verdict`, appears additively on new ledger entries,
receipts and decision records, and can be derived on read for older records
that predate it.

### What the caller does about it: the `on_fail` action (T-165)

An outcome says what the decision was; it does not say what the caller
should do instead of executing the action as proposed. Since T-165 every
decision also carries that as an additive `on_fail` field — `Decision.on_fail`,
new ledger entries, and the `on_fail` key on every XACML-shaped document
(including the XACML view embedded in DAK receipts) — in Guardrails AI's
vocabulary. Guardrails AI validators declare what to do when validation
fails (the `OnFail` enum in `guardrails/types/on_fail.py`, documented at
guardrailsai.com/docs/concepts/validator_on_fail_actions): `reask`, `fix`,
`filter`, `refrain`, `noop`, `exception`, `fix_reask`, `custom`. That was
the best refusal vocabulary the scan found anywhere, so Lokahi adopts the
words rather than inventing new ones — but adopts them partially, mapped
from the outcome by `lokahi.on_fail_for_verdict` so the two fields can
never disagree:

| Outcome | `on_fail` | Caller / PEP behaviour |
|---|---|---|
| `ALLOW` | `noop` | Nothing failed; execute as proposed |
| `ALLOW` (clamped) | `fix` | Execute only the deterministically reduced value the clamp allows, never the proposed one |
| `FORBIDDEN` | `filter` | A policy said no: drop this action (siblings in a batch are unaffected) |
| `REFUSED` | `exception` | Permission could not be established: abort loudly and branch — never proceed on an unmeasurable, unverifiable or still-pending basis |
| `NOT_APPLICABLE` | `noop` | No rule matched and no decision was made. `noop` here is *not* permission — `outcome` stays the permission word |

Three Guardrails actions are recognised but never emitted. `refrain`
(withhold the output and continue) is the wrong shape for a gate: a
`REFUSED` must stop the caller's execution path, which is `exception` —
Guardrails' own docs recommend the exception-based approach when callers
need to route on different failure kinds. `reask` and `fix_reask` would
ask the model to retry a refused action; a security gate does not retry
refusals through the model — remediation is fixing the prerequisites
(sign the manifest, measure the amount, collect the consent) and being
decided again. `custom` would put callables inside a deterministic,
auditable decision.

Fail-closed, as everywhere else here: anything unrecognised — a verdict
word outside the known sets, an outcome that is not one of the four, a
non-string — maps to `exception`, the most restrictive action, never
`noop`. Reasons refine only toward restrictiveness (the T-164
refused-reason refinement turns `filter` into `exception`); no reason
softens a decision into `noop` or `fix`. Records written before T-165
lack the field and derive it on read from verdict + reasons, exactly like
`outcome`.

---

## 5. Evidence, not just logs

A decision is written to a hash-chained ledger. Each entry commits to the one
before it, so editing entry 4 breaks the chain from 4 onwards.

An **evidence pack** is a self-contained bundle for one decision:

- the decision entry
- the previous entry (to prove the link)
- the signed manifest
- the action digest
- the approvals that counted

Its verifier runs **without Lokahi installed** and checks six things: the entry
hash, the chain link, the manifest signature, that approvals name the digest,
each approval signature, and an optional pack signature.

It also records what it does **not** prove, because an auditor will ask.

---

## 6. Pinning: the rug-pull problem

A server can change a tool's description after you reviewed it. MCP tells clients
to treat annotations and descriptions as untrusted.

Pinning splits the problem:

1. `lokahi_toolpin.py pin` records the hash of each approved tool schema and its
   manifest policy, in a signed pin set.
2. `lokahi_toolpin.py verify` compares a fresh `tools/list` against the pins and
   reports added, removed, and changed tools.
3. The gateway compares the *manifest* against the pins on every call and refuses
   `tool_policy_drift` if a policy changed after review.

It detects drift, not deception at call time. Say so.

---

## 7. Two transports, one decision engine

- **stdio** — a line of JSON-RPC in, a decision out. For desktop and CI.
- **HTTP** — `POST /mcp`, JSON or SSE, stateless (no session id). Health,
  readiness, Prometheus metrics, RFC 9728 metadata, and OAuth bearer validation.

The engine is transport-agnostic. That is deliberate: the protocol will keep
changing; the decision should not.

---

## 8. What the SLM tier is, and is not

There is an optional classifier that reviews calls the deterministic layers
allowed and may only make them stricter.

It was trained on synthetic data, its labels are not human-reviewed, and it has
never seen a real deployment. It is **excluded from the safety claim**. If it
fails, the call escalates.

Do not describe it as a judge until it has been measured on real traffic.

---

## 9. The one-sentence version

A signed rulebook, checked deterministically, with authority from several
independent people or none, recorded so an outsider can verify it, and locked to
a human hand when the machine cannot be sure.

---

## 10. Architectural comparison: where Lokahi fits

| Capability | Standard API Proxies (Kong, Envoy) | Single-Approver HITL (Permit, Docker Sandbox, TrueFoundry) | Lokahi Sovereign Gate |
|:---|:---|:---|:---|
| **Primary Domain** | Network ingress, rate-limiting, CORS | Single human-in-the-loop click | **Autonomous agent consequential tool actions** |
| **Approval Protocol** | None (traffic pass-through) | Single operator timeout-reject | **Disjoint $m$-of-$n$ human quorum** with requester conflict exclusion |
| **Failure Mode** | Fail-open / fallback error | Timeout error | **Fail-closed ("Silence = Refusal")** |
| **Audit Ledger** | Application database log (mutable) | Audit API log | **Tamper-evident SHA-256 hash-chained, Ed25519-signed ledger** |
| **Physical Safety** | None | None | **Physical safety envelopes & safe mechanical holds (stopping barriers)** |
| **Deployment Posture** | Cloud-native / SaaS | Cloud Control Plane | **Air-gapped Public Digital Infrastructure (DPI) & zero-cloud local** |

---

## 11. Dependencies: four hard, everything else optional or a format (T-180)

The core installs with the standard library only (`dependencies` is empty in
`pyproject.toml`), so the gate runs zero-install and air-gapped. Exactly four
heavy dependencies are approved — OpenTelemetry, SPIRE, Wasmtime and MuJoCo,
all foundation-backed, CPU-only, with no root and no GPU — and none of them is
a core requirement:

| Hard dependency | Kind | How Lokahi uses it |
|---|---|---|
| OpenTelemetry | format | OTLP/HTTP JSON log records and decision trace spans (`tools/lokahi_telemetry.py`) and GenAI/OpenInference span conventions (`tools/lokahi_trace_ingest.py`), all emitted with the stdlib. No OpenTelemetry package is imported. |
| SPIRE | external system | SPIFFE x509-SVID workload identity, issued by a SPIRE server beside the deployment (see the identity row in `docs/ARCHITECTURE.md`). No Python import. |
| Wasmtime | extra `wasm` (alias `wasmtime`) | `wasmtime>=15.0` for the WASM pre-flight bridge and the WASI executor; guarded at import (`tools/wasm_bridge.py`) or lazily (`tools/lokahi_executor.py`). |
| MuJoCo | extra `mujoco` | CPU physics rig for the VLA gate (`tools/vla/adapters/mujoco_rig.py`); imported lazily, and the pure-Python helpers work without it. |

Everything else third-party is an explicit optional extra, imported only
behind a guard (`try`/`except ImportError` at the top of `lokahi_consent`,
`lokahi_oauth`, `lokahi_receipt_compat`) or lazily inside the function that
needs it (the VLA backends, the SLM backends, MuJoCo). A missing extra is a
refusal that names the extra — never a silent pass:

| Extra | Distribution(s) | Import root(s) | Used by |
|---|---|---|---|
| `signatures` | `cryptography` | `cryptography` | Ed25519 signing/verification |
| `xml` | `defusedxml` | `defusedxml` | Hardened XML parsing (URDF, JUnit reports); without it the stdlib parser refuses DTD/ENTITY declarations |
| `wasm` / `wasmtime` | `wasmtime` | `wasmtime` | WASM pre-flight, WASI executor |
| `mujoco` | `mujoco` | `mujoco` | CPU-only MuJoCo rig |
| `mcp` | `fastmcp` | `fastmcp` | FastMCP surface (`tools/lokahi_mcp.py`, the one whole-module surface, guarded by its importer) |
| `vla-geometry` | `coal` | `coal` | Mesh keep-outs |
| `vla-kinematics` | `pin` | `pinocchio` | Kinematics beyond a serial URDF chain |
| `vla-replan` | `ruckig` | `ruckig` | Time-optimal stop profiles |
| `slm` | `onnxruntime`, `llama-cpp-python`, `mlx-lm` | `onnxruntime`, `llama_cpp`, `mlx`, `mlx_lm` | Optional SLM backends |
| `decisions` | `numpy`, `scikit-learn`, `jsonschema` | `numpy`, `sklearn`, `jsonschema` | Offline decisions-tier tooling only; never imported by the runtime |
| `witness` | `blake3`, `cryptography`, `jsonschema` | `blake3`, `cryptography`, `jsonschema` | Dirgha Witness (`tools/witness/`): BLAKE3 hashing, Ed25519 signing, JSON-schema validation; verification falls back to stdlib BLAKE3/Ed25519 when absent |
| `pq` | `pqcrypto`, `dilithium-py` | `pqcrypto`, `dilithium_py` | Hybrid Ed25519 + ML-DSA (NIST FIPS 204) receipts (`tools/witness/ledger/pq_receipts.py`); `pqcrypto` preferred, `dilithium-py` fallback |
| `safety-gymnasium` | `safety-gymnasium` | `safety_gymnasium` | Benchmark runner only (lazy import in `benchmarks/`) |
| `dev` | `pytest`, `hypothesis`, `tomli` | — | Tests only |

Adding a third-party import means adding its row here, its extra in
`pyproject.toml`, and its entry in the classification in
`tests/test_dependency_discipline.py` — which fails the suite if an
unapproved package is imported, or an approved one is imported
unconditionally at module top level without a guard.
