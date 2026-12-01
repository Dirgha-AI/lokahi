<div align="center">
  <img src="assets/banner.png" alt="Lokahi — Deterministic Fail-Closed Policy Engine for AI Agents and Robots" width="100%">

  <h1>Lokahi — Deterministic Fail-Closed Security Gate for AI Agents and Robots</h1>

  <p><strong>Security, payment, and control harness for autonomous agents and robots.</strong></p>
</div>

Lokahi is the deterministic control layer of that harness. It sits between an AI agent (such as Claude Code, Cursor, LangChain, or a custom harness) or robot controller and the tools or actuators it invokes. Before any action executes, Lokahi checks it against a cryptographically signed JSON manifest, enforces multi-party Ed25519 human approval on irreversible actions, and appends every decision to an RFC 8785 hash-chained log that verifies offline.

If a manifest is unsigned, a key is missing, or an approval window expires without human consent, **the action is refused**.

**Status:** v1.3.1 (Apache-2.0; the core rule engine has zero runtime dependencies, the Ed25519 and consent paths need `pip install "lokahi[signatures]"`; `python -m pytest tests -q` collects 815 tests — 806 passed, 9 skipped, 0 failed — and CI asserts at least 757 collected). Ships the four-layer deterministic cascade (WASM pre-flight, 15-rule policy engine, m-of-n Ed25519 consent with local RBAC, and fail-secure handoff), RFC 8785 canonical JSON v2 digests, and the Vision-Language-Action (`lokahi.vla`) physical-envelope gate. Part of the [Dirgha Suite](https://github.com/Dirgha-AI) alongside [`Dirgha`](https://github.com/Dirgha-AI/dirgha), [`Arniko`](https://github.com/Dirgha-AI/arniko), and [`Abundance`](https://github.com/Dirgha-AI/abundance). Contact: [`hello@dirgha.ai`](mailto:hello@dirgha.ai). See [`docs/QUICKSTART.md`](docs/QUICKSTART.md) to get running in five minutes.

The learned decisions tier is **experimental and excluded from the safety guarantee** (see [`docs/decisions/CHARTER.md`](docs/decisions/CHARTER.md)); enforcement comes from the deterministic rules and the Ed25519 consent framework.

The name comes from the Hawaiian word *lōkahi*, meaning unity or agreement: irreversible actions proceed only when independent parties agree.

```text
                     [ AI Agent (Claude Code / Cursor / LLM) ]
                                        │
                                (MCP Tool Request)
                                        ▼
                 ┌──────────────────────────────────────────────┐
                 │             Lokahi RUNTIME GATE              │
                 │  • Signed Manifest Capability Check          │
                 │  • Data Boundary & Residency Enforcement     │
                 │  • Ed25519 Multi-Party Consent Quorum        │
                 │  • Sliding-Window Emergency Exception Budget │
                 └──────────────────────┬───────────────────────┘
                                        │
                        ┌───────────────┴───────────────┐
                        ▼                               ▼
                   [ ALLOWED ]                [ REFUSED / ESCALATE ]
               Passes to MCP Server        Mid-stream refusal injected
                        │                               │
                        └───────────────┬───────────────┘
                                        ▼
                          [ Tamper-Evident S2 Ledger ]
                           (SHA-256 + Ed25519 Envelopes)
```

---

## Why Lokahi? (Deterministic Gate vs. Prompt Guardrails)

Most AI guardrails today (such as prompt-based filters or LLM evaluators) run **inside or alongside the context window**. They are vulnerable to indirect prompt injection, jailbreaks, semantic obfuscation, and hallucination.

Lokahi enforces **deterministic object capabilities outside the model context**:

| Security Dimension | Prompt-Based Guardrails (NeMo, Llama Guard) | Traditional API Gateways / RBAC | Lokahi MCP Runtime Gate |
|---|---|---|---|
| **Defense Mechanism** | Probabilistic prompt inspection | Static user/token permissions | Cryptographic boundary manifests |
| **Bypass Resistance** | Susceptible to jailbreaks & prompt injection | Incapable of reasoning about tool arguments | Deterministic out-of-band rules — **not immune** to evasion or to a defect in the gate (see [Current limits](#current-limits)) |
| **Irreversible Actions** | Often auto-executed or binary allow/deny | Static rules with no quorum | **Ed25519 m-of-n disjoint human quorum** |
| **Fail Mode** | Often fails open or leaks partial output | Fails open on timeout | **Strictly fail-closed: silence means no** |
| **Audit Trail** | Ephemeral application logs | Centralized database logs | **Tamper-evident hash-chained cryptographic ledger** |
| **Core Dependencies** | Heavy LLM inference runtime / GPUs | Heavy infrastructure | **Core engine: zero runtime dependencies (Python standard library)**; the Ed25519/consent path needs the `signatures` extra (`cryptography`) |

---

## 3 Core Invariants

1. **Fail Closed**: If a manifest is unsigned, expired, tampered with, or unverified by a trusted public key, Lokahi permits nothing.
2. **Silence Means No**: If an approval window closes without enough separate, authorized humans signing yes, the action is refused.
3. **Two-Person Freeze**: Any two independent approvers casting a "No" vote immediately freeze the action, regardless of any other votes.

---

## Compliance & Audit Roadmap

| Item | Status | Next milestone |
|---|---|---|
| **SOC 2 Type I & II** | Roadmap — scheduled post-pilot | Agree the control scope with a design partner, then appoint an auditor. |
| **ISO 27001** | Roadmap | Complete a gap assessment and set the certification boundary. |
| **Independent Penetration Test** | Roadmap | Scope an engagement across the gate, the gateway and the on-prem console. |
| **External Smart-Contract Audit** | Pre-mainnet roadmap gate | Commission an independent review of Abundance before mainnet funds. |

The same status is published in the [DPA](https://dirgha.ai/dpa) and on the [security page](https://dirgha.ai/security).

## Current limits

1. **No independent security review.** The audit at [`AUDIT_REPORT.md`](AUDIT_REPORT.md) is internal. No external cryptographic or safety review has been completed. That internal audit found a consent-bypass defect (C1: a single colluding validator could authorize a crush force 164× the signed envelope). It is **fixed** in v1.0.1 — `evaluate()` now always runs, and consent can only promote an `ESCALATE` — and it is covered by `tests/test_audit_regressions.py::TestC1ConsentCannotBypassRules` (9 tests). The gate remains a rule-and-pattern check, not a proof; treat it as one layer, not a guarantee.
2. **Ed25519 is not threshold signing.** Each validator signs independently and the gate counts distinct valid signatures. There is no key splitting and no FROST group key (FROST threshold signing, RFC 9591, is roadmap); a compromised gate operator can see every signature.
3. **It decides on tool requests.** Lokahi returns a decision and can proxy stdio or Streamable HTTP MCP traffic with tool-schema pinning, but does not replace OS-level sandboxing or inspect arbitrary downstream side effects.
4. **Remote auth scope.** Streamable HTTP and bearer/OAuth 2.1 checks are implemented for local and in-VPC gateways; federated multi-tenant SaaS OIDC/SCIM is not shipped in the open-source core.
5. **Approval windows reset on restart.** A restart opens a new window; it never approves anything, but in-progress windows are lost.
6. **Distinct people are assumed, not proven.** Two different approver IDs are trusted to be two different people. Disjointness attestation is roadmap item R3.
7. **The ledger is a local JSONL file** written by one process. It is hash-chained but not Merkle-proved, not witness-cosigned, and not remotely immutable.
8. **The learned decisions tier is experimental.** It was trained on synthetic data, its labels have not been human-reviewed, and it has never seen real agent traffic. It is excluded from the safety claim.
9. **Performance.** The WASM checks run in microseconds inside the module; the Python bridge adds roughly 9 ms per call. A Rust host is roadmap item R1-12.
10. **Certifications and external audits are roadmap items, not yet obtained.** Enterprise operational controls are tracked as R2.

## Quick Install

The core rule engine has no runtime dependencies:

```bash
pip install lokahi
```

The Ed25519 signing, approval and consent-quorum path needs the `signatures` extra, which pulls in `cryptography`:

```bash
pip install "lokahi[signatures]"
```

Steps 2 to 4 sign keys, manifests and approvals with Ed25519 and need that extra (`cryptography`); the HMAC core path and its tests do not.

### 1. Install and run the tests

```bash
pip install lokahi                          # zero-dependency core
pip install "lokahi[signatures]"            # add Ed25519 signing + consent

python -m pytest tests -q                    # 815 collected: 806 passed, 9 skipped, 0 failed
python examples/editorial_desk_demo.py       # pilot example, end to end
python tools/mcp_stdio_proxy.py --self-test  # gate scenarios, including attacks
python tools/run_evals.py                    # 50 red-team scenarios and 200 benign tasks
```

### 2. Generate Keys & Sign a Boundary Manifest

```bash
# 1. Generate keys for the manifest issuer and a human approver
lokahi-sign keygen --ed25519 --out manifest.key
lokahi-sign keygen --ed25519 --out reviewer.key

# 2. Inspect the example manifest
cat examples/editorial-desk.manifest.json

# 3. Sign the manifest
lokahi-sign manifest --key-file manifest.key \
  --in examples/editorial-desk.manifest.json \
  --out manifest.json
```

### 3. Run the MCP Security Gate

Run Lokahi as a transparent stdio proxy between your agent and an MCP server:

```bash
lokahi-gate --manifest manifest.json \
  --key-file manifest.key \
  --approvers examples/approvers.example.json \
  --approvals approvals.jsonl \
  --ledger lokahi-ledger.jsonl \
  --requester agent:claude-code \
  --operator ops:salik
```

### 4. Approve Irreversible Calls Out-of-Band

When an agent requests an irreversible action (e.g., publishing data, deleting a table, executing a financial transfer), Lokahi returns an `ESCALATE` verdict with a cryptographic `action_digest`. 

The human approver signs from their own terminal or device:

```bash
lokahi-approve --key-file reviewer.key \
  --operator reviewer:alice --node workstation-1 \
  --digest <action_digest> \
  --decision yes \
  --approvals approvals.jsonl
```

The approval is cryptographically bound to that exact call, tool, and argument payload, expiring after a configured timeout (default: 1 hour).

---

## Python API

Lokahi can be embedded directly in your Python agent pipelines. `tools/` is the package root, so add it to `sys.path` when running from a checkout; an installed `lokahi` needs no path edit.

The example below uses `lokahi.Signer`, which is **HMAC-SHA256** and standard-library only. The **Ed25519** types — `Ed25519Signer`, `Ed25519Verifier`, `Threshold` and `ConsentFramework` — live in [`tools/lokahi_consent.py`](tools/lokahi_consent.py) and need the `signatures` extra.

```python
import json
import sys

sys.path.insert(0, "tools")                      # the engine lives in this tree, not on PyPI

from lokahi import Action, Manifest, Signer, evaluate

signer = Signer(b"a-32-byte-development-key-000000")   # HMAC-SHA256; load your own key from a file
manifest = Manifest.from_dict(
    json.load(open("examples/editorial-desk.manifest.json"))
).sign(signer)

# Evaluate an incoming agent tool call against the signed manifest.
action = Action(
    requester="agent:claude-code",
    tool="summarize_submission",
    features=["submission_id", "manuscript_text"],
    jurisdiction="IN-DL",
    requester_operator="ops:salik",
)
verdict = evaluate(manifest, action, signer=signer)

print(verdict.verdict, verdict.allowed, verdict.reasons)
```

```text
compliant True ['within_manifest']
```

`evaluate()` returns a `Decision` with an `allowed` property and a `reasons` list (there is no `Decision.reason`). Passing `signer=` makes it verify the manifest first: an unsigned, tampered or expired manifest is refused before any rule runs. For the consent path, build a `ConsentFramework` from `tools/lokahi_consent.py` and pass its `Consent` votes in `consents=`.

---

## Test Suite & Conformance

One command runs the whole suite:

```bash
python -m pytest tests -q       # 815 collected: 806 passed, 9 skipped, 0 failed
```

CI installs exactly `pytest`, `cryptography`, `wasmtime` and `numpy`, then asserts that at least 757 tests are collected before running them, so a test file that disappears fails the job rather than reporting green.

```bash
# Other checks the project ships
python tools/mcp_stdio_proxy.py --self-test  # gateway scenarios, including trust-boundary attacks
python tools/run_evals.py                    # 50 red-team scenarios and 200 benign tasks
lokahi-conformance                           # CLI conformance contract
```

The 9 skips are conditional (`unittest.skipUnless`): they cover paths that need an optional module (`cryptography`, `lokahi_consent`, `lokahi_failsecure`/`lokahi_webxr`) or the compiled WASM pre-flight module, none of which is guaranteed in a bare checkout.

---

## Multi-Runtime Ecosystem

Lokahi is designed to be runtime-agnostic. Only the Python reference and the WebAssembly gate ship in this repository. The Rust kernel and the SSE interceptor live in the [Dirgha](https://github.com/Dirgha-AI/dirgha) repository, and their figures below are quoted from there, not measured in this tree:

| Implementation | Package / Path | Performance | Intended Environment |
|---|---|---|---|
| **Python Core Reference** | `pip install lokahi` (this repo, `tools/`) | ~5–9 ms | Python MCP agents, LangChain, LlamaIndex, CLI tools |
| **Rust Native Kernel** *(external — Dirgha repo)* | `crates/lokahi-gate` ([Dirgha](https://github.com/Dirgha-AI/dirgha)) | 0.2 ms (p95) — quoted from Dirgha, not measured here | High-throughput agent runtimes, robotics, native binaries |
| **WebAssembly Gate** | `lokahi_gate.wasm` (104.8 KB, built from `tools/wasm_preflight/`) | <1 ms | Browser extensions, edge workers, Node.js runtimes |
| **SSE Streaming Interceptor** *(external — Dirgha repo)* | `src/gateway/` ([Dirgha 2.0.3](https://github.com/Dirgha-AI/dirgha)) | Zero latency on text | Reverse proxy intercepting Claude Code & OpenAI streaming APIs |

---

## Vision-Language-Action Gate (experimental)

The newest tier, `tools/vla/`, puts the same refusal logic in front of a chunked robot policy. A Vision-Language-Action model proposes a short chunk of setpoints; `LokahiVLAGate` decides, before the first one moves, whether the chunk may execute as written, may execute truncated, or must not execute at all. It catches the two failures chunked policies actually produce — a chunk computed from an observation the world has already left, and a path that sweeps through a keep-out region while both of its endpoints look legal — from limits read out of the same signed manifest, with no learned component and no dependency beyond the standard library. It is not part of the safety claim above, and it is not a safety-rated control function.

```python
import sys
import time

sys.path.insert(0, "tools")                      # the gate lives in this tree, not on PyPI
from lokahi import Signer, digest
from vla import LokahiVLAGate

manifest = {
    "physical_envelope": {"max_contact_force_n": 140.0},
    "physical_vla": {
        "max_action_age_ms": 150.0,
        "watchdog_timeout_ms": 500.0,
        "workspace_aabb": [0.2, -0.6, 0.0, 1.4, 0.6, 1.2],
        "keep_out_aabbs": [[0.6, 0.2, 0.0, 0.8, 0.4, 1.2]],
        "kinematic_limits": {"max_pos_delta_m": 0.05},
    },
}

signer = Signer(b"a-32-byte-development-key-000000")   # your own key, loaded from a file
def verify_raw_document(document):
    body = {k: v for k, v in document.items() if k != "signature"}
    return signer.verify(digest(1, body).encode(), document.get("signature", ""))
manifest["signature"] = signer.sign(digest(1, manifest).encode())

gate = LokahiVLAGate.from_manifest(manifest, verifier=verify_raw_document)
now = time.monotonic_ns()
result = gate.evaluate_step(
    obs_ts_ns=now - 20_000_000,
    now_ts_ns=now,
    robot_state={"ee_pos": [0.4, 0.0, 0.6], "ee_quat": [1.0, 0.0, 0.0, 0.0], "joint_pos": [0.0]},
    action_chunk=[{"ee_pos": [0.43, 0.0, 0.6], "duration_ms": 20.0}],
    wrench={"force_n": 12.0},
)
print(result.verdict, result.state, result.interlock, result.allowed)
```

```text
COMPLIANT ARMED pass True
```

The verifier is the point of the example: it hashes the raw document, `physical_vla` included, because a `lokahi.Manifest` round trip omits that section and would leave the gate's limits unsigned. The full contract — the nine checks in order, the state machine, the ledger projection, and the limits of what this version knows — is in [`docs/LOKAHI_VLA.md`](docs/LOKAHI_VLA.md).

### Optional extras

The gate and its geometry, kinematics and re-planning modules import and run on the standard library alone; none of the extras below is needed to gate a step, and a missing extra is a refusal that names it, never a silent pass.

- `pip install 'lokahi[vla-geometry]'` — COAL, for a `keep_out_shapes` entry of kind `mesh`; circles, cylinders, spheres and capsules are swept analytically without it.
- `pip install 'lokahi[vla-kinematics]'` — Pinocchio, for a kinematics model beyond a serial URDF chain; a serial chain is evaluated in plain Python.
- `pip install 'lokahi[vla-replan]'` — Ruckig, for a time-optimal stop profile; a jerk-limited analytic stop is built in.

Third-party attribution for each backend is in [`CREDITS.md`](CREDITS.md).

### Benchmarks and reproduction

`benchmarks/vla_lag_and_safety_bench.py` drives one synthetic arm along a fixed route twice, ungated and gated, with 0–500 ms of injected observation latency across the three execution modes, and injects adversarial chunks against the ungated baseline:

```bash
py -3 benchmarks/vla_lag_and_safety_bench.py          # human table
py -3 benchmarks/vla_lag_and_safety_bench.py --json   # machine-readable
```

Of 120 adversarial executions, 0 reach the actuator with the gate in line, against 94 of 120 ungated. The false-clamp rate on benign chunks is 0%. The latency columns in that table are only meaningful on a quiet machine — the figures quoted here are the safety counts, and timing on a loaded box is noise, so none of it is published as a latency claim.

The Safety-Gymnasium runner (`benchmarks/safety_gymnasium_runner.py`) is in the tree and its results are published in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) — including the part that does not flatter us: one task improves 51% on constraint cost at a cost in task progress and 467 over-refusals, and two tasks regress. The cause of the over-refusal is named there, and the document states plainly that a claim of "Lokahi reduces constraint violations" is not yet supported by the table.

These numbers are simulation only: no hardware, no cell, no certification. The ["What this is not"](docs/LOKAHI_VLA.md#what-this-is-not) section of the gate document says what they do not prove.

---

## Repository Layout

| Path | Description |
|---|---|
| [`tools/lokahi.py`](tools/lokahi.py) | Decision engine: manifests, tool policies, 15 rules, vote binding, ledger |
| [`tools/mcp_stdio_proxy.py`](tools/mcp_stdio_proxy.py) | Model Context Protocol (MCP) JSON-RPC proxy gate & self-test |
| [`tools/lokahi_sign.py`](tools/lokahi_sign.py) | Cryptographic key generation & manifest signing CLI |
| [`tools/lokahi_approve.py`](tools/lokahi_approve.py) | Out-of-band Ed25519 action consent signing CLI |
| [`tools/vla/`](tools/vla/) | VLA gate for chunked robot policies: freshness, watchdog, swept keep-in/keep-out geometry, kinematics, wrench |
| [`examples/`](examples/) | Complete boundary manifests, approvers lists, and editorial desk demo |
| [`tests/test_core.py`](tests/test_core.py) | 70 core security tests and adversarial attacks |
| [`tests/test_decisions.py`](tests/test_decisions.py) | 32 tests for learned decisions monotonicity |
| [`data/`](data/) | Canonical 50-scenario Red-Team evaluation corpus (CC BY 4.0) |
| [`benchmarks/vla_lag_and_safety_bench.py`](benchmarks/vla_lag_and_safety_bench.py) | Latency-injection and adversarial benchmark, gated vs ungated |
| [`docs/SPEC.md`](docs/SPEC.md) | Full technical specification: manifest fields, rule ordering, vote binding |
| [`docs/LOKAHI_VLA.md`](docs/LOKAHI_VLA.md) | VLA gate contract: the nine checks in order, state machine, ledger projection, non-claims |
| [`CHANGELOG.md`](CHANGELOG.md) | Release history and version notes |

---

## Related Projects

- [**Dirgha**](https://github.com/Dirgha-AI/dirgha): High-performance coding agent runtime and enterprise streaming gateway featuring the native Rust Lokahi gate.
- [**Ahimsa AI**](https://github.com/Dirgha-AI/ahimsa-ai): Design-time AI impact assessment compiler that generates signed boundary manifests for Lokahi.
- [**Synthetic Humanism**](https://github.com/Dirgha-AI/synthetic-humanism): Theoretical framework and empirical benchmarks across documented AI failure modes.

---

## Background & Academic Context

- **Object Capabilities & Boundaries:** Andrew Critch, *Boundaries: an open sequence on multi-agent alignment and cooperative AI* (2022–2023).
- **Local Context in AI Risk:** Aggarwal et al., *ASTRA: AI Safety, Trust, & Risk Assessment*, [arXiv:2602.17357](https://arxiv.org/abs/2602.17357) (2026).
- **Guaranteed Safe AI:** Dalrymple, Skalse, Bengio, Russell, Tegmark et al., *Towards Guaranteed Safe AI*, [arXiv:2405.06624](https://arxiv.org/abs/2405.06624) (2024).
- **Robust Composition:** Mark S. Miller, *Robust Composition*, PhD dissertation, Johns Hopkins University (2006).

---

## Authors & Contributors

- **Salik Shah** (Author & Creator): protocol design, reference implementation, formal specification, scenario set ([salikshah.com](https://salikshah.com), [GitHub](https://github.com/salikshah))
- **Sabin Ranjit** (Community Contributor): security architecture contributions ([GitHub](https://github.com/thinksabin))

---

## License

This project is licensed under the [Apache-2.0 License](LICENSE). The scenario evaluation data in `data/` is licensed under [CC BY 4.0](data/LICENSE).

---

## Contributing and Security

- **Contributing:** see [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **Reporting a vulnerability:** see [`SECURITY.md`](SECURITY.md) or email [`hello@dirgha.ai`](mailto:hello@dirgha.ai). **Do not open a public issue for a security report.**
