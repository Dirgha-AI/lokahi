<div align="center">
  <img src="assets/banner.svg" alt="Lokahi banner: deterministic fail-closed policy gate for agents and robots" width="100%">
</div>

# Lokahi

Deterministic fail-closed policy gate for agent tool calls and robot actions, with human consent and offline-verifiable ledgers.

## What is Lokahi?

Lokahi sits between an AI agent or robot controller and the tools or actuators it invokes. Before an action executes, it checks the action against a signed manifest, requires independent human approval for irreversible actions, and appends every decision to a tamper-evident ledger that verifies offline, refusing the action whenever required evidence is missing.

## Who is it for?

- Agent platform teams that need tool calls governed outside the model context window.
- Operators of MCP servers and agent harnesses who need a transparent gate in the request path.
- Robotics teams that need a chunked robot policy refused or truncated before it moves.
- Regulated teams that need human consent and an offline-verifiable record for irreversible actions.

## How it works

1. The agent proposes a tool call or robot action with its requester, tool, and arguments.
2. Lokahi verifies the signed boundary manifest first. An unsigned, tampered, or expired manifest permits nothing.
3. Deterministic rules evaluate the action against the manifest. Irreversible actions escalate for quorum instead of executing.
4. Independent approvers sign the exact action digest out of band. Silence within the approval window is a refusal.
5. The decision, including refusals, is appended to a hash-chained ledger that verifies offline.

Three invariants define the gate: fail closed when a manifest, key, or approval cannot be verified; silence means no when an approval window closes without enough independent signatures; and two independent no votes freeze the action regardless of other votes.

```bash
pip install "lokahi[signatures]"   # Ed25519 signing and consent path

lokahi-sign keygen --ed25519 --out manifest.key
lokahi-sign keygen --ed25519 --out reviewer.key
lokahi-sign manifest --key-file manifest.key \
  --in examples/editorial-desk.manifest.json \
  --out manifest.json

lokahi-gate --manifest manifest.json \
  --key-file manifest.key \
  --approvers examples/approvers.example.json \
  --approvals approvals.jsonl \
  --ledger lokahi-ledger.jsonl \
  --requester agent:claude-code \
  --operator ops:salik
```

When an irreversible call escalates, an approver signs its digest from their own terminal with `lokahi-approve`, and the approval is cryptographically bound to that exact call and payload. The experimental vision-language-action gate in `tools/vla/` applies the same refusal logic to a chunked robot policy before its first setpoint moves; it is simulation-tested and excluded from the core safety claim. See [`docs/LOKAHI_VLA.md`](docs/LOKAHI_VLA.md).

## Install / quick start

Python 3.10 or newer. The core rule engine has no runtime dependencies; the Ed25519 signing, approval, and consent path needs the `signatures` extra.

```bash
pip install lokahi                          # zero-dependency core
pip install "lokahi[signatures]"            # add Ed25519 signing and consent
python -m pytest tests -q                    # collected and skipped counts vary; see STATUS.md
```

For a first gated decision from a clean clone, follow [`docs/QUICKSTART.md`](docs/QUICKSTART.md). The full manifest and decision contract is in [`docs/SPEC.md`](docs/SPEC.md).

## Trust and limits

- Lokahi is a deterministic gate, not a proof and not operating-system sandboxing. A defect in the gate itself is a security issue; an independent external review has not been completed. The internal audit of record is [`AUDIT_REPORT.md`](AUDIT_REPORT.md), with known limits in [`BUGS.md`](BUGS.md).
- Ed25519 here is independent signatures counted by distinct approver, not threshold signing. Distinct approver identities are assumed to be distinct people; disjointness attestation is roadmap work.
- The learned decisions tier and the vision-language-action gate are experimental and excluded from the safety guarantee.
- SOC 2, ISO 27001, and an independent penetration test are roadmap items, not yet obtained. The same status is published in the [DPA](https://dirgha.ai/dpa) and on the [security page](https://dirgha.ai/security).
- Benchmark results are simulation only and live in [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) with method and date, rather than being repeated here.

## How it fits the Dirgha suite

Lokahi is the verifiable policy and consent segment of the Dirgha spine: deterministic decisions, made before execution, that a third party can verify offline.

- [Dirgha](https://github.com/Dirgha-AI/dirgha) is the deployable runtime whose Rust kernel carries the native Lokahi gate for agent hosts and robotics.
- [Arniko](https://github.com/Dirgha-AI/arniko) is the security segment whose evidence states can feed policy decisions about what may run.
- [Abundance](https://github.com/Dirgha-AI/abundance) applies the same fail-closed pattern to money: caps and approvals enforced outside the requesting model.
- [Ahimsa AI](https://github.com/Dirgha-AI/ahimsa-ai) assesses impact at design time and compiles the signed manifests Lokahi enforces at runtime.

## Frequently asked questions

### Does Lokahi fail open or fail closed?

Fail closed. An unsigned, expired, or tampered manifest, a missing key, or an approval window that closes without a quorum all refuse the action.

### How is this different from a prompt-based guardrail?

Guardrails that inspect prompts run inside the context an attacker can influence. Lokahi evaluates the proposed action outside the model against a signed manifest, so injected text cannot talk the gate into permitting a call.

### What approvals does an irreversible action need?

Enough distinct, authorized approvers to meet the manifest quorum, each signing the exact action digest. The approval is single-purpose and expires after the configured timeout.

### Can the ledger be verified after the fact?

Yes. Decisions are hash-chained and the evidence tools verify chains and export tamper-evident packs offline, without trusting the operator that produced them.

### Is the robot gate a safety-rated control?

No. The vision-language-action gate is experimental, simulation-tested, and explicitly not part of the core safety claim or a safety-rated control function.

## Canonical links

- [Quickstart](docs/QUICKSTART.md)
- [Specification](docs/SPEC.md)
- [VLA gate contract](docs/LOKAHI_VLA.md)
- [Benchmarks](docs/BENCHMARKS.md)
- [Generated status](STATUS.md)
- [Known limits](BUGS.md)
- [Audit report](AUDIT_REPORT.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)
- [Code of conduct](CODE_OF_CONDUCT.md)
- [Security](SECURITY.md)
- [Support](SUPPORT.md)
- [License](LICENSE). Scenario evaluation data in `data/` is licensed under CC BY 4.0 ([data/LICENSE](data/LICENSE)).
- [Releases](https://github.com/Dirgha-AI/lokahi/releases)

Report vulnerabilities privately to [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject. See [SECURITY.md](SECURITY.md).

---

<div align="center">

[Website](https://dirgha.ai) · [GitHub](https://github.com/Dirgha-AI) · [X](https://x.com/salik) · [Sponsor](https://github.com/sponsors/Dirgha-AI) · [Contact](mailto:hello@dirgha.ai)

<sub>Dirgha builds open runtime, security, and payment infrastructure for enterprise agents and robots.</sub>

</div>
