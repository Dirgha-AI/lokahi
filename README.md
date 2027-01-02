<div align="center">
  <img src="assets/banner.png" alt="Dirgha Guard: a deterministic policy gate that decides allow, refuse or escalate before an agent tool call runs" width="100%">

  <h1>Dirgha Guard (Lokahi)</h1>

  <p><strong>The gate that says yes, no or ask, before the tool runs.</strong></p>
</div>

Dirgha Guard is the policy module of Dirgha. Every agent action gets a rule, an owner, and a receipt. Dirgha is security, control and payment infrastructure for enterprise agents and robots.

This repository is the module's source. It installs as `lokahi`, and the same gate ships inside Dirgha as the module `guard`.

**Status:** Apache-2.0. The core rule engine has zero runtime dependencies; the Ed25519 and consent paths need `pip install "lokahi[signatures]"`. Test counts and the commit they were measured at are in the generated [`STATUS.md`](STATUS.md); known limits and fixed defects are in [`BUGS.md`](BUGS.md); releases are in [`CHANGELOG.md`](CHANGELOG.md).

## What it is

Dirgha Guard sits between an agent and the tools or actuators it invokes. Before an action executes, the gate checks it against a signed JSON manifest, requires human approval on irreversible actions, and appends the decision to a hash-chained log that verifies offline.

If a manifest is unsigned, a key is missing, a rule cannot be evaluated or an approval window expires without a yes, the action is refused. A refusal is a normal outcome, not an error state.

## What it does

- **Classifies the action.** Content rules cover prompt injection, network egress, credential access, destructive shell commands and secret material. Physical actions are classified as S0 read, S1 simulation or S2 hardware actuation, and S2 requires a signed human approval.
- **Binds the approval to the action.** A yes covers one action, identified by the digest of that action. It does not cover a category, and it does not carry to the next call.
- **Fails closed on time.** An approval left unanswered inside its window is denied. The Dirgha gate waits 45 seconds; the proxy in this repository ships a longer configurable default.
- **Freezes on two refusals.** Any two independent approvers voting no freeze the action regardless of other votes.
- **Writes the decision down.** Each decision is canonicalised (RFC 8785), digested and appended to a chain that anyone can verify without the gate running.

## How it works

Four steps in one decision path:

1. **Pre-flight.** A pinned WebAssembly rule pack screens the request before the policy engine sees it, so an obviously hostile call costs one comparison and is refused.
2. **Policy engine.** The signed manifest is checked against the proposed action, and the answer is allow, refuse or escalate.
3. **Consent.** Escalated actions need m-of-n Ed25519 approvals from named people, with local role-based access control deciding who may approve what.
4. **Handoff.** The decision, the rule, the manifest digest and the approver are sealed into a ledger entry and handed to the caller.

The invariant that makes the sequence worth having: a later layer can be stricter than an earlier one, never looser. A missing approval cannot be replaced by a confident policy match.

```text
[ agent or robot controller ]
            │  proposed action
            ▼
   pre-flight (WASM) ──refuse──▶ log
            │ pass
            ▼
   policy engine ─────refuse───▶ log
            │ allow / escalate
            ▼
   m-of-n consent ───silence──▶ refuse
            │ approved
            ▼
   execute, then seal the entry
```

The optional learned-decision tier is in preview and can only tighten a deterministic verdict. Enforcement comes from the deterministic rules and the consent path.

## Install

```bash
pip install lokahi                          # core rule engine, no runtime dependencies
pip install "lokahi[signatures]"            # adds Ed25519 signing and the consent path
```

## Quick start

```bash
# 1. Keys for the manifest issuer, and one for the human approver
lokahi-sign keygen --ed25519 --out manifest.key
lokahi-sign keygen --ed25519 --out reviewer.key

# reviewers.json maps an operator id to the key file that operator signs with
printf '{"reviewer:alice": "reviewer.key"}\n' > approvers.json

# 2. Sign the manifest
lokahi-sign manifest --key-file manifest.key \
  --in examples/editorial-desk.manifest.json \
  --out manifest.json

# 3. Run the gate between an agent and an MCP server
lokahi-gate --manifest manifest.json \
  --key-file manifest.key \
  --approvers approvers.json \
  --approvals approvals.jsonl \
  --ledger lokahi-ledger.jsonl \
  --requester agent:coding-agent \
  --operator ops:salik

# 4. Approve one escalated call, from the approver's own terminal
lokahi-approve --key-file reviewer.key \
  --operator reviewer:alice --node workstation-1 \
  --digest <action_digest> --decision yes \
  --approvals approvals.jsonl
```

## MCP server

`lokahi-mcp` is the standalone MCP surface a host connects to: `decide`, `receipt`, `verify`, `compile`, `ratify` and `conformance`. (`lokahi-gate` is the other shape: a transparent gate in front of another MCP server.) One command runs it from the published package:

```bash
uvx --from 'lokahi[mcp,signatures]' lokahi-mcp \
  --manifest manifest.json --key-file manifest.key --ledger lokahi-ledger.jsonl
```

The two extras are the MCP surface (`mcp`) and Ed25519 manifest verification (`signatures`). The manifest and keys come from the Quick start above. Point a host at the same command, with absolute paths:

```json title="claude_desktop_config.json, or Cursor's ~/.cursor/mcp.json"
{
  "mcpServers": {
    "lokahi": {
      "command": "uvx",
      "args": ["--from", "lokahi[mcp,signatures]", "lokahi-mcp",
               "--manifest", "/abs/path/manifest.json",
               "--key-file", "/abs/path/manifest.key",
               "--ledger", "/abs/path/lokahi-ledger.jsonl"]
    }
  }
}
```

```json title=".vscode/mcp.json"
{
  "servers": {
    "lokahi": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "lokahi[mcp,signatures]", "lokahi-mcp",
               "--manifest", "/abs/path/manifest.json",
               "--key-file", "/abs/path/manifest.key"]
    }
  }
}
```

```json title="opencode.json"
{
  "mcp": {
    "lokahi": {
      "type": "local",
      "command": ["uvx", "--from", "lokahi[mcp,signatures]", "lokahi-mcp",
                  "--manifest", "/abs/path/manifest.json",
                  "--key-file", "/abs/path/manifest.key"]
    }
  }
}
```

```yaml title="Hermes ~/.hermes/config.yaml"
mcp_servers:
  lokahi:
    command: uvx
    args: ["--from", "lokahi[mcp,signatures]", "lokahi-mcp",
           "--manifest", "/abs/path/manifest.json",
           "--key-file", "/abs/path/manifest.key"]
```

From Python:

```python
from lokahi import Action, Manifest, Signer, evaluate

signer = Signer(b"a-32-byte-development-key-000000")   # HMAC-SHA256; load your own key from a file
manifest = Manifest.from_dict(json.load(open("manifest.json"))).sign(signer)

action = Action(requester="agent:coding-agent", tool="shell.exec",
                features=["cmd"], jurisdiction="IN-DL", requester_operator="ops:salik")
verdict = evaluate(manifest, action, signer=signer)

print(verdict.verdict, verdict.allowed, verdict.reasons)
```

Passing `signer=` makes the call verify the manifest first, so an unsigned, tampered or expired manifest is refused before any rule runs. For the consent path, build a `ConsentFramework` and pass the votes in `consents=`. The Ed25519 types need `pip install "lokahi[signatures]"`.

A refused call comes back with the rule that refused it and the reason, which is what makes a gate reviewable after an incident. The gateway also exposes an AuthZEN authorization endpoint at `POST /access/v1/evaluation` for callers that already speak that protocol.

## Status and roadmap

- **Deterministic core is shipped.** Rules, digests, consent and the ledger run today. `lokahi` is on PyPI under Apache-2.0.
- **Enterprise preset verifies signatures once configured.** It ships in enforce mode; set a manifest path and a key to turn on signature verification, and until then the gate enforces the rules it holds locally.
- **The consent path uses the `signatures` extra.** The core rule engine runs without `cryptography`; the Ed25519 and approval paths install it.
- **Learned decisions are in preview.** They can only tighten a deterministic decision.
- **The gate is application-layer.** Pair it with OS or container isolation; an operator with root on the machine is outside its boundary.
- **Certification is scheduled.** SOC 2, ISO 27001 and an independent penetration test are scheduled post-pilot milestones.
- **Installed version.** `pip show lokahi` reports the version that runs.

## Links

- **Module map:** [`docs/MODULES.md`](https://github.com/Dirgha-AI/dirgha/blob/main/docs/MODULES.md) in the Dirgha repository
- **Quickstart:** [`docs/QUICKSTART.md`](docs/QUICKSTART.md) · **Decisions charter:** [`docs/decisions/CHARTER.md`](docs/decisions/CHARTER.md)
- **Security:** email [hello@dirgha.ai](mailto:hello@dirgha.ai) with `SECURITY` in the subject
- **Dirgha:** [github.com/Dirgha-AI/dirgha](https://github.com/Dirgha-AI/dirgha)

Apache-2.0. The name comes from the Hawaiian *lōkahi*, meaning unity or agreement: irreversible actions proceed only when independent people agree.
