# AGENTS.md — working in lokahi

Lokahi is a deterministic, fail-closed security gate for AI agents and
robots: it checks each tool/actuator call against a signed manifest,
requires out-of-band signed consent for irreversible actions, and appends
every decision to a hash-chained ledger. Start with `llms.txt` (cold-agent
map, including what is not built), then `docs/QUICKSTART.md`.

## Commands

```bash
python3 tools/mcp_stdio_proxy.py --self-test        # zero-install proof, stdlib only
python3 tools/mcp_stdio_proxy.py --version          # banner version == pyproject.toml
lokahi --version                                    # installed-package equivalent
python3 -m pytest tests/test_policy_frontends.py -q # Cedar/Rego frontends + banner
python3 -m pytest tests -q                          # full suite (counts live in STATUS.md)
python3 tools/conformance.py                        # compatibility contract
python3 tools/lokahi_sign.py keygen --ed25519 --out steward.key
```

Python >= 3.10 (`pyproject.toml`). On Windows use the `python` executable
for your interpreter; the paths and commands are otherwise identical.

## Where things live

| Path | What |
|---|---|
| `tools/lokahi.py` | Pure decision engine imported by the other tools. |
| `tools/mcp_stdio_proxy.py` | Gateway (stdio/HTTP), CLI, self-test. Also the `lokahi` console script. |
| `tools/lokahi_policy_frontends.py` | Cedar/Rego subset compilers into Lokahi rule IR (`parse_cedar_to_ir`, `parse_rego_to_ir`, `evaluate_ir`). |
| `tools/lokahi_sign.py` / `lokahi_approve.py` / `lokahi_evidence.py` | Keys, signing, approvals, evidence packs. |
| `tools/` (other files) | Consent, telemetry, tool pinning, VLA/robot gate, dry-run diff/simulate. |
| `policies/` | Unsigned sector manifest templates. Sign before use. |
| `docs/` | Human docs; `QUICKSTART.md` is the onboarding path. |
| `tests/` | Pytest suite, one file per surface. |
| `skills/` | Bundled agent skills. |

Note on packaging: `pyproject.toml` maps `[tool.setuptools] package-dir`
`lokahi = tools`, so files in `tools/` are the shipped package modules.

## Invariants — do not weaken these

1. **Fail closed.** Silence means no. Any error, missing key, expired or
   unsigned manifest, or unanswered approval window is a refusal with a
   named reason — never a pass, never a silent skip.
2. **Robot policies refuse on error (T-163).** In the `robot` profile an
   erroring or unmapped Cedar/Rego policy emits a fail-closed REFUSE rule
   and discards every other rule. Never skip the broken statement and
   enforce the rest.
3. **Refuse beats allow.** Cedar `forbid` and Rego `deny` take precedence
   over `permit`/`allow`; the IR default verdict is REFUSE.
4. **The request is data, never control.** Agent-supplied Lokahi control
   metadata is refused. Approvals are out-of-band signed records bound to
   the exact call (tool + argument digest).
5. **A signed manifest is mandatory** for the gateway. Without a
   verification key the gateway refuses to start.
6. **One version.** `pyproject.toml` `[project] version` is the release
   version. The proxy banner reads it via `importlib.metadata.version`
   with a `pyproject.toml` fallback — never hardcode a version in output.
7. **Stdlib-only core.** No new runtime dependencies for the engine or the
   policy frontends. Optional extras (`signatures`, `wasm`, `mcp`) must
   degrade to a refusal that names the missing extra, never a silent pass.
8. **UTF-8 console.** Entry points reconfigure stdout/stderr with
   `reconfigure(encoding="utf-8", errors="replace")` so narrow-codepage
   terminals cannot crash the gate.

## Editing rules

- Reproduce first: for a bug fix, write or cite the failing test/command
  before changing code; keep the named refusal reason exact in assertions.
- Run the smallest relevant test file while working and the full suite
  before submitting. Report results as command + exit code + output tail,
  never as counts from memory — `STATUS.md` is generated from a real run;
  do not hand-edit counts into docs, `llms.txt`, or this file.
- Keep new parsers deterministic and pure-Python: a construct outside the
  documented subset is an error entry, not a best-effort guess.
- Scope changes to the task's allowed paths. Do not edit sibling tools
  owned by another work item, and do not change proxy decision logic for a
  version/docs task (or vice versa).
- Licence: Apache-2.0 (`LICENSE`). Every adopted dependency needs a pinned
  version and a NOTICE entry; prefer integrating a maintained library over
  building a commodity (auth, billing, email, analytics, search, queues).

## What is not built

See the "What is not built" section of `llms.txt` and the open entries in
`BUGS.md`. In particular: no full OPA/Cedar engine, no OS sandboxing, no
independent security review yet, and the learned decisions tier is
experimental and excluded from the safety guarantee. Do not claim these
exist in docs, tests, or commit messages.
