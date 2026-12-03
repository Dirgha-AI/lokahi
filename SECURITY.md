# Security Policy

## Reporting a vulnerability

Email [`hello@dirgha.ai`](mailto:hello@dirgha.ai).

**Do not open a public issue, pull request or discussion for a security report.**
A public report exposes the defect before a fix is available.

Please include:

- the version or commit you tested (`pyproject.toml` and `CHANGELOG.md` record the version);
- the smallest reproduction you have, with the command and its output;
- the impact, and whether the failure is fail-open or fail-closed.

We will acknowledge your email and tell you whether we can reproduce it. This is
a small project with no bug-bounty program and no guaranteed response time; we
prioritize reports that show an action being allowed that should have been
refused.

## Scope

Lokahi is a deterministic gate, not a proof. It checks a proposed action against
a signed manifest, an m-of-n Ed25519 consent quorum and a rule set, and records
the decision to a hash-chained ledger. A defect in the gate itself — a path that
authorizes an action the manifest forbids — is in scope, and the internal audit
found one.

## Known limitations (not vulnerabilities)

These are documented boundaries, stated here so a report does not repeat them:

- **The audit is internal.** [`AUDIT_REPORT.md`](AUDIT_REPORT.md) is a
  pre-release audit of record. No independent external cryptographic or safety
  review has been completed; it is on the roadmap.
- **The consent-bypass defect (C1) is fixed.** In v1.0.0 a configured
  `ConsentFramework` let a single colluding validator authorize a crush force
  164× the signed envelope. In v1.0.1 `evaluate()` always runs and consent can
  only promote an `ESCALATE`; the fix is covered by
  `tests/test_audit_regressions.py::TestC1ConsentCannotBypassRules`.
- **Ed25519 is not threshold signing.** Each validator signs independently and
  the gate counts distinct valid signatures. There is no key splitting and no
  FROST group key; a compromised gate operator can see every signature.
- **Distinct approvers are assumed, not proven.** Two different approver IDs are
  trusted to be two different people; disjointness attestation is roadmap.
- **The gate is not OS sandboxing.** It decides on tool requests and can proxy
  MCP traffic; it does not inspect arbitrary downstream side effects.
- **The learned decisions tier and the VLA gate are experimental** and excluded
  from the safety claim. See [`BUGS.md`](BUGS.md) for the open limits and the
  defects that have been fixed.

## Supported versions

The latest tagged release receives security fixes. The current version is
`1.3.1` (`pyproject.toml`).
