# Auto-merge rail

The autonomous pipeline merges routine pull requests without a founder in the loop. Three workflows decide the outcome: `ci-fast.yml`, `auto-merge.yml` and `ci-heavy.yml`.

## The fast gate

`ci-fast.yml` runs on every pull request. It blocks the merge until six checks pass: `lint`, `unit`, `dak-rust`, `drift`, `secret-scan` and `review-guard`. The drift gate workflow is required too. The target is under five minutes.

`unit` runs the fast floor: core, decisions, request schema, fail-closed corpus, doc claims, version consistency, dependency discipline, exit codes and policy frontends. `dak-rust` runs the dak Rust workspace as root and asserts the V-00 test ran. The full suite matrix, witness conformance, policy and OPA dry run, L7 corpus, receipt path, WASM kernel, cargo-audit, packaging and the adversarial/fuzz rig run after merge in `ci-heavy.yml`.

## Labels

| Label | Meaning |
| --- | --- |
| `auto-merge` | The pull request is opted in to the rail. |
| `risk:low` | Small change: five files or fewer, 200 lines or fewer. |
| `risk:medium` | Larger change that still passes the guard. |
| `risk:high` | Founder-gate change. Never auto-merges. |
| `founder-gate` | Touches a founder-gate path or exceeds the blast radius. |
| `needs-human` | Three failed attempts, a conflict, or a human decision. |
| `review:approved` | Review approved, as a fallback for the `river-review` status. |

## Founder gate

A pull request is founder-gate when any changed path matches the list in `scripts/auto-merge-guard.mjs`. The list covers publish workflows, the CI merge-gate workflows, `CODEOWNERS`, the decision engine, gateway, policy frontends, fail-closed and killswitch code, signing, approvals, consent, evidence, ACL, authzen, OAuth, ledger signing, verify and verdict chain, the witness verifier/attestation/ledger, the dak policy/gateway/sandbox crates, the Helm chart, and paper/submissions/grants paths.

A version bump in `pyproject.toml`, `CITATION.cff`, the Helm chart or `tools/lokahi.py` is founder-gate too. So is a blast radius over 15 files or 800 changed lines, outside fixtures, lockfiles and generated assets.

A founder-gate pull request gets the `founder-gate` label. The guard removes `auto-merge` and posts the reason. A founder or the Captain merges it after review.

## The review signal

`review-guard` is deterministic. It checks four things:

- every changed path is inside the `## Scope` block of the pull request body;
- source changes add or update a test;
- no founder-gate path is touched;
- the blast radius is inside the limit.

The model review is a commit status named `river-review` on the exact head commit. The reviewer sets it with `gh api repos/Dirgha-AI/lokahi/statuses/<sha> -f state=success -f context=river-review -f description="..."`. The `review:approved` label works as a fallback and also wakes the guard.

## Enable auto-merge

Add the `auto-merge` label when the pull request opens. `auto-merge.yml` then checks the required checks on the head commit and the `river-review` status. When both pass, it runs `gh pr merge --auto --squash --delete-branch`.

When the branch is behind `main`, the guard runs `gh pr update-branch` first. A conflict adds `needs-human` and stops the rail.

## Bounce and retry

When a required check or `river-review` fails, the guard posts a comment with the failing check name and the last 60 lines of the failing log. The comment carries a `<!-- loop-attempt:N -->` marker.

The worker fixes the branch and pushes again. After three failed attempts the guard adds `needs-human` and removes `auto-merge`.

## Post-merge heavy verification

`ci-heavy.yml` runs on every push to `main`, nightly and on dispatch. It runs the full suite matrix, witness conformance, policy and OPA dry run, L7 corpus, receipt path, WASM kernel, cargo-audit over all three lockfiles, packaging and the adversarial/fuzz rig. A failure opens a P0 issue labelled `post-merge-regression` and `p0` with the failing commit.

`auto-merge.yml` dispatches `ci-heavy.yml` on `main` after an auto-merged pull request lands. A merge made with the workflow token does not trigger `push` workflows.

`scripts/post-merge-heavy.sh` triggers the same heavy suite from the local dispatcher. Pass `--instabox` to run it on an InstaBox sandbox instead.

## Setup

Run `scripts/setup-auto-merge.sh Dirgha-AI/lokahi` once. It is idempotent. It turns on auto-merge, squash-only merges and branch deletion and creates the labels. Branch protection is managed separately by `scripts/setup-branch-protection.sh` in `Dirgha-AI/.github`.

Use `--check` to report drift without writing, and `--dry-run` to print the plan.

## Rollback and pause

Revert the squash commit on `main` with a pull request. The revert runs through the same rail.

To pause the rail for one pull request, remove the `auto-merge` label. To pause it for the repository, turn off auto-merge in the repository settings.
