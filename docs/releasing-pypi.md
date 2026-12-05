# Releasing lokahi to PyPI (trusted publishing)

**Status: ready, not uploaded.** This milestone prepares everything and
uploads nothing. The one-time PyPI/GitHub configuration below and the
actual upload are Salik's steps. No push, tag, or publish happened in
lokahi-M4, and this runbook is the record of how the upload is meant to
happen later.

Integrate-first (factory `POLICY.md`): publishing is a commodity, so it is
adopted, not built — PyPA's documented GitHub Actions OIDC pattern with
`pypa/gh-action-pypi-publish` (BSD-3-Clause, see the pin table below; safe
for this Apache-2.0 project under the policy license ladder, and it runs
only in CI, never in the shipped distribution). What is ours here is only
the wiring and this runbook.

## Where PyPI and this repository disagree (checked 2026-12-05)

- PyPI `lokahi` latest release is **1.3.0** (releases on PyPI:
  0.1.4.post1, 1.1.0, 1.2.0, 1.3.0 — from `https://pypi.org/pypi/lokahi/json`).
  pip users therefore get 1.3.0 code.
- This repository's newest tag is **v1.3.2**; v1.3.1 and v1.3.2 were tagged
  but never uploaded, and the receipt-compat changes (M3) sit on top of
  v1.3.2.
- The next upload is therefore **1.3.3**: publishing "1.3.2" now would put
  M3-containing code under the version of the v1.3.2 tag, which is exactly
  the tag≠upload confusion above. The bump is last-digit only and is made
  in all three places the repo holds in sync (`tests/test_version_consistency.py`):
  `pyproject.toml`, `lokahi.__version__` in `tools/lokahi.py`, and the
  newest dated `CHANGELOG.md` entry.
- PyPI publishes no download counts via API (BigQuery only), so this
  milestone states no adoption numbers anywhere.

## Metadata audit (`pyproject.toml`, before → after)

Fix only what is verifiably wrong; everything else is reported unchanged.

| Field | Before | After | Why |
|---|---|---|---|
| `name` | `lokahi` | unchanged | Matches the existing PyPI project. |
| `version` | `1.3.2` | `1.3.3` | See the version reasoning above; `pyproject.toml` is the packaging declaration, `lokahi.__version__` and the newest CHANGELOG entry must agree with it (consistency test). |
| `description` | present | unchanged | One-line summary; matches the PyPI 1.3.0 summary. |
| `readme` | `README.md` | unchanged | File exists at the repo root; markdown content type is inferred from the suffix. |
| `license` | `"Apache-2.0"` + `license-files = ["LICENSE"]` | unchanged | SPDX expression matches the repo `LICENSE` exactly (Apache License, Version 2.0). |
| `project.urls` Homepage/Repository | `https://github.com/Dirgha-AI/lokahi` | unchanged | Matches the `origin` remote and the PyPI 1.3.0 project URLs. |
| `project.urls` Issues | *(absent)* | `https://github.com/Dirgha-AI/lokahi/issues` | The one verifiably missing URL of the Homepage/Repository/Issues set. |
| `project.urls` Documentation/Changelog | present | unchanged | Already point at the GitHub repo. |
| `requires-python` | `>=3.10` | unchanged | Matches the 3.10 floor of the CI matrix in `.github/workflows/ci.yml`. |
| `dependencies` | `[]` | unchanged | Core is stdlib-only by design (stated in README/optional-dependency comments); nothing to pin. |
| optional dependencies | lower bounds (`cryptography>=42.0`, `wasmtime>=15.0`, `fastmcp>=2.12`, …); `coal`/`pin`/`ruckig` bare | unchanged | Library extras use lower bounds, not exact pins; inventing floors for the three bare VLA backend names would be unverifiable, so they stay as they are. |
| `classifiers` | *(absent)* | unchanged | Optional; the SPDX `license` expression supersedes a license classifier. The build + `twine check` proof below is the gate. |
| build system | `setuptools>=61.0`, `wheel` | unchanged | The repo's existing build path (`python -m build` in CI and in the old publish workflow); isolated builds resolve the newest satisfying setuptools. |

## The workflow: `.github/workflows/publish-pypi.yml`

- Triggers: `release: [published]` and `workflow_dispatch` with a
  boolean `dry_run` input **defaulting to true**. There is no
  push/pull-request trigger, so the workflow cannot fire — let alone
  upload — on a plain push or PR.
- Jobs: `build` (checkout, Python 3.12, the legacy gate tests from the old
  publish workflow, `python -m build`, `twine check dist/*`, artifact
  upload) → `publish` (downloads the artifact, uploads via the PyPA
  action). Keeping build and publish separate is PyPA's documented
  pattern: the publishing job only downloads already-built files.
- `publish` runs only on a published release or on a manual dispatch with
  `dry_run == false` (`if: github.event_name == 'release' || inputs.dry_run == false`).
  A default dispatch builds and checks, then skips `publish`.
- `publish` carries `environment: pypi` (URL `https://pypi.org/p/lokahi`)
  and the only `id-token: write` permission in the file; the top-level
  and build-job permissions are `contents: read` only. No PyPI token or
  password exists anywhere in this setup.
- Every action is pinned by full commit SHA with a version comment:

  | Action | Pin | Version | Source (fetched 2026-12-05) |
  |---|---|---|---|
  | `pypa/gh-action-pypi-publish` | `7245906fb61fa33a13554f9d5fb856fe61758086` | v1.14.3 | https://github.com/pypa/gh-action-pypi-publish/releases/tag/v1.14.3 (annotated tag `aef6c9b6…` dereferences to this commit; release published 2026-10-20) |
  | `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | v4 | `GET https://api.github.com/repos/actions/checkout/commits/v4` |
  | `actions/setup-python` | `a26af69be951a213d495a4c3e4e4022e16d87065` | v5 | `GET https://api.github.com/repos/actions/setup-python/commits/v5` |
  | `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | v4 | `GET https://api.github.com/repos/actions/upload-artifact/commits/v4` |
  | `actions/download-artifact` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | v4 | `GET https://api.github.com/repos/actions/download-artifact/commits/v4` |

### Retired: the old publish workflow (2026-12-05)

`.github/workflows/publish.yml` was retired on 2026-12-05, in the final
commit of `mlai/lokahi-M5-temporal-merge`, so the deletion lands on the
default branch in the same push as `publish-pypi.yml` — before any
release or upload. Reason: it also triggered on `release: [published]`
(a dual-trigger race — both workflows would attempt the same immutable
upload) and used the floating pin
`pypa/gh-action-pypi-publish@release/v1`, a mutable-ref supply-chain
risk. Replacement: `.github/workflows/publish-pypi.yml` alone (same
trusted-publishing path, action pinned by full commit SHA). The
workflows directory now contains only `ci.yml` and `publish-pypi.yml`.

## Release sequence — the exact order

1. **Push the release line (coordinator, after audit).** Push branch
   `release/2026-12-04/lokahi` only — no tag and no GitHub Release are
   created in this step. The push puts `.github/workflows/publish-pypi.yml`
   on the repository (the prerequisite in "Triggering the upload" below).
2. **Salik configures the PyPI pending publisher** for the existing
   `lokahi` project: `Dirgha-AI` / `lokahi` / `publish-pypi.yml` / `pypi`
   (the four values in "One-time setup" below, matching the workflow
   header byte-for-byte), plus the GitHub environment `pypi`.
3. **Create the GitHub Release `v1.3.3`** — or dispatch the workflow with
   `dry_run=false`. A default `dry_run=true` dispatch first is the
   recommended no-upload rehearsal (see "Triggering the upload").
4. **Verify the upload:** `pip install lokahi==1.3.3` in a clean venv and
   confirm `importlib.metadata.version('lokahi')` prints `1.3.3` — not
   `lokahi --version`, which exits 2 (see "Post-upload verification").

## One-time setup (Salik only — nothing here was done in M4)

The four values below must match `.github/workflows/publish-pypi.yml`
byte-for-byte. They are also stated in that file's header comment.

| Setting | Exact value |
|---|---|
| GitHub repository owner | `Dirgha-AI` |
| GitHub repository name | `lokahi` |
| Workflow filename | `publish-pypi.yml` |
| GitHub environment name | `pypi` |

### 1. PyPI pending publisher (existing project `lokahi`)

1. Go to https://pypi.org/manage/projects/ and click **Manage** on
   `lokahi` (sign in as the project owner).
2. Click **Publishing** in the project sidebar.
3. Under the GitHub Actions publisher form, enter:
   - Owner: `Dirgha-AI`
   - Repository name: `lokahi`
   - Workflow name: `publish-pypi.yml` (filename only, no path)
   - Environment name: `pypi`
4. Click **Add**. The publisher is registered for the existing project
   (for a brand-new project this creates a *pending* publisher at
   https://pypi.org/manage/account/publishing/; `lokahi` already exists
   on PyPI, so it is added directly).

### 2. GitHub environment `pypi`

1. In `Dirgha-AI/lokahi` on GitHub: **Settings → Environments → New environment**.
2. Name it exactly `pypi`.
3. Recommended (PyPA's guide requires manual approval for the publishing
   environment): add yourself under **Required reviewers**, so every
   publish job waits for your approval in the Actions tab before the
   PyPA action runs. No secrets belong in this environment — trusted
   publishing needs none.

After these two steps, no further configuration is needed: the workflow's
`id-token: write` permission mints a short-lived PyPI token per run.

## Triggering the upload

Prerequisite: this workflow must be on the repository's default branch
(GitHub only offers `workflow_dispatch`, and only runs release workflows,
from files present there), and the retired `publish.yml` step above must
be done. The version to publish is whatever `pyproject.toml` declares at
the tagged/dispatched commit — for the next release, **1.3.3**.

Recommended order — dry run first:

1. **Dry run (uploads nothing):** GitHub → **Actions → Publish to PyPI →
   Run workflow**, leave `dry_run` at its default `true`. The `build` job
   runs the gate tests, builds sdist+wheel, and `twine check`s them; the
   `publish` job is skipped.
2. **Real upload, one of:**
   - Create and publish a GitHub release `v1.3.3` targeted at the commit
     carrying the 1.3.3 version bump (**Releases → Draft a new release**,
     tag `v1.3.3`, then **Publish release**). The `release: [published]`
     trigger uploads automatically (plus the environment approval wait,
     if configured).
   - Or **Actions → Publish to PyPI → Run workflow** with
     `dry_run` explicitly set to `false`.

Never upload the same version twice: PyPI versions are immutable (see
Rollback).

## Post-upload verification

```bash
pip index versions lokahi
# lokahi (1.3.3)   <- 1.3.3 must be listed first
curl -s https://pypi.org/pypi/lokahi/json \
  | python -c "import json,sys; print(json.load(sys.stdin)['info']['version'])"
# 1.3.3

python -m venv /tmp/lokahi-pypi-check
/tmp/lokahi-pypi-check/bin/pip install "lokahi[signatures]==1.3.3"
/tmp/lokahi-pypi-check/bin/python -c "import importlib.metadata; print(importlib.metadata.version('lokahi'))"
# 1.3.3
```

Notes on the two checks people reach for first:

- `lokahi --version` is **not** a usable check: the `lokahi` entry point
  (`tools/mcp_stdio_proxy.py:main`) defines no `--version` argument, so
  argparse exits 2. Use `importlib.metadata.version('lokahi')` as above.
- Receipt-compat smoke command from M3 (needs the `signatures` extra
  installed above, and a checkout of the 1.3.3 tag for the fixture paths):

```bash
/tmp/lokahi-pypi-check/bin/lokahi-receipt verify --format dirgha-receipt \
  tests/fixtures/receipt_compat/dirgha-trace-demo.json \
  --pubkey tests/fixtures/receipt_compat/dirgha-trace-demo.pub.pem
# [PASS] entries — 4 entries
# [PASS] chain — chain 4/4 from GENESIS
# [PASS] chain_head — entryCount and chainHead match the last entry
# [PASS] signature — ed25519 signature valid (RFC8785-Ed25519)
# notChecked: seq_contiguity
# RECEIPT VERIFIED        (exit 0)
```

(On Windows, use `.venv\Scripts\python.exe` / `lokahi-receipt.exe`
equivalents; the semantics are identical.)

## Rollback

PyPI versions are **immutable**: a published version cannot be deleted
and re-uploaded, and the same version number cannot be reused. If an
upload is bad (wrong files, wrong version), the fix is a **new patch
release** — bump the last digit in all three version declarations
(`pyproject.toml`, `lokahi.__version__`, newest CHANGELOG entry), tag it,
and publish that. Yanking a bad version only hides it from default
installs; it stays installable by exact pin, so it is a tourniquet, not
a rollback. Deleting a GitHub release/tag does not delete anything from
PyPI.

## Local proof for this milestone (dirgha-server, no upload)

Everything below ran on `dirgha-server` (host `srv1215542`), checkout
copy at `/root/dirgha-test/lokahi-m4-pypi-workflow`, test venv
`/root/dirgha-test/venvs/lokahi` (Python 3.12.3) — the authoritative
Linux gate, not a local run. Build artifacts were produced only on the
server and were not committed.

Commands run (from `/root/dirgha-test/lokahi-m4-pypi-workflow`):

```bash
/root/dirgha-test/venvs/lokahi/bin/python -m pytest -q
/root/dirgha-test/venvs/lokahi/bin/python tools/conformance.py
/root/dirgha-test/venvs/lokahi/bin/python tests/test_core.py
/root/dirgha-test/venvs/lokahi/bin/python tests/test_decisions.py
rm -rf dist build lokahi.egg-info tools/lokahi.egg-info .pytest_cache
/root/dirgha-test/venvs/lokahi/bin/python -m build
python3 -m twine check dist/*        # twine run from the tools venv below
python3 /tmp/yaml_check_m4.py         # workflow/runbook assertions (throwaway, server-only)
```

`twine` was not present in the lokahi test venv, so it was installed into
a separate verification-only venv outside the checkout
(`/root/dirgha-test/venvs/lokahi-m4-tools`, `twine version 7.0.0`). No
repository dependency was added or changed by that; the test venv and
the tree under test were untouched by it.

Exact results:

```text
899 passed, 15 skipped, 12 subtests passed in 20.93s     (pytest -q, exit 0;
  same counts as the M3 baseline: 899 passed, 15 skipped, 12 subtests passed)
28/28 checks passed                                       (conformance, exit 0)
Ran 74 tests in 0.038s / OK                               (tests/test_core.py)
Ran 32 tests in 1.687s / OK                               (tests/test_decisions.py)
Successfully built lokahi-1.3.3.tar.gz and lokahi-1.3.3-py3-none-any.whl
  lokahi-1.3.3-py3-none-any.whl  2.4M  sha256 b26079d4a8ea8a7ac3538c3f2904b1d1d9a32ec70986f8f3c423094030038fa3
  lokahi-1.3.3.tar.gz            2.4M  sha256 2da9bddc5cbf25054d0dd0ba883f6f04167b6d64b2483728f38b2354dff57b30
Checking dist/lokahi-1.3.3-py3-none-any.whl: PASSED
Checking dist/lokahi-1.3.3.tar.gz: PASSED                 (twine check, exit 0)
```

Wheel/sdist inspection (stdlib `zipfile`/`tarfile` over the built
artifacts): wheel has 57 entries, `top_level.txt` is exactly `lokahi`,
`RECORD` has 57 lines, entry names contain no absolute paths or
backslashes (`[]`), and a content scan for private-key headers and
host paths (`/root/dirgha-test`, `C:\Users`, `D:\Programs`, …) found
nothing (`[] total: 0`). Wheel `METADATA` (Metadata-Version 2.4) carries
`Name: lokahi`, `Version: 1.3.3`, `License-Expression: Apache-2.0`,
`License-File: LICENSE`, `Requires-Python: >=3.10`, all five
`Project-URL` values including the new
`Issues, https://github.com/Dirgha-AI/lokahi/issues`, and the
`Provides-Extra` set (`signatures`, `wasm`, `mcp`, `safety-gymnasium`,
`vla-geometry`, `vla-kinematics`, `vla-replan`, `vla`, `slm`, `all`,
`dev`). The sdist (111 entries) carries the same `PKG-INFO`
name/version/license.

Workflow proof (system `python3`, PyYAML 6.0.3, parser reads the bare
`on:` key as boolean `True`):

```text
yaml parse: OK
triggers: ['release', 'workflow_dispatch']
dry_run input: {'description': 'Build and twine-check only (true), or upload to PyPI (false)', 'required': True, 'type': 'boolean', 'default': True}
push/pull_request triggers: absent
publish.if: ${{ github.event_name == 'release' || inputs.dry_run == false }}
publish.environment: {'name': 'pypi', 'url': 'https://pypi.org/p/lokahi'}
top permissions: {'contents': 'read'}
publish permissions: {'contents': 'read', 'id-token': 'write'}
all uses pinned by full 40-hex SHA: OK
pypa pin + version comment: OK
runbook/YAML name match (environment='pypi', workflow=publish-pypi.yml, owner=Dirgha-AI, repo=lokahi): OK
YAML CHECKS PASSED
```

Clean-venv smoke from the locally built wheel (venv at
`/tmp/lokahi-m4-clean-venv` on the server, wheel installed from
`dist/` — this simulates the post-upload check without any upload):

```text
metadata version: 1.3.3                                  (exit 0)
lokahi: error: unrecognized arguments: --version         (exit 2, as the
  runbook above states: the CLI has no --version flag)
[PASS] entries — 4 entries
[PASS] chain — chain 4/4 from GENESIS
[PASS] chain_head — entryCount and chainHead match the last entry
[PASS] signature — ed25519 signature valid (RFC8785-Ed25519)
notChecked: seq_contiguity
RECEIPT VERIFIED                                         (exit 0)
```

Nothing was pushed, tagged, or uploaded in this milestone. The server
checkout copy and its `dist/` artifacts are disposable verification
state, not release artifacts.
