# Releasing lokahi to PyPI (trusted publishing)

**Status: 1.3.4 is live on PyPI** (uploaded 2026-12-28 from the `v1.3.4` GitHub
release, tag commit `12ca9f2`). The wheel and sdist hashes match the GitHub
release assets (wheel `sha256:470ceedd…`, sdist `sha256:3c71c581…`), and the
CycloneDX/SPDX SBOMs and `SHA256SUMS` are attached to the release. The
container image `ghcr.io/dirgha-ai/lokahi:1.3.4` is pinned by digest
`sha256:8ad6e59b…` in `deploy/helm/lokahi/values.yaml`. The 27 Dec re-tag of
v1.3.3 failed with a duplicate-version 400 because 1.3.3 was already uploaded;
1.3.4 is the first upload carrying the post-10-Dec tree. The one-time
PyPI/GitHub configuration below is already in place; the upload itself is
triggered by the release, not by a local command.

Integrate-first (factory `POLICY.md`): publishing is a commodity, so it is
adopted, not built — PyPA's documented GitHub Actions OIDC pattern with
`pypa/gh-action-pypi-publish` (BSD-3-Clause, see the pin table below; safe
for this Apache-2.0 project under the policy license ladder, and it runs
only in CI, never in the shipped distribution). What is ours here is only
the wiring and this runbook.

## PyPI state (checked 2026-12-28)

- PyPI `lokahi` latest release is **1.3.4** (uploaded 2026-12-28; releases on
  PyPI: 0.1.4.post1, 1.1.0, 1.2.0, 1.3.0, 1.3.3, 1.3.4 — from
  `https://pypi.org/pypi/lokahi/json`). `pyproject.toml` declares 1.3.4, so
  PyPI and this repository agree; pip users get 1.3.4 code.
- The v1.3.3 tag was re-cut on 27 Dec at `b04a65fc` and the publish run
  failed with HTTP 400 (`File already exists`) for
  `lokahi-1.3.3-py3-none-any.whl`. PyPI versions are immutable: a re-tag
  cannot republish a version, and the 27 Dec tree was never uploaded.
- 1.3.4 carries the post-10-Dec tree (OPA parity pack, principal binding,
  fail-closed hardening, adversarial/fuzz/kill-tamper suites, drift gate) plus
  the release-integrity fixes. The bump is last-digit only and is made in
  every place the repo holds in sync (`tests/test_version_consistency.py`,
  `tests/test_doc_claims.py`): `pyproject.toml`, `lokahi.__version__` in
  `tools/lokahi.py`, the newest dated `CHANGELOG.md` entry, `CITATION.cff`,
  the Helm chart and the docs that state the tree version.
- The `v1.3.4` tag is commit `12ca9f2`; `main` has Unreleased changes on top
  of it (folded Dirgha Witness, Node.js witness validator, L7 corpus gate,
  `dak` Rust CI, auto-merge rail) that will ship in the next version.
- PyPI publishes no download counts via API (BigQuery only), so this
  runbook states no adoption numbers anywhere.

## Metadata audit (`pyproject.toml`, before → after)

Fix only what is verifiably wrong; everything else is reported unchanged.

| Field | Before | After | Why |
|---|---|---|---|
| `name` | `lokahi` | unchanged | Matches the existing PyPI project. |
| `version` | `1.3.3` | `1.3.4` | See the version reasoning above; `pyproject.toml` is the packaging declaration, `lokahi.__version__` and the newest CHANGELOG entry must agree with it (consistency test). |
| `description` | present | unchanged | One-line summary; matches the PyPI 1.3.0 summary. |
| `readme` | `README.md` | unchanged | File exists at the repo root; markdown content type is inferred from the suffix. |
| `license` | `"Apache-2.0"` + `license-files = ["LICENSE"]` | unchanged | SPDX expression matches the repo `LICENSE` exactly (Apache License, Version 2.0). |
| `project.urls` Homepage/Repository | `https://github.com/Dirgha-AI/lokahi` | unchanged | Matches the `origin` remote and the PyPI 1.3.0 project URLs. |
| `project.urls` Issues | *(absent)* | `https://github.com/Dirgha-AI/lokahi/issues` | The one verifiably missing URL of the Homepage/Repository/Issues set. |
| `project.urls` Documentation/Changelog | present | unchanged | Already point at the GitHub repo. |
| `requires-python` | `>=3.10` | unchanged | Matches the 3.10 floor of the CI matrix in `.github/workflows/ci-heavy.yml`. |
| `dependencies` | `[]` | unchanged | Core is stdlib-only by design (stated in README/optional-dependency comments); nothing to pin. |
| optional dependencies | lower bounds (`cryptography>=42.0`, `wasmtime>=15.0`, `fastmcp>=2.12`, …); `coal`/`pin`/`ruckig` bare | `xml = ["defusedxml>=0.7"]` added; `all` includes it | Hardened XML parsing for URDF and JUnit reports; the stdlib fallback refuses DTD/ENTITY declarations, so the core stays zero-install. |
| `classifiers` | *(absent)* | unchanged | Optional; the SPDX `license` expression supersedes a license classifier. The build + `twine check` proof below is the gate. |
| build system | `setuptools>=61.0`, `wheel` | unchanged | The repo's existing build path (`python -m build` in CI and in the old publish workflow); isolated builds resolve the newest satisfying setuptools. |

## The workflow: `.github/workflows/publish-pypi.yml`

- Triggers: `release: [published]` and `workflow_dispatch` with a
  boolean `dry_run` input **defaulting to true**. There is no
  push/pull-request trigger, so the workflow cannot fire — let alone
  upload — on a plain push or PR.
- Jobs: `build` → `verify-provenance` → `publish` → `release-assets`.
  - `build`: checkout, Python 3.12, the legacy gate tests, a **pre-upload
    version check** that queries `https://pypi.org/pypi/lokahi/json` and fails
    with a clear message when the declared version already exists (or when a
    release tag does not match `pyproject.toml`), two independent clean
    `git archive HEAD` builds with the same `SOURCE_DATE_EPOCH` and a
    byte-for-byte comparison of the wheel and normalized sdist
    (`scripts/release_integrity.py compare`), `twine check dist/*`, CycloneDX
    and SPDX SBOMs (`anchore/sbom-action`, Syft pinned to v1.57.2) whose root
    component/package must match the `pyproject.toml` name and version
    (`scripts/release_integrity.py sbom`), `SHA256SUMS` over wheel, sdist and
    SBOMs, and a GitHub SLSA build-provenance attestation
    (`actions/attest-build-provenance`).
  - `verify-provenance`: downloads the exact artifacts from this run, checks
    `SHA256SUMS`, and uses `gh attestation verify` with the repository, exact
    signer workflow, source commit, source ref and SLSA v1 predicate pinned.
    It exports the verified Sigstore bundle as `lokahi.intoto.jsonl` and
    verifies every wheel, sdist, SBOM and `SHA256SUMS` again against that
    bundle before storing `verified-release-assets`. A missing, wrong-builder,
    wrong-commit or invalid attestation stops the train.
  - `publish`: needs `verify-provenance` and uses only
    `verified-release-assets`, staging its wheel and sdist for upload via the
    PyPA action (Trusted Publishing OIDC; PEP 740 attestations are generated by
    the action). No separately uploaded build artifact reaches PyPI. Keeping
    build and publish separate is PyPA's documented pattern: the publishing job
    only stages already verified files.
  - `release-assets`: on a published release, attaches the wheel, sdist,
    SBOMs, `SHA256SUMS` and signed offline-verifiable
    `lokahi.intoto.jsonl` provenance bundle to the GitHub release with
    `gh release upload`.
- `publish` runs only after signed provenance verification succeeds, and only
  on a published release or on a manual dispatch with
  `dry_run == false` (`if: github.event_name == 'release' || inputs.dry_run == false`).
  A default dispatch builds and checks, then skips `publish`.
- `publish` carries `environment: pypi` (URL `https://pypi.org/p/lokahi`)
  and `id-token: write` for Trusted Publishing; `build` carries
  `id-token: write` and `attestations: write` for the provenance attestation;
  `verify-provenance` has `attestations: read` and denies publication when the
  strict signature/identity check fails; the top-level permissions are
  `contents: read` only. No PyPI token or password exists anywhere in this setup.
- Every action is pinned by full commit SHA with a version comment:

  | Action | Pin | Version |
  |---|---|---|
  | `pypa/gh-action-pypi-publish` | `7245906fb61fa33a13554f9d5fb856fe61758086` | v1.14.3 |
  | `actions/checkout` | `3d3c42e5aac5ba805825da76410c181273ba90b1` | v7.0.1 |
  | `actions/setup-python` | `6d4fd22b20465ccc0f7354476588e8df7c9ca0e0` | v7.1.0 |
  | `actions/upload-artifact` | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | v7.0.2 |
  | `actions/download-artifact` | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | v8.0.2 |
  | `anchore/sbom-action` | `dfcb83b97731532d72be422cbc51ee64adb6fd56` | v0.24.4 |
  | Syft (inside `anchore/sbom-action`) | `v1.57.2` (`syft-version` input) | v1.57.2 |
  | `actions/attest-build-provenance` | `4d101475d8b20a2381f78447822ac1eab6504dd8` | v4.2.2 |

### Retired: the old publish workflow (2026-12-05)

`.github/workflows/publish.yml` was retired on 2026-12-05 in commit `6f833ec`
(`chore(pypi): retire publish.yml, publish-pypi.yml is the only upload path`),
and it is absent from `main` and from the `v1.3.3` tag. Reason: it also
triggered on `release: [published]` (a dual-trigger race — both workflows
would attempt the same immutable upload) and used the floating pin
`pypa/gh-action-pypi-publish@release/v1`, a mutable-ref supply-chain risk.
Replacement: `.github/workflows/publish-pypi.yml` alone (same
trusted-publishing path, action pinned by full commit SHA).
`tests/test_doc_claims.py` fails if `publish.yml` is ever restored, if any
workflow other than `publish-pypi.yml` gains a `release:` trigger, or if any
other workflow references `gh-action-pypi-publish`. The container image is
published separately by `.github/workflows/publish-image.yml` (manual
dispatch, ghcr.io, `packages: write` with the ephemeral `GITHUB_TOKEN`): the
release engineer dispatches it for the version, reads the digest from the run
summary, and pins it in `deploy/helm/lokahi/values.yaml` (`image.digest`)
before creating the release.

## Release sequence — the exact order

1. **Merge the release PR** with gates green at the exact head and an
   independent review (see the release process). The merge puts the 1.3.4
   tree and `.github/workflows/publish-pypi.yml` on `main`.
2. **Create the GitHub Release `v1.3.4`** at the merge commit (tag `v1.3.4`,
   then **Publish release**). `release: [published]` triggers
   `publish-pypi.yml`: the pre-upload check refuses if 1.3.4 already exists on
   PyPI or the tag does not match `pyproject.toml`; the build job produces the
   wheel, sdist, SBOMs, `SHA256SUMS` and provenance attestation; the publish
   job uploads through Trusted Publishing OIDC; the release-assets job attaches
   the artifacts to the release.
3. **Verify the upload:** `pip index versions lokahi` and the PyPI JSON API
   report 1.3.4; `pip install lokahi==1.3.4` in a clean venv and confirm
   `importlib.metadata.version('lokahi')` prints `1.3.4` — not
   `lokahi --version`, which exits 2 (see "Post-upload verification").

## One-time setup (already configured; recorded for reference)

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
from files present there). The version to publish is whatever
`pyproject.toml` declares at the tagged/dispatched commit — for the release
that shipped on 2026-12-28, **1.3.4**. The pre-upload check refuses a version
that already exists on PyPI, so a re-tag of an uploaded version fails fast
with a clear message instead of a 400 from the upload endpoint.

Recommended order — dry run first:

1. **Dry run (uploads nothing):** GitHub → **Actions → Publish to PyPI →
   Run workflow**, leave `dry_run` at its default `true`. The `build` job
   runs the gate tests, the pre-upload version check, the reproducible-build
   check, builds sdist+wheel, SBOMs and `SHA256SUMS`, and `twine check`s the
   distributions; the `publish` job is skipped.
2. **Real upload, one of:**
   - Create and publish a GitHub release `v<version>` (for 1.3.4, `v1.3.4`)
     targeted at the commit carrying the version bump (**Releases → Draft a
     new release**, tag `v<version>`, then **Publish release**). The
     `release: [published]` trigger uploads automatically (plus the
     environment approval wait, if configured) and attaches the artifacts to
     the release.
   - Or **Actions → Publish to PyPI → Run workflow** with
     `dry_run` explicitly set to `false`.

Never upload the same version twice: PyPI versions are immutable (see
Rollback).

## Post-upload verification

```bash
pip index versions lokahi
# lokahi (1.3.4)   <- 1.3.4 must be listed first
curl -s https://pypi.org/pypi/lokahi/json \
  | python -c "import json,sys; print(json.load(sys.stdin)['info']['version'])"
# 1.3.4

python -m venv /tmp/lokahi-pypi-check
/tmp/lokahi-pypi-check/bin/pip install "lokahi[signatures]==1.3.4"
/tmp/lokahi-pypi-check/bin/python -c "import importlib.metadata; print(importlib.metadata.version('lokahi'))"
# 1.3.4
```

### Verify release assets and signed provenance

For releases produced by this workflow, download `SHA256SUMS`, the wheel,
sdist, both SBOMs and `lokahi.intoto.jsonl`. The checksum file covers every
primary artifact; the signed bundle covers `SHA256SUMS` and all of its listed
artifacts (the bundle deliberately does not attest itself).

```bash
sha256sum -c SHA256SUMS
for asset in lokahi-*.whl lokahi-*.tar.gz lokahi.cdx.json lokahi.spdx.json SHA256SUMS; do
  gh attestation verify "$asset" \
    --repo Dirgha-AI/lokahi \
    --signer-workflow Dirgha-AI/lokahi/.github/workflows/publish-pypi.yml \
    --predicate-type https://slsa.dev/provenance/v1 \
    --bundle lokahi.intoto.jsonl
done
```

Use GitHub CLI **>= 2.91.0**. `lokahi.intoto.jsonl` is a signed Sigstore
bundle (not just a decoded in-toto statement), exported from a successful
`gh attestation verify ... --format json` report. `--bundle` selects its
self-contained transparency-log material for offline verification. Omitting
`--bundle` fetches attestations from GitHub instead. The file covers
`SHA256SUMS` and every listed artifact (it does not attest itself). CI
additionally pins the exact source commit and ref as shown in
`.github/workflows/publish-pypi.yml`. Check SBOM identity with
`python scripts/release_integrity.py sbom lokahi.cdx.json lokahi.spdx.json
--name lokahi --version <version>`.

Notes on the two checks people reach for first:

- `lokahi --version` is **not** a usable check: the `lokahi` entry point
  (`tools/mcp_stdio_proxy.py:main`) defines no `--version` argument, so
  argparse exits 2. Use `importlib.metadata.version('lokahi')` as above.
- Receipt-compat smoke command from M3 (needs the `signatures` extra
  installed above, and a checkout of the 1.3.4 tag for the fixture paths):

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

## Local proof for 1.3.4 (dock device, no upload)

Run on the dock device (Linux x86_64, Python 3.13.5) from the release tree,
before the GitHub release was created (the release was published
2026-12-28T03:24:09Z and PyPI serves 1.3.4):

```text
python -m pytest tests -q -p no:cacheprovider
2388 passed, 17 skipped, 1160 subtests passed (2405 collected)

python tools/conformance.py
51/51 checks passed

python -m build (twice, SOURCE_DATE_EPOCH=<commit time>) + scripts/normalize_sdist.py
wheel  sha256 5bc1f896ac067ba59b3a4ba7ea3be56e0d339902f8ff62c9b5f36a07fc7866d5  (identical in both builds)
sdist  sha256 fa1363516ad0ef3b8475018e83493c75a852807017ed9bc62887e7819a0364d0  (identical in both builds)
python -m twine check dist/*
lokahi-1.3.4-py3-none-any.whl: PASSED
lokahi-1.3.4.tar.gz: PASSED

cyclonedx-py requirements --pyproject pyproject.toml --of JSON --output-reproducible
CycloneDX 1.6, component lokahi 1.3.4, 0 runtime components
syft dir:. -o spdx-json
SPDX-2.3, 97 packages, 12 files

helm lint deploy/helm/lokahi
1 chart(s) linted, 0 chart(s) failed
helm template lokahi deploy/helm/lokahi | trivy config --config-data deploy/helm/lokahi/trivy-data -
0 misconfigurations
trivy config Dockerfile.lokahi
0 misconfigurations
checkov -f rendered.yaml --framework kubernetes
90 passed, 0 failed (after the image digest pin; CKV_K8S_43 was the last finding)
bandit -r tools
0 findings for B310/B314/B405/B608 (62 pre-existing low-severity findings elsewhere)
cargo-audit audit (dak, tools/wasm_preflight)
0 vulnerabilities, 0 warnings
```

## Local proof for the M4 milestone (1.3.3, dirgha-server, no upload)

Historical record of the first trusted-publishing preparation; the version
numbers below are 1.3.3 and the run predates the 1.3.4 release.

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
