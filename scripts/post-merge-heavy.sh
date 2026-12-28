#!/usr/bin/env bash
# post-merge-heavy.sh — trigger the post-merge heavy verification for a merged commit.
#
#   scripts/post-merge-heavy.sh [--repo owner/repo] [--sha SHA] [--instabox] [--box NAME] [--dry-run]
#
# Default: dispatch ci-heavy.yml on main through gh (the GitHub-hosted heavy suite).
# --instabox: run the same heavy command on an InstaBox sandbox (the local-first
# batch lane for the dispatcher); creates the box when it does not exist.
#
# Exit codes: 0 triggered, 2 usage or missing tool.

set -euo pipefail

REPO=""
SHA=""
USE_INSTABOX=0
BOX=""
DRY_RUN=0

while [ $# -gt 0 ]; do
  case "$1" in
    --repo) REPO="${2:?--repo needs a value}"; shift ;;
    --sha) SHA="${2:?--sha needs a value}"; shift ;;
    --instabox) USE_INSTABOX=1 ;;
    --box) BOX="${2:?--box needs a value}"; shift ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "post-merge-heavy: unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

if [ -z "$REPO" ]; then
  REPO="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
fi
NAME="${REPO##*/}"
if [ -z "$SHA" ]; then
  SHA="$(git rev-parse HEAD)"
fi

case "$NAME" in
  arniko)
    HEAVY_CMD='pnpm install --frozen-lockfile && pnpm test && ./scripts/e2e.sh --slim'
    ;;
  lokahi)
    HEAVY_CMD='python -m pip install "pytest>=7.0" "cryptography>=42.0" "wasmtime>=15.0" numpy "hypothesis>=6.0" "blake3>=1.0.10" "jsonschema>=4.26.0" && python -m pytest tests -q && python tools/conformance.py && python conformance/adversarial/v1/runner.py'
    ;;
  savvy)
    HEAVY_CMD='PYTHONPATH=src python -m unittest discover -s tests && cargo test --manifest-path rust/Cargo.toml --locked'
    ;;
  *)
    echo "post-merge-heavy: unknown repo $REPO (known: arniko, lokahi, savvy)" >&2
    exit 2
    ;;
esac

if [ "$USE_INSTABOX" -eq 0 ]; then
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "would run: gh workflow run ci-heavy.yml --repo $REPO --ref main"
    exit 0
  fi
  gh workflow run ci-heavy.yml --repo "$REPO" --ref main
  echo "post-merge-heavy: dispatched ci-heavy.yml on $REPO main for $SHA"
  exit 0
fi

BOX="${BOX:-postmerge-$NAME}"
if [ "$DRY_RUN" -eq 1 ]; then
  echo "would run on InstaBox box $BOX: git clone https://github.com/$REPO.git /data/postmerge && cd /data/postmerge && git checkout $SHA && $HEAVY_CMD"
  exit 0
fi
if ! command -v instabox >/dev/null 2>&1; then
  echo "post-merge-heavy: instabox CLI is not on PATH" >&2
  exit 2
fi
if ! instabox ls --json 2>/dev/null | jq -e --arg n "$BOX" '.[] | select(.name == $n)' >/dev/null 2>&1; then
  instabox create --name "$BOX" --template agent-browser --vcpus 4 --mem-mib 8192 --json >/dev/null
fi
instabox exec "$BOX" --timeout 3600 -- bash -lc "set -euo pipefail; rm -rf /data/postmerge; git clone --quiet https://github.com/$REPO.git /data/postmerge; cd /data/postmerge; git checkout --quiet $SHA; $HEAVY_CMD"
echo "post-merge-heavy: heavy verification finished on $BOX for $SHA"
