#!/usr/bin/env bash
# setup-auto-merge.sh — idempotent repo setup for the autonomous auto-merge rail.
#
#   scripts/setup-auto-merge.sh <owner/repo> [--dry-run] [--check]
#
# Applies, only when different from the current state:
#   - repo settings: allow_auto_merge, squash-only merges, delete branch on merge
#   - labels: auto-merge, founder-gate, needs-human, risk:low|medium|high,
#     review:approved, post-merge-regression, p0
#
# Branch protection is managed separately by scripts/setup-branch-protection.sh
# in Dirgha-AI/.github; this script never touches it.
#
# Exit codes: 0 configured (or already configured), 1 --check found drift, 2 usage/API error.

set -euo pipefail

REPO=""
DRY_RUN=0
CHECK=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --check) CHECK=1 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "setup-auto-merge: unknown option $1" >&2; exit 2 ;;
    *) REPO="$1" ;;
  esac
  shift
done

if [ -z "$REPO" ]; then
  echo "usage: scripts/setup-auto-merge.sh <owner/repo> [--dry-run] [--check]" >&2
  exit 2
fi

NAME="${REPO##*/}"
case "$NAME" in
  arniko|lokahi|savvy) ;;
  *) echo "setup-auto-merge: unknown repo $REPO (known: arniko, lokahi, savvy)" >&2; exit 2 ;;
esac

LABELS=(
  "auto-merge|0e8a16|PR is opted in to GitHub auto-merge once ci-fast and river-review pass"
  "founder-gate|b60205|Touches a founder-gate path or exceeds blast radius; never auto-merges"
  "needs-human|d93f0b|Automation stopped: 3 failed attempts, a conflict, or a human decision"
  "risk:low|0e8a16|Small contained change"
  "risk:medium|fbca04|Moderate change; auto-merge needs river-review success"
  "risk:high|b60205|Large or sensitive change"
  "review:approved|0e8a16|Automated or human review approved (fallback for the river-review status)"
  "post-merge-regression|d93f0b|ci-heavy failed on main after a merge"
  "p0|b60205|Highest priority"
)

DRIFT=0
say() { printf '%s\n' "$*"; }

# --- repo settings -----------------------------------------------------------
repo_json="$(gh api "repos/$REPO")"
current="$(printf '%s' "$repo_json" | jq -r '[.allow_auto_merge, .allow_squash_merge, .allow_merge_commit, .allow_rebase_merge, .delete_branch_on_merge] | @tsv')"
want=$'true\ttrue\tfalse\tfalse\ttrue'
if [ "$current" = "$want" ]; then
  say "repo settings: already configured"
else
  DRIFT=1
  if [ "$CHECK" -eq 1 ]; then
    say "repo settings: drift (current: $current)"
  elif [ "$DRY_RUN" -eq 1 ]; then
    say "repo settings: would set allow_auto_merge=true, squash-only, delete_branch_on_merge=true"
  else
    gh api -X PATCH "repos/$REPO" \
      -F allow_auto_merge=true -F allow_squash_merge=true -F allow_merge_commit=false \
      -F allow_rebase_merge=false -F delete_branch_on_merge=true >/dev/null
    say "repo settings: updated (auto-merge on, squash-only, delete branch on merge)"
  fi
fi

# --- labels ------------------------------------------------------------------
existing_labels="$(gh api --paginate "repos/$REPO/labels?per_page=100" --jq '.[] | [.name, .color, .description] | @tsv' 2>/dev/null || true)"
for spec in "${LABELS[@]}"; do
  IFS='|' read -r name color desc <<< "$spec"
  row="$(printf '%s\n' "$existing_labels" | awk -F'\t' -v n="$name" '$1 == n { print; exit }')"
  if [ -z "$row" ]; then
    DRIFT=1
    if [ "$CHECK" -eq 1 ]; then
      say "label $name: missing"
    elif [ "$DRY_RUN" -eq 1 ]; then
      say "label $name: would create"
    else
      gh api -X POST "repos/$REPO/labels" -f name="$name" -f color="$color" -f description="$desc" >/dev/null
      say "label $name: created"
    fi
    continue
  fi
  cur_color="$(printf '%s' "$row" | cut -f2)"
  cur_desc="$(printf '%s' "$row" | cut -f3)"
  if [ "$cur_color" != "$color" ] || [ "$cur_desc" != "$desc" ]; then
    DRIFT=1
    if [ "$CHECK" -eq 1 ]; then
      say "label $name: drift"
    elif [ "$DRY_RUN" -eq 1 ]; then
      say "label $name: would update"
    else
      gh api -X PATCH "repos/$REPO/labels/$name" -f new_name="$name" -f color="$color" -f description="$desc" >/dev/null
      say "label $name: updated"
    fi
  fi
done

if [ "$CHECK" -eq 1 ] && [ "$DRIFT" -eq 1 ]; then
  say "setup-auto-merge: drift detected on $REPO"
  exit 1
fi
say "setup-auto-merge: $REPO is configured (branch protection: see Dirgha-AI/.github scripts/setup-branch-protection.sh)"
