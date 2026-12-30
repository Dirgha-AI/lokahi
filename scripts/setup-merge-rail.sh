#!/usr/bin/env bash
# setup-merge-rail.sh — idempotent branch protection for the exact-head merge rail.
#
#   scripts/setup-merge-rail.sh <owner/repo> [--base main] [--dry-run] [--check]
#
# Applies, only when different from the current state:
#   - required status checks = the repo's required checks, STRICT (branches must
#     be up to date before merging), so a pull request can never merge on a
#     stale base through the GitHub UI;
#   - required_linear_history = true (the train publishes one linear commit);
#   - force pushes and branch deletion disabled.
#
# The merge train publishes by fast-forwarding refs/heads/<base> from the
# expected-old sha only. A token without admin cannot read or write branch
# protection (HTTP 403); the script prints the exact payload in that case so the
# owner can apply it.
#
# Exit codes: 0 configured (or already configured) | 1 --check found drift | 2 usage/API error.

set -euo pipefail

REPO=""
BASE="main"
DRY_RUN=0
CHECK=0

while [ $# -gt 0 ]; do
  case "$1" in
    --dry-run) DRY_RUN=1 ;;
    --check) CHECK=1 ;;
    --base) BASE="$2"; shift ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "setup-merge-rail: unknown option $1" >&2; exit 2 ;;
    *) REPO="$1" ;;
  esac
  shift
done

if [ -z "$REPO" ]; then
  echo "usage: scripts/setup-merge-rail.sh <owner/repo> [--base main] [--dry-run] [--check]" >&2
  exit 2
fi

NAME="${REPO##*/}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG="$HERE/merge-rail.config.json"

if [ ! -f "$CONFIG" ]; then
  echo "setup-merge-rail: $CONFIG is missing" >&2
  exit 2
fi

mapfile -t CONTEXTS < <(jq -r --arg n "$NAME" '.repos[$n].required_checks[]?' "$CONFIG")
if [ "${#CONTEXTS[@]}" -eq 0 ]; then
  echo "setup-merge-rail: no required_checks for $NAME in $CONFIG" >&2
  exit 2
fi

payload="$(jq -n --argjson contexts "$(printf '%s\n' "${CONTEXTS[@]}" | jq -R . | jq -s .)" \
  '{required_status_checks: {strict: true, contexts: $contexts}, enforce_admins: false, required_pull_request_reviews: null, restrictions: null, required_linear_history: true, allow_force_pushes: false, allow_deletions: false}')"

current="$(gh api "repos/$REPO/branches/$BASE/protection" 2>/dev/null || true)"
if [ -z "$current" ] || ! printf '%s' "$current" | jq -e 'type == "object" and has("required_status_checks")' >/dev/null 2>&1; then
  echo "setup-merge-rail: branch protection for $REPO@$BASE is not readable with this token; payload:"
  printf '%s\n' "$payload"
  [ "$CHECK" -eq 1 ] && exit 1
  exit 0
fi

want_ctx="$(printf '%s\n' "${CONTEXTS[@]}" | sort | tr '\n' ',')"
have_ctx="$(printf '%s' "$current" | jq -r '.required_status_checks.contexts // [] | sort | join(",")')"
have_strict="$(printf '%s' "$current" | jq -r '.required_status_checks.strict // false')"
have_linear="$(printf '%s' "$current" | jq -r '.required_linear_history.enabled // false')"
have_force="$(printf '%s' "$current" | jq -r '.allow_force_pushes.enabled // false')"
have_delete="$(printf '%s' "$current" | jq -r '.allow_deletions.enabled // false')"

if [ "$want_ctx" = "${have_ctx}," ] && [ "$have_strict" = "true" ] && [ "$have_linear" = "true" ] && [ "$have_force" = "false" ] && [ "$have_delete" = "false" ]; then
  echo "setup-merge-rail: $REPO@$BASE already matches the exact-head rail protection"
  exit 0
fi

if [ "$CHECK" -eq 1 ]; then
  echo "setup-merge-rail: drift on $REPO@$BASE (contexts=$have_ctx strict=$have_strict linear=$have_linear force=$have_force delete=$have_delete)"
  exit 1
fi
if [ "$DRY_RUN" -eq 1 ]; then
  echo "setup-merge-rail: would PUT repos/$REPO/branches/$BASE/protection with:"
  printf '%s\n' "$payload"
  exit 0
fi

printf '%s' "$payload" | gh api -X PUT "repos/$REPO/branches/$BASE/protection" --input - >/dev/null
echo "setup-merge-rail: $REPO@$BASE protection set (strict required checks, linear history, no force push/delete)"
