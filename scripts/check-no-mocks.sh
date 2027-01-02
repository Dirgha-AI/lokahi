#!/usr/bin/env bash
# check-no-mocks.sh — WP-00 no-mocks guard for swarm-defense tests.
#
# The 7-point no-mocks contract (swarm-defense plan §6.2) requires tests to
# exercise real SQLite files, real sockets/JWKS, real subprocesses and real
# signed artifacts. This guard fails when a protected test path uses a banned
# mock/monkeypatch pattern instead.
#
# Banned patterns: vi.mock(, jest.mock(, unittest.mock, MagicMock(, mock.patch(
#
# Usage:
#   scripts/check-no-mocks.sh                scan this repo's protected paths
#   scripts/check-no-mocks.sh PATH [PATH...] scan explicit paths (globs allowed)
#   scripts/check-no-mocks.sh --self-test    prove the guard catches planted mocks
#
# Exit codes: 0 clean, 1 banned pattern found or self-test failed, 2 usage error.

set -uo pipefail

BANNED_REGEX='vi\.mock\(|jest\.mock\(|unittest\.mock|MagicMock\(|mock\.patch\('

# Protected test paths for this repo. Extend as new swarm-defense tests land.
DEFAULT_PATHS=(
  "tests/test_principal*.py"
  "tests/test_temporal_principal*.py"
  "tests/test_multi_process_budget.py"
  "tests/test_token_revocation*.py"
  "tests/test_campaign_correlation*.py"
  "tests/test_swarm_cli_integration.py"
  "tests/test_swarm_range*.py"
)

scan_paths() {
  local -a targets=()
  local raw match
  for raw in "$@"; do
    for match in $raw; do
      if [ -e "$match" ]; then
        targets+=("$match")
      fi
    done
  done
  if [ "${#targets[@]}" -eq 0 ]; then
    echo "check-no-mocks: no protected paths present (skipped)"
    return 0
  fi
  local hits
  hits=$(grep -rnHE --binary-files=without-match "$BANNED_REGEX" "${targets[@]}" 2>/dev/null)
  if [ -n "$hits" ]; then
    echo "check-no-mocks: banned mock pattern(s) found:" >&2
    printf '%s\n' "$hits" >&2
    return 1
  fi
  local count
  count=$(find "${targets[@]}" -type f 2>/dev/null | wc -l | tr -d ' ')
  echo "check-no-mocks: clean (${count} files scanned: ${targets[*]})"
  return 0
}

self_test() {
  local tmp rc=0 pattern
  tmp=$(mktemp -d)
  mkdir -p "$tmp/clean" "$tmp/planted"
  printf 'export const real = 1;\n' > "$tmp/clean/clean.test.ts"
  if ! scan_paths "$tmp/clean" >/dev/null; then
    echo "check-no-mocks: self-test FAILED (clean fixture rejected)" >&2
    rc=1
  fi
  for pattern in "vi.mock('db', () => ({}))" "jest.mock('fs')" "import unittest.mock as mock" "fake = mock.MagicMock()" "mock.patch('os.getenv')"; do
    printf '%s\n' "$pattern" > "$tmp/planted/planted.test.ts"
    if scan_paths "$tmp/planted" >/dev/null 2>&1; then
      echo "check-no-mocks: self-test FAILED (planted pattern not caught: $pattern)" >&2
      rc=1
    fi
  done
  rm -rf "$tmp"
  if [ "$rc" -eq 0 ]; then
    echo "check-no-mocks: self-test passed (clean tree accepted, 5 banned patterns caught)"
  fi
  return "$rc"
}

case "${1:-}" in
  -h|--help)
    sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  --self-test)
    self_test
    exit $?
    ;;
esac

if [ "$#" -gt 0 ]; then
  scan_paths "$@"
else
  scan_paths "${DEFAULT_PATHS[@]}"
fi
