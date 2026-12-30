#!/usr/bin/env bash
# Cached modular Zig test driver for perithek.
# Uses scripts/zig-run.sh so all runs (host, Docker, and every worktree) share
# the same ZIG_GLOBAL_CACHE_DIR and ZIG_LOCAL_CACHE_DIR and skip unchanged modules.
#
# Usage:
#   scripts/test.sh                           # cached run of all test modules
#   scripts/test.sh --module security         # cached run of one domain module
#   scripts/test.sh --filter flag             # filtered TDD run
#   scripts/test.sh --fresh                   # bypass test-run cache (sprint close-out)
#   scripts/test.sh --prop-iters 2000         # deep property-test sweep
#   scripts/test.sh --check-only              # fast semantic check (no binary emit)
#   scripts/test.sh --release-check           # verify ReleaseSafe build (TDR-0004)
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

MODULE=""
FRESH=0
CHECK_ONLY=0
RELEASE_CHECK=0
PROP_ITERS=""
FILTERS=()
EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --module|-m)
      MODULE="${2:-}"
      shift 2
      ;;
    --filter|-f)
      FILTERS+=("-Dfilter=${2:-}")
      shift 2
      ;;
    --fresh)
      FRESH=1
      shift
      ;;
    --prop-iters)
      PROP_ITERS="${2:-}"
      shift 2
      ;;
    --check-only)
      CHECK_ONLY=1
      shift
      ;;
    --release-check)
      RELEASE_CHECK=1
      shift
      ;;
    --help|-h)
      sed -n '2,15p' "$0"
      exit 0
      ;;
    *)
      EXTRA_ARGS+=("$1")
      shift
      ;;
  esac
done

if [[ "${CHECK_ONLY}" -eq 1 ]]; then
  exec "${SCRIPT_DIR}/zig-run.sh" build check "${EXTRA_ARGS[@]}"
fi

if [[ "${RELEASE_CHECK}" -eq 1 ]]; then
  exec "${SCRIPT_DIR}/zig-run.sh" build release "${EXTRA_ARGS[@]}"
fi

STEP="test"
if [[ -n "${MODULE}" ]]; then
  STEP="test-${MODULE}"
fi

BUILD_ARGS=(build "${STEP}")
if [[ "${FRESH}" -eq 1 ]]; then
  BUILD_ARGS+=("-Dforce-test=true")
fi
if [[ -n "${PROP_ITERS}" ]]; then
  BUILD_ARGS+=("-Dprop-iters=${PROP_ITERS}")
fi
if [[ ${#FILTERS[@]} -gt 0 ]]; then
  BUILD_ARGS+=("${FILTERS[@]}")
fi
if [[ ${#EXTRA_ARGS[@]} -gt 0 ]]; then
  BUILD_ARGS+=("${EXTRA_ARGS[@]}")
fi

exec "${SCRIPT_DIR}/zig-run.sh" "${BUILD_ARGS[@]}"
